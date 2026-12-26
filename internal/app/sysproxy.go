package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/mozziexwz/gameboost/internal/logx"
	"github.com/mozziexwz/gameboost/internal/probe"
	"github.com/mozziexwz/gameboost/internal/store"
	"github.com/mozziexwz/gameboost/internal/sysproxy"
)

// A redirector rule diverts selected apps' system-proxy connections to
// sysproxy.Server. It answers the system proxy protocol locally and sends
// the requests through the configured GAMEBOOST proxy.
//
// The rule comes before the process rule and is edited in place when the
// system proxy changes.

// systemProxyRefresh is how often a running session re-reads the system proxy.
var systemProxyRefresh = 5 * time.Second

type proxyTakeover struct {
	refresh   sync.Mutex
	server    *sysproxy.Server
	proxyID   uint32
	ruleID    uint32
	endpoints []sysproxy.Endpoint
	retry     bool
	stop      chan struct{}
	done      chan struct{}
}

// ruleTargets returns the rule's hosts and ports; with no endpoints the rule
// keeps its place but is disabled.
func ruleTargets(eps []sysproxy.Endpoint) (hosts, ports string, enabled bool) {
	if len(eps) == 0 {
		return "127.0.0.1", "1", false
	}
	hosts, ports = sysproxy.RuleTargets(eps)
	return hosts, ports, true
}

func proxyDialer(p probe.Proxy) sysproxy.DialFunc {
	return func(ctx context.Context, host string, port int) (net.Conn, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			deadline = time.Now().Add(15 * time.Second)
		}
		conn, err := probe.DialSOCKS5Context(ctx, p, host, port, deadline)
		if err != nil {
			return nil, err
		}
		conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

// startTakeover starts the stand-in proxy and adds its rule; it must run
// before the game rule is added. Everything it creates is registered in undo.
func (c *Controller) startTakeover(red Redirector, upstream probe.Proxy, local *sysproxy.Server, processes string, undo *[]func() error, secrets *[]string) (*proxyTakeover, error) {
	server, err := sysproxy.NewServer(proxyDialer(upstream), func(format string, args ...any) {
		c.log.Printf(logx.App, format, args...)
	})
	if err != nil {
		return nil, err
	}
	*undo = append(*undo, server.Close)
	user, password := server.Credential()
	for _, s := range []string{user, password} {
		c.log.AddSecret(s)
		*secrets = append(*secrets, s)
	}
	proxyID, err := red.AddSOCKS5("127.0.0.1", uint16(server.Addr().Port), user, password, false)
	if err != nil {
		return nil, err
	}
	*undo = append(*undo, func() error { return undoResult(red.DeleteProxy(proxyID), "删除接管代理配置") })

	eps := c.externalSystemProxies(local)
	hosts, ports, enabled := ruleTargets(eps)
	ruleID, err := red.AddTCPRule(processes, hosts, ports, proxyID)
	if err != nil {
		return nil, err
	}
	*undo = append(*undo, func() error { return undoResult(red.DeleteRule(ruleID), "删除接管规则") })
	if !enabled && !red.DisableRule(ruleID) {
		return nil, errors.New("无法停用空的系统代理接管规则")
	}
	t := &proxyTakeover{server: server, proxyID: proxyID, ruleID: ruleID, endpoints: eps}
	*undo = append(*undo, func() error { return red.SetLocalhostProxyPorts(nil) })
	if err := red.SetLocalhostProxyPorts(sysproxy.LoopbackPorts(eps)); err != nil {
		return nil, fmt.Errorf("设置系统代理接管端口失败：%w", err)
	}
	c.logEndpoints(eps, true)
	return t, nil
}

func (c *Controller) logEndpoints(eps []sysproxy.Endpoint, starting bool) {
	switch {
	case len(eps) > 0:
		var names []string
		for _, e := range eps {
			names = append(names, e.String())
		}
		c.log.Printf(logx.App, "检测到系统代理 %s，加速进程发往它的请求将由 GAMEBOOST 接管", strings.Join(names, "、"))
	case !starting:
		c.log.Printf(logx.App, "已停止接管第三方系统代理")
	}
}

// watchSystemProxy re-reads the system proxy until stopped and updates the
// rule when it changes (for example when v2rayN is switched on mid-session).
func (c *Controller) watchSystemProxy(t *proxyTakeover) {
	t.stop = make(chan struct{})
	t.done = make(chan struct{})
	go func() {
		defer close(t.done)
		tick := time.NewTicker(systemProxyRefresh)
		defer tick.Stop()
		for {
			select {
			case <-t.stop:
				return
			case <-tick.C:
			}
			c.pollSystemProxy(t)
		}
	}()
}

func (c *Controller) pollSystemProxy(t *proxyTakeover) {
	t.refresh.Lock()
	defer t.refresh.Unlock()
	c.mu.Lock()
	if c.state != StateRunning || c.session == nil || c.session.takeover != t {
		c.mu.Unlock()
		return
	}
	local := c.session.local
	c.mu.Unlock()
	c.refreshTakeover(t, local)
}

// updateTakeoverLocked rewrites the rule for the current endpoints and the
// given processes. c.mu must be held.
func (c *Controller) updateTakeoverLocked(t *proxyTakeover, processes string, eps []sysproxy.Endpoint) bool {
	t.retry = true
	hosts, ports, enabled := ruleTargets(eps)
	if err := c.red.EditTCPRule(t.ruleID, processes, hosts, ports, t.proxyID); err != nil {
		c.log.Printf(logx.App, "更新系统代理接管规则失败：%v", err)
		return false
	}
	if (enabled && !c.red.EnableRule(t.ruleID)) || (!enabled && !c.red.DisableRule(t.ruleID)) {
		c.log.Printf(logx.App, "切换系统代理接管规则失败，将在下次检测时重试")
		return false
	}
	if err := c.red.SetLocalhostProxyPorts(sysproxy.LoopbackPorts(eps)); err != nil {
		c.log.Printf(logx.App, "更新系统代理接管端口失败，将在下次检测时重试：%v", err)
		return false
	}
	t.retry = false
	t.endpoints = eps
	return true
}

// stopWatching ends watchSystemProxy and waits for it.
func (t *proxyTakeover) stopWatching() {
	if t.stop != nil {
		close(t.stop)
		<-t.done
		t.stop = nil
	}
}

// stopTakeover removes what startTakeover added, except the rule, which Stop
// deletes with the others.
func (c *Controller) stopTakeover(red Redirector, t *proxyTakeover) {
	red.SetLocalhostProxyPorts(nil)
	red.DeleteProxy(t.proxyID)
	t.server.Close()
}

func (t *proxyTakeover) endpointNames() []string {
	var names []string
	for _, e := range t.endpoints {
		names = append(names, e.String())
	}
	return names
}

// ProxySettings manages the Windows proxy snapshot. Restore is idempotent.
type ProxySettings interface {
	Apply(address string) error
	Restore() (string, error)
}

func proxyOnly(s store.Settings) bool {
	if s.Mode == store.ModeGlobal {
		return false
	}
	programs, hosts := s.RouteRule()
	return s.SystemProxy && (programs == "" || hosts == "")
}

func (c *Controller) externalSystemProxies(local *sysproxy.Server) []sysproxy.Endpoint {
	var out []sysproxy.Endpoint
	for _, ep := range c.deps.SystemProxies() {
		if local != nil && ep.Loopback() && int(ep.Port) == local.Addr().Port {
			continue
		}
		out = append(out, ep)
	}
	return out
}

func (c *Controller) refreshTakeover(t *proxyTakeover, local *sysproxy.Server) {
	eps := c.externalSystemProxies(local)
	c.mu.Lock()
	defer c.mu.Unlock()
	// Reading system settings can block. Recheck ownership before editing rules.
	if c.state != StateRunning || c.session == nil || c.session.takeover != t || (!t.retry && sysproxy.Equal(eps, t.endpoints)) {
		return
	}
	programs, _ := c.settings.RouteRule()
	if c.updateTakeoverLocked(t, programs, eps) {
		c.logEndpoints(eps, false)
	}
}

func (c *Controller) listenProxy(link connection) (*sysproxy.Server, error) {
	if c.deps.ProxySettings == nil {
		return nil, errors.New("当前环境不支持系统代理")
	}
	return sysproxy.NewDirectServer(proxyDialer(link.proxy), func(format string, args ...any) { c.log.Printf(logx.App, format, args...) }, link.eng.Addr().Port)
}

func (c *Controller) applyProxy(local *sysproxy.Server) error {
	address := local.Addr().String()
	if err := c.deps.ProxySettings.Apply(address); err != nil {
		return fmt.Errorf("启用系统代理失败：%w", err)
	}
	c.log.Printf(logx.App, "已启用系统代理 %s", address)
	return nil
}

func (c *Controller) restoreProxy() (string, error) {
	if c.deps.ProxySettings == nil {
		return "", nil
	}
	msg, err := c.deps.ProxySettings.Restore()
	if err != nil {
		err = fmt.Errorf("恢复系统代理失败：%w", err)
		c.log.Printf(logx.App, "%v", err)
	} else if msg != "" {
		c.log.Printf(logx.App, "%s", msg)
	}
	return msg, err
}

// RecoverSystemProxy must only run after acquiring the instance lock.
func (c *Controller) RecoverSystemProxy() error {
	c.operation.Lock()
	defer c.operation.Unlock()
	if c.Status().State != StateIdle {
		return ErrRunning
	}
	_, err := c.restoreProxy()
	return err
}

// SetSystemProxy persists the preference and switches only the local listener
// on an active routed session. The game rules and engine stay in place.
func (c *Controller) SetSystemProxy(on bool) error {
	if !c.operation.TryLock() {
		return ErrBusy
	}
	defer c.operation.Unlock()
	c.mu.Lock()
	if c.quitting || c.idleBusy || c.state == StateStarting || c.state == StateStopping {
		c.mu.Unlock()
		return ErrBusy
	}
	if c.settings.Mode == store.ModeGlobal {
		c.mu.Unlock()
		return errors.New("全局模式下系统代理已停用，请先切换到进程或 IP 模式")
	}
	sess := c.session
	if sess != nil && sess.pure && !on {
		c.mu.Unlock()
		return errors.New("当前仅使用系统代理，请直接停止加速")
	}
	prev := c.settings
	if prev.SystemProxy == on {
		c.mu.Unlock()
		return nil
	}
	next := prev
	next.SystemProxy = on
	if sess == nil {
		err := c.deps.Layout.SaveSettings(next)
		if err == nil {
			c.settings = next
		}
		c.mu.Unlock()
		if err == nil {
			c.emit()
		}
		return err
	}
	c.mu.Unlock()
	// Exclude refreshes taken before the change, including in-flight PAC reads.
	if t := sess.takeover; t != nil {
		t.refresh.Lock()
		defer t.refresh.Unlock()
	}
	var local *sysproxy.Server
	if on {
		var err error
		local, err = c.listenProxy(sess.connection)
		if err != nil {
			return err
		}
		// A stale external proxy could have used the newly allocated port.
		// Filter it before publishing this listener to Windows.
		if sess.takeover != nil {
			c.refreshTakeover(sess.takeover, local)
		}
		if err = c.applyProxy(local); err != nil {
			local.Close()
			return err
		}
	}
	if err := c.deps.Layout.SaveSettings(next); err != nil {
		if on {
			_, revert := c.restoreProxy()
			local.Close()
			err = errors.Join(err, revert)
		}
		return err
	}
	if !on {
		if _, err := c.restoreProxy(); err != nil {
			return errors.Join(err, c.deps.Layout.SaveSettings(prev))
		}
		if sess.local != nil {
			sess.local.Close()
		}
	}
	c.mu.Lock()
	c.settings = next
	sess.local = local
	c.mu.Unlock()
	if sess.takeover != nil {
		c.refreshTakeover(sess.takeover, local)
	}
	c.emit()
	return nil
}
