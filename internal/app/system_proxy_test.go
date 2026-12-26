package app

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mozziexwz/gameboost/internal/doh"
	"github.com/mozziexwz/gameboost/internal/probe"
	"github.com/mozziexwz/gameboost/internal/store"
	"github.com/mozziexwz/gameboost/internal/sysproxy"
)

type proxyFixture struct {
	apply    func(string) error
	restores int
}

func (p *proxyFixture) Apply(addr string) error  { return p.apply(addr) }
func (p *proxyFixture) Restore() (string, error) { p.restores++; return "restored", nil }

func TestSystemProxyPollLosesSession(t *testing.T) {
	for _, when := range []string{"before", "during"} {
		for _, replacement := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/replaced=%t", when, replacement), func(t *testing.T) {
				owner := &proxyTakeover{}
				h := newHarness(t, nil)
				c := h.c
				c.state, c.session, c.red = StateRunning, &session{takeover: owner}, h.red
				var next *session
				if replacement {
					next = &session{takeover: &proxyTakeover{}}
				}
				if when == "before" {
					c.session = next
				}
				reads := 0
				c.deps.SystemProxies = func() []sysproxy.Endpoint {
					reads++
					c.mu.Lock()
					c.session = next
					c.mu.Unlock()
					return []sysproxy.Endpoint{endpoint("127.0.0.1:7890")}
				}
				c.pollSystemProxy(owner)
				if (reads == 1) != (when == "during") || reads > 1 {
					t.Fatalf("unexpected system proxy reads: %d", reads)
				}
				if calls, _, _ := h.red.snapshot(); len(calls) != 0 || len(owner.endpoints) != 0 {
					t.Fatalf("stale poll updated redirector: %v", calls)
				}
			})
		}
	}
}

func TestMissingLocalListenerStillRestores(t *testing.T) {
	for _, action := range []string{"toggle", "stop"} {
		t.Run(action, func(t *testing.T) {
			h := newHarness(t, nil)
			c := h.c
			defer c.Shutdown()
			p := &proxyFixture{apply: func(string) error { return nil }}
			c.deps.ProxySettings = p
			if err := c.SetSystemProxy(true); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Start(); err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			local := c.session.local
			c.session.local = nil
			c.mu.Unlock()
			local.Close()
			if action == "toggle" {
				if err := c.SetSystemProxy(false); err != nil {
					t.Fatal(err)
				}
				if c.Status().State != StateRunning || c.Settings().SystemProxy || p.restores != 1 {
					t.Fatal("hot switch did not restore the proxy and keep routing active")
				}
			}
			if err := c.Stop(); err != nil {
				t.Fatal(err)
			}
			saved, err := c.deps.Layout.LoadSettings()
			if err != nil || saved.SystemProxy != (action == "stop") || p.restores != 1 {
				t.Fatal(err, saved.SystemProxy, p.restores)
			}
			h.allEnginesClosed(t)
		})
	}
}

func TestHybridSystemProxy(t *testing.T) {
	for _, mode := range []store.RouteMode{store.ModeIP, store.ModeProcess} {
		t.Run(string(mode), func(t *testing.T) {
			var addr string
			h := newHarness(t, func(h *harness) {
				h.proxies = func() []sysproxy.Endpoint {
					if addr == "" {
						return nil
					}
					own := endpoint(addr)
					return []sysproxy.Endpoint{own, {IP: net.IPv6loopback, Port: own.Port}, endpoint("127.0.0.1:7890")}
				}
			})
			defer h.c.Shutdown()
			if mode == store.ModeIP {
				if err := h.c.SetTargets([]string{"192.0.2.1"}); err != nil {
					t.Fatal(err)
				}
				if err := h.c.SetMode(mode); err != nil {
					t.Fatal(err)
				}
			}
			p := &proxyFixture{apply: func(a string) error {
				calls, _, _ := h.red.snapshot()
				if !slices.Contains(calls, "start") {
					t.Fatal("registry changed before redirector")
				}
				conn, err := net.DialTimeout("tcp", a, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				conn.Close()
				addr = a
				return nil
			}}
			h.c.deps.ProxySettings = p
			if err := h.c.SetSystemProxy(true); err != nil {
				t.Fatal(err)
			}
			if _, err := h.c.Start(); err != nil {
				t.Fatal(err)
			}
			first := h.c.Status()
			if first.LocalProxy == "" || first.LocalProxy != addr {
				t.Fatal(first)
			}
			if mode == store.ModeProcess {
				h.c.refreshTakeover(h.c.session.takeover, h.c.session.local)
				if !slices.Equal(h.c.Status().SystemProxy, []string{"127.0.0.1:7890"}) {
					t.Fatal(h.c.Status())
				}
				calls, _, _ := h.red.snapshot()
				for _, call := range calls {
					if strings.HasPrefix(call, "localhost-ports") && strings.Contains(call, fmt.Sprint(endpoint(addr).Port)) {
						t.Fatal(call)
					}
				}
			} else if h.c.session.takeover != nil {
				t.Fatal("takeover in IP mode")
			}
			h.c.Shutdown()
			if p.restores != 1 {
				t.Fatal(p.restores)
			}
			h.allEnginesClosed(t)
		})
	}
}

func TestPureSystemProxy(t *testing.T) {
	h := newHarness(t, nil)
	h.c.deps.watchNetwork = func(chan<- struct{}) (func() error, error) {
		t.Fatal("pure proxy started network watcher")
		return nil, nil
	}
	h.sys.conflicts = []Conflict{{Blocking: true}}
	h.c.deps.StartDNS = func(probe.Proxy, []doh.Flow) (io.Closer, error) { t.Fatal("pure proxy opened DNS"); return nil, nil }
	p := &proxyFixture{apply: func(string) error { return nil }}
	h.c.deps.ProxySettings = p
	if err := h.c.SetProcesses(nil); err != nil {
		t.Fatal(err)
	}
	if err := h.c.SetSystemProxy(true); err != nil {
		t.Fatal(err)
	}
	if _, conflicts := h.c.Preflight(); len(conflicts) > 0 {
		t.Fatal(conflicts)
	}
	if _, err := h.c.Start(); err != nil {
		t.Fatal(err)
	}
	if err := h.c.SetSystemProxy(false); err == nil || !strings.Contains(err.Error(), "请直接停止加速") {
		t.Fatal(err)
	}
	if s := h.c.Status(); s.LocalProxy == "" || s.State != StateRunning {
		t.Fatal(s)
	}
	if err := h.c.Stop(); err != nil {
		t.Fatal(err)
	}
	if h.loads != 0 || len(h.runtimeLog) != 0 || h.sys.driverStops != 0 || p.restores != 1 {
		t.Fatal("pure proxy touched driver or failed to restore")
	}
	if report, err := h.c.Cleanup(""); err != nil || !slices.Contains(report, "restored") || p.restores != 2 {
		t.Fatal(report, err)
	}
	if err := h.c.RecoverSystemProxy(); err != nil || p.restores != 3 {
		t.Fatal(err)
	}
	h.allEnginesClosed(t)
}

func TestSystemProxyStartupRollback(t *testing.T) {
	for _, failRelay := range []bool{true, false} {
		h := newHarness(t, nil)
		var address string
		h.c.deps.ProxySettings = &proxyFixture{apply: func(a string) error { address = a; return errors.New("registry write failed") }}
		closed := false
		h.c.deps.StartDNS = func(probe.Proxy, []doh.Flow) (io.Closer, error) {
			return closeFunc(func() error {
				calls, _, _ := h.red.snapshot()
				if !failRelay && !slices.Contains(calls, "stop") {
					t.Error("DNS closed before relay")
				}
				closed = true
				return nil
			}), nil
		}
		h.red.startFails = failRelay
		if err := h.c.SetSystemProxy(true); err != nil {
			t.Fatal(err)
		}
		if _, err := h.c.Start(); err == nil {
			t.Fatal("start succeeded")
		}
		calls, rules, proxies := h.red.snapshot()
		if (address == "") != failRelay || rules != 0 || proxies != 0 || !closed || h.sys.driverStops != 1 || h.c.Status().State != StateIdle {
			t.Fatal(address, calls)
		}
		if address != "" {
			if c, err := net.DialTimeout("tcp", address, time.Second); err == nil {
				c.Close()
				t.Fatal("listener survived rollback")
			}
		}
		h.allEnginesClosed(t)
	}
}

func TestHotSwitchAndShutdown(t *testing.T) {
	h := newHarness(t, nil)
	p := &proxyFixture{apply: func(string) error { return nil }}
	h.c.deps.ProxySettings = p
	if _, err := h.c.Start(); err != nil {
		t.Fatal(err)
	}
	first := h.c.Status()
	for _, on := range []bool{true, false} {
		if err := h.c.SetSystemProxy(on); err != nil {
			t.Fatal(err)
		}
		if st := h.c.Status(); (st.LocalProxy != "") != on || st.Since != first.Since || len(h.engines) != 1 || h.engines[0].closeCount() != 0 {
			t.Fatal(st)
		}
		if calls, _, _ := h.red.snapshot(); slices.Contains(calls, "stop") {
			t.Fatal(calls)
		}
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	p.apply = func(string) error { close(entered); <-release; return nil }
	result := make(chan error, 1)
	go func() { result <- h.c.SetSystemProxy(true) }()
	<-entered
	if !errors.Is(h.c.Stop(), ErrBusy) {
		t.Error("stop raced toggle")
	}
	go func() { h.c.Shutdown(); close(done) }()
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked")
	}
	if h.c.Status().State != StateIdle || p.restores != 2 {
		t.Fatal(h.c.Status(), p.restores)
	}
	h.allEnginesClosed(t)
}

type retryRedirector struct {
	Redirector
	attempts int
}

func (r *retryRedirector) EditTCPRule(id uint32, processes, hosts, ports string, proxyID uint32) error {
	r.attempts++
	if r.attempts == 1 {
		return errors.New("temporary edit failure")
	}
	return r.Redirector.EditTCPRule(id, processes, hosts, ports, proxyID)
}

func TestTakeoverRetriesUnchangedEndpoint(t *testing.T) {
	var eps []sysproxy.Endpoint
	h := newHarness(t, func(h *harness) { h.proxies = func() []sysproxy.Endpoint { return eps } })
	red := &retryRedirector{Redirector: h.red}
	h.c.deps.LoadRedirector = func() (Redirector, error) { return red, nil }
	if _, err := h.c.Start(); err != nil {
		t.Fatal(err)
	}
	defer h.c.Shutdown()
	takeover := h.c.session.takeover
	takeover.stopWatching()
	eps = []sysproxy.Endpoint{endpoint("127.0.0.1:7890")}
	h.c.refreshTakeover(takeover, nil)
	if len(h.c.Status().SystemProxy) != 0 {
		t.Fatal("failed edit was reported as active")
	}
	h.c.refreshTakeover(takeover, nil)
	if red.attempts != 2 || !slices.Equal(h.c.Status().SystemProxy, []string{"127.0.0.1:7890"}) {
		t.Fatal(red.attempts, h.c.Status())
	}
}
