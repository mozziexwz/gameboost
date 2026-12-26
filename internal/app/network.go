package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/mozziexwz/gameboost/internal/logx"
)

const networkDebounce = 1500 * time.Millisecond

func (c *Controller) startNetworkWatch(s *session) error {
	changes := make(chan struct{}, 1)
	stop, err := c.deps.watchNetwork(changes)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.stopNetwork = func() {
		cancel()
		if err := stop(); err != nil {
			c.log.Printf(logx.App, "取消网络监听失败：%v", err)
		}
	}
	go debounceNetwork(ctx, changes, networkDebounce, func() { c.recheckNetwork(ctx, s) })
	return nil
}

func debounceNetwork(ctx context.Context, changes <-chan struct{}, delay time.Duration, check func()) {
	var timer *time.Timer
	var tick <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
			if timer == nil {
				timer = time.NewTimer(delay)
			} else {
				timer.Reset(delay)
			}
			tick = timer.C
		case <-tick:
			tick = nil
			if ctx.Err() == nil {
				check()
			}
		}
	}
}

func (c *Controller) recheckNetwork(ctx context.Context, s *session) {
	c.log.Printf(logx.App, "网络变化或系统唤醒，正在复核 DNS 防护和节点隧道")
	servers, err := c.deps.collectDNS()
	if err == nil {
		err = c.refreshDNS(ctx, s, servers)
	}
	if ctx.Err() != nil {
		return
	}
	var warnings []string
	if err != nil {
		c.log.Printf(logx.App, "网络变化后 DNS 防护更新失败：%v", err)
		warnings = append(warnings, "DNS 防护更新失败，请停止后重新加速")
		c.networkNotice(s, warnings)
	}
	// A slow or offline node must never hold the lifecycle lock.
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = c.deps.Checks.ConfirmRelay(probeCtx, s.proxy, exitTargetHost, 443)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		c.log.Printf(logx.App, "网络变化后节点隧道复核失败：%v", err)
		warnings = append(warnings, "节点隧道未响应，请检查网络并重新加速")
	} else {
		c.log.Printf(logx.App, "网络变化后节点隧道复核通过")
	}
	c.networkNotice(s, warnings)
}

func (c *Controller) networkNotice(s *session, warnings []string) {
	message := strings.Join(warnings, "。")
	c.mu.Lock()
	if c.session != s || c.state != StateRunning || c.quitting || s.networkWarning == message {
		c.mu.Unlock()
		return
	}
	s.networkWarning = message
	c.mu.Unlock()
	c.emit()
}

func (c *Controller) refreshDNS(ctx context.Context, s *session, servers []string) error {
	// A concurrent system proxy edit may briefly own operation. Never hold
	// networkOp while waiting for it, or wait behind a session being stopped.
	for {
		c.networkOp.Lock()
		if c.operation.TryLock() {
			break
		}
		c.networkOp.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer c.networkOp.Unlock()
	defer c.operation.Unlock()
	c.mu.Lock()
	active := c.state == StateRunning && c.session == s && !c.quitting
	c.mu.Unlock()
	if !active || ctx.Err() != nil {
		return context.Canceled
	}
	old, ok := s.dns.(interface{ Servers() []string })
	if !ok {
		return errors.New("无法读取当前 DNS 防护所用的服务器")
	}
	previous := slices.Clone(old.Servers())
	servers = slices.Clone(servers)
	slices.Sort(previous)
	slices.Sort(servers)
	if slices.Equal(previous, servers) {
		return nil
	}
	// Open all replacement filters first. On failure the old session still
	// guards the previous resolver set. Never unload the shared driver here.
	next, err := c.deps.StartDNS(s.proxy, s.dnsBypass())
	if err != nil || next == nil {
		if next != nil {
			err = errors.Join(err, next.Close())
		}
		if err == nil {
			err = errors.New("未启动 DNS 服务")
		}
		return err
	}
	if err = flushDNS(next); err != nil {
		return errors.Join(err, next.Close())
	}
	prior := s.dns
	s.dns = next
	if err = prior.Close(); err != nil {
		return fmt.Errorf("关闭旧 DNS 会话：%w", err)
	}
	c.log.Printf(logx.App, "已重建 DNS 防护并刷新缓存，保留节点入口旁路")
	return nil
}

func flushDNS(dns io.Closer) error {
	cache, ok := dns.(interface{ FlushCache() error })
	if !ok {
		return errors.New("DNS 服务不支持清理缓存")
	}
	return cache.FlushCache()
}
