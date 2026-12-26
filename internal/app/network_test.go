package app

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mozziexwz/gameboost/internal/doh"
	"github.com/mozziexwz/gameboost/internal/probe"
)

type networkDNS struct {
	servers         []string
	flushed, closed int
	fail            bool
}

func (d *networkDNS) Servers() []string { return d.servers }
func (d *networkDNS) Close() error      { d.closed++; return nil }
func (d *networkDNS) FlushCache() error {
	d.flushed++
	if d.fail {
		return errors.New("flush")
	}
	return nil
}

func TestNetworkDNSReplacement(t *testing.T) {
	c := globalHarness(t).c
	old := &networkDNS{servers: []string{"1.1.1.1", "::1"}}
	c.deps.StartDNS = func(probe.Proxy, []doh.Flow) (io.Closer, error) { return old, nil }
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	s := c.session
	s.entranceIPs = []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::2")}
	s.entrancePorts = []uint16{443, 853}
	s.transport = "udp"
	bypass := s.dnsBypass()
	current := []string{"::1", "1.1.1.1"}
	c.deps.collectDNS = func() ([]string, error) { return current, nil }
	checks := 0
	var probeErr error
	c.deps.Checks.ConfirmRelay = func(ctx context.Context, p probe.Proxy, _ string, _ int) error {
		if _, ok := ctx.Deadline(); !ok || p.Addr != s.proxy.Addr {
			t.Fatal("unbounded or wrong tunnel")
		}
		checks++
		return probeErr
	}
	var next *networkDNS
	var startErr error
	c.deps.StartDNS = func(_ probe.Proxy, got []doh.Flow) (io.Closer, error) {
		if next == nil || !slices.Equal(got, bypass) || len(got) < 4 {
			t.Fatal("unexpected rebuild or lost bypass", got)
		}
		if startErr != nil {
			return nil, startErr
		}
		return next, nil
	}
	recheck := func() { c.recheckNetwork(t.Context(), s) }
	recheck()
	if checks != 1 || old.closed != 0 {
		t.Fatal("changed filters on reorder")
	}
	current = []string{"8.8.8.8"}
	next = &networkDNS{servers: current, fail: true}
	startErr = errors.New("fixture failed to open filters")
	recheck()
	if old.closed != 0 || s.dns != old || !strings.Contains(c.Status().LastError, "DNS") {
		t.Fatal("start failure was silent")
	}
	startErr = nil
	probeErr = errors.New("offline")
	recheck()
	if next.closed != 1 || old.closed != 0 || s.dns != old || !strings.Contains(c.Status().LastError, "DNS") || !strings.Contains(c.Status().LastError, "隧道") {
		t.Fatal("did not retain old resolver and both errors")
	}
	next = &networkDNS{servers: current}
	recheck()
	if old.closed != 1 || next.flushed != 1 || s.dns != next || !strings.Contains(c.Status().LastError, "隧道") {
		t.Fatal("bad swap or missing tunnel alert")
	}
	probeErr = nil
	recheck()
	if checks != 5 || c.Status().LastError != "" || next.flushed != 1 {
		t.Fatal("failed recovery")
	}
	if err := c.Stop(); err != nil || next.closed != 1 {
		t.Fatal("stop", err)
	}
	c.networkNotice(s, []string{"stale"})
	if c.Status().LastError != "" {
		t.Fatal("stale warning")
	}
}

func TestNetworkBurstAndStop(t *testing.T) {
	c := globalHarness(t).c
	var trigger chan<- struct{}
	var stopped atomic.Int32
	c.deps.watchNetwork = func(ch chan<- struct{}) (func() error, error) {
		trigger = ch
		return func() error { stopped.Add(1); return nil }, nil
	}
	c.deps.collectDNS = func() ([]string, error) { return nil, nil }
	c.deps.StartDNS = func(probe.Proxy, []doh.Flow) (io.Closer, error) { return &networkDNS{}, nil }
	started, ended := make(chan struct{}), make(chan struct{})
	c.deps.Checks.ConfirmRelay = func(ctx context.Context, _ probe.Proxy, _ string, _ int) error {
		close(started)
		<-ctx.Done()
		close(ended)
		return ctx.Err()
	}
	if _, err := c.Start(); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		trigger <- struct{}{}
	}
	select {
	case <-started:
	case <-time.After(4 * time.Second):
		t.Fatal("missing recheck")
	}
	before := time.Now()
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("probe not cancelled")
	}
	if stopped.Load() != 1 || time.Since(before) > time.Second {
		t.Fatal("stop waited on network")
	}
}

func TestNetworkWatchFailure(t *testing.T) {
	c := globalHarness(t).c
	c.deps.watchNetwork = func(chan<- struct{}) (func() error, error) { return nil, errors.New("unavailable") }
	warnings, err := c.Start()
	if err != nil || len(warnings) == 0 || !strings.Contains(c.Status().LastError, "监听") {
		t.Fatal(err, warnings)
	}
}
