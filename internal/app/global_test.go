package app

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/mozziexwz/gameboost/internal/doh"
	"github.com/mozziexwz/gameboost/internal/probe"
	"github.com/mozziexwz/gameboost/internal/store"
	"github.com/mozziexwz/gameboost/internal/sysproxy"
)

func globalHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, func(h *harness) {
		h.proxies = func() []sysproxy.Endpoint { return []sysproxy.Endpoint{endpoint("127.0.0.1:7890")} }
	})
	t.Cleanup(h.c.Shutdown)
	if err := h.c.SetMode(store.ModeGlobal); err != nil {
		t.Fatal(err)
	}
	if err := h.c.SetGlobalRules([]string{"tool.exe", "TOOL.exe"}, []string{"C:/Apps"}, []string{"203.0.113.1/24"}); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestGlobalRuleOrderAndLocks(t *testing.T) {
	h := globalHarness(t)
	saved := h.c.Settings()
	saved.ExcludedProcesses[0] = "changed"
	saved.ExcludedFolders[0] = "changed"
	saved.GlobalDirectCIDRs[0] = "changed"
	hosts, err := h.c.Settings().GlobalDirectHosts()
	if err != nil {
		t.Fatal(err)
	}
	h.sys.running = []string{"game.exe"}
	warnings, err := h.c.Start()
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "二次代理") || h.c.RunningProcesses() != nil {
		t.Fatal(warnings, err)
	}
	calls, n, p := h.red.snapshot()
	if n != 4 || p != 2 || len(calls) != 9 || !strings.HasSuffix(calls[1], "domain=true") ||
		calls[2] != `direct tool.exe;C:\Apps\* -> *` ||
		calls[4] != "add-tcp-rule * -> 127.0.0.1:7890 via 3" ||
		calls[5] != "localhost-ports [7890]" || calls[6] != "direct * -> "+hosts ||
		calls[7] != "add-rule *" || calls[8] != "start" {
		t.Fatal(calls)
	}
	for _, err := range []error{h.c.SetMode(store.ModeIP), h.c.SetGlobalRules(nil, nil, nil), h.c.SetTargets(nil), h.c.SetProcessRules(nil, nil)} {
		if !errors.Is(err, ErrRunning) {
			t.Fatalf("running edit: %v", err)
		}
	}
	if err := h.c.SetSystemProxy(true); err == nil || !strings.Contains(err.Error(), "全局") {
		t.Fatal(err)
	}
	h.red.emit(ConnEvent{Process: "tool.exe", DestIP: "10.0.0.1", Port: 80, Info: "Direct"})
	h.red.emit(ConnEvent{Process: "other.exe", DestIP: "203.0.114.1", Port: 80, Info: "Proxy"})
	if err := h.c.Stop(); err != nil {
		t.Fatal(err)
	}
	if logs := strings.Join(connLines(h.log), " "); !strings.Contains(logs, "全局模式记录的目标 2 个（加速 1、直连 1") {
		t.Fatal(logs)
	}
	if _, n, p := h.red.snapshot(); n+p != 0 {
		t.Fatal(n, p)
	}
}

func TestGlobalEmptyNeverProxyOnly(t *testing.T) {
	h := newHarness(t, nil)
	defer h.c.Shutdown()
	proxy := &proxyFixture{apply: func(string) error { t.Fatal("registry modified"); return nil }}
	h.c.deps.ProxySettings = proxy
	if err := h.c.SetSystemProxy(true); err != nil {
		t.Fatal(err)
	}
	var emitted store.RouteMode
	defer h.c.Watch(func(Status) { emitted = h.c.Settings().Mode })()
	if err := h.c.SetMode(store.ModeGlobal); err != nil || emitted != store.ModeGlobal || proxyOnly(h.c.Settings()) {
		t.Fatal(emitted, err)
	}
	for _, v := range []bool{false, true} {
		if err := h.c.SetSystemProxy(v); err == nil {
			t.Fatal("accepted global system proxy edit")
		}
	}
	if _, err := h.c.Start(); err != nil {
		t.Fatal(err)
	}
	calls, n, p := h.red.snapshot()
	if n != 2 || p != 1 || !slices.Contains(calls, "add-rule *") || h.c.Status().LocalProxy != "" || h.c.session.dns == nil {
		t.Fatal(calls)
	}
	if err := h.c.Stop(); err != nil || proxy.restores != 0 {
		t.Fatal(err, proxy.restores)
	}
	for _, mode := range []store.RouteMode{store.ModeIP, store.ModeProcess} {
		if err := h.c.SetMode(mode); err != nil || !h.c.Settings().SystemProxy || emitted != mode {
			t.Fatal(mode, err)
		}
	}
}

type flushFailure struct{ closeFunc }

type strictCore struct {
	*fakeRedirector
	warning string
}

func (r strictCore) ConfigureStrictGlobal(id uint32, exclusions bool) (func() error, error) {
	r.record(fmt.Sprintf("strict %d exclusions=%t", id, exclusions))
	return func() error { r.record("reset-policy"); return nil }, nil
}

func (r strictCore) IPv6RelayWarning() string { return r.warning }

func TestStrictGlobal(t *testing.T) {
	for _, which := range []string{"empty", "process", "folder"} {
		t.Run(which, func(t *testing.T) {
			h := globalHarness(t)
			var names, paths []string
			if which == "process" {
				names = []string{"test.exe"}
			}
			if which == "folder" {
				paths = []string{"C:/Games"}
			}
			if err := h.c.SetGlobalRules(names, paths, []string{"192.0.2.1"}); err != nil {
				t.Fatal(err)
			}
			if err := h.c.SetStrictGlobal(true); err != nil {
				t.Fatal(err)
			}
			h.c.red = strictCore{h.red, ""}
			if _, err := h.c.Start(); err != nil {
				t.Fatal(err)
			}
			if err := h.c.SetStrictGlobal(false); !errors.Is(err, ErrRunning) || !h.c.Settings().StrictGlobal {
				t.Fatal(err)
			}
			calls, _, _ := h.red.snapshot()
			if calls[2] != fmt.Sprintf("strict 1 exclusions=%t", which != "empty") {
				t.Fatal(calls)
			}
			if err := h.c.Stop(); err != nil {
				t.Fatal(err)
			}
			if err := h.c.SetMode(store.ModeIP); err != nil {
				t.Fatal(err)
			}
			if err := h.c.SetTargets([]string{"192.0.2.1"}); err != nil {
				t.Fatal(err)
			}
			h.c.red = h.red // a legacy DLL is sufficient outside global mode
			if _, err := h.c.Start(); err != nil || !h.c.Settings().StrictGlobal {
				t.Fatal(err)
			}
		})
	}
}

func TestStrictLegacyDLL(t *testing.T) {
	h := globalHarness(t)
	if err := h.c.SetStrictGlobal(true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.Start(); err == nil || !strings.Contains(err.Error(), "严格防泄露") {
		t.Fatal(err)
	}
	h.allEnginesClosed(t)
	if calls, n, p := h.red.snapshot(); n+p != 0 || slices.Contains(calls, "start") || h.c.Status().State != StateIdle {
		t.Fatal(calls)
	}
	if err := h.c.SetStrictGlobal(false); err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.Start(); err != nil {
		t.Fatal(err)
	}
}

func (flushFailure) FlushCache() error { return errors.New("flush failed") }

func TestGlobalRollback(t *testing.T) {
	for _, step := range []string{"proxy", "rule1", "takeover-proxy", "rule2", "disable", "ports", "rule3", "rule4", "firewall", "missingDNS", "DNS", "relay", "flush", "strict-rule", "strict-v6"} {
		t.Run(step, func(t *testing.T) {
			h := globalHarness(t)
			if strings.HasPrefix(step, "strict-") {
				h.c.red = strictCore{h.red, "IPv6 中继未就绪"}
				if err := h.c.SetStrictGlobal(true); err != nil {
					t.Fatal(err)
				}
				if step == "strict-rule" {
					h.red.failRuleCall = 1
				}
			}
			h.red.failSOCKS = step == "proxy"
			h.red.failTakeover = step == "takeover-proxy"
			h.red.startFails = step == "relay"
			h.red.failPorts = step == "ports"
			if step == "disable" {
				h.red.failDisable = true
				h.c.deps.SystemProxies = func() []sysproxy.Endpoint { return nil }
			}
			if strings.HasPrefix(step, "rule") {
				fmt.Sscanf(step, "rule%d", &h.red.failRuleCall)
			}
			h.sys.ensureRule = func() error {
				h.red.record("firewall")
				if step == "firewall" {
					return errors.New("firewall failed")
				}
				return nil
			}
			h.sys.rollbackRule = func() error { h.red.record("undo-firewall"); return nil }
			h.c.deps.StartDNS = func(probe.Proxy, []doh.Flow) (io.Closer, error) {
				h.red.record("dns")
				if step == "DNS" {
					return nil, errors.New("DNS failed")
				}
				close := closeFunc(func() error { h.red.record("undo-dns"); return nil })
				if step == "flush" {
					return flushFailure{close}, nil
				}
				return close, nil
			}
			if step == "missingDNS" {
				h.c.deps.StartDNS = nil
			}
			if _, err := h.c.Start(); err == nil || h.c.Status().State != StateIdle || h.c.Status().LastError == "" {
				t.Fatal(err, h.c.Status())
			}
			calls, n, p := h.red.snapshot()
			if n+p != 0 || h.red.traceFn != nil {
				t.Fatal(calls)
			}
			h.allEnginesClosed(t)
			if slices.Contains(calls, "firewall") != slices.Contains(calls, "undo-firewall") {
				t.Fatal(calls)
			}
			if (step == "relay" || step == "flush" || step == "strict-v6") != slices.Contains(calls, "undo-dns") {
				t.Fatal(calls)
			}
			if step == "strict-rule" && !slices.Equal(calls[len(calls)-2:], []string{"reset-policy", "delete-proxy 1"}) {
				t.Fatal(calls)
			}
			if step == "strict-v6" {
				want := []string{"firewall", "dns", "start", "stop", "undo-dns", "undo-firewall", "delete-rule 6", "delete-rule 5", "localhost-ports []", "delete-rule 4", "delete-proxy 3", "delete-rule 2", "reset-policy", "delete-proxy 1"}
				if !slices.Equal(calls[9:], want) || h.sys.driverStops != 1 || !strings.Contains(h.c.Status().LastError, "IPv6") {
					t.Fatal(calls, h.c.Status())
				}
			}
			if step == "flush" {
				want := []string{"firewall", "dns", "start", "stop", "undo-dns", "undo-firewall", "delete-rule 6", "delete-rule 5", "localhost-ports []", "delete-rule 4", "delete-proxy 3", "delete-rule 2", "delete-proxy 1"}
				if !slices.Equal(calls[8:], want) || h.sys.driverStops != 1 {
					t.Fatal(calls)
				}
			}
		})
	}
}

func TestAllProbeAddressesBypassed(t *testing.T) {
	link := connection{eng: &fakeEngine{}, transport: "tcp", entrancePorts: []uint16{443}, entrance: probe.RelayTarget{Port: 443}, entranceIPs: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}}
	flows := link.dnsBypass()
	if len(flows) != 2 || flows[0].Endpoint.String() != "192.0.2.1:443" || flows[1].Endpoint.String() != "[2001:db8::1]:443" {
		t.Fatal(flows)
	}
	link.transport = "udp"
	link.entrancePorts = []uint16{853}
	flows = link.dnsBypass()
	if len(flows) != 4 || !flows[0].UDP || !flows[2].UDP || flows[0].Endpoint.String() != "192.0.2.1:853" || flows[2].Endpoint.String() != "[2001:db8::1]:853" || flows[1].UDP || flows[3].UDP {
		t.Fatal(flows)
	}
}

func TestGlobalRollbackReportsCleanupFailure(t *testing.T) {
	h := globalHarness(t)
	h.red.startFails = true
	h.sys.rollbackRule = func() error { return errors.New("firewall cleanup failed") }
	_, err := h.c.Start()
	if err == nil || !strings.Contains(err.Error(), "firewall cleanup failed") || !strings.Contains(err.Error(), "分流启动失败") {
		t.Fatal(err)
	}
	if _, n, p := h.red.snapshot(); n+p != 0 {
		t.Fatal(n, p)
	}
	h.allEnginesClosed(t)
}

func TestGlobalEmptyWithTakeover(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.proxies = func() []sysproxy.Endpoint { return nil } })
	defer h.c.Shutdown()
	if err := h.c.SetMode(store.ModeGlobal); err != nil {
		t.Fatal(err)
	}
	if warnings, err := h.c.Start(); err != nil || len(warnings) != 0 {
		t.Fatal(warnings, err)
	}
	calls, n, p := h.red.snapshot()
	if n != 3 || p != 2 || !slices.Contains(calls, "disable-rule 3") || !slices.Contains(calls, "add-rule *") {
		t.Fatal(calls)
	}
}
