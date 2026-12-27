//go:build windows

package redirector

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// coreDLL locates a ProxyBridgeCore.dll for the ABI test: MSBOOST_CORE_DLL,
// then the repository build output, then an installed official ProxyBridge.
func coreDLL(t *testing.T) string {
	candidates := []string{
		os.Getenv("MSBOOST_CORE_DLL"),
		`..\..\build\core\ProxyBridgeCore.dll`,
		`C:\Program Files\ProxyBridge\ProxyBridgeCore.dll`,
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("ProxyBridgeCore.dll not found; set MSBOOST_CORE_DLL")
	return ""
}

func TestRelayStartError(t *testing.T) {
	core := &Core{procs: make(map[string]uintptr)}
	if err := core.RelayStartError(); err != nil {
		t.Fatalf("legacy DLL: %v", err)
	}
	core.procs["GetRelayStartError"] = syscall.NewCallback(func(out *uint16) uintptr { return 0 })
	if err := core.RelayStartError(); err != nil {
		t.Fatalf("non-relay failure: %v", err)
	}
	for port, protocol := range map[uint16]string{34010: "TCP", 34011: "UDP"} {
		core.procs["GetRelayStartError"] = syscall.NewCallback(func(out *uint16) uintptr {
			*out = port
			return 10013
		})
		err := core.RelayStartError()
		if err == nil || !strings.Contains(err.Error(), protocol) ||
			!strings.Contains(err.Error(), fmt.Sprint(port)) || !strings.Contains(err.Error(), "10013") {
			t.Fatalf("relay %s %d: %v", protocol, port, err)
		}
	}
}

func TestRuleLocalhostABI(t *testing.T) {
	var add, edit uintptr
	core := &Core{procs: map[string]uintptr{
		"AddRule": syscall.NewCallback(func(_, _, _, _, _, _, id, local uintptr) uintptr {
			add = local
			return id
		}),
		"EditRule": syscall.NewCallback(func(_, _, _, _, _, _, _, id, local uintptr) uintptr {
			edit = local
			return id
		}),
	}}
	for _, allow := range []bool{true, false} {
		id, err := core.AddRule("game.exe", "*", "*", "*", ProtocolBoth, ActionProxy, 9, allow)
		if err != nil || id != 9 || add != boolArg(allow) {
			t.Fatalf("AddRule id=%d localhost=%d error=%v", id, add, err)
		}
		err = core.EditRule(id, "game.exe", "*", "*", "*", ProtocolTCP, ActionProxy, 9, allow)
		if err != nil || edit != boolArg(allow) {
			t.Fatalf("EditRule localhost=%d error=%v", edit, err)
		}
	}
}

// The original MSVC DLL assigned ordinals alphabetically. New optional
// exports must not shift those ordinals when the linker sorts the names.
func TestRelayStatusABI(t *testing.T) {
	core, err := Load(coreDLL(t))
	if err != nil {
		t.Fatal(err)
	}
	if status, ok := core.GetRelayStatus(); !ok {
		t.Skip("legacy DLL without relay status")
	} else if status != 0 {
		t.Fatalf("relay mask before startup = %#x", status)
	}
	var module windows.Handle
	path, err := windows.UTF16PtrFromString(core.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, path, &module); err != nil {
		t.Fatal(err)
	}
	exports := []string{
		"AddProxyConfig", "AddRule", "ClearConnectionLogs", "DeleteProxyConfig", "DeleteRule",
		"DisableRule", "EditProxyConfig", "EditRule", "EnableRule", "GetFlows", "GetRelayStartError",
		"GetRulePosition", "MoveRuleToPosition", "SetConnectionCallback", "SetEnabled",
		"SetLocalhostProxyPorts", "SetLogCallback", "SetLogEveryConnection", "SetTrafficLoggingEnabled",
		"Start", "Stop", "TestProxyConfig", "TestProxyConfigEx", "GetRelayStatus",
	}
	if core.procs["SetUnknownProcessPolicy"] != 0 {
		exports = append(exports, "SetUnknownProcessPolicy")
	}
	for i, name := range exports {
		want, err := windows.GetProcAddress(module, "ProxyBridge_"+name)
		if err != nil {
			t.Fatal(name, err)
		}
		if got, err := windows.GetProcAddressByOrdinal(module, uintptr(i+1)); err != nil || got != want {
			t.Fatalf("ordinal %d does not resolve to %s: %v", i+1, name, err)
		}
	}
}

// TestCoreABI exercises configuration calls without Start, so it needs no
// elevation and never touches WinDivert, the firewall or network traffic.
func TestCoreABI(t *testing.T) {
	core, err := Load(coreDLL(t))
	if err != nil {
		t.Fatal(err)
	}
	core.EnableLogs(true)
	defer core.EnableLogs(false)
	if os.Getenv("MSBOOST_CORE_DLL") != "" && core.procs["GetRelayStartError"] == 0 {
		t.Fatal("patched DLL missing GetRelayStartError")
	}
	if err := core.RelayStartError(); err != nil {
		t.Fatalf("before startup: %v", err)
	}

	proxyID, err := core.AddProxyConfig(ProxySOCKS5, "127.0.0.1", 10086, "user", "password", true)
	if err != nil {
		t.Fatalf("AddProxyConfig: %v", err)
	}
	ruleID, err := core.AddRule("MapleStory.exe;Kaizen v92.exe;*.aes", "*", "*", "*", ProtocolBoth, ActionProxy, proxyID, false)
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	other, err := core.AddRule("other.exe", "*", "*", "", ProtocolTCP, ActionDirect, proxyID, false)
	if err != nil || other == ruleID {
		t.Fatalf("second AddRule: id=%d err=%v", other, err)
	}
	if err := core.EditRule(other, "MapleStory.exe", "127.0.0.1;::1", "10808,7890", "*", ProtocolTCP, ActionProxy, proxyID, false); err != nil {
		t.Fatalf("EditRule: %v", err)
	}
	if os.Getenv("MSBOOST_CORE_DLL") != "" {
		if err := core.EditRule(other, "", "*", "*", "*", ProtocolTCP, ActionProxy, proxyID, false); err == nil {
			t.Fatal("the patched DLL accepted an empty process matcher")
		}
	}
	if os.Getenv("MSBOOST_CORE_DLL") != "" {
		limit := strings.Repeat("界", 21845) // 65535 UTF-8 bytes
		longID, err := core.AddRule(limit, "*", "*", "*", ProtocolBoth, ActionProxy, proxyID, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := core.AddRule(limit+"x", "*", "*", "*", ProtocolBoth, ActionProxy, proxyID, false); err == nil {
			t.Fatal("accepted oversized process list")
		}
		if err := core.EditRule(longID, limit+"x", "*", "*", "*", ProtocolBoth, ActionProxy, proxyID, false); err == nil {
			t.Fatal("accepted oversized replacement")
		}
		if err := core.EditRule(longID, limit, "*", "*", "*", ProtocolBoth, ActionProxy, proxyID, false); err != nil || !core.DeleteRule(longID) {
			t.Fatalf("edit/delete at limit: %v", err)
		}
	}
	if !core.DisableRule(other) || !core.EnableRule(other) {
		t.Fatal("DisableRule/EnableRule failed")
	}
	// Our patched build (CI sets MSBOOST_CORE_DLL) must have patch P4; the
	// official DLL may lack it.
	switch err := core.SetLocalhostProxyPorts([]uint16{10808, 7890}); {
	case err == nil:
		if err := core.SetLocalhostProxyPorts(nil); err != nil {
			t.Fatalf("clearing localhost proxy ports: %v", err)
		}
	case os.Getenv("MSBOOST_CORE_DLL") != "":
		t.Fatalf("SetLocalhostProxyPorts on the patched core: %v", err)
	default:
		t.Logf("official core without patch P4: %v", err)
	}
	if !core.DeleteRule(other) || !core.DeleteRule(ruleID) {
		t.Fatal("DeleteRule failed")
	}
	if core.DeleteRule(ruleID) {
		t.Fatal("deleting a deleted rule must fail")
	}
	if !core.DeleteProxyConfig(proxyID) {
		t.Fatal("DeleteProxyConfig failed")
	}

	// Drain whatever the core logged; the callback must have delivered
	// complete strings from its native thread.
	timeout := time.After(200 * time.Millisecond)
	for {
		select {
		case line := <-Logs():
			if strings.ContainsRune(line, 0) {
				t.Fatalf("log line contains NUL: %q", line)
			}
			t.Logf("core log: %s", line)
		case <-timeout:
			return
		}
	}
}

func TestFirewallRuleNames(t *testing.T) {
	a := FirewallRuleNames(`C:\Program Files\MSBOOST\MSBOOST-Launcher.exe`)
	b := FirewallRuleNames(`c:\program files\msboost\msboost-launcher.exe`)
	if len(a) != 2 || a[0] != b[0] || a[1] != b[1] {
		t.Fatalf("rule names must ignore ASCII case: %v vs %v", a, b)
	}
	if !strings.HasPrefix(a[0], "MSBOOST relay ") || len(a[0]) != len("MSBOOST relay ")+8 {
		t.Fatalf("unexpected patched rule name %q", a[0])
	}
	if !strings.HasPrefix(a[1], "ProxyBridge relay ") || a[0][len("MSBOOST relay "):] != a[1][len("ProxyBridge relay "):] {
		t.Fatalf("official rule name %q must share the hash of %q", a[1], a[0])
	}
	if a[0] == FirewallRuleNames(`F:\AI\Claude\MSBOOST启动器\m0spike.exe`)[0] {
		t.Fatal("different paths should hash differently")
	}
}

func TestServiceUnloading(t *testing.T) {
	if ServiceUnloading("msboost-no-such-service") {
		t.Fatal("a missing service is not unloading")
	}
	if ServiceUnloading("EventLog") { // always running
		t.Fatal("a running service is not unloading")
	}
}

func TestIPv6StartupLog(t *testing.T) {
	core := &Core{procs: map[string]uintptr{"Start": syscall.NewCallback(func() uintptr { return 1 })}}
	for _, line := range []string{"IPv6 listen failed (10048)", "IPv6 UDP relay unavailable (10013)"} {
		if !core.Start() || core.IPv6RelayFailed() {
			t.Fatal("stale relay failure")
		}
		msg, err := cString(line)
		if err != nil {
			t.Fatal(err)
		}
		syscall.SyscallN(logCallback, uintptr(unsafe.Pointer(msg)))
		if !core.IPv6RelayFailed() {
			t.Fatal(line)
		}
	}
	core.Start()
}

func TestUnknownPolicyRequiresBothExports(t *testing.T) {
	var calls [][2]uintptr
	set := syscall.NewCallback(func(action, id uintptr) uintptr {
		calls = append(calls, [2]uintptr{action, id})
		return 0
	})
	core := &Core{procs: map[string]uintptr{"GetRelayStatus": 1}}
	if err := core.SetUnknownProcessPolicy(ActionDirect, 0); err != nil {
		t.Fatal(err)
	}
	if err := core.SetUnknownProcessPolicy(ActionBlock, 0); err == nil || !strings.Contains(err.Error(), "SetUnknownProcessPolicy") {
		t.Fatal(err)
	}
	core.procs = map[string]uintptr{"SetUnknownProcessPolicy": set}
	if err := core.SetUnknownProcessPolicy(ActionProxy, 42); err == nil || !strings.Contains(err.Error(), "GetRelayStatus") {
		t.Fatal(err)
	}
	core.procs["GetRelayStatus"] = 1
	for _, pair := range [][2]uintptr{{0, 42}, {2, 0}, {1, 0}} {
		if err := core.SetUnknownProcessPolicy(Action(pair[0]), uint32(pair[1])); err != nil || len(calls) != 1 || calls[0] != pair {
			t.Fatal(pair, calls, err)
		}
		calls = calls[:0]
	}
}

func TestRelayStatusOverridesLog(t *testing.T) {
	var mask uintptr
	core := &Core{procs: map[string]uintptr{"GetRelayStatus": syscall.NewCallback(func() uintptr { return mask })}}
	defer ipv6RelayFailed.Store(ipv6RelayFailed.Load())
	for mask = 0; mask < 16; mask++ {
		want := mask&10 != 10
		ipv6RelayFailed.Store(!want)
		if got, ok := core.GetRelayStatus(); !ok || got != uint32(mask) || core.IPv6RelayFailed() != want {
			t.Fatalf("mask %x read as %x, available %v", mask, got, ok)
		}
	}
	if _, ok := (&Core{}).GetRelayStatus(); ok {
		t.Fatal("old DLL reported a status")
	}
}
