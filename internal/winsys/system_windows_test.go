//go:build windows

package winsys

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestConflicts(t *testing.T) {
	cases := []struct {
		name     string
		in       ConflictInputs
		messages []string
		blocking bool
	}{
		{"clean", ConflictInputs{ProxyBridgeServiceState: "STOPPED"}, nil, false},
		{"service running", ConflictInputs{ProxyBridgeServiceState: "RUNNING", RelayPortsBusy: []string{"TCP 34010（0.0.0.0）"}},
			[]string{"ProxyBridge 的后台服务"}, true},
		{"gui running", ConflictInputs{RunningProcesses: []string{"ProxyBridge.exe"}}, []string{"ProxyBridge 正在运行"}, true},
		{"netch is only a warning", ConflictInputs{RunningProcesses: []string{"netch.EXE"}}, []string{"Netch"}, false},
		{"port held by something else", ConflictInputs{ProxyBridgeServiceState: "NOT_INSTALLED", RelayPortsBusy: []string{"TCP 34010（::）"}},
			[]string{"端口被占用"}, true},
		{"local firewall block", ConflictInputs{FirewallBlocks: FirewallBlocks{Local: 1}}, []string{"本地规则"}, true},
		{"managed firewall block", ConflictInputs{FirewallBlocks: FirewallBlocks{Managed: 1}}, []string{"组策略"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Conflicts(c.in)
			if len(got) != len(c.messages) {
				t.Fatalf("got %d conflicts %+v, want %d", len(got), got, len(c.messages))
			}
			blocking := false
			for i, want := range c.messages {
				if !strings.Contains(got[i].Message, want) {
					t.Errorf("message %q lacks %q", got[i].Message, want)
				}
				blocking = blocking || got[i].Blocking
			}
			if blocking != c.blocking {
				t.Errorf("blocking = %v, want %v", blocking, c.blocking)
			}
		})
	}
}

func TestMatchesFirewallBlock(t *testing.T) {
	const path = `C:\Games\中文\GAMEBOOST.exe`
	const app = `|App=c:\games\中文\gameboost.EXE|`
	tests := []struct {
		rule string
		want bool
	}{
		{"v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6" + app, true},
		{"v2.33|Action=Allow|Active=TRUE|Dir=In" + app, false},
		{"v2.33|Action=Block|Active=FALSE|Dir=In" + app, false},
		{"v2.33|Action=Block|Active=TRUE|Dir=Out" + app, false},
		{"v2.33|Action=Block|Active=TRUE|Dir=In|App=Any|", false},
		{`v2.33|Action=Block|Active=TRUE|Dir=In|App=C:\Other\GAMEBOOST.exe|`, false},
	}
	for _, tt := range tests {
		if got := matchesFirewallBlock(tt.rule, path); got != tt.want {
			t.Errorf("matchesFirewallBlock(%q) = %v, want %v", tt.rule, got, tt.want)
		}
	}
}

func TestDeleteFirewallRuleRejectsInvalidTarget(t *testing.T) {
	const exe = "C:\\Games\\GAMEBOOST.exe"
	for _, tc := range []struct{ path, name string }{
		{"", "relay"}, {"GAMEBOOST.exe", "relay"}, {"C:GAMEBOOST.exe", "relay"},
		{exe, ""}, {exe, " \t"}, {exe, "all"}, {exe, "  AlL "},
	} {
		// Invalid arguments must be rejected before accessing either dependency.
		if deleted, err := deleteFirewallRule(tc.path, tc.name, nil, nil); deleted || err == nil {
			t.Errorf("accepted path %q, name %q: deleted=%v err=%v", tc.path, tc.name, deleted, err)
		}
	}
}

type netshExitError int

func (e netshExitError) Error() string { return "netsh failed" }
func (e netshExitError) ExitCode() int { return int(e) }

func TestDeleteFirewallRuleUsesStoredInboundPaths(t *testing.T) {
	t.Setenv("GAMEBOOST_TEST_DIR", "C:\\Program Files\\测试")
	const exe = "C:\\Program Files\\测试\\GAMEBOOST.exe"
	const app = "%GAMEBOOST_TEST_DIR%\\gameboost.exe"
	const name = "MSBOOST relay 12345678"
	read := func(n, path string) (relayFirewallRules, error) {
		var state relayFirewallRules
		for _, raw := range []string{
			"Name=" + name + "|Dir=In|App=" + app + "|Active=TRUE|Action=Allow|",
			"Name=" + name + "|Dir=In|App=" + app + "|Active=TRUE|Action=Allow|Protocol=256|",
			"Name=" + name + "|Dir=In|App=" + exe + "|Active=FALSE|Action=Allow|",
			"Name=" + name + "|Dir=Out|App=" + exe + "|",
			"Name=" + name + "|Dir=Out|App=%GAMEBOOST_TEST_DIR%\\GAMEBOOST.EXE|",
			"Name=" + name + "|Dir=In|App=C:\\Other\\GAMEBOOST.exe|",
			"Name=other|Dir=In|App=%GAMEBOOST_TEST_DIR%\\GAMEBOOST.EXE|",
		} {
			state.inspect(raw, n, path)
		}
		return state, nil
	}
	var calls []string
	run := func(args ...string) (string, error) {
		if len(args) != 5 || !slices.Equal(args[:4], []string{"delete", "rule", "name=" + name, "dir=in"}) {
			t.Fatalf("unscoped deletion: %v", args)
		}
		calls = append(calls, args[4])
		if len(calls) == 2 {
			return "already removed", netshExitError(1)
		}
		return "", nil
	}
	deleted, err := deleteFirewallRule(exe, name, read, run)
	if err != nil || !deleted || !slices.Equal(calls, []string{"program=" + app, "program=" + exe}) {
		t.Fatalf("deleted=%v err=%v calls=%v", deleted, err, calls)
	}
}

func TestDeleteFirewallRuleContinuesAfterError(t *testing.T) {
	const exe = "C:\\Games\\GAMEBOOST.exe"
	read := func(string, string) (relayFirewallRules, error) {
		return relayFirewallRules{apps: []string{exe, strings.ToLower(exe)}}, nil
	}
	run := func(args ...string) (string, error) {
		if args[4] == "program="+exe {
			return "访问被拒绝", netshExitError(5)
		}
		return "", nil
	}
	deleted, err := deleteFirewallRule(exe, "relay", read, run)
	if !deleted || !errors.Is(err, netshExitError(5)) || !strings.Contains(err.Error(), "访问被拒绝") {
		t.Fatalf("deleted=%v err=%v", deleted, err)
	}
}

func TestDeleteFirewallRuleMissing(t *testing.T) {
	const exe = "C:\\Games\\GAMEBOOST.exe"
	const name = "MSBOOST relay 12345678"
	read := func(n, path string) (relayFirewallRules, error) {
		var state relayFirewallRules
		state.inspect("Name="+name+"|Dir=Out|App="+exe+"|", n, path)
		return state, nil
	}
	calls := 0
	run := func(args ...string) (string, error) {
		calls++
		if !slices.Equal(args, []string{"delete", "rule", "name=" + name, "dir=in", "program=" + exe}) {
			t.Fatalf("unsafe fallback: %v", args)
		}
		return "没有与指定标准相匹配的规则。", netshExitError(1)
	}
	if deleted, err := deleteFirewallRule(exe, name, read, run); deleted || err != nil || calls != 1 {
		t.Fatalf("deleted=%v err=%v calls=%d", deleted, err, calls)
	}
}

func TestParseRuleNames(t *testing.T) {
	out := "MSBOOST relay 2294d3a7\r\nMSBOOST relay 0badf00d\r\n\r\nWARNING: something else\r\n"
	got, rest := parseRuleNames(out, "MSBOOST relay ")
	if strings.Join(got, ",") != "MSBOOST relay 2294d3a7,MSBOOST relay 0badf00d" || rest != "WARNING: something else" {
		t.Fatalf("got %v, rest %q", got, rest)
	}
	if _, err := DeleteFirewallRulesWithPrefix("x' ; Remove-Item *"); err == nil {
		t.Fatal("a prefix that could break out of the PowerShell string must be refused")
	}
}

func TestAcquireInstance(t *testing.T) {
	name := "msboost-launcher-test-" + strings.ReplaceAll(t.Name(), "/", "-")
	release, err := AcquireInstance(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireInstance(name); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second acquire: %v, want ErrAlreadyRunning", err)
	}
	release()
	release2, err := AcquireInstance(name)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	release2()
}

func TestExitProgramsLeavesWindowlessProcesses(t *testing.T) {
	// A copy of ping.exe under a unique name, so nothing else is touched. It
	// has no window, so the exit command cannot reach it.
	name := "msboost-test-dummy-" + strconv.Itoa(os.Getpid()) + ".exe"
	path := filepath.Join(t.TempDir(), name)
	src, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE"))
	if err != nil {
		t.Skipf("ping.exe not available: %v", err)
	}
	if err := os.WriteFile(path, src, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	exited, running, err := ExitPrograms([]string{strings.ToUpper(name)}, "ProxyBridge", ProxyBridgeExitCommand, 200*time.Millisecond)
	if err != nil || exited != 0 || running != 1 {
		t.Fatalf("exited %d, running %d, err %v", exited, running, err)
	}
	if exited, running, err := ExitPrograms([]string{"no-such-program.exe"}, "x", 1, time.Second); exited != 0 || running != 0 || err != nil {
		t.Fatalf("nothing to ask: %d, %d, %v", exited, running, err)
	}
}
