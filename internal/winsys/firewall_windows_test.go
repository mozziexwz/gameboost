//go:build windows

package winsys

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestInactiveFirewallSkipsRuleLookupAndSetup(t *testing.T) {
	for _, state := range []string{"STOPPED", "NOT_INSTALLED"} {
		t.Run(state, func(t *testing.T) {
			serviceState := func(name string) (string, error) {
				if name != "MpsSvc" {
					t.Fatalf("queried service %q, want MpsSvc", name)
				}
				return state, nil
			}
			// A missing program path would fail either action if it tried
			// to read or write rules instead of skipping the inactive service.
			blocks, err := inboundFirewallBlocks("", serviceState)
			if err != nil || blocks != (FirewallBlocks{}) {
				t.Fatalf("inactive service returned blocks %+v, err %v", blocks, err)
			}
			reported := false
			err = ensureFirewallRule("", "", func() { reported = true }, false, serviceState, nil)
			if err != nil || !reported {
				t.Fatalf("inactive service returned err %v, skip reported = %v", err, reported)
			}
		})
	}
}

func TestFirewallServiceQueryRequiresKnownInactiveState(t *testing.T) {
	for _, tc := range []struct {
		state string
		err   error
	}{{state: "RUNNING"}, {state: "START_PENDING"}, {state: "STOPPED", err: errors.New("query failed")}} {
		serviceState := func(string) (string, error) { return tc.state, tc.err }
		if firewallInactive(serviceState) {
			t.Errorf("state %q with error %v incorrectly skipped firewall setup", tc.state, tc.err)
		}
	}
}

func TestDecodeFirewallOutput(t *testing.T) {
	const output = "访问被拒绝\r\n"
	for _, input := range []string{output, "\ufeff" + output} {
		if got := decodeFirewallOutput([]byte(input)); got != output {
			t.Errorf("decodeFirewallOutput(%q) = %q, want %q", input, got, output)
		}
	}
}

func TestDecodeFirewallCodePageGBK(t *testing.T) {
	raw := []byte{0xb7, 0xc3, 0xce, 0xca, 0xb1, 0xbb, 0xbe, 0xdc, 0xbe, 0xf8}
	if got, ok := decodeFirewallCodePage(raw, 936); !ok || got != "访问被拒绝" {
		t.Fatalf("GBK decoded to %q, ok = %v", got, ok)
	}
}

func TestFirewallBlockMatchesExpandedProgramPath(t *testing.T) {
	t.Setenv("GAMEBOOST_QA_PROGRAM_DIR", `C:\Program Files\QA`)
	rule := `v2.33|Action=Block|Active=TRUE|Dir=In|App=%GAMEBOOST_QA_PROGRAM_DIR%\GAMEBOOST.exe|`
	if !matchesFirewallBlock(rule, `C:\Program Files\QA\GAMEBOOST.exe`) {
		t.Fatal("an enabled inbound block with an expanded application path must match")
	}
	if matchesFirewallBlock(rule, `C:\Other\GAMEBOOST.exe`) {
		t.Fatal("an application with the same basename at another path must stay untouched")
	}
}

func TestRelayFirewallRuleScope(t *testing.T) {
	const exe = "C:\\Program Files\\测试\\GAMEBOOST.exe"
	const name = "MSBOOST relay 12345678"
	const rule = "v2.33|Name=" + name + "|App=" + exe + "|Dir=In|Active=TRUE|Action=Allow|"
	inspect := func(raw string) relayFirewallRules {
		var state relayFirewallRules
		state.inspect(raw, name, exe)
		return state
	}
	for _, fields := range []string{"", "Protocol=256|Profile=Any|", "Protocol=Any|Profile=Private|Profile=Public|Profile=Domain|", "LPort=|Svc=|"} {
		if got := inspect(rule + fields); !got.valid || len(got.staleApps) != 0 {
			t.Errorf("valid %q: %+v", fields, got)
		}
	}
	for _, raw := range []string{
		strings.Replace(rule, "Dir=In", "Dir=Out", 1),
		strings.Replace(rule, "Dir=In", "Dir=Out", 1) + "Protocol=6|",
		strings.Replace(rule, exe, "C:\\Other\\GAMEBOOST.exe", 1),
		strings.Replace(rule, name, "Other", 1),
	} {
		if got := inspect(raw); got.valid || len(got.staleApps) != 0 {
			t.Errorf("unrelated rule %q: %+v", raw, got)
		}
	}
	stale := []string{
		strings.Replace(rule, "TRUE", "FALSE", 1), strings.Replace(rule, "Allow", "Block", 1),
		rule + "Protocol=6|", rule + "Protocol=17|", rule + "Profile=Private|Profile=Domain|",
	}
	for _, field := range []string{"LA4", "RA4", "LA6", "RA6", "LPort", "RPort", "IF", "IFType", "Svc"} {
		stale = append(stale, rule+field+"=restricted|")
	}
	for _, raw := range stale {
		if got := inspect(raw); got.valid || !slices.Equal(got.staleApps, []string{exe}) {
			t.Errorf("stale %q: %+v", raw, got)
		}
	}
}

func TestRepairRelayRuleRechecksRegistry(t *testing.T) {
	const name = "MSBOOST relay 89abcdef"
	const exe = "C:\\Games\\GAMEBOOST.exe"
	const app = "%GAMEBOOST_TEST_DIR%\\GAMEBOOST.exe"
	t.Setenv("GAMEBOOST_TEST_DIR", "C:\\Games")
	const base = "Name=" + name + "|App=" + app + "|Dir=In|Active=TRUE|Action=Allow|"
	var state relayFirewallRules
	state.inspect(base, name, exe)
	state.inspect(base+"IFType=LAN|", name, exe)
	state.inspect(base+"Protocol=6|", name, exe)
	read := func(n, path string) (relayFirewallRules, error) {
		if n != name || path != exe {
			t.Fatalf("lookup %q %q", n, path)
		}
		return state, nil
	}
	var calls []string
	run := func(args ...string) (string, error) {
		calls = append(calls, args[0])
		switch args[0] {
		case "delete":
			if !slices.Equal(args, []string{"delete", "rule", "name=" + name, "dir=in", "program=" + app}) {
				t.Fatalf("unsafe delete: %v", args)
			}
			state = relayFirewallRules{}
		case "add":
			for _, arg := range []string{"name=" + name, "dir=in", "action=allow", "program=" + exe, "enable=yes", "profile=any"} {
				if !slices.Contains(args, arg) {
					t.Fatalf("missing %q: %v", arg, args)
				}
			}
			state.inspect(base, name, exe)
		}
		return "", nil
	}
	if err := repairRelayRule(name, exe, true, read, run); err == nil || len(calls) != 0 {
		t.Fatalf("global startup must preserve stale rules: %v %v", err, calls)
	}
	for range 2 {
		if err := repairRelayRule(name, exe, false, read, run); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(calls, []string{"delete", "add"}) {
		t.Fatalf("expected one repair, then no-op: %v", calls)
	}
	// netsh returning success is insufficient if the registry is unchanged.
	noop := func(...string) (string, error) { return "", nil }
	for _, s := range []relayFirewallRules{{}, {staleApps: []string{app}}} {
		state = s
		if err := repairRelayRule(name, exe, false, read, noop); err == nil {
			t.Fatalf("accepted unverified repair: %+v", s)
		}
	}
	failed := errors.New("read failed")
	err := repairRelayRule(name, exe, false, func(string, string) (relayFirewallRules, error) { return relayFirewallRules{}, failed }, run)
	if !errors.Is(err, failed) || len(calls) != 2 {
		t.Fatalf("registry error: %v calls=%v", err, calls)
	}
}
