//go:build windows

package winsys

import (
	"errors"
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
			err = ensureFirewallRule("", "", func() { reported = true }, serviceState)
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
