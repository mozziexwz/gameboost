//go:build windows

package winsys

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/mozziexwz/gameboost/internal/redirector"
)

const (
	localFirewallRules   = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
	managedFirewallRules = "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\FirewallRules"
	firewallService      = "MpsSvc"
)

// FirewallBlocks counts enabled inbound block rules for an executable.
// Group Policy rules can be reported but are outside the local repair.
type FirewallBlocks struct {
	Local   int
	Managed int
}

// InboundFirewallBlocks reads the rule stores without starting a process or
// opening a listener. Firewall rules live under value names unrelated to the
// executable name when they were added in the firewall console.
func InboundFirewallBlocks(exePath string) (FirewallBlocks, error) {
	return inboundFirewallBlocks(exePath, redirector.ServiceState)
}

func inboundFirewallBlocks(exePath string, serviceState func(string) (string, error)) (FirewallBlocks, error) {
	if firewallInactive(serviceState) {
		return FirewallBlocks{}, nil
	}
	if !filepath.IsAbs(exePath) {
		return FirewallBlocks{}, errors.New("无法确定当前程序路径")
	}
	local, localErr := countFirewallBlocks(localFirewallRules, exePath)
	managed, managedErr := countFirewallBlocks(managedFirewallRules, exePath)
	return FirewallBlocks{Local: local, Managed: managed}, errors.Join(localErr, managedErr)
}

func firewallInactive(serviceState func(string) (string, error)) bool {
	state, err := serviceState(firewallService)
	return err == nil && (state == "STOPPED" || state == "NOT_INSTALLED")
}

func countFirewallBlocks(keyPath, exePath string) (int, error) {
	var count int
	err := visitFirewallRules(keyPath, func(raw string) {
		if matchesFirewallBlock(raw, exePath) {
			count++
		}
	})
	return count, err
}

func visitFirewallRules(keyPath string, visit func(string)) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		rule, _, err := key.GetStringValue(name)
		if errors.Is(err, registry.ErrNotExist) || errors.Is(err, registry.ErrUnexpectedType) {
			continue
		}
		if err != nil {
			return err
		}
		visit(rule)
	}
	return nil
}

type firewallRule struct {
	name, app, action, direction         string
	enabled, restrictedScope, hasProfile bool
	profiles                             uint8
}

const (
	profileDomain uint8 = 1 << iota
	profilePrivate
	profilePublic
	profileAll = profileDomain | profilePrivate | profilePublic
)

func parseFirewallRule(raw string) firewallRule {
	var r firewallRule
	for field := range strings.SplitSeq(raw, "|") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "name":
			r.name = value
		case "app":
			r.app = value
		case "action":
			r.action = value
		case "active":
			r.enabled = strings.EqualFold(value, "true")
		case "dir":
			r.direction = value
		case "protocol":
			// No Protocol field, Any and 256 all mean every protocol.
			if value != "" && value != "256" && !strings.EqualFold(value, "any") {
				r.restrictedScope = true
			}
		case "la4", "ra4", "la6", "ra6", "lport", "rport", "if", "iftype", "svc":
			r.restrictedScope = r.restrictedScope || value != ""
		case "profile":
			r.hasProfile = true
			switch strings.ToLower(value) {
			case "domain":
				r.profiles |= profileDomain
			case "private":
				r.profiles |= profilePrivate
			case "public":
				r.profiles |= profilePublic
			case "any":
				r.profiles = profileAll
			}
		}
	}
	return r
}

func (r firewallRule) inboundFor(exePath string) bool {
	if r.app == "" || !strings.EqualFold(r.direction, "In") {
		return false
	}
	app := r.app
	if strings.EqualFold(app, exePath) {
		return true
	}
	if strings.Contains(app, "%") {
		if expanded, err := registry.ExpandString(app); err == nil {
			app = expanded
		}
	}
	return strings.EqualFold(filepath.Clean(app), filepath.Clean(exePath))
}

func matchesFirewallBlock(raw, exePath string) bool {
	r := parseFirewallRule(raw)
	return r.enabled && strings.EqualFold(r.action, "Block") && r.inboundFor(exePath)
}

type relayFirewallRules struct {
	valid     bool
	apps      []string // All matching inbound App spellings, including valid rules.
	staleApps []string
}

func (s *relayFirewallRules) inspect(raw, name, exePath string) {
	rule := parseFirewallRule(raw)
	if !strings.EqualFold(rule.name, name) || !rule.inboundFor(exePath) {
		return
	}
	if !slices.Contains(s.apps, rule.app) {
		s.apps = append(s.apps, rule.app)
	}
	if rule.enabled && strings.EqualFold(rule.action, "Allow") && !rule.restrictedScope && (!rule.hasProfile || rule.profiles == profileAll) {
		s.valid = true
	} else if !slices.Contains(s.staleApps, rule.app) {
		// Preserve the stored spelling, including any environment variables.
		s.staleApps = append(s.staleApps, rule.app)
	}
}

func relayFirewallRuleState(name, exePath string) (relayFirewallRules, error) {
	var state relayFirewallRules
	err := visitFirewallRules(localFirewallRules, func(raw string) { state.inspect(raw, name, exePath) })
	if err != nil {
		return state, fmt.Errorf("读取防火墙规则失败：%w", err)
	}
	return state, nil
}

func validateFirewallRule(exePath, name string) error {
	name = strings.TrimSpace(name)
	if !filepath.IsAbs(exePath) || name == "" || strings.EqualFold(name, "all") {
		return errors.New("防火墙规则缺少程序路径或规则名")
	}
	return nil
}

// EnsureFirewallRule creates or updates the relay's rule before any sockets
// listen on external interfaces. onInactive reports when MpsSvc is stopped or
// absent and no rule is needed.
func EnsureFirewallRule(exePath, name string, onInactive func()) error {
	return ensureFirewallRule(exePath, name, onInactive, false, redirector.ServiceState, runFirewallNetsh)
}

// PrepareFirewallRule returns cleanup only for a newly added allow rule.
// Keep pre-existing valid rules. Record the add before verification can fail.
func PrepareFirewallRule(exePath, name string, preserveExisting bool, onInactive func()) (rollback func() error, err error) {
	run := func(args ...string) (string, error) {
		out, err := runFirewallNetsh(args...)
		if args[0] == "add" && err == nil {
			rollback = func() error { _, err := DeleteFirewallRule(exePath, name); return err }
		}
		return out, err
	}
	err = ensureFirewallRule(exePath, name, onInactive, preserveExisting, redirector.ServiceState, run)
	return rollback, err
}

func ensureFirewallRule(exePath, name string, onInactive func(), preserveExisting bool, serviceState func(string) (string, error), run func(...string) (string, error)) error {
	if firewallInactive(serviceState) {
		if onInactive != nil {
			onInactive()
		}
		return nil
	}
	if err := validateFirewallRule(exePath, name); err != nil {
		return err
	}
	err := repairRelayRule(name, exePath, preserveExisting, relayFirewallRuleState, run)
	if err != nil && firewallInactive(serviceState) {
		if onInactive != nil {
			onInactive()
		}
		return nil
	}
	return err
}

func runFirewallNetsh(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runFirewallCommand(ctx, "netsh.exe", append([]string{"advfirewall", "firewall"}, args...), nil)
	return strings.TrimSpace(decodeFirewallOutput(out)), err
}

func deleteInboundArgs(name, exePath string) []string {
	return []string{"delete", "rule", "name=" + name, "dir=in", "program=" + exePath}
}

func repairRelayRule(name, exePath string, preserveExisting bool, read func(string, string) (relayFirewallRules, error), run func(...string) (string, error)) error {
	state, err := read(name, exePath)
	if err != nil {
		return err
	}
	if len(state.staleApps) > 0 {
		// A netsh delete can also remove a valid duplicate. That change
		// cannot be reversed if a later global startup step fails.
		if preserveExisting {
			return errors.New("全局模式无法安全替换已有的失效防火墙规则，请先检查 GAMEBOOST 的中继规则或清理残留")
		}
		var deleteErr error
		for _, app := range state.staleApps {
			if out, err := run(deleteInboundArgs(name, app)...); err != nil && deleteErr == nil {
				deleteErr = fmt.Errorf("删除旧防火墙规则失败：%w（%s）", err, out)
			}
		}
		// One delete may remove multiple spellings or a valid duplicate too.
		state, err = read(name, exePath)
		if err != nil {
			return err
		}
		if len(state.staleApps) > 0 {
			if deleteErr != nil {
				return deleteErr
			}
			return fmt.Errorf("无法清除失效的防火墙入站规则 %s", name)
		}
	}
	if state.valid {
		return nil
	}
	out, err := run("add", "rule", "name="+name, "dir=in", "program="+exePath,
		"action=allow", "enable=yes", "profile=any", "description=Allows redirected connections to reach the GAMEBOOST local relay.")
	if err != nil {
		return fmt.Errorf("设置分流中继的防火墙放行规则失败：%w（%s）", err, out)
	}
	state, err = read(name, exePath)
	if err != nil {
		return err
	}
	if !state.valid || len(state.staleApps) > 0 {
		return fmt.Errorf("无法确认防火墙入站规则 %s 已生效", name)
	}
	return nil
}

// RemoveFirewallBlocks deletes enabled inbound block rules for this exact
// executable through the local firewall policy store.
func RemoveFirewallBlocks(exePath string) (int, error) {
	if !filepath.IsAbs(exePath) {
		return 0, errors.New("无法确定当前程序路径")
	}
	count, err := countFirewallBlocks(localFirewallRules, exePath)
	if err != nil || count == 0 {
		return 0, err
	}
	const script = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$program = [IO.Path]::GetFullPath($env:GAMEBOOST_FIREWALL_PROGRAM)
Get-NetFirewallRule -PolicyStore PersistentStore -Direction Inbound -Enabled True -Action Block | ForEach-Object {
    $rule = $_
    $filter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -PolicyStore PersistentStore
    $path = [Environment]::ExpandEnvironmentVariables([string]$filter.Program)
    if ([IO.Path]::IsPathRooted($path) -and [IO.Path]::GetFullPath($path) -ieq $program) {
        Remove-NetFirewallRule -InputObject $rule -Confirm:$false
        'GAMEBOOST_RULE_REMOVED'
    }
}
`
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runFirewallCommand(ctx, filepath.Join("WindowsPowerShell", "v1.0", "powershell.exe"),
		[]string{"-NoProfile", "-NonInteractive", "-Command", script}, []string{"GAMEBOOST_FIREWALL_PROGRAM=" + exePath})
	var removed int
	var details []string
	for line := range strings.SplitSeq(decodeFirewallOutput(out), "\n") {
		switch line = strings.TrimSpace(line); line {
		case "GAMEBOOST_RULE_REMOVED":
			removed++
		case "":
		default:
			details = append(details, line)
		}
	}
	if err != nil {
		return removed, fmt.Errorf("删除本地防火墙阻止规则失败：%w（%s）", err, strings.Join(details, " "))
	}
	return removed, nil
}

// netsh uses the system console code page when redirecting diagnostics, while
// the PowerShell script emits UTF-8. Preserve UTF-8 before trying legacy pages.
func decodeFirewallOutput(out []byte) string {
	if utf8.Valid(out) {
		return strings.TrimPrefix(string(out), "\ufeff")
	}
	const (
		cpOEM  = 1 // CP_OEMCP
		cpANSI = 0 // CP_ACP
	)
	for _, page := range []uint32{cpOEM, cpANSI} {
		if decoded, ok := decodeFirewallCodePage(out, page); ok {
			return decoded
		}
	}
	return strings.ToValidUTF8(string(out), "\ufffd")
}

func decodeFirewallCodePage(out []byte, codePage uint32) (string, bool) {
	if len(out) == 0 {
		return "", true
	}
	const strict = 8 // MB_ERR_INVALID_CHARS
	size, err := windows.MultiByteToWideChar(codePage, strict, &out[0], int32(len(out)), nil, 0)
	if err != nil {
		return "", false
	}
	wide := make([]uint16, size)
	written, err := windows.MultiByteToWideChar(codePage, strict, &out[0], int32(len(out)), &wide[0], size)
	if err != nil {
		return "", false
	}
	return string(utf16.Decode(wide[:written])), true
}

func runFirewallCommand(ctx context.Context, program string, args, env []string) ([]byte, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, filepath.Join(system, program), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if len(env) != 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}
	return cmd.CombinedOutput()
}
