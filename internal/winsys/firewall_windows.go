//go:build windows

package winsys

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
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
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer key.Close()
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return 0, err
	}
	var count int
	for _, name := range names {
		rule, _, err := key.GetStringValue(name)
		if errors.Is(err, registry.ErrNotExist) || errors.Is(err, registry.ErrUnexpectedType) {
			continue
		}
		if err != nil {
			return count, err
		}
		if matchesFirewallBlock(rule, exePath) {
			count++
		}
	}
	return count, nil
}

func matchesFirewallBlock(rule, exePath string) bool {
	var app, action, active, direction string
	for field := range strings.SplitSeq(rule, "|") {
		key, value, _ := strings.Cut(field, "=")
		switch strings.ToLower(key) {
		case "app":
			app = value
		case "action":
			action = value
		case "active":
			active = value
		case "dir":
			direction = value
		}
	}
	if app == "" || !strings.EqualFold(action, "Block") ||
		!strings.EqualFold(active, "True") || !strings.EqualFold(direction, "In") {
		return false
	}
	if strings.Contains(app, "%") {
		if expanded, err := registry.ExpandString(app); err == nil {
			app = expanded
		}
	}
	return strings.EqualFold(filepath.Clean(app), filepath.Clean(exePath))
}

// EnsureFirewallRule creates or updates the relay's rule before any sockets
// listen on external interfaces. onInactive reports when MpsSvc is stopped or
// absent and no rule is needed.
func EnsureFirewallRule(exePath, name string, onInactive func()) error {
	return ensureFirewallRule(exePath, name, onInactive, redirector.ServiceState)
}

func ensureFirewallRule(exePath, name string, onInactive func(), serviceState func(string) (string, error)) error {
	if firewallInactive(serviceState) {
		if onInactive != nil {
			onInactive()
		}
		return nil
	}
	if !filepath.IsAbs(exePath) || name == "" || strings.EqualFold(name, "all") {
		return errors.New("防火墙规则缺少程序路径或规则名")
	}
	target := []string{"name=" + name, "dir=in", "program=" + exePath}
	allow := []string{"action=allow", "enable=yes", "profile=any"}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := append([]string{"advfirewall", "firewall", "set", "rule"}, target...)
	args = append(append(args, "new"), allow...)
	out, err := runFirewallCommand(ctx, "netsh.exe", args, nil)
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		args = append([]string{"advfirewall", "firewall", "add", "rule"}, target...)
		args = append(args, allow...)
		args = append(args, "description=Allows redirected connections to reach the GAMEBOOST local relay.")
		out, err = runFirewallCommand(ctx, "netsh.exe", args, nil)
	}
	if err != nil {
		// The service may have stopped between the status query and netsh.
		if firewallInactive(serviceState) {
			if onInactive != nil {
				onInactive()
			}
			return nil
		}
		return fmt.Errorf("设置分流中继的防火墙放行规则失败：%w（%s）", err, strings.TrimSpace(decodeFirewallOutput(out)))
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
