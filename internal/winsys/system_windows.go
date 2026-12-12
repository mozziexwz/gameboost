//go:build windows

package winsys

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Conflict is something that would interfere with acceleration.
type Conflict struct {
	Message  string
	Blocking bool   // acceleration must not start while it remains
	Fix      string // the repair identifier when the launcher can resolve it
}

// FixProxyBridge names the fix that ends the ProxyBridge app and stops its
// service.
const FixProxyBridge = "proxybridge"

const FixFirewall = "firewall"

// ProxyBridgePrograms are the official ProxyBridge app's processes.
var ProxyBridgePrograms = []string{"ProxyBridge.exe", "ProxyBridge_CLI.exe"}

// ProxyBridge 4.x's window title starts with ProxyBridgeTitle, and its tray
// menu "Exit" is command ProxyBridgeExitCommand (IDM_TRAY_EXIT in
// gui/res/resource.h). That path stops its core before quitting.
const (
	ProxyBridgeTitle       = "ProxyBridge"
	ProxyBridgeExitCommand = 231
)

// ConflictInputs are the facts Conflicts reasons about; gathered separately
// so the rules can be tested without the real system.
type ConflictInputs struct {
	ProxyBridgeServiceState string   // state of ProxyBridgeSvc, "" if unknown
	RelayPortsBusy          []string // from redirector.RelayPortConflicts
	RunningProcesses        []string // names of running conflicting programs
	FirewallBlocks          FirewallBlocks
}

// conflictingPrograms intercept traffic the same way and would double-proxy
// or fight over the relay ports.
var conflictingPrograms = []string{"ProxyBridge.exe", "ProxyBridge_CLI.exe", "Netch.exe"}

// ConflictingPrograms lists the process names Conflicts looks for.
func ConflictingPrograms() []string { return append([]string(nil), conflictingPrograms...) }

// Conflicts turns the gathered facts into user-facing findings. Third-party
// names are spelled out here because the user has to close those programs.
func Conflicts(in ConflictInputs) []Conflict {
	var out []Conflict
	if in.ProxyBridgeServiceState == "RUNNING" || in.ProxyBridgeServiceState == "START_PENDING" {
		out = append(out, Conflict{
			Message:  "检测到 ProxyBridge 的后台服务正在运行，请先停止该服务以释放分流驱动",
			Blocking: true,
			Fix:      FixProxyBridge,
		})
	}
	running := make(map[string]bool)
	for _, p := range in.RunningProcesses {
		running[strings.ToLower(p)] = true
	}
	if running["proxybridge.exe"] || running["proxybridge_cli.exe"] {
		out = append(out, Conflict{Message: "检测到 ProxyBridge 正在运行，需要先退出它", Blocking: true, Fix: FixProxyBridge})
	}
	if running["netch.exe"] {
		out = append(out, Conflict{Message: "检测到 Netch 正在运行，同时使用可能重复代理游戏，建议先退出 Netch", Blocking: false})
	}
	if len(in.RelayPortsBusy) > 0 && in.ProxyBridgeServiceState != "RUNNING" {
		out = append(out, Conflict{
			Message:  "分流所需的本地端口被占用（" + strings.Join(in.RelayPortsBusy, "、") + "），请关闭占用它的程序后重试",
			Blocking: true,
		})
	}
	if in.FirewallBlocks.Local > 0 {
		out = append(out, Conflict{
			Message:  "Windows 防火墙有阻止此程序入站连接的本地规则。清除后才能开始加速。",
			Blocking: true,
			Fix:      FixFirewall,
		})
	}
	if in.FirewallBlocks.Managed > 0 {
		out = append(out, Conflict{
			Message:  "Windows 防火墙的组策略阻止此程序接收入站连接。请联系管理员调整策略。",
			Blocking: true,
		})
	}
	return out
}

// IsElevated reports whether the process runs with an elevated token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// ErrAlreadyRunning means another launcher instance holds the lock.
var ErrAlreadyRunning = errors.New("另一个启动器正在使用分流核心")

// AcquireInstance takes a per-session named mutex so that only one launcher
// (window or command line) drives the core at a time.
func AcquireInstance(name string) (release func(), err error) {
	p, err := windows.UTF16PtrFromString(`Local\` + name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateMutex(nil, false, p)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, ErrAlreadyRunning
	}
	if err != nil {
		return nil, err
	}
	return func() { windows.CloseHandle(h) }, nil
}

// DeleteFirewallRule removes the named local inbound rules for exePath.
// A missing rule is not an error.
func DeleteFirewallRule(exePath, name string) (bool, error) {
	return deleteFirewallRule(exePath, name, relayFirewallRuleState, runFirewallNetsh)
}

func deleteFirewallRule(exePath, name string, read func(string, string) (relayFirewallRules, error), run func(...string) (string, error)) (bool, error) {
	if err := validateFirewallRule(exePath, name); err != nil {
		return false, err
	}
	state, err := read(name, exePath)
	if err != nil {
		return false, err
	}
	// netsh can require the literal App value, including %ProgramFiles%.
	apps := state.apps
	if len(apps) == 0 {
		apps = []string{exePath}
	}
	var deleted bool
	var failures []error
	for _, app := range apps {
		out, err := run(deleteInboundArgs(name, app)...)
		if err == nil {
			deleted = true
			continue
		}
		// netsh exits 1 for no match, including duplicates already removed.
		var exitErr interface{ ExitCode() int }
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			continue
		}
		failures = append(failures, fmt.Errorf("删除防火墙规则失败：%w（%s）", err, out))
	}
	return deleted, errors.Join(failures...)
}

// DeleteFirewallRulesWithPrefix removes every inbound rule whose display name starts
// with prefix and returns the removed names (needs elevation). It goes
// through Get-NetFirewallRule because netsh's listing is localized.
func DeleteFirewallRulesWithPrefix(prefix string) ([]string, error) {
	if prefix == "" || strings.ContainsAny(prefix, `'*?[]`+"`$") {
		return nil, fmt.Errorf("无效的规则前缀：%q", prefix)
	}
	// A name is printed only after its rule is gone; a failed removal stops
	// the script with a non-zero exit code.
	script := "Get-NetFirewallRule -Direction Inbound -DisplayName '" + prefix + "*' -ErrorAction SilentlyContinue | " +
		"ForEach-Object { $_ | Remove-NetFirewallRule -ErrorAction Stop; $_.DisplayName }"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := runFirewallCommand(ctx, filepath.Join("WindowsPowerShell", "v1.0", "powershell.exe"), []string{"-NoProfile", "-NonInteractive", "-Command", script}, nil)
	names, rest := parseRuleNames(decodeFirewallOutput(out), prefix)
	if err != nil {
		return names, fmt.Errorf("删除防火墙规则失败：%v（%s）", err, rest)
	}
	return names, nil
}

// parseRuleNames separates the printed rule names from any other output.
func parseRuleNames(output, prefix string) (names []string, rest string) {
	var other []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, prefix):
			names = append(names, line)
		case line != "":
			other = append(other, line)
		}
	}
	return names, strings.Join(other, " ")
}

// ProgramDataDir is %ProgramData%\GAMEBOOST, where released runtime files live.
// The path comes from the known-folder registry, not the ProgramData
// environment variable, which the user can redefine for elevated processes.
func ProgramDataDir() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "GAMEBOOST")
}
