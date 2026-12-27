//go:build windows

package app

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mozziexwz/gameboost/internal/dnsroute"
	"github.com/mozziexwz/gameboost/internal/doh"
	"github.com/mozziexwz/gameboost/internal/engine"
	"github.com/mozziexwz/gameboost/internal/logx"
	"github.com/mozziexwz/gameboost/internal/netenv"
	"github.com/mozziexwz/gameboost/internal/probe"
	"github.com/mozziexwz/gameboost/internal/redirector"
	"github.com/mozziexwz/gameboost/internal/store"
	"github.com/mozziexwz/gameboost/internal/sysproxy"
	"github.com/mozziexwz/gameboost/internal/winsys"
)

// Redirector lines shown in Chinese, including the compatibility notices.
var redirectorMessages = map[string]string{
	"ProxyBridge started": "分流核心已启动",
	"ProxyBridge stopped": "分流核心已停止",
	"Bridge: another network driver re-sends packets, handing them back":  "检测到本机有其他网络驱动转发数据包，已自动兼容",
	"Bridge: a packet came back from the other driver, bridge turned off": "数据包在 GAMEBOOST 和其他网络驱动之间来回转发，已关闭自动兼容",
}

func brandRedirectorLine(line string) string {
	if m, ok := redirectorMessages[line]; ok {
		return m
	}
	return strings.ReplaceAll(line, "ProxyBridge", "分流核心")
}

// NewWindows builds a controller backed by the real core, the redirector DLL
// at corePath and the Windows system helpers. prepareRuntime, if not nil,
// checks the redirector's files before every start (release builds).
func NewWindows(layout store.Layout, log *logx.Logger, corePath string, prepareRuntime func() (func(), error)) *Controller {
	exePath, _ := os.Executable()
	return New(Deps{
		Layout: layout,
		Log:    log,
		StartEngine: func(cfg *engine.Config) (CoreEngine, error) {
			return engine.Start(cfg, 0)
		},
		LoadRedirector: func() (Redirector, error) {
			core, err := redirector.Load(corePath)
			if err != nil {
				return nil, err
			}
			go func() {
				for line := range redirector.Logs() {
					log.Printf(logx.Redirect, "%s", brandRedirectorLine(line))
				}
			}()
			return coreAdapter{core}, nil
		},
		PrepareRuntime: prepareRuntime,
		watchNetwork:   winsys.WatchNetwork,
		collectDNS: func() ([]string, error) {
			network, err := netenv.Collect()
			if err != nil {
				return nil, err
			}
			return network.DNSServers(), nil
		},
		StartDNS: func(p probe.Proxy, bypass []doh.Flow) (io.Closer, error) {
			network, err := netenv.Collect()
			if err != nil {
				return nil, err
			}
			logf := func(format string, args ...any) { log.Printf(logx.App, format, args...) }
			s, err := dnsroute.Start(filepath.Join(filepath.Dir(corePath), "WinDivert.dll"), network.DNSServers(), bypass, proxyDialer(p), logf)
			if err != nil {
				return nil, err
			}
			logf("DNS 防泄露已启用，DNS 经当前节点转发")
			return s, nil
		},
		SystemProxies: sysproxy.Current,
		ProxySettings: sysproxy.NewManager(layout.SystemProxyBackup),
		Environment:   EnvironmentLines,
		System:        windowsSystem{exePath: exePath, log: log},
	})
}

type coreAdapter struct{ core *redirector.Core }

func (a coreAdapter) Prepare() {
	_ = a.core.SetUnknownProcessPolicy(redirector.ActionDirect, 0)
	a.core.EnableLogs(true)
	a.core.SetTrafficLoggingEnabled(false)
}

func (a coreAdapter) ConfigureStrictGlobal(proxyID uint32, exclusions bool) (func() error, error) {
	action := redirector.ActionProxy
	if exclusions {
		action, proxyID = redirector.ActionBlock, 0
	}
	if err := a.core.SetUnknownProcessPolicy(action, proxyID); err != nil {
		return nil, err
	}
	return func() error { return a.core.SetUnknownProcessPolicy(redirector.ActionDirect, 0) }, nil
}

func (a coreAdapter) AddSOCKS5(host string, port uint16, user, password string, sendDomain bool) (uint32, error) {
	return a.core.AddProxyConfig(redirector.ProxySOCKS5, host, port, user, password, sendDomain)
}

func (a coreAdapter) DeleteProxy(id uint32) bool { return a.core.DeleteProxyConfig(id) }

func (a coreAdapter) AddDirectRule(processes, hosts string) (uint32, error) {
	return a.core.AddRule(processes, hosts, "*", "*", redirector.ProtocolBoth, redirector.ActionDirect, 0, false)
}

func (a coreAdapter) IPv6RelayWarning() string {
	if !a.core.IPv6RelayFailed() {
		return ""
	}
	network, err := netenv.Collect()
	if err != nil {
		return "IPv6 中继监听失败，无法核实本机 IPv6 状态。请检查 TCP 34010 和 UDP 34011 端口占用。"
	}
	if network.HasPublicIPv6() {
		return "本机有 IPv6，但部分 IPv6 中继监听失败。匹配到故障中继的 IPv6 流量将被阻断，不会直连。请检查 TCP 34010 和 UDP 34011 端口占用。"
	}
	return ""
}

func (a coreAdapter) AddProxyRule(processes, hosts string, proxyID uint32) (uint32, error) {
	return a.core.AddRule(processes, hosts, "*", "*", redirector.ProtocolBoth, redirector.ActionProxy, proxyID, false)
}

func (a coreAdapter) AddTCPRule(processes, hosts, ports string, proxyID uint32) (uint32, error) {
	return a.core.AddRule(processes, hosts, ports, "*", redirector.ProtocolTCP, redirector.ActionProxy, proxyID, false)
}

func (a coreAdapter) EditTCPRule(id uint32, processes, hosts, ports string, proxyID uint32) error {
	return a.core.EditRule(id, processes, hosts, ports, "*", redirector.ProtocolTCP, redirector.ActionProxy, proxyID, false)
}

func (a coreAdapter) EnableRule(id uint32) bool  { return a.core.EnableRule(id) }
func (a coreAdapter) DisableRule(id uint32) bool { return a.core.DisableRule(id) }
func (a coreAdapter) DeleteRule(id uint32) bool  { return a.core.DeleteRule(id) }

func (a coreAdapter) SetLocalhostProxyPorts(ports []uint16) error {
	return a.core.SetLocalhostProxyPorts(ports)
}

// TraceConnections turns on the core's connection callback, with its
// per-target deduplication, and passes the events to fn on a goroutine of
// its own. stop turns the callback off and delivers what is still queued.
func (a coreAdapter) TraceConnections(fn func(ConnEvent)) (stop func()) {
	events := redirector.Connections()
	for drained := false; !drained; { // events left from an earlier session
		select {
		case <-events:
		default:
			drained = true
		}
	}
	deliver := func(ev redirector.Connection) {
		fn(ConnEvent{Process: ev.Process, DestIP: ev.DestIP, Port: ev.Port, Info: ev.Info})
	}
	a.core.SetTrafficLoggingEnabled(true) // the core then reports each target once
	a.core.EnableConnections(true)
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case ev := <-events:
				deliver(ev)
			case <-quit:
				for {
					select {
					case ev := <-events:
						deliver(ev)
					default:
						return
					}
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			a.core.EnableConnections(false)
			a.core.SetTrafficLoggingEnabled(false)
			close(quit)
			<-done
		})
	}
}

// EnvironmentLines describes the Windows version, the system proxy and the
// network adapters, for the log at every start and for the support bundle.
func EnvironmentLines() []string {
	snap, err := netenv.Collect()
	lines := []string{"网络环境：" + snap.Windows + "；" + systemProxyText(sysproxy.ReadSettings())}
	if err != nil {
		lines = append(lines, "读取网卡信息失败："+err.Error())
	}
	return append(lines, snap.Lines()...)
}
func (a coreAdapter) RelayStartError() error { return a.core.RelayStartError() }
func (a coreAdapter) Start() bool            { return a.core.Start() }
func (a coreAdapter) Stop() bool             { return a.core.Stop() }

type windowsSystem struct {
	exePath string
	log     *logx.Logger
}

func (windowsSystem) Elevated() bool { return winsys.IsElevated() }

func (windowsSystem) DriverUnloading() bool {
	return redirector.ServiceUnloading(redirector.WinDivertService)
}

func (w windowsSystem) Conflicts() []Conflict {
	state, _ := redirector.ServiceState(redirector.ProxyBridgeService)
	running, _ := winsys.RunningMatches(winsys.ConflictingPrograms())
	blocks, err := winsys.InboundFirewallBlocks(w.exePath)
	found := winsys.Conflicts(winsys.ConflictInputs{
		ProxyBridgeServiceState: state,
		RelayPortsBusy:          redirector.RelayPortConflicts(),
		RunningProcesses:        running,
		FirewallBlocks:          blocks,
	})
	out := make([]Conflict, len(found))
	for i, f := range found {
		out[i] = Conflict{Message: f.Message, Blocking: f.Blocking, Fix: f.Fix}
	}
	if err != nil {
		out = append(out, Conflict{Blocking: true, Message: fmt.Sprintf("无法检查 Windows 防火墙入站规则：%v", err)})
	}
	return out
}

func (w windowsSystem) EnsureRelayFirewallRule(mode store.RouteMode) (func() error, error) {
	return winsys.PrepareFirewallRule(w.exePath, redirector.FirewallRuleNames(w.exePath)[0], mode == store.ModeGlobal, func() {
		if w.log != nil {
			w.log.Printf(logx.App, "Windows 防火墙服务未运行，跳过配置中继放行规则")
		}
	})
}

func (w windowsSystem) FixConflict(fix string) ([]string, error) {
	if fix == winsys.FixFirewall {
		removed, err := winsys.RemoveFirewallBlocks(w.exePath)
		var report []string
		if removed > 0 {
			report = append(report, fmt.Sprintf("已清除 %d 条本地防火墙阻止规则", removed))
		} else if err == nil {
			report = append(report, "当前程序没有本地防火墙阻止规则")
		}
		return report, err
	}
	if fix != winsys.FixProxyBridge {
		return nil, fmt.Errorf("未知的冲突处理方式：%q", fix)
	}
	var report []string
	// Ask it to exit the way its tray menu does, which also stops its core.
	exited, running, err := winsys.ExitPrograms(winsys.ProxyBridgePrograms,
		winsys.ProxyBridgeTitle, winsys.ProxyBridgeExitCommand, 8*time.Second)
	if exited > 0 {
		report = append(report, "已让 ProxyBridge 程序退出")
	}
	if err != nil {
		return report, fmt.Errorf("无法让 ProxyBridge 退出：%w", err)
	}
	if running > 0 {
		return report, errors.New("ProxyBridge 没有退出。请在它的托盘图标上右键选择“退出”（命令行版请直接关闭窗口），然后重试")
	}
	switch state, _ := redirector.ServiceState(redirector.ProxyBridgeService); state {
	case "RUNNING", "START_PENDING", "PAUSED", "CONTINUE_PENDING", "PAUSE_PENDING":
		if state, err := redirector.StopService(redirector.ProxyBridgeService, 15*time.Second); err != nil {
			return report, fmt.Errorf("无法停止 ProxyBridge 后台服务（%s）：%w", state, err)
		}
		report = append(report, "已停止 ProxyBridge 后台服务（ProxyBridgeSvc）")
	}
	if len(report) == 0 {
		report = append(report, "ProxyBridge 已不在运行")
	}
	return report, nil
}

func (windowsSystem) RunningProcesses(names []string) []string {
	running, _ := winsys.RunningMatches(names)
	return running
}

func (windowsSystem) StopDriver() (string, error) {
	return redirector.StopService(redirector.WinDivertService, 10*time.Second)
}

func (w windowsSystem) Cleanup(exePath string) []string {
	var report []string
	state, err := redirector.StopService(redirector.WinDivertService, 10*time.Second)
	switch {
	case err != nil:
		report = append(report, fmt.Sprintf("驱动未能卸载（%s）：%v。可能有其他软件在使用，重启电脑后即可清除", state, err))
	case state == "NOT_INSTALLED":
		report = append(report, "驱动未安装，无需处理")
	default:
		report = append(report, "驱动状态："+state)
	}
	// The patched naming prefix is shared with node_launcher. Clean up the
	// rules for this executable path only.
	if w.exePath != "" {
		exePath = w.exePath
	}
	reportedRule := false
	if removed, err := winsys.RemoveFirewallBlocks(exePath); err != nil || removed > 0 {
		if removed > 0 {
			report = append(report, fmt.Sprintf("已清除 %d 条本地防火墙阻止规则", removed))
		}
		if err != nil {
			report = append(report, err.Error())
		}
		reportedRule = true
	}
	for _, name := range redirector.FirewallRuleNames(exePath) {
		deleted, err := winsys.DeleteFirewallRule(exePath, name)
		if err != nil {
			report = append(report, err.Error())
			reportedRule = true
		} else if deleted {
			report = append(report, "已删除防火墙规则 "+name)
			reportedRule = true
		}
	}
	if !reportedRule {
		report = append(report, "没有残留的防火墙规则")
	}
	dir := winsys.ProgramDataDir()
	if _, err := os.Stat(dir); err == nil {
		if err := os.RemoveAll(dir); err == nil {
			report = append(report, "已删除 "+dir)
		} else if left, serr := deleteOnReboot(dir); serr == nil {
			// The DLLs stay loaded until the program exits.
			report = append(report, fmt.Sprintf("%s 中有 %d 个运行文件正在使用，已安排在下次重启电脑时删除", dir, left))
		} else {
			report = append(report, fmt.Sprintf("删除 %s 失败：%v", dir, err))
		}
	}
	return report
}

// deleteOnReboot schedules everything left under dir, files before their
// folders, for deletion at the next restart and returns how many files.
func deleteOnReboot(dir string) (files int, err error) {
	var paths []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		paths = append(paths, path)
		if !d.IsDir() {
			files++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	// WalkDir lists a folder before its contents; delete in reverse.
	for i := len(paths) - 1; i >= 0; i-- {
		if err := winsys.DeleteOnReboot(paths[i]); err != nil {
			return 0, err
		}
	}
	return files, nil
}
