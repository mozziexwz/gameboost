//go:build windows

// Package redirector drives ProxyBridgeCore.dll (ProxyBridge v4.4.0), which
// uses WinDivert to hand the traffic of selected processes to a SOCKS5 proxy.
// The DLL is called directly through its C API; no cgo is involved.
package redirector

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ProxyType mirrors the ProxyType enum in ProxyBridge.h.
type ProxyType uint32

const (
	ProxyHTTP   ProxyType = 0
	ProxySOCKS5 ProxyType = 1
)

// Action mirrors RuleAction in ProxyBridge.h.
type Action uint32

const (
	ActionProxy  Action = 0
	ActionDirect Action = 1
	ActionBlock  Action = 2
)

// Protocol mirrors RuleProtocol in ProxyBridge.h.
type Protocol uint32

const (
	ProtocolTCP  Protocol = 0
	ProtocolUDP  Protocol = 1
	ProtocolBoth Protocol = 2
)

// GetFlows distinguishes the 4.4 ABI from older DLLs with shorter rule signatures.
var exportNames = []string{
	"AddProxyConfig", "DeleteProxyConfig", "AddRule", "DeleteRule", "EditRule",
	"EnableRule", "DisableRule", "GetFlows", "SetLogCallback",
	"SetConnectionCallback", "SetTrafficLoggingEnabled", "Start", "Stop",
}

// Older builds may lack any of these exports.
var optionalExports = []string{"SetLocalhostProxyPorts", "GetRelayStartError", "GetRelayStatus", "SetUnknownProcessPolicy"}

// Core is a loaded ProxyBridgeCore.dll. The engine keeps global state, so
// only one Core should be used per process. Never unload it while worker
// threads may still run; the process exit releases it.
type Core struct {
	Path  string
	procs map[string]uintptr
}

// Load loads the DLL from an absolute path. Its dependency WinDivert.dll is
// resolved from the DLL's own directory and System32 only, which avoids
// picking up a planted copy from the current or PATH directories.
func Load(path string) (*Core, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	module, err := windows.LoadLibraryEx(abs, 0,
		windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, fmt.Errorf("加载 %s 失败：%w", abs, err)
	}
	c := &Core{Path: abs, procs: make(map[string]uintptr, len(exportNames))}
	for _, name := range exportNames {
		addr, err := windows.GetProcAddress(module, "ProxyBridge_"+name)
		if err != nil {
			windows.FreeLibrary(module)
			return nil, fmt.Errorf("%s 缺少导出函数 ProxyBridge_%s", abs, name)
		}
		c.procs[name] = addr
	}
	for _, name := range optionalExports {
		if addr, err := windows.GetProcAddress(module, "ProxyBridge_"+name); err == nil {
			c.procs[name] = addr
		}
	}
	return c, nil
}

func (c *Core) call(name string, args ...uintptr) uintptr {
	r, _, _ := syscall.SyscallN(c.procs[name], args...)
	return r
}

func cString(s string) (*byte, error) {
	p, err := windows.BytePtrFromString(s)
	if err != nil {
		return nil, fmt.Errorf("参数包含非法字符：%q", s)
	}
	return p, nil
}

func ptr(p *byte) uintptr { return uintptr(unsafe.Pointer(p)) }

func boolArg(v bool) uintptr {
	if v {
		return 1
	}
	return 0
}

// AddProxyConfig registers a proxy and returns its id.
func (c *Core) AddProxyConfig(t ProxyType, host string, port uint16, user, password string, sendDomain bool) (uint32, error) {
	h, err := cString(host)
	if err != nil {
		return 0, err
	}
	u, err := cString(user)
	if err != nil {
		return 0, err
	}
	p, err := cString(password)
	if err != nil {
		return 0, err
	}
	id := uint32(c.call("AddProxyConfig", uintptr(t), ptr(h), uintptr(port), ptr(u), ptr(p), boolArg(sendDomain)))
	runtime.KeepAlive(h)
	runtime.KeepAlive(u)
	runtime.KeepAlive(p)
	if id == 0 {
		return 0, errors.New("分流核心拒绝了代理配置")
	}
	return id, nil
}

// DeleteProxyConfig removes a proxy added with AddProxyConfig.
func (c *Core) DeleteProxyConfig(id uint32) bool {
	return int32(c.call("DeleteProxyConfig", uintptr(id))) != 0
}

// AddRule adds a rule. processes is a semicolon-separated list matched
// case-insensitively with wildcards; hosts, ports and domains use "*" for all.
func (c *Core) AddRule(processes, hosts, ports, domains string, protocol Protocol, action Action, proxyID uint32, localhostViaProxy bool) (uint32, error) {
	args := make([]*byte, 4)
	for i, s := range []string{processes, hosts, ports, domains} {
		p, err := cString(s)
		if err != nil {
			return 0, err
		}
		args[i] = p
	}
	id := uint32(c.call("AddRule", ptr(args[0]), ptr(args[1]), ptr(args[2]), ptr(args[3]),
		uintptr(protocol), uintptr(action), uintptr(proxyID), boolArg(localhostViaProxy)))
	runtime.KeepAlive(args)
	if id == 0 {
		return 0, errors.New("分流核心拒绝了分流规则")
	}
	return id, nil
}

// DeleteRule removes a rule added with AddRule.
func (c *Core) DeleteRule(id uint32) bool {
	return int32(c.call("DeleteRule", uintptr(id))) != 0
}

// EditRule replaces a rule's fields in place, keeping its position in the
// evaluation order.
func (c *Core) EditRule(id uint32, processes, hosts, ports, domains string, protocol Protocol, action Action, proxyID uint32, localhostViaProxy bool) error {
	args := make([]*byte, 4)
	for i, s := range []string{processes, hosts, ports, domains} {
		p, err := cString(s)
		if err != nil {
			return err
		}
		args[i] = p
	}
	ok := int32(c.call("EditRule", uintptr(id), ptr(args[0]), ptr(args[1]), ptr(args[2]), ptr(args[3]),
		uintptr(protocol), uintptr(action), uintptr(proxyID), boolArg(localhostViaProxy))) != 0
	runtime.KeepAlive(args)
	if !ok {
		return errors.New("分流核心拒绝了分流规则")
	}
	return nil
}

// EnableRule and DisableRule switch a rule without moving it.
func (c *Core) EnableRule(id uint32) bool  { return int32(c.call("EnableRule", uintptr(id))) != 0 }
func (c *Core) DisableRule(id uint32) bool { return int32(c.call("DisableRule", uintptr(id))) != 0 }

// ErrNoLocalhostProxyPorts means the DLL lacks patch P4.
var ErrNoLocalhostProxyPorts = errors.New("分流核心不支持接管本机的系统代理端口")

// SetLocalhostProxyPorts lists loopback TCP ports that rules may proxy even
// though other localhost traffic stays direct (patch P4).
func (c *Core) SetLocalhostProxyPorts(ports []uint16) error {
	if _, ok := c.procs["SetLocalhostProxyPorts"]; !ok {
		return ErrNoLocalhostProxyPorts
	}
	// A slice of non-constant length lives on the heap, which never moves,
	// so its address stays valid during the call.
	buf := make([]uint16, len(ports)+1)
	copy(buf, ports)
	c.call("SetLocalhostProxyPorts", uintptr(unsafe.Pointer(&buf[0])), uintptr(len(ports)))
	runtime.KeepAlive(buf)
	return nil
}

// SetTrafficLoggingEnabled toggles ProxyBridge's per-connection logging.
func (c *Core) SetTrafficLoggingEnabled(enable bool) {
	c.call("SetTrafficLoggingEnabled", boolArg(enable))
}

// Start begins interception once the required relays are ready.
func (c *Core) Start() bool {
	ipv6RelayFailed.Store(false)
	return int32(c.call("Start")) != 0
}

// RelayStartError reports a failed relay startup, if available (patch P10).
// Older DLLs and failures unrelated to the relay use the existing diagnostics.
func (c *Core) RelayStartError() error {
	addr := c.procs["GetRelayStartError"]
	if addr == 0 {
		return nil
	}
	var port uint16
	// A callback during the native call can grow the Go stack.
	var pin runtime.Pinner
	pin.Pin(&port)
	defer pin.Unpin()
	code, _, _ := syscall.SyscallN(addr, uintptr(unsafe.Pointer(&port)))
	if uint32(code) == 0 {
		return nil
	}
	protocol := "TCP"
	if port == 34011 {
		protocol = "UDP"
	}
	return fmt.Errorf("本地 %s 中继端口 %d 启动失败（Windows 错误 %d），请检查端口是否被占用或被系统保留，详细原因见日志", protocol, port, uint32(code))
}

// Stop ends interception. It blocks while relays drain, which upstream
// bounds at tens of seconds, so call it off any UI thread.
func (c *Core) Stop() bool {
	return int32(c.call("Stop")) != 0
}

// Callback plumbing. ProxyBridge invokes these on its own native threads, and
// the connection callback runs synchronously on the single packet thread: a
// slow callback stalls every intercepted packet on the machine. The Go side
// therefore only copies the strings and queues them without blocking,
// dropping entries when the queue is full.

// Connection is one connection event reported by ProxyBridge.
type Connection struct {
	Process string
	PID     uint32
	DestIP  string
	Port    uint16
	Info    string // e.g. "PROXY ...", "DIRECT"
}

var (
	ipv6RelayFailed atomic.Bool
	logQueue        = make(chan string, 2048)
	connQueue       = make(chan Connection, 2048)
	logDropped      atomic.Uint64
	connDropped     atomic.Uint64

	logCallback = windows.NewCallback(func(msg *byte) uintptr {
		line := windows.BytePtrToString(msg)
		// The relay logs before signaling readiness. Don't race the log consumer.
		if strings.Contains(line, "IPv6 listen failed") || strings.Contains(line, "IPv6 UDP relay unavailable") {
			ipv6RelayFailed.Store(true)
		}
		select {
		case logQueue <- line:
		default:
			logDropped.Add(1)
		}
		return 0
	})
	connCallback = windows.NewCallback(func(process *byte, pid uint32, ip *byte, port uint16, info *byte) uintptr {
		ev := Connection{
			Process: windows.BytePtrToString(process),
			PID:     pid,
			DestIP:  windows.BytePtrToString(ip),
			Port:    port,
			Info:    windows.BytePtrToString(info),
		}
		select {
		case connQueue <- ev:
		default:
			connDropped.Add(1)
		}
		return 0
	})
)

// EnableLogs installs or removes the log callback.
func (c *Core) EnableLogs(on bool) {
	if on {
		c.call("SetLogCallback", logCallback)
	} else {
		c.call("SetLogCallback", 0)
	}
}

// EnableConnections installs or removes the connection callback. Leave it
// off unless diagnostics are being viewed (see the package comment).
func (c *Core) EnableConnections(on bool) {
	if on {
		c.call("SetConnectionCallback", connCallback)
	} else {
		c.call("SetConnectionCallback", 0)
	}
}

const (
	RelayTCP4 uint32 = 1 << iota
	RelayTCP6
	RelayUDP4
	RelayUDP6
)

// SetUnknownProcessPolicy permits a reset on older cores, but never enables
// strict routing without both the policy and the listener status API.
func (c *Core) SetUnknownProcessPolicy(action Action, proxyID uint32) error {
	if action != ActionDirect {
		for _, name := range []string{"SetUnknownProcessPolicy", "GetRelayStatus"} {
			if c.procs[name] == 0 {
				return fmt.Errorf("严格防泄露要求新版分流核心，缺少 ProxyBridge_%s", name)
			}
		}
	}
	if c.procs["SetUnknownProcessPolicy"] != 0 {
		c.call("SetUnknownProcessPolicy", uintptr(action), uintptr(proxyID))
	}
	return nil
}

// GetRelayStatus distinguishes an unavailable API from a stopped relay.
func (c *Core) GetRelayStatus() (uint32, bool) {
	if c.procs["GetRelayStatus"] == 0 {
		return 0, false
	}
	return uint32(c.call("GetRelayStatus")), true
}

func (c *Core) IPv6RelayFailed() bool {
	if mask, ok := c.GetRelayStatus(); ok {
		const both = RelayTCP6 | RelayUDP6
		return mask&both != both
	}
	return ipv6RelayFailed.Load()
}

// Logs delivers queued log lines.
func Logs() <-chan string { return logQueue }

// Connections delivers queued connection events.
func Connections() <-chan Connection { return connQueue }

// Dropped reports how many log lines and connection events were discarded
// because their queues were full.
func Dropped() (logs, connections uint64) { return logDropped.Load(), connDropped.Load() }
