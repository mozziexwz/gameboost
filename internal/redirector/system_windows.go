//go:build windows

package redirector

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Service names relevant to interception.
const (
	WinDivertService   = "WinDivert"
	ProxyBridgeService = "ProxyBridgeSvc" // the official ProxyBridge app's service

	relayUDPPort = 34011
	relayTCPPort = 34010 // ProxyBridge TCP relay (LOCAL_PROXY_PORT)
)

// IsElevated reports whether the process runs with an elevated token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// ServiceState returns RUNNING, STOPPED, ... or NOT_INSTALLED. It needs only
// query rights, so it also works without elevation.
func ServiceState(name string) (string, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", err
	}
	defer windows.CloseServiceHandle(scm)
	svc, err := openService(scm, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "NOT_INSTALLED", nil
	}
	if err != nil {
		return "", err
	}
	defer windows.CloseServiceHandle(svc)
	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &status); err != nil {
		return "", err
	}
	return stateName(status.CurrentState), nil
}

// StopService asks a service (or driver) to stop and waits up to timeout.
// For WinDivert this unloads the driver once no other program holds a handle.
func StopService(name string, timeout time.Duration) (string, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", err
	}
	defer windows.CloseServiceHandle(scm)
	svc, err := openService(scm, name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "NOT_INSTALLED", nil
	}
	if err != nil {
		return "", err
	}
	defer windows.CloseServiceHandle(svc)

	var status windows.SERVICE_STATUS
	if err := windows.ControlService(svc, windows.SERVICE_CONTROL_STOP, &status); err != nil &&
		!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		state := "UNKNOWN"
		if windows.QueryServiceStatus(svc, &status) == nil {
			state = stateName(status.CurrentState)
		}
		return state, err
	}
	deadline := time.Now().Add(timeout)
	for {
		if err := windows.QueryServiceStatus(svc, &status); err != nil {
			return "", err
		}
		if status.CurrentState == windows.SERVICE_STOPPED || time.Now().After(deadline) {
			return stateName(status.CurrentState), nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ServiceUnloading reports whether a service still exists but is on its way
// out: stopping, or stopped and marked for deletion. The SCM disables a
// service marked for deletion, so starting it fails with
// ERROR_SERVICE_DISABLED (1058) until its last handle closes and it
// disappears. WinDivert marks its own service for deletion as soon as it
// starts, so a RUNNING driver is still usable and does not count.
func ServiceUnloading(name string) bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	svc, err := openService(scm, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(svc)
	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &status); err != nil {
		return false
	}
	switch status.CurrentState {
	case windows.SERVICE_STOP_PENDING:
		return true
	case windows.SERVICE_STOPPED:
		return startDisabled(svc)
	}
	return false
}

func startDisabled(svc windows.Handle) bool {
	var need uint32
	windows.QueryServiceConfig(svc, nil, 0, &need)
	if need == 0 {
		return false
	}
	buf := make([]uint64, (need+7)/8) // 8-byte aligned for the struct
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if err := windows.QueryServiceConfig(svc, cfg, uint32(len(buf)*8), &need); err != nil {
		return false
	}
	return cfg.StartType == windows.SERVICE_DISABLED
}

func openService(scm windows.Handle, name string, access uint32) (windows.Handle, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	return windows.OpenService(scm, n, access)
}

func stateName(state uint32) string {
	switch state {
	case windows.SERVICE_STOPPED:
		return "STOPPED"
	case windows.SERVICE_START_PENDING:
		return "START_PENDING"
	case windows.SERVICE_STOP_PENDING:
		return "STOP_PENDING"
	case windows.SERVICE_RUNNING:
		return "RUNNING"
	case windows.SERVICE_CONTINUE_PENDING:
		return "CONTINUE_PENDING"
	case windows.SERVICE_PAUSE_PENDING:
		return "PAUSE_PENDING"
	case windows.SERVICE_PAUSED:
		return "PAUSED"
	}
	return fmt.Sprintf("STATE_%d", state)
}

// RelayPortConflicts finds existing TCP and UDP relay listeners without creating a
// socket. Binding a wildcard listener for a probe can trigger Windows Firewall.
func RelayPortConflicts() []string {
	const udpTableOwnerPID = 1
	udp := listenerConflicts("UDP", relayUDPPort, getExtendedUDPTable, udpTableOwnerPID,
		listenerRow{windows.AF_INET, 12, 0, net.IPv4len, 4},
		listenerRow{windows.AF_INET6, 28, 0, net.IPv6len, 20})
	return append(portConflicts(relayTCPPort), udp...)
}

var getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

var getExtendedUDPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

// MIB_{TCP,UDP}[6]ROW_OWNER_PID offsets, in bytes.
type listenerRow struct {
	family                                 uintptr
	rowSize, addrStart, addrLen, portStart int
}

func portConflicts(port int) []string {
	const tcpTableOwnerPIDListener = 3
	return listenerConflicts("TCP", port, getExtendedTCPTable, tcpTableOwnerPIDListener,
		listenerRow{windows.AF_INET, 24, 4, net.IPv4len, 8},
		listenerRow{windows.AF_INET6, 56, 0, net.IPv6len, 20})
}

func listenerConflicts(protocol string, port int, proc *windows.LazyProc, class uintptr, tables ...listenerRow) []string {
	var busy []string
	for _, table := range tables {
		data := listenerTable(proc, table.family, class)
		if len(data) < 4 {
			continue
		}
		count := binary.LittleEndian.Uint32(data[:4])
		rows := data[4:]
		for i := uint32(0); i < count && len(rows) >= table.rowSize; i++ {
			row := rows[:table.rowSize]
			if int(binary.BigEndian.Uint16(row[table.portStart:])) == port {
				host := net.IP(row[table.addrStart : table.addrStart+table.addrLen])
				busy = append(busy, fmt.Sprintf("%s %d（%s）", protocol, port, host))
				break
			}
			rows = rows[table.rowSize:]
		}
	}
	return busy
}

func listenerTable(proc *windows.LazyProc, family, class uintptr) []byte {
	size := uint32(4096)
	for range 3 {
		buf := make([]byte, size)
		result, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		if result == 0 {
			return buf
		}
		if result != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size <= uint32(len(buf)) {
			break
		}
	}
	return nil
}

// Prefixes of the inbound firewall rule the core adds for its host program:
// our patched build (third_party/patches/0001) and the official build.
const (
	RulePrefixPatched  = "MSBOOST relay"
	RulePrefixOfficial = "ProxyBridge relay"
)

// FirewallRuleNames lists the rule names the core may have added for the
// executable at exePath, patched build first. The suffix is the FNV-1a hash
// of the ASCII-lower-cased UTF-16 path (fw_ensure_active_rule in ProxyBridge.c).
func FirewallRuleNames(exePath string) []string {
	h := uint32(2166136261)
	for _, c := range utf16.Encode([]rune(exePath)) {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		h = (h ^ uint32(c)) * 16777619
	}
	return []string{
		fmt.Sprintf("%s %08x", RulePrefixPatched, h),
		fmt.Sprintf("%s %08x", RulePrefixOfficial, h),
	}
}
