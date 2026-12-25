//go:build windows

package dnsroute

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/enfein/mieru/v3/apis/model"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"

	"github.com/mozziexwz/gameboost/internal/doh"
	"github.com/mozziexwz/gameboost/internal/redirector"
	"github.com/mozziexwz/gameboost/internal/winsys"
)

func divertDLL(t *testing.T) string {
	t.Helper()
	core := os.Getenv("MSBOOST_CORE_DLL")
	if core == "" {
		core = filepath.Join("..", "..", "build", "core", "ProxyBridgeCore.dll")
	}
	dll := filepath.Join(filepath.Dir(core), "WinDivert.dll")
	if _, err := os.Stat(dll); err != nil {
		t.Skipf("WinDivert 未构建：%v", err)
	}
	return dll
}

// Compile all three filters with the exact library used by the executable.
// This check doesn't need to load the kernel driver.
func TestDNSFiltersCompile(t *testing.T) {
	d, err := loadDriver(divertDLL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.library.Release()
	compile, err := d.library.FindProc("WinDivertHelperCompileFilter")
	if err != nil {
		t.Fatal(err)
	}
	primary, dropped, exposure := filters([]string{"10.0.0.53", "fe80::203"}, []doh.Flow{
		{Endpoint: netip.MustParseAddrPort("192.0.2.16:53"), UDP: true},
	}, map[uint16]uint16{51000: 53, 51001: 443, 51002: 853})
	for _, filter := range []string{primary, dropped, exposure} {
		text, _ := windows.BytePtrFromString(filter)
		var message *byte
		var pos uint32
		ok, _, _ := compile.Call(uintptr(unsafe.Pointer(text)), 0, 0, 0,
			uintptr(unsafe.Pointer(&message)), uintptr(unsafe.Pointer(&pos)))
		if ok == 0 {
			t.Fatalf("WinDivert filter at %d: %s (%s)", pos, windows.BytePtrToString(message), filter)
		}
	}
}

func TestDNSFiltersExcludePrivateDoHHosts(t *testing.T) {
	private := []string{"192.168.1.1", "10.0.0.1", "172.16.0.1", "100.64.0.1", "198.18.0.1",
		"127.0.0.1", "0.0.0.0", "169.254.0.1", "224.0.0.1", "fe80::1%4", "fd00::1", "ff02::1", "::1", "::"}
	primary, dropped, _ := filters(append(slices.Clone(private), "8.8.8.8", "2606:4700::1"), nil,
		map[uint16]uint16{51000: 53, 51001: 443, 51002: 853})
	for _, addr := range private {
		predicate := ipPredicate(netip.MustParseAddr(addr))
		for _, filter := range []string{primary, dropped} {
			if strings.Contains(filter, predicate+")") || strings.Contains(filter, predicate+" or") {
				t.Errorf("private DNS address %s intercepted on port 443", addr)
			}
		}
	}
	for _, filter := range []string{primary, dropped} {
		for _, want := range []string{"tcp.DstPort == 53", "udp.DstPort == 53", "ip.DstAddr == 8.8.8.8",
			"ipv6.DstAddr == 2606:4700::1", "ip.DstAddr == 223.5.5.5"} {
			if !strings.Contains(filter, want) {
				t.Errorf("missing %q in %s", want, filter)
			}
		}
	}
}

func TestFullTCPQueueLeavesUDPAvailable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	received := make(chan struct{}, 1)
	s := Session{
		ctx: ctx, tcpWork: make(chan struct{}, 2), udpWork: make(chan struct{}, 2),
		exchange: func(context.Context, []byte) ([]byte, error) {
			received <- struct{}{}
			return nil, nil
		},
	}
	for range cap(s.tcpWork) {
		s.tcpWork <- struct{}{}
	}
	q := makeQuery("test.gameboost.test.", 17)
	wire, _ := q.Pack()
	s.enqueueUDP(make([]byte, 28), 20, wire, address{})
	s.wg.Wait()
	select {
	case <-received:
	default:
		t.Fatal("UDP query was skipped while TCP slots were full")
	}
}

func TestClosingFiltersFlushesDNSAfterAllHandles(t *testing.T) {
	var events []int
	closeDNSHandles(func(h uintptr) { events = append(events, int(h)) },
		func() { events = append(events, 0) }, 3, 5, 0, 11)
	if !slices.Equal(events, []int{3, 5, 11, 0}) {
		t.Fatalf("close and flush order %v", events)
	}
}

func TestWindowsDNSE2E(t *testing.T) {
	if os.Getenv("GAMEBOOST_E2E") != "1" {
		t.Skip("需要管理员运行 scripts/e2e-windows.ps1")
	}
	if !winsys.IsElevated() {
		t.Fatal("需要管理员权限加载 WinDivert")
	}
	if state, _ := redirector.ServiceState(redirector.WinDivertService); state == "RUNNING" {
		t.Fatal("请先停止正在使用 WinDivert 的程序，再运行独立验收")
	}
	defer redirector.StopService(redirector.WinDivertService, 3*time.Second)

	// Match the app's startup order. On a public network Windows otherwise
	// blocks inbound TCP on the DNS listener before the core has started.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := redirector.FirewallRuleNames(exe)[0]
	defer func() {
		if _, err := winsys.DeleteFirewallRule(exe, name); err != nil {
			t.Error(err)
		}
	}()
	if err := winsys.EnsureFirewallRule(exe, name, nil); err != nil {
		t.Fatal(err)
	}

	// Four real sockets on loopback exercise the Windows network stack
	// without sending a DNS query off the test machine.
	var direct, protected atomic.Int32
	var offline atomic.Bool
	var encrypted atomic.Int32
	for _, addr := range []string{"127.0.0.1:53", "[::1]:53"} {
		serveDecoy(t, addr, &direct)
	}
	s, err := start(divertDLL(t), []string{"192.0.2.54"}, nil, func(_ context.Context, request []byte) ([]byte, error) {
		protected.Add(1)
		if offline.Load() {
			return nil, errors.New("测试节点断线")
		}
		return fakeReply(request), nil
	}, func(_ context.Context, host string, port int) (net.Conn, error) {
		if host != "192.0.2.54" || (port != httpsPort && port != tlsPort) {
			return nil, errors.New("验收环境禁止外连")
		}
		encrypted.Add(1)
		local, peer := net.Pipe()
		go func() {
			defer peer.Close()
			io.Copy(peer, peer)
		}()
		return local, nil
	}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, test := range []struct{ network, address string }{
		{"udp4", "127.0.0.1:53"}, {"tcp4", "127.0.0.1:53"},
		{"udp6", "[::1]:53"}, {"tcp6", "[::1]:53"},
		{"udp4", "192.0.2.54:53"}, {"tcp4", "192.0.2.54:53"},
	} {
		checkDNS(t, test.network, test.address, "gameboost-e2e.test.", dnsmessage.RCodeSuccess)
		t.Logf("%s %s 经 WinDivert 中继应答", test.network, test.address)
	}
	if protected.Load() != 1 || direct.Load() != 0 {
		t.Fatalf("保护请求 %d，旁路请求 %d", protected.Load(), direct.Load())
	}
	for _, port := range []int{httpsPort, tlsPort} {
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("192.0.2.54:%d", port), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		packet := []byte("encrypted-resolver-test")
		if _, err := conn.Write(packet); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		reply := make([]byte, len(packet))
		_, err = io.ReadFull(conn, reply)
		conn.Close()
		if err != nil || string(reply) != string(packet) {
			t.Fatalf("DNS TCP %d 未进入中继：%v", port, err)
		}
		t.Logf("已配置解析器的 TCP %d 经 WinDivert 进入代理中继", port)
	}
	if encrypted.Load() != 2 {
		t.Fatalf("加密 DNS 中继命中 %d 次，预期 2 次", encrypted.Load())
	}
	t.Run("loopback-domain", func(t *testing.T) { testLoopbackDomain(t, exe) })
	offline.Store(true)
	checkDNS(t, "udp4", "127.0.0.1:53", "offline.test.", dnsmessage.RCodeServerFailure)
	checkDNS(t, "tcp6", "[::1]:53", "offline.test.", dnsmessage.RCodeServerFailure)
	if direct.Load() != 0 {
		t.Fatalf("断线后有 %d 个请求发给原 DNS", direct.Load())
	}
	t.Log("节点断线返回 SERVFAIL，原 DNS 未收到请求")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	checkDNS(t, "udp4", "127.0.0.1:53", "offline.test.", dnsmessage.RCodeSuccess)
	checkDNS(t, "tcp6", "[::1]:53", "offline.test.", dnsmessage.RCodeSuccess)
	if direct.Load() != 2 {
		t.Fatalf("退出后原路径没有恢复，旁路请求 %d", direct.Load())
	}
	t.Log("关闭防护后原 DNS 路径恢复")
}

func testLoopbackDomain(t *testing.T, exe string) {
	core, err := redirector.Load(filepath.Join(filepath.Dir(divertDLL(t)), "ProxyBridgeCore.dll"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	// This fixture exercises TCP domain forwarding only. Start before adding
	// the SOCKS5 config so the core doesn't open a UDP association at startup.
	if !core.Start() {
		t.Fatal("ProxyBridge could not start alongside DNS diversion")
	}
	var id, rule uint32
	defer func() {
		core.Stop()
		if rule != 0 {
			core.DeleteRule(rule)
		}
		if id != 0 {
			core.DeleteProxyConfig(id)
		}
	}()
	id, err = core.AddProxyConfig(redirector.ProxySOCKS5, "127.0.0.1", uint16(proxy.Addr().(*net.TCPAddr).Port), "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	rule, err = core.AddRule("*", "192.0.2.19", "54680", "*", redirector.ProtocolTCP, redirector.ActionProxy, id, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct{ family, resolver, name string }{
		{"udp4", "127.0.0.1:53", "ipv4-loopback.gameboost.test"},
		{"udp6", "[::1]:53", "ipv6-loopback.gameboost.test"},
	} {
		checkDNS(t, fixture.family, fixture.resolver, fixture.name+".", dnsmessage.RCodeSuccess)
		func() {
			// ProxyBridge bypasses its own PID, so the TCP client must run
			// in a separate process.
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestDNSDomainClient$")
			cmd.Env = append(os.Environ(), "GAMEBOOST_E2E_DNS_CLIENT=1")
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				if cmd.ProcessState == nil {
					_ = cmd.Wait()
				}
			}()
			_ = proxy.SetDeadline(time.Now().Add(4 * time.Second))
			up, err := proxy.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()
			_ = up.SetDeadline(time.Now().Add(2 * time.Second))
			var greeting [2]byte
			if _, err := io.ReadFull(up, greeting[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, up, int64(greeting[1])); err != nil {
				t.Fatal(err)
			}
			if _, err := up.Write([]byte{5, 0}); err != nil {
				t.Fatal(err)
			}
			request, err := model.ReadSocks5Request(up)
			if err != nil || request.DstAddr.FQDN != fixture.name {
				t.Fatalf("%s loopback: got %v, %v, want %q", fixture.family, request, err, fixture.name)
			}
			if err := model.WriteSocks5Response(up, 0, model.AddrSpec{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
				t.Fatal(err)
			}
			if _, err := up.Write([]byte{7}); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("child: %v: %s", err, output.String())
			}
		}()
	}
}

func TestDNSDomainClient(t *testing.T) {
	if os.Getenv("GAMEBOOST_E2E_DNS_CLIENT") != "1" {
		t.Skip("验收子进程")
	}
	conn, err := net.DialTimeout("tcp4", "192.0.2.19:54680", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var signal [1]byte
	if _, err := io.ReadFull(conn, signal[:]); err != nil || signal[0] != 7 {
		t.Fatalf("relay signal %v: %v", signal, err)
	}
}

func checkDNS(t *testing.T, network, dest, name string, code dnsmessage.RCode) {
	t.Helper()
	conn, err := net.DialTimeout(network, dest, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0xcafe, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, _ := q.Pack()
	tcp := network[:3] == "tcp"
	if tcp {
		wire = binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
		body, _ := q.Pack()
		wire = append(wire, body...)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2048)
	var n int
	if tcp {
		if _, err = io.ReadFull(conn, reply[:2]); err == nil {
			n = int(binary.BigEndian.Uint16(reply[:2]))
			if n > len(reply) {
				t.Fatal("超出测试 DNS 应答长度")
			}
			_, err = io.ReadFull(conn, reply[:n])
		}
	} else {
		n, err = conn.Read(reply)
	}
	if err != nil {
		t.Fatalf("%s %s DNS 读取失败：%v", network, dest, err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(reply[:n]); err != nil || m.Header.ID != q.Header.ID || m.Header.RCode != code {
		t.Fatalf("%s DNS 应答 %+v，错误 %v，预期 RCode %v", network, m.Header, err, code)
	}
}

func fakeReply(request []byte) []byte {
	var q dnsmessage.Message
	if q.Unpack(request) != nil || len(q.Questions) != 1 {
		return nil
	}
	q.Header.Response = true
	q.Header.RecursionAvailable = true
	q.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 1},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 19}},
	}}
	body, _ := q.Pack()
	return body
}

func serveDecoy(t *testing.T, address string, hits *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("测试端口 %s 被占用：%v", address, err)
	}
	t.Cleanup(func() { ln.Close() })
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("测试端口 %s 被占用：%v", address, err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				serveDNSStream(context.Background(), c, func(_ context.Context, q []byte) ([]byte, error) {
					hits.Add(1)
					return fakeReply(q), nil
				})
			}()
		}
	}()
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := udp.ReadFrom(buf[:])
			if err != nil {
				return
			}
			hits.Add(1)
			if reply := fakeReply(buf[:n]); reply != nil {
				udp.WriteTo(reply, addr)
			}
		}
	}()
}
