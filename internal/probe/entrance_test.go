package probe

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"

	"github.com/mozziexwz/gameboost/internal/doh"
)

func binding(port int32, protocol appctlpb.TransportProtocol, portRange string) *appctlpb.PortBinding {
	b := &appctlpb.PortBinding{Protocol: protocol.Enum()}
	if port != 0 {
		b.Port = proto.Int32(port)
	}
	if portRange != "" {
		b.PortRange = proto.String(portRange)
	}
	return b
}

func server(ip, domain string, bindings ...*appctlpb.PortBinding) *appctlpb.ServerEndpoint {
	return &appctlpb.ServerEndpoint{IpAddress: proto.String(ip), DomainName: proto.String(domain), PortBindings: bindings}
}

func TestRelayTargetFromProfile(t *testing.T) {
	tcp := appctlpb.TransportProtocol_TCP
	udp := appctlpb.TransportProtocol_UDP
	cases := []struct {
		name    string
		servers []*appctlpb.ServerEndpoint
		want    RelayTarget
	}{
		{"single tcp", []*appctlpb.ServerEndpoint{server("192.0.2.10", "", binding(8964, tcp, ""))},
			RelayTarget{Address: "192.0.2.10", Port: 8964}},
		{"domain preferred", []*appctlpb.ServerEndpoint{server("192.0.2.10", " node.example ", binding(8964, tcp, ""))},
			RelayTarget{Address: "node.example", Port: 8964}},
		{"udp only", []*appctlpb.ServerEndpoint{server("192.0.2.10", "", binding(8964, udp, ""))},
			RelayTarget{Err: "无 TCP 测试端口"}},
		{"port range", []*appctlpb.ServerEndpoint{server("192.0.2.10", "", binding(0, tcp, "2012-2022"))},
			RelayTarget{Err: "无法唯一确定测试目标"}},
		{"two tcp bindings", []*appctlpb.ServerEndpoint{server("192.0.2.10", "", binding(1, tcp, ""), binding(2, tcp, ""))},
			RelayTarget{Err: "无法唯一确定测试目标"}},
		{"two servers", []*appctlpb.ServerEndpoint{server("192.0.2.10", "", binding(1, tcp, "")), server("192.0.2.20", "", binding(2, udp, ""))},
			RelayTarget{Err: "无法唯一确定测试目标"}},
		{"no servers", nil, RelayTarget{Err: "无法唯一确定测试目标"}},
	}
	for _, c := range cases {
		got := RelayTargetFromProfile(&appctlpb.ClientProfile{Servers: c.servers})
		if got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestResolveRelayLiterals(t *testing.T) {
	for _, addr := range []string{"192.0.2.10", "2606:4700::1"} {
		ips, reason := resolveRelay(context.Background(), addr, doh.LookupEntrance,
			func(context.Context, net.IP) bool { return true })
		if reason != "" || len(ips) != 1 || ips[0].String() != addr {
			t.Errorf("%s: got %v, %q", addr, ips, reason)
		}
	}
	_, reason := resolveRelay(context.Background(), "2606:4700::1", doh.LookupEntrance,
		func(context.Context, net.IP) bool { return false })
	if reason != doh.ErrIPv6Unavailable.Error() {
		t.Fatalf("missing IPv6 route: %q", reason)
	}
}

func TestResolveRelayWithIPv6RouteOnly(t *testing.T) {
	want := net.ParseIP("2606:4700::1")
	ips, reason := resolveRelay(context.Background(), "dual.example", func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.15"), want}, nil
	}, func(_ context.Context, ip net.IP) bool { return ip.To4() == nil })
	if reason != "" || len(ips) != 1 || !ips[0].Equal(want) {
		t.Fatalf("resolve returned %v, %q", ips, reason)
	}
}

func TestEntranceLatencyTriesDomainCandidates(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptEntrance(ln)
	ctx := context.Background()
	ips, reason := resolveRelay(ctx, "relay.example", func(_ context.Context, host string) ([]net.IP, error) {
		if host != "relay.example" {
			t.Fatalf("resolve %q", host)
		}
		return []net.IP{net.ParseIP("127.0.0.2"), net.ParseIP("127.0.0.1")}, nil
	}, doh.HasIPRoute)
	if reason != "" || len(ips) != 2 {
		t.Fatalf("resolve: %v, %q", ips, reason)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ip, r := EntranceLatency(ctx, ips, port, 3, 2*time.Second)
	if r.SuccessCount != 3 || ip.String() != "127.0.0.1" {
		t.Fatalf("connected %v: %+v", ip, r)
	}
	ln.Close()
	_, r = EntranceLatency(ctx, ips[1:], port, 1, 2*time.Second)
	if r.SuccessCount != 0 || r.Errors[0] != "目标拒绝连接" {
		t.Fatalf("closed port: %+v", r)
	}
}

func TestEntranceLatencyIPv6(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer ln.Close()
	acceptEntrance(ln)
	ip, r := EntranceLatency(context.Background(), []net.IP{net.IPv6loopback}, ln.Addr().(*net.TCPAddr).Port, 3, time.Second)
	if r.SuccessCount != 3 || !ip.Equal(net.IPv6loopback) {
		t.Fatalf("IPv6 entrance %v: %+v", ip, r)
	}
}

func acceptEntrance(ln net.Listener) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
}
