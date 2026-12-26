package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"

	"github.com/mozziexwz/gameboost/internal/doh"
)

// withUDP adds what a node that serves UDP writes: a UDP binding on the TCP
// port, right after the TCP one.
func withUDP(t *testing.T, raw []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	server := m["profiles"].([]any)[0].(map[string]any)["servers"].([]any)[0].(map[string]any)
	bindings := server["portBindings"].([]any)
	tcp := bindings[0].(map[string]any)
	server["portBindings"] = append(bindings, map[string]any{"port": tcp["port"], "protocol": "UDP"})
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPrepareNodeKeepsOnlyReachableEndpoints(t *testing.T) {
	cfg, err := ParseConfig(loadExample(t))
	if err != nil {
		t.Fatal(err)
	}
	server := cfg.Profile.GetServers()[0]
	server.DomainName, server.IpAddress = proto.String("dual.example"), nil
	server.PortBindings[0].Port = proto.Int32(443)
	cfg.Profile.Dialer = &appctlpb.ClientDialer{
		Host: proto.String("proxy.example"),
		Port: proto.Int32(853),
	}
	v4, v6 := net.ParseIP("192.0.2.15"), net.ParseIP("2606:4700::1")
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		if host == "proxy.example" {
			return []net.IP{v6, net.ParseIP("192.0.2.16")}, nil
		}
		return []net.IP{v6, v4}, nil
	}
	ipv4Only := func(_ context.Context, ip net.IP) bool { return ip.To4() != nil }
	node, err := prepareNode(context.Background(), cfg.Profile, lookup, ipv4Only)
	if err != nil {
		t.Fatal(err)
	}
	servers := node.profile.GetServers()
	if len(servers) != 1 || servers[0].GetIpAddress() != v4.String() ||
		servers[0].GetDomainName() != "" || node.profile.GetDialer().GetHost() != "192.0.2.16" ||
		server.GetDomainName() != "dual.example" {
		t.Fatalf("unexpected bootstrap profile %v", node.profile)
	}
	if len(node.flows) != 2 || node.flows[0].Endpoint != netip.MustParseAddrPort("192.0.2.15:443") ||
		node.flows[1].Endpoint != netip.MustParseAddrPort("192.0.2.16:853") {
		t.Fatalf("unexpected bypass %+v", node.flows)
	}
	if ips := node.entrances["dual.example"]; len(ips) != 1 || !ips[0].Equal(v4) {
		t.Fatalf("entrance candidates %v", ips)
	}
	v6Only := func(context.Context, string) ([]net.IP, error) { return []net.IP{v6}, nil }
	if _, err := prepareNode(context.Background(), cfg.Profile, v6Only, ipv4Only); !errors.Is(err, doh.ErrIPv6Unavailable) {
		t.Fatalf("IPv6-only without route: %v", err)
	}
	node, err = prepareNode(context.Background(), cfg.Profile, v6Only, func(context.Context, net.IP) bool { return true })
	if err != nil || node.profile.GetServers()[0].GetIpAddress() != v6.String() {
		t.Fatalf("IPv6-only with route: %v, %v", node.profile, err)
	}
}

func TestRejectInvalidIPv6EntranceOnImport(t *testing.T) {
	for _, ip := range []string{"::", "::1", "fe80::1", "fd00::1", "2001:0::1", "2002:c000:201::", "::ffff:192.0.2.1", "2001:db8::1", "3fff::1"} {
		_, _, err := ParseConfigLink("mierus://test:password@[" + ip + "]?profile=test&port=443&protocol=TCP")
		if !errors.Is(err, errInvalidIPv6Entrance) || strings.Contains(err.Error(), "password") {
			t.Errorf("%s: %v", ip, err)
		}
	}
	if _, _, err := ParseConfigLink("mierus://test:password@[2606:4700::1]?profile=test&port=443&protocol=TCP"); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareDualStackNodeWithIPv6RouteOnly(t *testing.T) {
	cfg, err := ParseConfig(loadExample(t))
	if err != nil {
		t.Fatal(err)
	}
	server := cfg.Profile.GetServers()[0]
	server.DomainName, server.IpAddress = proto.String("dual.example"), nil
	server.PortBindings[0].Port = proto.Int32(443)
	cfg.Profile.Dialer = &appctlpb.ClientDialer{
		Host: proto.String("proxy.example"),
		Port: proto.Int32(853),
	}
	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		if host == "proxy.example" {
			return []net.IP{net.ParseIP("192.0.2.16"), net.ParseIP("2606:4700::2")}, nil
		}
		return []net.IP{net.ParseIP("192.0.2.15"), net.ParseIP("2606:4700::1")}, nil
	}
	ipv6Only := func(_ context.Context, ip net.IP) bool { return ip.To4() == nil }
	node, err := prepareNode(context.Background(), cfg.Profile, lookup, ipv6Only)
	if err != nil {
		t.Fatal(err)
	}
	if got := node.profile.GetServers()[0].GetIpAddress(); got != "2606:4700::1" {
		t.Errorf("node address %s", got)
	}
	if got := node.profile.GetDialer().GetHost(); got != "2606:4700::2" {
		t.Errorf("proxy address %s", got)
	}
	if len(node.flows) != 2 || node.flows[0].Endpoint != netip.MustParseAddrPort("[2606:4700::1]:443") ||
		node.flows[1].Endpoint != netip.MustParseAddrPort("[2606:4700::2]:853") {
		t.Errorf("unexpected bypass %+v", node.flows)
	}
	if ips := node.entrances["dual.example"]; len(ips) != 1 || ips[0].String() != "2606:4700::1" {
		t.Errorf("entrance candidates %v", ips)
	}
}

func TestDNSFlowsReturnsAnIndependentSlice(t *testing.T) {
	original := doh.Flow{Endpoint: netip.MustParseAddrPort("192.0.2.15:443")}
	e := Engine{dnsFlows: []doh.Flow{original}}
	e.DNSFlows()[0] = doh.Flow{}
	if got := e.DNSFlows()[0]; got != original {
		t.Fatalf("caller changed the engine's DNS bypass: %+v", got)
	}
}

// mieru picks a random binding for every underlying connection, so the core
// must run on the chosen transport's binding alone.
func TestForTransportKeepsOneTransport(t *testing.T) {
	cfg, err := ParseConfig(withUDP(t, loadExample(t)))
	if err != nil {
		t.Fatal(err)
	}
	if tcp, udp := cfg.Transports(); !tcp || !udp {
		t.Fatalf("transports tcp=%v udp=%v, want both", tcp, udp)
	}
	for _, c := range []struct {
		transport string
		want      appctlpb.TransportProtocol
	}{{TransportTCP, appctlpb.TransportProtocol_TCP}, {TransportUDP, appctlpb.TransportProtocol_UDP}, {"", appctlpb.TransportProtocol_TCP}} {
		run, err := cfg.ForTransport(c.transport)
		if err != nil {
			t.Fatal(err)
		}
		bindings := run.Profile.GetServers()[0].GetPortBindings()
		if len(bindings) != 1 || bindings[0].GetProtocol() != c.want || bindings[0].GetPort() != 8964 {
			t.Fatalf("%q kept %v", c.transport, bindings)
		}
		if run.Profile.GetUser().GetName() != "test-user" || run.Profile.GetMtu() != 1400 {
			t.Fatalf("%q lost profile settings", c.transport)
		}
	}
	if len(cfg.Profile.GetServers()[0].GetPortBindings()) != 2 {
		t.Fatal("ForTransport changed the loaded configuration")
	}

	// The embedded mieru accepts a UDP-only profile and serves SOCKS5 on it.
	udp, err := cfg.ForTransport(TransportUDP)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Start(udp, 0)
	if err != nil {
		t.Fatalf("UDP core: %v", err)
	}
	e.Close()

	tcpOnly, err := ParseConfig(loadExample(t))
	if err != nil {
		t.Fatal(err)
	}
	if tcp, udp := tcpOnly.Transports(); !tcp || udp {
		t.Fatalf("TCP-only configuration: tcp=%v udp=%v", tcp, udp)
	}
	if _, err := tcpOnly.ForTransport(TransportUDP); err == nil {
		t.Fatal("UDP was taken from a configuration without a UDP binding")
	}
}

func TestNodeDNSBypassAllCandidatesAndProtocols(t *testing.T) {
	cfg, err := ParseConfig(loadExample(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Profile.GetServers()[0].PortBindings = []*appctlpb.PortBinding{
		{Port: proto.Int32(443), Protocol: appctlpb.TransportProtocol_TCP.Enum()},
		{Port: proto.Int32(853), Protocol: appctlpb.TransportProtocol_UDP.Enum()},
	}
	lookup := func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.15"), net.ParseIP("2606:4700::1")}, nil
	}
	node, err := prepareNode(context.Background(), cfg.Profile, lookup, func(context.Context, net.IP) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if len(node.flows) != 4 {
		t.Fatal(node.flows)
	}
	for i, want := range []string{"192.0.2.15:443", "[2606:4700::1]:443", "192.0.2.15:853", "[2606:4700::1]:853"} {
		if f := node.flows[i]; f.Endpoint.String() != want || f.UDP != (i >= 2) {
			t.Fatal(node.flows)
		}
	}
}
