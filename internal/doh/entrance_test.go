package doh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestEntranceResolverFallsBackAndCachesPublicAnswers(t *testing.T) {
	var queried int
	r := EntranceResolver{
		systemLookup: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("100.64.1.1"), net.ParseIP("198.18.0.1"), net.ParseIP("fd00::1")}, nil
		},
		directLookup: func(context.Context, string, string) ([]net.IP, error) {
			queried++
			return []net.IP{net.ParseIP("2606:4700::2"), net.ParseIP("198.18.0.2"), net.ParseIP("203.0.113.9"),
				net.ParseIP("2606:4700::1"), net.ParseIP("203.0.113.9"), net.ParseIP("fd00::2")}, nil
		},
	}
	for _, host := range []string{"node.example.", "NODE.EXAMPLE"} {
		ips, err := r.LookupIP(context.Background(), host)
		if err != nil || len(ips) != 3 {
			t.Fatalf("got %v, %v", ips, err)
		}
		reachable, err := ReachableEntranceIPs(context.Background(), ips, func(_ context.Context, ip net.IP) bool {
			return ip.String() != "2606:4700::2"
		})
		if err != nil || len(reachable) != 2 || reachable[0].String() != "203.0.113.9" ||
			reachable[1].String() != "2606:4700::1" {
			t.Fatalf("reachable candidates %v, %v", reachable, err)
		}
	}
	if queried != 1 {
		t.Fatalf("direct queries = %d", queried)
	}
	entry := r.cache["node.example"]
	entry.expires = time.Now().Add(-time.Second)
	r.cache["node.example"] = entry
	if _, err := r.LookupIP(context.Background(), "node.example"); err != nil || queried != 2 {
		t.Fatalf("expired entry: %v, direct queries = %d", err, queried)
	}
}

func TestEntranceResolverRetriesMixedSyntheticAnswers(t *testing.T) {
	for _, address := range []string{"198.18.0.15", "100.64.0.15", "fd00::15", "64:ff9b::c612:f"} {
		t.Run(address, func(t *testing.T) {
			var queries int
			r := EntranceResolver{
				systemLookup: func(context.Context, string, string) ([]net.IP, error) {
					return []net.IP{net.ParseIP(address), net.ParseIP("2408::1")}, nil
				},
				directLookup: func(_ context.Context, network, host string) ([]net.IP, error) {
					if network != "ip" || host != "dual.example" {
						t.Fatalf("DoH lookup %s %s", network, host)
					}
					queries++
					return []net.IP{net.ParseIP("203.0.113.15"), net.ParseIP("2408::2")}, nil
				},
			}
			ips, err := r.LookupIP(context.Background(), "dual.example")
			if err != nil || queries != 1 || len(ips) != 2 || ips[0].String() != "203.0.113.15" ||
				ips[1].String() != "2408::2" {
				t.Fatalf("lookup got %v, %v, direct queries %d", ips, err, queries)
			}
		})
	}
}

func TestEntranceResolverRetainsDNS64WhenDoHOnlyReturnsIPv4(t *testing.T) {
	r := EntranceResolver{
		systemLookup: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("100.64.0.15"), net.ParseIP("64:ff9b::808:808")}, nil
		},
		directLookup: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("8.8.8.8")}, nil
		},
	}
	ctx := context.Background()
	ips, err := r.LookupIP(ctx, "dual.example")
	if err != nil || len(ips) != 2 {
		t.Fatalf("resolver got %v, %v", ips, err)
	}
	reachable, err := ReachableEntranceIPs(ctx, ips, func(_ context.Context, ip net.IP) bool {
		return ip.To4() == nil
	})
	if err != nil || len(reachable) != 1 || reachable[0].String() != "64:ff9b::808:808" {
		t.Fatalf("IPv6-only route to DNS64 address got %v, %v", reachable, err)
	}
	if IsPublicIPv6Entrance(netip.MustParseAddr("64:ff9b::a00:1")) {
		t.Fatal("the well-known NAT64 prefix accepted a private IPv4 address")
	}
}

func TestIPv4RouteCheckAndMissingRoute(t *testing.T) {
	ctx := context.Background()
	loopback := net.IPv4(127, 0, 0, 1)
	if !HasIPv4Route(ctx, loopback) || HasIPv4Route(ctx, net.IPv6loopback) {
		t.Fatal("IPv4 route check did not use the requested family")
	}
	_, err := ReachableEntranceIPs(ctx, []net.IP{loopback}, func(context.Context, net.IP) bool { return false })
	if !errors.Is(err, ErrIPv4Unavailable) {
		t.Fatalf("IPv4-only endpoint without a route: %v", err)
	}
}

func TestEntranceResolverUsesSystemAndKeepsLocalHosts(t *testing.T) {
	var directQueries int
	r := EntranceResolver{
		systemLookup: func(_ context.Context, _, host string) ([]net.IP, error) {
			if host == "local.example" {
				return []net.IP{net.ParseIP("192.168.1.8")}, nil
			}
			return []net.IP{net.ParseIP("203.0.113.1")}, nil
		},
		directLookup: func(context.Context, string, string) ([]net.IP, error) {
			directQueries++
			return nil, errors.New("offline")
		},
	}
	for host, want := range map[string]string{
		"node.example":  "203.0.113.1",
		"local.example": "192.168.1.8",
		"localhost":     "127.0.0.1",
		"192.168.1.2":   "192.168.1.2",
	} {
		ips, err := r.LookupIP(context.Background(), host)
		if err != nil || len(ips) == 0 || ips[0].String() != want {
			t.Errorf("%s: got %v, %v", host, ips, err)
		}
	}
	if directQueries != 1 {
		t.Fatalf("direct queries = %d", directQueries)
	}
}

func TestFakeIPRanges(t *testing.T) {
	for _, ip := range []string{"198.18.2.1", "198.19.255.255", "::ffff:198.18.0.1", "fc00::1", "fdff::1"} {
		if !IsFakeIP(netip.MustParseAddr(ip)) {
			t.Errorf("%s not detected", ip)
		}
	}
	for _, ip := range []string{"198.20.0.0", "2606:4700::1"} {
		if IsFakeIP(netip.MustParseAddr(ip)) {
			t.Errorf("%s flagged", ip)
		}
	}
}
