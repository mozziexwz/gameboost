package doh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	EntranceTimeout = 8 * time.Second
	systemDNSBudget = 2500 * time.Millisecond
	entranceTTL     = time.Minute
)

var (
	ErrIPv4Unavailable = errors.New("此节点入口仅支持 IPv4，本机没有可用的 IPv4 路由")
	ErrIPv6Unavailable = errors.New("此节点入口仅支持 IPv6，本机没有可用的 IPv6 路由")
	fakeIPv4           = netip.MustParsePrefix("198.18.0.0/15")
	fakeIPv6           = netip.MustParsePrefix("fc00::/7")
	carrierNAT         = netip.MustParsePrefix("100.64.0.0/10")
	teredo             = netip.MustParsePrefix("2001::/32")
	sixToFour          = netip.MustParsePrefix("2002::/16")
	ipv4Compatible     = netip.MustParsePrefix("::/96")
	siteLocal          = netip.MustParsePrefix("fec0::/10")
	documentationIPv6  = netip.MustParsePrefix("2001:db8::/32")
	documentation3fff  = netip.MustParsePrefix("3fff::/20")
	wellKnownNAT64     = netip.MustParsePrefix("64:ff9b::/96")
)

func IsFakeIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return fakeIPv4.Contains(ip) || fakeIPv6.Contains(ip)
}

func IsPublicUnicast(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierNAT.Contains(ip) && !IsFakeIP(ip)
}

func IsPublicIPv6Entrance(ip netip.Addr) bool {
	if !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || !IsPublicUnicast(ip) ||
		teredo.Contains(ip) || sixToFour.Contains(ip) || ipv4Compatible.Contains(ip) ||
		siteLocal.Contains(ip) || documentationIPv6.Contains(ip) || documentation3fff.Contains(ip) {
		return false
	}
	// DNS64 can synthesize a usable IPv6 destination for a public IPv4
	// node. Apply the IPv4 checks to the address inside this prefix.
	return !wellKnownNAT64.Contains(ip) || IsPublicUnicast(underlyingIP(ip))
}

func underlyingIP(addr netip.Addr) netip.Addr {
	if wellKnownNAT64.Contains(addr) {
		b := addr.As16()
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return addr.Unmap()
}

func HasIPv4Route(ctx context.Context, ip net.IP) bool {
	return ip.To4() != nil && hasUDPRoute(ctx, "udp4", ip)
}

func HasIPv6Route(ctx context.Context, ip net.IP) bool {
	return ip.To16() != nil && ip.To4() == nil && hasUDPRoute(ctx, "udp6", ip)
}

// HasIPRoute asks the kernel to choose a source and route. UDP connect
// selects them without sending a packet.
func HasIPRoute(ctx context.Context, ip net.IP) bool {
	if ip.To4() != nil {
		return HasIPv4Route(ctx, ip)
	}
	return HasIPv6Route(ctx, ip)
}

func hasUDPRoute(ctx context.Context, network string, ip net.IP) bool {
	if ip.IsUnspecified() {
		return false
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
	if err != nil {
		return false
	}
	defer conn.Close()
	return !conn.LocalAddr().(*net.UDPAddr).IP.IsUnspecified()
}

// ReachableEntranceIPs returns IPv4 routes first, then IPv6 routes, keeping
// DNS order within each family. Both startup and latency checks use it.
func ReachableEntranceIPs(ctx context.Context, ips []net.IP, hasRoute func(context.Context, net.IP) bool) ([]net.IP, error) {
	var ipv4, ipv6 []net.IP
	var hasIPv4, hasIPv6 bool
	for _, ip := range ips {
		if ip.To16() == nil {
			continue
		}
		if ip.To4() != nil {
			hasIPv4 = true
			if hasRoute(ctx, ip) {
				ipv4 = append(ipv4, ip)
			}
		} else {
			hasIPv6 = true
			if hasRoute(ctx, ip) {
				ipv6 = append(ipv6, ip)
			}
		}
	}
	if len(ipv4)+len(ipv6) > 0 {
		return append(ipv4, ipv6...), nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch {
	case hasIPv4 && hasIPv6:
		return nil, errors.New("本机没有到节点入口的可用 IPv4 或 IPv6 路由")
	case hasIPv4:
		return nil, ErrIPv4Unavailable
	case hasIPv6:
		return nil, ErrIPv6Unavailable
	default:
		return nil, errors.New("没有可用的入口地址")
	}
}

type entranceAnswer struct {
	ips     []net.IP
	expires time.Time
}

// EntranceResolver preserves normal Windows name resolution, with a short
// cache for public answers obtained over direct DoH.
type EntranceResolver struct {
	systemLookup func(context.Context, string, string) ([]net.IP, error)
	directLookup func(context.Context, string, string) ([]net.IP, error)
	mu           sync.Mutex
	cache        map[string]entranceAnswer
}

var entranceResolver = EntranceResolver{
	systemLookup: net.DefaultResolver.LookupIP,
	directLookup: NewClient(DirectTiers(), nil).LookupIP,
}

// LookupEntrance is for idle use and node bootstrap, before the system DNS
// redirector starts. Running sessions retain their bootstrap addresses.
func LookupEntrance(ctx context.Context, host string) ([]net.IP, error) {
	return entranceResolver.LookupIP(ctx, host)
}

func (r *EntranceResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if key == "localhost" {
		return []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, nil
	}
	systemCtx, cancel := context.WithTimeout(ctx, systemDNSBudget)
	systemIPs, systemErr := r.systemLookup(systemCtx, "ip", host)
	cancel()
	publicSystem := publicEntranceIPs(systemIPs)
	if systemErr == nil && len(publicSystem) > 0 && !containsSyntheticAnswer(systemIPs) {
		return distinctEntranceIPs(publicSystem), nil
	}

	r.mu.Lock()
	cached := r.cache[key]
	r.mu.Unlock()
	if time.Now().Before(cached.expires) {
		return withSystemFallback(cached.ips, publicSystem), nil
	}
	directIPs, err := r.directLookup(ctx, "ip", host)
	if ips := publicEntranceIPs(directIPs); err == nil && len(ips) > 0 {
		r.cacheAnswer(key, ips)
		return withSystemFallback(ips, publicSystem), nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(publicSystem) > 0 {
		return distinctEntranceIPs(publicSystem), nil
	}
	// Keep hosts-file and split-DNS IPv4 entries usable when the public
	// resolvers have no answer. Synthetic addresses are never suitable.
	var local []net.IP
	for _, ip := range systemIPs {
		if addr, ok := netip.AddrFromSlice(ip.To4()); ok && (addr.IsPrivate() || addr.IsLoopback()) {
			local = append(local, ip)
		}
	}
	if len(local) > 0 {
		return distinctEntranceIPs(local), nil
	}
	if err != nil {
		return nil, fmt.Errorf("没有可用的入口地址：%w", err)
	}
	return nil, errors.New("没有可用的入口地址")
}

func containsSyntheticAnswer(ips []net.IP) bool {
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if ok {
			addr = underlyingIP(addr)
			if IsFakeIP(addr) || carrierNAT.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// Use direct answers for each family they cover. Keep filtered system
// answers for a missing family, including addresses synthesized by DNS64.
func withSystemFallback(preferred, system []net.IP) []net.IP {
	var ipv4, ipv6 bool
	for _, ip := range preferred {
		ipv4 = ipv4 || ip.To4() != nil
		ipv6 = ipv6 || ip.To4() == nil
	}
	result := distinctEntranceIPs(preferred)
	for _, ip := range distinctEntranceIPs(system) {
		if ip.To4() != nil && !ipv4 || ip.To4() == nil && !ipv6 {
			result = append(result, ip)
		}
	}
	return result
}

func publicEntranceIPs(ips []net.IP) []net.IP {
	var public []net.IP
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			if v4 := addr.Unmap(); v4.Is4() && IsPublicUnicast(v4) || IsPublicIPv6Entrance(addr) {
				public = append(public, ip)
			}
		}
	}
	return public
}

func (r *EntranceResolver) cacheAnswer(key string, ips []net.IP) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = make(map[string]entranceAnswer)
	}
	if len(r.cache) >= 256 {
		for name, answer := range r.cache {
			if !now.Before(answer.expires) {
				delete(r.cache, name)
			}
		}
		if len(r.cache) >= 256 {
			for name := range r.cache {
				delete(r.cache, name)
				break
			}
		}
	}
	r.cache[key] = entranceAnswer{ips: ips, expires: now.Add(entranceTTL)}
}

func distinctEntranceIPs(ips []net.IP) []net.IP {
	result := make([]net.IP, 0, len(ips))
	seen := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if seen[addr] {
			continue
		}
		seen[addr] = true
		result = append(result, net.IP(addr.AsSlice()))
	}
	return result
}
