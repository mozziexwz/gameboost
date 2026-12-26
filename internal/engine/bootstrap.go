package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	apicommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"

	"github.com/mozziexwz/gameboost/internal/doh"
)

type preparedNode struct {
	profile   *appctlpb.ClientProfile
	entrances map[string][]net.IP
	flows     []doh.Flow
}

// prepareNode resolves bootstrap names before the session redirects DNS.
// Keep one reachable endpoint per configured server, and retain the other
// reachable addresses for direct entrance measurements while idle.
func prepareNode(ctx context.Context, original *appctlpb.ClientProfile,
	lookup func(context.Context, string) ([]net.IP, error), hasRoute func(context.Context, net.IP) bool,
) (preparedNode, error) {
	node := preparedNode{
		profile:   proto.Clone(original).(*appctlpb.ClientProfile),
		entrances: make(map[string][]net.IP),
	}
	var servers []*appctlpb.ServerEndpoint
	var lastErr error

	for _, server := range node.profile.GetServers() {
		host := serverHost(server)
		ips, err := lookup(ctx, host)
		if err != nil {
			lastErr = fmt.Errorf("解析节点入口 %s 失败：%w", host, err)
			continue
		}
		reachable, err := doh.ReachableEntranceIPs(ctx, ips, hasRoute)
		if err != nil {
			lastErr = fmt.Errorf("节点入口 %s：%w", host, err)
			continue
		}
		ip, _ := netip.AddrFromSlice(reachable[0])
		ip = ip.Unmap()
		server.DomainName = nil
		server.IpAddress = proto.String(ip.String())
		servers = append(servers, server)
		node.entrances[host] = reachable
		for _, binding := range server.GetPortBindings() {
			for _, port := range [...]uint16{53, 137, 443, 853, 5353, 5355} {
				if coversPort(binding, int(port)) {
					for _, candidate := range reachable {
						addr, _ := netip.AddrFromSlice(candidate)
						node.flows = append(node.flows, doh.Flow{
							Endpoint: netip.AddrPortFrom(addr.Unmap(), port),
							UDP:      binding.GetProtocol() == appctlpb.TransportProtocol_UDP,
						})
					}
				}
			}
		}
	}
	if len(servers) == 0 {
		if lastErr != nil {
			return preparedNode{}, lastErr
		}
		return preparedNode{}, fmt.Errorf("节点配置没有可用的地址")
	}
	node.profile.Servers = servers
	if d := node.profile.GetDialer(); d != nil {
		ips, err := lookup(ctx, d.GetHost())
		if err != nil {
			return preparedNode{}, fmt.Errorf("解析节点前置代理失败：%w", err)
		}
		reachable, err := doh.ReachableEntranceIPs(ctx, ips, hasRoute)
		if err != nil {
			return preparedNode{}, fmt.Errorf("节点前置代理：%w", err)
		}
		addr, _ := netip.AddrFromSlice(reachable[0])
		d.Host = proto.String(addr.Unmap().String())
		endpoint := netip.AddrPortFrom(addr.Unmap(), uint16(d.GetPort()))
		node.flows = append(node.flows, doh.Flow{Endpoint: endpoint})
		if d.GetSocks5UDPAssociate() {
			node.flows = append(node.flows, doh.Flow{Endpoint: endpoint, UDP: true})
		}
	}
	return node, nil
}

func coversPort(b *appctlpb.PortBinding, port int) bool {
	if int(b.GetPort()) == port {
		return true
	}
	lo, hi, found := strings.Cut(b.GetPortRange(), "-")
	if !found {
		return false
	}
	first, _ := strconv.Atoi(lo)
	last, _ := strconv.Atoi(hi)
	return first <= port && port <= last
}

// Runtime destinations in SOCKS requests resolve on the server. Refuse any
// client-side lookup inside the established node to avoid a DNS fallback.
type noLocalDNS = apicommon.NilDNSResolver
