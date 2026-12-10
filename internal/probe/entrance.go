package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"

	"github.com/mozziexwz/gameboost/internal/doh"
)

// RelayTarget is the single TCP entrance of the active profile, or the reason
// none could be chosen.
type RelayTarget struct {
	Address string
	Port    int
	Err     string
}

// RelayTargetFromProfile follows the legacy Get-LatencyTargets rules: exactly
// one server with exactly one TCP binding and no port range.
func RelayTargetFromProfile(p *appctlpb.ClientProfile) RelayTarget {
	target := RelayTarget{Err: "无法唯一确定测试目标"}
	if p == nil {
		return target
	}
	var servers []*appctlpb.ServerEndpoint
	for _, s := range p.GetServers() {
		if s != nil {
			servers = append(servers, s)
		}
	}
	var tcp []*appctlpb.PortBinding
	hasUDP := false
	for _, s := range servers {
		for _, b := range s.GetPortBindings() {
			switch {
			case b == nil:
			case b.GetProtocol() == appctlpb.TransportProtocol_TCP:
				tcp = append(tcp, b)
			case b.GetProtocol() == appctlpb.TransportProtocol_UDP:
				hasUDP = true
			}
		}
	}
	if len(tcp) == 0 {
		if hasUDP {
			target.Err = "无 TCP 测试端口"
		}
		return target
	}
	if len(servers) != 1 || len(tcp) != 1 || strings.TrimSpace(tcp[0].GetPortRange()) != "" {
		return target
	}
	port := int(tcp[0].GetPort())
	address := strings.TrimSpace(servers[0].GetDomainName())
	if address == "" {
		address = strings.TrimSpace(servers[0].GetIpAddress())
	}
	if port < 1 || port > 65535 || address == "" {
		return target
	}
	return RelayTarget{Address: address, Port: port}
}

// ResolveRelay returns the entrance candidates in dial order or a reason
// the entrance cannot be measured.
func ResolveRelay(ctx context.Context, address string) ([]net.IP, string) {
	return resolveRelay(ctx, address, doh.LookupEntrance, doh.HasIPRoute)
}

func resolveRelay(ctx context.Context, address string, lookup func(context.Context, string) ([]net.IP, error),
	hasRoute func(context.Context, net.IP) bool,
) ([]net.IP, string) {
	ctx, cancel := context.WithTimeout(ctx, doh.EntranceTimeout)
	defer cancel()
	addrs, err := lookup(ctx, address)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, "中转域名解析超时"
		}
		return nil, "中转域名解析失败"
	}
	reachable, err := doh.ReachableEntranceIPs(ctx, addrs, hasRoute)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "入口路由探测超时"
		}
		return nil, err.Error()
	}
	return reachable, ""
}

// EntranceLatency tries each address in order and measures the same endpoint
// for all samples after the first successful TCP connection.
func EntranceLatency(ctx context.Context, ips []net.IP, port, count int, timeout time.Duration) (net.IP, Result) {
	if len(ips) == 0 {
		return nil, Unavailable("没有可用的入口地址")
	}
	var connected net.IP
	samples := make([]Sample, 0, count)
	for i := 0; i < count; i++ {
		deadline := time.Now().Add(timeout)
		if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
			deadline = limit
		}
		var sample Sample
		for candidate, ip := range ips {
			budget := time.Until(deadline) / time.Duration(len(ips)-candidate)
			if budget <= 0 {
				sample = Sample{Err: fmt.Sprintf("连接超时（%d ms）", timeout.Milliseconds())}
				break
			}
			sample = measureTCPConnect(ctx, ip, port, budget)
			if sample.OK {
				connected = ip
				ips = ips[candidate : candidate+1]
				break
			}
		}
		samples = append(samples, sample)
	}
	return connected, NewResult(samples)
}

func measureTCPConnect(ctx context.Context, ip net.IP, port int, timeout time.Duration) Sample {
	network := "tcp6"
	if ip.To4() != nil {
		network = "tcp4"
	}
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	elapsed := time.Since(start)
	if err != nil {
		return Sample{Err: tcpFailureReason(err, timeout)}
	}
	conn.Close()
	if elapsed > timeout {
		return Sample{Err: fmt.Sprintf("连接超时（%d ms）", timeout.Milliseconds())}
	}
	return Sample{OK: true, Duration: elapsed}
}

func tcpFailureReason(err error, timeout time.Duration) string {
	if isTimeout(err) {
		return fmt.Sprintf("连接超时（%d ms）", timeout.Milliseconds())
	}
	if e, ok := errnoOf(err); ok {
		switch {
		case e == wsaeConnRefused:
			return "目标拒绝连接"
		case e == wsaeNetUnreach:
			return "目标网络不可达"
		case e == wsaeHostUnreach:
			return "目标主机不可达"
		case e == wsaeConnReset:
			return "连接被重置"
		}
	}
	return failureReason(err)
}
