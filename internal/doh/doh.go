// Package doh exchanges DNS wire messages over authenticated HTTPS.
package doh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Flow identifies a node endpoint that may use a DNS transport port.
type Flow struct {
	Endpoint netip.AddrPort
	UDP      bool
}

const (
	wireType   = "application/dns-message"
	maxMessage = 65535
	tierDelay  = 800 * time.Millisecond
)

// Endpoint uses the URL for HTTP and TLS identity and, if set, DialAddr for
// the TCP destination (including the port).
type Endpoint struct {
	URL      string
	DialAddr string
}

func DirectTiers() [][]Endpoint {
	return [][]Endpoint{
		{{URL: "https://223.5.5.5/dns-query"}, {URL: "https://dns.alidns.com/dns-query", DialAddr: "[2400:3200::1]:443"}},
		{{URL: "https://doh.pub/dns-query"}},
		{{URL: "https://1.1.1.1/dns-query"}, {URL: "https://cloudflare-dns.com/dns-query", DialAddr: "[2606:4700:4700::1111]:443"}},
	}
}

func TunnelTiers() [][]Endpoint {
	return [][]Endpoint{
		{{URL: "https://1.1.1.1/dns-query"}},
		{{URL: "https://8.8.8.8/dns-query"}},
	}
}

type endpointClient struct {
	url       string
	client    *http.Client
	transport *http.Transport
}

type Resolver struct {
	tiers [][]endpointClient
	delay time.Duration
}

// NewClient uses the supplied dialer for every connection, or dials directly
// when dial is nil. Each endpoint owns its TLS connection pool.
func NewClient(tiers [][]Endpoint, dial func(context.Context, string, int) (net.Conn, error)) *Resolver {
	d := &net.Dialer{Timeout: 4 * time.Second}
	r := &Resolver{delay: tierDelay}
	for _, tier := range tiers {
		var clients []endpointClient
		for _, endpoint := range tier {
			tr := &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					if endpoint.DialAddr != "" {
						address = endpoint.DialAddr
					}
					if dial == nil {
						return d.DialContext(ctx, network, address)
					}
					host, port, err := net.SplitHostPort(address)
					if err != nil {
						return nil, err
					}
					number, err := strconv.Atoi(port)
					if err != nil {
						return nil, err
					}
					return dial(ctx, host, number)
				},
				ForceAttemptHTTP2:   true,
				TLSHandshakeTimeout: 4 * time.Second,
				IdleConnTimeout:     30 * time.Second,
				MaxConnsPerHost:     16,
			}
			clients = append(clients, endpointClient{
				url: endpoint.URL, transport: tr,
				client: &http.Client{
					Transport: tr,
					Timeout:   5 * time.Second,
					CheckRedirect: func(*http.Request, []*http.Request) error {
						return http.ErrUseLastResponse
					},
				},
			})
		}
		if len(clients) > 0 {
			r.tiers = append(r.tiers, clients)
		}
	}
	return r
}

func (r *Resolver) Close() {
	for _, tier := range r.tiers {
		for _, endpoint := range tier {
			endpoint.transport.CloseIdleConnections()
		}
	}
}

type exchangeResult struct {
	wire []byte
	code dnsmessage.RCode
	err  error
}

// Exchange races HTTPS endpoints in priority order. A stalled tier gets a
// head start, while a rejected response can fall through immediately.
func (r *Resolver) Exchange(ctx context.Context, wire []byte) ([]byte, error) {
	var query dnsmessage.Message
	if err := query.Unpack(wire); err != nil || query.Header.Response || len(query.Questions) == 0 {
		return nil, errors.New("无效 DNS 请求")
	}
	if len(r.tiers) == 0 {
		return nil, errors.New("未配置 DoH 上游")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan exchangeResult)
	next, pending := 0, 0
	startTier := func() {
		tier := r.tiers[next]
		next++
		pending += len(tier)
		for _, endpoint := range tier {
			go func() {
				result := endpoint.exchange(ctx, wire, query)
				select {
				case results <- result:
				case <-ctx.Done():
				}
			}()
		}
	}
	startTier()
	timer := time.NewTimer(r.delay)
	defer timer.Stop()
	var lastErr error
	var rejected []byte
	for pending > 0 {
		var stagger <-chan time.Time
		if next < len(r.tiers) {
			stagger = timer.C
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-stagger:
			startTier()
			timer.Reset(r.delay)
		case result := <-results:
			pending--
			switch {
			case result.err != nil:
				lastErr = result.err
			case result.code == dnsmessage.RCodeSuccess || result.code == dnsmessage.RCodeNameError:
				return result.wire, nil
			default:
				rejected = result.wire
			}
			if pending == 0 && next < len(r.tiers) {
				startTier()
				timer.Reset(r.delay)
			}
		}
	}
	if rejected != nil {
		return rejected, nil
	}
	return nil, lastErr
}

func (e endpointClient) exchange(ctx context.Context, wire []byte, query dnsmessage.Message) exchangeResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(wire))
	if err != nil {
		return exchangeResult{err: err}
	}
	req.Header.Set("Content-Type", wireType)
	req.Header.Set("Accept", wireType)
	resp, err := e.client.Do(req)
	if err != nil {
		return exchangeResult{err: err}
	}
	defer resp.Body.Close()
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || err != nil || mediaType != wireType {
		return exchangeResult{err: fmt.Errorf("DoH 响应无效（HTTP %d）", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMessage+1))
	if err != nil {
		return exchangeResult{err: err}
	}
	var reply dnsmessage.Message
	mismatch := exchangeResult{err: errors.New("DNS 应答与请求不匹配")}
	if len(body) > maxMessage || reply.Unpack(body) != nil || !reply.Header.Response ||
		reply.Header.ID != query.Header.ID || len(reply.Questions) != len(query.Questions) {
		return mismatch
	}
	for i, q := range query.Questions {
		p := reply.Questions[i]
		if !strings.EqualFold(q.Name.String(), p.Name.String()) || q.Type != p.Type || q.Class != p.Class {
			return mismatch
		}
	}
	return exchangeResult{wire: body, code: reply.Header.RCode}
}

func (r *Resolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, err
	}
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	switch network {
	case "ip4":
		types = types[:1]
	case "ip6":
		types = types[1:]
	}
	type answer struct {
		ips []net.IP
		err error
	}
	pending := make([]chan answer, len(types))
	for i, typ := range types {
		pending[i] = make(chan answer, 1)
		go func(result chan<- answer) {
			ips, err := r.lookup(ctx, name, typ)
			result <- answer{ips, err}
		}(pending[i])
	}
	var ips []net.IP
	var lastErr error
	for _, result := range pending {
		reply := <-result
		ips = append(ips, reply.ips...)
		if reply.err != nil {
			lastErr = reply.err
		}
	}
	if len(ips) > 0 {
		return ips, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, &net.DNSError{Name: host, Err: "没有可用的地址", IsNotFound: true}
}

func (r *Resolver) lookup(ctx context.Context, name dnsmessage.Name, typ dnsmessage.Type) ([]net.IP, error) {
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}},
	}
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	body, err := r.Exchange(ctx, wire)
	if err != nil {
		return nil, err
	}
	var reply dnsmessage.Message
	_ = reply.Unpack(body) // Exchange has already validated the message.
	switch reply.Header.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, nil
	default:
		return nil, &net.DNSError{Name: name.String(), Err: fmt.Sprintf("DoH 返回 %s", reply.Header.RCode)}
	}
	var ips []net.IP
	for _, answer := range reply.Answers {
		if answer.Header.Type != typ || answer.Header.Class != dnsmessage.ClassINET {
			continue
		}
		var ip netip.Addr
		switch addr := answer.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(addr.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(addr.AAAA)
		}
		if ip.IsValid() && !ip.Unmap().IsUnspecified() && !IsFakeIP(ip) {
			ips = append(ips, net.IP(ip.AsSlice()))
		}
	}
	return ips, nil
}
