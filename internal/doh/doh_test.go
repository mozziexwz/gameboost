package doh

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSOverHTTPSUsesOnlyTheSuppliedTunnel(t *testing.T) {
	var outage atomic.Bool
	var queries atomic.Int32
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || req.URL.Path != "/dns-query" ||
			req.Header.Get("Content-Type") != wireType {
			t.Errorf("unexpected DoH request: %s %s", req.Method, req.URL.Path)
		}
		queries.Add(1)
		if outage.Load() {
			http.Redirect(w, req, "http://127.0.0.1:53/", http.StatusMovedPermanently)
			return
		}
		buf, err := io.ReadAll(req.Body)
		var message dnsmessage.Message
		if err != nil || message.Unpack(buf) != nil || len(message.Questions) != 1 {
			t.Errorf("invalid DNS wire format: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		message.Header.Response = true
		body, _ := message.Pack()
		w.Header().Set("Content-Type", wireType)
		w.Write(body)
	}))
	defer tlsServer.Close()
	resolver := NewClient(TunnelTiers()[:1], func(ctx context.Context, ip string, port int) (net.Conn, error) {
		if got := net.JoinHostPort(ip, strconv.Itoa(port)); got != "1.1.1.1:443" {
			t.Errorf("unexpected tunnel destination: %s", got)
		}
		dialer := net.Dialer{}
		return dialer.DialContext(ctx, "tcp", tlsServer.Listener.Addr().String())
	})
	defer resolver.Close()
	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	resolver.tiers[0][0].transport.TLSClientConfig = &tls.Config{
		RootCAs: roots, ServerName: "example.com",
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 17, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("gameboost.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, _ := query.Pack()
	if _, err := resolver.Exchange(context.Background(), wire); err != nil {
		t.Fatal(err)
	}
	outage.Store(true)
	if _, err := resolver.Exchange(context.Background(), wire); err == nil || queries.Load() != 2 {
		t.Fatalf("unexpected fallback result %v, HTTPS requests %d", err, queries.Load())
	}
}

func TestTieredExchangeFallsBackWhileFirstTierStalls(t *testing.T) {
	first := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(io.Discard, req.Body)
		close(first)
		<-req.Context().Done()
	}))
	defer slow.Close()
	fast := wireServer(t, func(q *dnsmessage.Message) {})
	defer fast.Close()
	r := testResolver([][]*httptest.Server{{slow}, {fast}})
	defer r.Close()
	r.delay = 100 * time.Millisecond

	var query = dnsmessage.Message{
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("test.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, _ := query.Pack()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := r.Exchange(ctx, wire); err != nil {
		t.Fatal(err)
	}
	select {
	case <-first:
	default:
		t.Fatal("the priority endpoint never received the request")
	}
}

func TestLookupIPResponseCodes(t *testing.T) {
	for _, tt := range []struct {
		code           dnsmessage.RCode
		wantNotFound   bool
		wantResolvedIP string
	}{
		{code: dnsmessage.RCodeNameError, wantNotFound: true},
		{code: dnsmessage.RCodeServerFailure},
		{code: dnsmessage.RCodeSuccess, wantResolvedIP: "203.0.113.7"},
	} {
		t.Run(tt.code.String(), func(t *testing.T) {
			s := wireServer(t, func(q *dnsmessage.Message) {
				q.Header.RCode = tt.code
				for _, ip := range [][4]byte{{198, 19, 0, 1}, {}, {203, 0, 113, 7}} {
					q.Answers = append(q.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET},
						Body:   &dnsmessage.AResource{A: ip},
					})
				}
			})
			defer s.Close()
			r := testResolver([][]*httptest.Server{{s}})
			defer r.Close()
			ips, err := r.LookupIP(context.Background(), "ip4", "test.example")
			if tt.wantResolvedIP != "" {
				if err != nil || len(ips) != 1 || ips[0].String() != tt.wantResolvedIP {
					t.Fatalf("got %v, %v", ips, err)
				}
			} else {
				var dnsErr *net.DNSError
				if len(ips) != 0 || !errors.As(err, &dnsErr) || dnsErr.IsNotFound != tt.wantNotFound {
					t.Fatalf("got %v, %#v", ips, err)
				}
			}
		})
	}
}

func TestLookupIPQueriesBothFamiliesConcurrently(t *testing.T) {
	both := make(chan struct{})
	var requests atomic.Int32
	s := wireServer(t, func(q *dnsmessage.Message) {
		if requests.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-time.After(3 * time.Second):
			t.Error("A and AAAA requests did not overlap")
		}
		question := q.Questions[0]
		header := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET}
		if question.Type == dnsmessage.TypeA {
			q.Answers = append(q.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}})
		} else {
			for _, text := range []string{"fd00::1", "::", "2606:4700::1"} {
				var addr [16]byte
				copy(addr[:], net.ParseIP(text))
				q.Answers = append(q.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: addr}})
			}
		}
	})
	defer s.Close()
	r := testResolver([][]*httptest.Server{{s}})
	defer r.Close()
	ips, err := r.LookupIP(context.Background(), "ip", "test.example")
	if err != nil || len(ips) != 2 || ips[0].String() != "192.0.2.1" || ips[1].String() != "2606:4700::1" {
		t.Fatalf("got %v, %v", ips, err)
	}
}

func wireServer(t *testing.T, reply func(*dnsmessage.Message)) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		wire, err := io.ReadAll(req.Body)
		var q dnsmessage.Message
		if err != nil || q.Unpack(wire) != nil {
			t.Error("invalid query")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		q.Header.Response = true
		reply(&q)
		body, err := q.Pack()
		if err != nil {
			t.Errorf("pack reply: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message; charset=binary")
		w.Write(body)
	}))
}

func testResolver(servers [][]*httptest.Server) *Resolver {
	var tiers [][]Endpoint
	for _, list := range servers {
		var tier []Endpoint
		for _, s := range list {
			tier = append(tier, Endpoint{URL: s.URL + "/dns-query"})
		}
		tiers = append(tiers, tier)
	}
	r := NewClient(tiers, nil)
	for i, list := range servers {
		for j, s := range list {
			r.tiers[i][j].transport.TLSClientConfig = s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		}
	}
	return r
}
