package dnsroute

import (
	"context"
	"fmt"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSCacheAgesRecordsAndRestoresQuestion(t *testing.T) {
	now := time.Unix(1000, 0)
	var calls int
	cache := newDNSCache(func(_ context.Context, wire []byte) ([]byte, error) {
		calls++
		reply := unpackDNS(t, wire)
		reply.Header.Response = true
		reply.Answers = []dnsmessage.Resource{addressRecord(reply, 90), addressRecord(reply, 60)}
		reply.Authorities = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: reply.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 3},
			Body:   &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns.gameboost.test.")},
		}}
		reply.Additionals[0].Header.TTL |= 0x8000
		return reply.Pack()
	})
	cache.now = func() time.Time { return now }
	ask := func(name string, id uint16) dnsmessage.Message {
		query := makeQuery(name, id)
		query.Additionals = []dnsmessage.Resource{responseOPT(query)}
		wire, _ := query.Pack()
		reply, err := cache.exchange(context.Background(), wire)
		if err != nil {
			t.Fatal(err)
		}
		got := unpackDNS(t, reply)
		if got.Header.ID != id || got.Questions[0].Name.String() != name {
			t.Fatalf("reply did not round trip the question: %+v", got)
		}
		return got
	}
	ask("relay.gameboost.test.", 123)
	now = now.Add(10 * time.Second)
	reply := ask("Relay.Gameboost.test.", 456)
	if calls != 1 || reply.Answers[0].Header.TTL != 80 || reply.Answers[1].Header.TTL != 50 ||
		reply.Authorities[0].Header.TTL != 0 || reply.Additionals[0].Header.TTL != 0x8000 {
		t.Fatalf("got %d queries, reply %+v", calls, reply)
	}
	now = now.Add(50 * time.Second)
	ask("relay.gameboost.test.", 789)
	if calls != 2 {
		t.Fatalf("expired reply reused, calls = %d", calls)
	}
}

func TestDNSCacheResponseLifetimes(t *testing.T) {
	for _, tt := range []struct {
		name string
		code dnsmessage.RCode
		ttl  uint32
		life time.Duration
	}{
		{"negative", dnsmessage.RCodeNameError, 0, 15 * time.Second},
		{"empty", dnsmessage.RCodeSuccess, 0, 15 * time.Second},
		{"servfail", dnsmessage.RCodeServerFailure, 0, 0},
		{"minimum", dnsmessage.RCodeSuccess, 1, 30 * time.Second},
		{"maximum", dnsmessage.RCodeSuccess, 999, 300 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Unix(100, 0)
			var calls int
			cache := newDNSCache(func(_ context.Context, wire []byte) ([]byte, error) {
				calls++
				reply := unpackDNS(t, wire)
				reply.Header.Response = true
				reply.Header.RCode = tt.code
				if tt.ttl > 0 {
					reply.Answers = []dnsmessage.Resource{addressRecord(reply, tt.ttl)}
				}
				return reply.Pack()
			})
			cache.now = func() time.Time { return now }
			q := makeQuery("relay.gameboost.test.", 15)
			wire, _ := q.Pack()
			if _, err := cache.exchange(context.Background(), wire); err != nil {
				t.Fatal(err)
			}
			if tt.life > 0 {
				now = now.Add(tt.life - time.Second)
				reply, err := cache.exchange(context.Background(), wire)
				if err != nil || calls != 1 {
					t.Fatalf("before expiry: %v, %d calls", err, calls)
				}
				if tt.ttl == 1 {
					if ttl := unpackDNS(t, reply).Answers[0].Header.TTL; ttl != 0 {
						t.Fatalf("short upstream TTL was extended for the client: %d", ttl)
					}
				}
				now = now.Add(time.Second)
			}
			if _, err := cache.exchange(context.Background(), wire); err != nil || calls != 2 {
				t.Fatalf("after expiry: %v, %d calls", err, calls)
			}
		})
	}
}

func TestDNSCacheEvictsExpiredFirst(t *testing.T) {
	c := newDNSCache(nil)
	now := time.Unix(1000, 0)
	for i := range dnsCacheCapacity {
		key := questionKey{name: fmt.Sprint(i)}
		c.entries[key] = cachedReply{stored: now.Add(-time.Second), expires: now.Add(time.Minute)}
	}
	expiredKey := questionKey{name: "7"}
	c.entries[expiredKey] = cachedReply{expires: now}
	newKey := questionKey{name: "new"}
	c.store(newKey, cachedReply{stored: now, expires: now.Add(time.Minute)})
	if len(c.entries) != dnsCacheCapacity || !c.entries[expiredKey].expires.IsZero() || c.entries[newKey].expires.IsZero() {
		t.Fatalf("unexpected eviction at capacity %d", len(c.entries))
	}
}

func TestDNSCacheCoalescesQueriesAndRewritesBothIDs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	first, release, waiting := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c := newDNSCache(func(ctx context.Context, wire []byte) ([]byte, error) {
		select {
		case <-first:
			return nil, fmt.Errorf("sent a duplicate upstream request")
		default:
			close(first)
		}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		var reply dnsmessage.Message
		_ = reply.Unpack(wire)
		reply.Header.Response = true
		reply.Header.RCode = dnsmessage.RCodeServerFailure
		return reply.Pack()
	})
	type response struct {
		wire []byte
		err  error
	}
	send := func(ctx context.Context, q dnsmessage.Message) <-chan response {
		out := make(chan response, 1)
		go func() {
			wire, _ := q.Pack()
			reply, err := c.exchange(ctx, wire)
			out <- response{reply, err}
		}()
		return out
	}
	q1 := makeQuery("test.gameboost.test.", 42)
	r1 := send(ctx, q1)
	select {
	case <-first:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	q2 := makeQuery("Test.Gameboost.Test.", 79)
	r2 := send(notifyContext{ctx, waiting}, q2)
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(release)
	for _, tt := range []struct {
		result <-chan response
		query  dnsmessage.Message
	}{{r1, q1}, {r2, q2}} {
		r := <-tt.result
		if r.err != nil {
			t.Fatal(r.err)
		}
		reply := unpackDNS(t, r.wire)
		if reply.Header.ID != tt.query.Header.ID || reply.Questions[0] != tt.query.Questions[0] ||
			reply.Header.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("unexpected reply: %+v", reply)
		}
	}
}

type notifyContext struct {
	context.Context
	waiting chan struct{}
}

func (c notifyContext) Done() <-chan struct{} {
	close(c.waiting)
	return c.Context.Done()
}

func makeQuery(name string, id uint16) dnsmessage.Message {
	return dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
}

func addressRecord(query dnsmessage.Message, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 19}},
	}
}

func unpackDNS(t *testing.T, wire []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestTruncatedUDPReplyRetainsEDNS0(t *testing.T) {
	q := makeQuery("test.gameboost.test.", 7)
	var opt dnsmessage.ResourceHeader
	_ = opt.SetEDNS0(4096, 0, true)
	q.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	wire, _ := q.Pack()
	out := answer(context.Background(), func(context.Context, []byte) ([]byte, error) {
		return make([]byte, 1300), nil
	}, wire, true)
	got := unpackDNS(t, out)
	response, edns := requestOPT(got)
	if !got.Header.Truncated || got.Header.ID != 7 || len(got.Questions) != 1 ||
		!edns || response.Class != 1232 || !response.DNSSECAllowed() {
		t.Fatalf("invalid truncated response %+v", got)
	}
}
