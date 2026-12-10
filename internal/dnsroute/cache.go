package dnsroute

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsCacheCapacity = 1024
	dnsNegativeTTL   = 15 * time.Second
)

type questionKey struct {
	name  string
	typ   dnsmessage.Type
	class dnsmessage.Class
}

type cachedReply struct {
	message dnsmessage.Message
	stored  time.Time
	expires time.Time
}

type pendingReply struct {
	done  chan struct{}
	reply cachedReply
	err   error
}

type dnsCache struct {
	upstream exchangeFunc
	now      func() time.Time

	mu      sync.Mutex
	entries map[questionKey]cachedReply
	pending map[questionKey]*pendingReply
}

func newDNSCache(upstream exchangeFunc) *dnsCache {
	return &dnsCache{
		upstream: upstream, now: time.Now,
		entries: make(map[questionKey]cachedReply), pending: make(map[questionKey]*pendingReply),
	}
}

func (c *dnsCache) exchange(ctx context.Context, request []byte) ([]byte, error) {
	var query dnsmessage.Message
	key, ok := cacheQuestion(&query, request)
	if !ok {
		return c.upstream(ctx, request)
	}
	c.mu.Lock()
	if entry, ok := c.entries[key]; ok {
		now := c.now()
		if now.Before(entry.expires) {
			c.mu.Unlock()
			return entry.pack(query, now)
		}
		delete(c.entries, key)
	}
	if pending := c.pending[key]; pending != nil {
		c.mu.Unlock()
		select {
		case <-pending.done:
			if pending.err != nil {
				return nil, pending.err
			}
			return pending.reply.pack(query, c.now())
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	pending := &pendingReply{done: make(chan struct{})}
	c.pending[key] = pending
	c.mu.Unlock()

	wire, err := c.upstream(ctx, request)
	now := c.now()
	entry := cachedReply{stored: now}
	if err == nil && (entry.message.Unpack(wire) != nil || !entry.message.Header.Response) {
		err = errors.New("DNS 上游应答无效")
	}
	if err == nil {
		entry.expires = now.Add(cacheLifetime(entry.message))
	}
	c.mu.Lock()
	if err == nil && now.Before(entry.expires) {
		c.store(key, entry)
	}
	pending.reply, pending.err = entry, err
	delete(c.pending, key)
	close(pending.done)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return entry.pack(query, now)
}

func cacheQuestion(q *dnsmessage.Message, wire []byte) (questionKey, bool) {
	// Extended DNS options (such as ECS, DNSSEC and cookies) can produce
	// different answers for the same question, so keep them per request.
	if q.Unpack(wire) != nil || q.Header.Response || q.Header.OpCode != 0 || !q.Header.RecursionDesired ||
		q.Header.CheckingDisabled || q.Header.AuthenticData || len(q.Questions) != 1 ||
		len(q.Answers) != 0 || len(q.Authorities) != 0 || len(q.Additionals) > 1 {
		return questionKey{}, false
	}
	if len(q.Additionals) == 1 {
		opt, ok := q.Additionals[0].Body.(*dnsmessage.OPTResource)
		if !ok || len(opt.Options) != 0 || q.Additionals[0].Header.TTL != 0 {
			return questionKey{}, false
		}
	}
	qn := q.Questions[0]
	return questionKey{strings.ToLower(qn.Name.String()), qn.Type, qn.Class}, true
}

func cacheLifetime(message dnsmessage.Message) time.Duration {
	if message.Header.Truncated {
		return 0
	}
	for _, r := range message.Additionals {
		if r.Header.Type == dnsmessage.TypeOPT && r.Header.TTL>>16 != 0 {
			return 0 // Extended errors and EDNS versions have their own semantics.
		}
	}
	switch message.Header.RCode {
	case dnsmessage.RCodeNameError:
		return dnsNegativeTTL
	case dnsmessage.RCodeSuccess:
		if len(message.Answers) == 0 {
			return dnsNegativeTTL
		}
		ttl := uint32(math.MaxUint32)
		for _, rr := range message.Answers {
			ttl = min(ttl, rr.Header.TTL)
		}
		return time.Duration(min(max(ttl, 30), 300)) * time.Second
	default:
		return 0
	}
}

// store runs under the cache lock.
func (c *dnsCache) store(key questionKey, entry cachedReply) {
	if len(c.entries) >= dnsCacheCapacity {
		var oldestKey questionKey
		var oldest time.Time
		for k, cached := range c.entries {
			if !entry.stored.Before(cached.expires) {
				delete(c.entries, k)
			} else if oldest.IsZero() || cached.stored.Before(oldest) {
				oldestKey, oldest = k, cached.stored
			}
		}
		if len(c.entries) >= dnsCacheCapacity {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = entry
}

func (entry cachedReply) pack(query dnsmessage.Message, now time.Time) ([]byte, error) {
	reply := entry.message
	reply.Header.ID = query.Header.ID
	reply.Questions = query.Questions
	seconds := uint32(max(now.Sub(entry.stored)/time.Second, 0))
	reply.Answers = ageRecords(reply.Answers, seconds)
	reply.Authorities = ageRecords(reply.Authorities, seconds)
	reply.Additionals = ageRecords(reply.Additionals, seconds)

	if _, edns := requestOPT(query); !edns {
		reply.Additionals = slices.DeleteFunc(reply.Additionals, func(r dnsmessage.Resource) bool {
			return r.Header.Type == dnsmessage.TypeOPT && r.Header.TTL>>24 == 0
		})
	} else if _, present := requestOPT(reply); !present {
		reply.Additionals = append(reply.Additionals, responseOPT(query))
	}
	return reply.Pack()
}

func ageRecords(records []dnsmessage.Resource, seconds uint32) []dnsmessage.Resource {
	records = slices.Clone(records)
	for i := range records {
		if records[i].Header.Type != dnsmessage.TypeOPT {
			// The internal retention floor does not extend the TTL a client
			// receives. Zero permits use for this query without caching.
			records[i].Header.TTL -= min(records[i].Header.TTL, seconds)
		}
	}
	return records
}
