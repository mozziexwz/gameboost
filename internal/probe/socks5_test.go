package probe

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// fakeSOCKS is a SOCKS5 server that hands every successful CONNECT to node,
// standing in for the local mieru SOCKS5 endpoint.
type fakeSOCKS struct {
	ln       net.Listener
	user     string
	password string
	node     func(session int, conn net.Conn)
	sessions atomic.Int32
	targets  sync.Map // "host:port" -> true
	wg       sync.WaitGroup
}

func startFakeSOCKS(t *testing.T, user, password string, node func(int, net.Conn)) *fakeSOCKS {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSOCKS{ln: ln, user: user, password: password, node: node}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer c.Close()
				s.serve(c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); s.wg.Wait() })
	return s
}

func (s *fakeSOCKS) proxy() Proxy {
	return Proxy{Addr: s.ln.Addr().String(), User: s.user, Password: s.password}
}

func (s *fakeSOCKS) serve(c net.Conn) {
	r := bufio.NewReader(c)
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	want := byte(0)
	if s.user != "" {
		want = 2
	}
	if !strings.ContainsRune(string(methods), rune(want)) {
		c.Write([]byte{5, 0xFF})
		return
	}
	c.Write([]byte{5, want})
	if want == 2 {
		ver := make([]byte, 2)
		if _, err := io.ReadFull(r, ver); err != nil {
			return
		}
		user := make([]byte, ver[1])
		io.ReadFull(r, user)
		plen := make([]byte, 1)
		io.ReadFull(r, plen)
		pass := make([]byte, plen[0])
		io.ReadFull(r, pass)
		if string(user) != s.user || string(pass) != s.password {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 1:
		ip := make([]byte, 4)
		io.ReadFull(r, ip)
		host = net.IP(ip).String()
	case 3:
		n := make([]byte, 1)
		io.ReadFull(r, n)
		name := make([]byte, n[0])
		io.ReadFull(r, name)
		host = string(name)
	default:
		return
	}
	pb := make([]byte, 2)
	io.ReadFull(r, pb)
	s.targets.Store(fmt.Sprintf("%s:%d", host, int(pb[0])<<8|int(pb[1])), true)
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0x9c, 0x40})
	session := int(s.sessions.Add(1))
	s.node(session, &bufferedConn{Conn: c, r: r})
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// pipeTo forwards a SOCKS-connected session to the real node service.
func pipeTo(addr string) func(int, net.Conn) {
	return func(_ int, client net.Conn) {
		upstream, err := net.Dial("tcp4", addr)
		if err != nil {
			return
		}
		defer upstream.Close()
		done := make(chan struct{}, 2)
		go func() {
			io.Copy(upstream, client)
			if tc, ok := upstream.(*net.TCPConn); ok {
				tc.CloseWrite()
			}
			done <- struct{}{}
		}()
		go func() {
			io.Copy(client, upstream)
			done <- struct{}{}
		}()
		<-done
	}
}
