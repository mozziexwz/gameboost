package dnsroute

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

type idleDeadlineConn struct {
	net.Conn
	touch func()
}

func (c idleDeadlineConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (c idleDeadlineConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func relayStream(ctx context.Context, client, upstream net.Conn, idle time.Duration) {
	closeBoth := sync.OnceFunc(func() {
		client.Close()
		upstream.Close()
	})
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()

	var deadlineMu sync.Mutex
	touch := func() {
		deadlineMu.Lock()
		defer deadlineMu.Unlock()
		deadline := time.Now().Add(idle)
		_ = client.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
	}
	touch()
	left, right := idleDeadlineConn{client, touch}, idleDeadlineConn{upstream, touch}
	pump := func(dst, src idleDeadlineConn) {
		if _, err := io.Copy(dst, src); err == nil {
			if half, ok := dst.Conn.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
				return
			}
		}
		closeBoth()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pump(right, left)
	}()
	pump(left, right)
	<-done
}
