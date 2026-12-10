package dnsroute

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestEncryptedRelayUsesSlidingIdleDeadline(t *testing.T) {
	const idle = 300 * time.Millisecond
	client, left := net.Pipe()
	right, upstream := net.Pipe()
	defer client.Close()
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayStream(context.Background(), left, right, idle)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = upstream.SetDeadline(time.Now().Add(3 * time.Second))
	go io.Copy(upstream, upstream)
	for i := range 6 {
		time.Sleep(80 * time.Millisecond)
		if _, err := client.Write([]byte{byte(i)}); err != nil {
			t.Fatalf("active relay stopped at sample %d: %v", i, err)
		}
		b := make([]byte, 1)
		if _, err := io.ReadFull(client, b); err != nil || b[0] != byte(i) {
			t.Fatalf("echo %v, %v", b, err)
		}
	}
	select {
	case <-done:
		t.Fatal("relay closed immediately after I/O")
	case <-time.After(30 * time.Millisecond):
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle relay is still running")
	}
}

func TestEncryptedRelayStopsWithSession(t *testing.T) {
	client, left := net.Pipe()
	right, upstream := net.Pipe()
	defer client.Close()
	defer upstream.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayStream(ctx, left, right, 2*time.Minute)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay did not close after session cancellation")
	}
}
