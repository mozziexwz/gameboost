//go:build windows

package redirector

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Concurrent probes from one process (the UI refreshing twice at startup)
// must not report each other as a conflict, while a real holder still is.
func TestPortConflictsConcurrentProbes(t *testing.T) {
	free, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()

	var mu sync.Mutex
	var busy []string
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := portConflicts(port)
			mu.Lock()
			busy = append(busy, b...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(busy) > 0 {
		t.Fatalf("free port reported busy by concurrent probes: %v", busy)
	}

	holder, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if b := portConflicts(port); len(b) == 0 {
		t.Fatal("a port held by another listener must be reported")
	}
}

func TestPortConflictsIPv6Listener(t *testing.T) {
	holder, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer holder.Close()
	port := holder.Addr().(*net.TCPAddr).Port
	if b := portConflicts(port); len(b) != 1 || !strings.Contains(b[0], "（::1）") {
		t.Fatalf("IPv6 listener not found: %v", b)
	}
}

func TestUDPRelayPortConflicts(t *testing.T) {
	for _, tc := range []struct{ network, host string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		t.Run(tc.network, func(t *testing.T) {
			socket, err := net.ListenPacket(tc.network, net.JoinHostPort(tc.host, "34011"))
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			busy := strings.Join(RelayPortConflicts(), ",")
			if !strings.Contains(busy, "UDP 34011（"+tc.host+"）") {
				t.Fatalf("missing %s: %s", tc.network, busy)
			}
		})
	}
}
