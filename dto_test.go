package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/socks5"

	"github.com/mozziexwz/gameboost/internal/app"
	"github.com/mozziexwz/gameboost/internal/probe"
)

func TestLatencyDTOUsesFastestHTTPResponse(t *testing.T) {
	var count atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if count.Add(1) == 1 {
			time.Sleep(80 * time.Millisecond)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	socks, err := socks5.New(&socks5.Config{AllowLoopbackDestination: true})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = socks.Serve(listener)
	}()
	defer func() {
		socks.Close()
		<-stopped
	}()
	r := probe.HTTPResponseLatency(context.Background(), probe.Proxy{Addr: listener.Addr().String()}, origin.URL)
	dto := toResultDTO(r)
	if r.SuccessCount != 2 || r.DisplayLatency() >= r.Average || !dto.OK || dto.Text != r.Compact() ||
		dto.AverageMs != float64(r.DisplayLatency())/float64(time.Millisecond) {
		t.Fatalf("DTO %+v, from %+v", dto, r)
	}
}

func TestProxyDTO(t *testing.T) {
	b, err := json.Marshal(OverviewDTO{SystemProxy: true, Status: toStatusDTO(app.Status{LocalProxy: "127.0.0.1:12345", SystemProxy: []string{"127.0.0.1:7890"}})})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"systemProxy":true`, `"localProxy":"127.0.0.1:12345"`, `"systemProxy":["127.0.0.1:7890"]`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("missing %s in %s", want, b)
		}
	}
}
