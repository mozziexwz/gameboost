package winsys

import (
	"syscall"
	"testing"
	"time"
)

func TestNetworkWatchLifecycle(t *testing.T) {
	for range 2 {
		ch := make(chan struct{}, 1)
		stop, err := WatchNetwork(ch)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stop() })
		var hwnd uintptr
		networkSubscribers.Range(func(k, v any) bool {
			if v == (chan<- struct{})(ch) {
				hwnd = k.(uintptr)
				return false
			}
			return true
		})
		if hwnd == 0 {
			t.Fatal("no power window")
		}
		syscall.SyscallN(ipChanged, 0, 0, 0)
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatal("missed IP change")
		}
		if ok, _, err := procPostMessageW.Call(hwnd, wmClose, 0, 0); ok == 0 {
			t.Fatal(err)
		}
		for _, event := range []uintptr{resumeAutomatic, resumeSuspend} {
			if ok, _, err := procPostMessageW.Call(hwnd, wmPowerBroadcast, event, 0); ok == 0 {
				t.Fatal(err)
			}
			select {
			case <-ch:
			case <-time.After(2 * time.Second):
				t.Fatal("missed resume", event)
			}
		}
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		if _, ok := networkSubscribers.Load(hwnd); ok {
			t.Fatal("stale subscriber")
		}
	}
}
