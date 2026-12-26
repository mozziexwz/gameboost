//go:build windows

package winsys

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmClose          = 0x10
	wmPowerBroadcast = 0x218
	resumeSuspend    = 7
	resumeAutomatic  = 18
	wmStopWatch      = 0x8001
)

// Windows retains callback addresses permanently. Share the two callbacks
// across starts, and never block a system notification on the controller.
var (
	networkSubscribers sync.Map // HWND -> chan<- struct{}
	ipChanged          = windows.NewCallback(func(_, _, _ uintptr) uintptr {
		networkSubscribers.Range(func(_, v any) bool { signalChange(v.(chan<- struct{})); return true })
		return 0
	})
	powerProc     = windows.NewCallback(powerMessage)
	defWindowProc = moduser32.NewProc("DefWindowProcW")
	quitPowerLoop = moduser32.NewProc("PostQuitMessage")
)

func signalChange(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func powerMessage(hwnd, msg, w, l uintptr) uintptr {
	switch msg {
	case wmClose:
		// Only the owner may dispose this hidden window. DefWindowProc
		// would destroy it and leave the message loop waiting forever.
		return 0
	case wmPowerBroadcast:
		if w == resumeAutomatic || w == resumeSuspend {
			if ch, ok := networkSubscribers.Load(hwnd); ok {
				signalChange(ch.(chan<- struct{}))
			}
			return 1
		}
	case wmStopWatch:
		quitPowerLoop.Call(0)
		return 0
	}
	result, _, _ := defWindowProc.Call(hwnd, msg, w, l)
	return result
}

// A hidden top-level window receives WM_POWERBROADCAST even in the CLI.
// A message-only window would miss broadcasts.
type watchClass struct {
	style                                    uint32
	proc                                     uintptr
	clsExtra, wndExtra                       int32
	instance, icon, cursor, background, menu uintptr
	name                                     *uint16
}

var registerPowerClass = sync.OnceValues(func() (*watchClass, error) {
	var module windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &module); err != nil {
		return nil, err
	}
	name, _ := windows.UTF16PtrFromString("GAMEBOOST.NetworkEvents")
	class := &watchClass{proc: powerProc, name: name, instance: uintptr(module)}
	if ok, _, err := moduser32.NewProc("RegisterClassW").Call(uintptr(unsafe.Pointer(class))); ok == 0 {
		return nil, err
	}
	return class, nil
})

func powerWindow(ch chan<- struct{}, ready chan<- windowResult, done chan<- struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(done)
	class, err := registerPowerClass()
	if err != nil {
		ready <- windowResult{err: err}
		return
	}
	hwnd, _, err := moduser32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(class.name)), 0, 0, 0, 0, 0, 0, 0, 0, class.instance, 0)
	if hwnd == 0 {
		ready <- windowResult{err: err}
		return
	}
	defer moduser32.NewProc("DestroyWindow").Call(hwnd)
	networkSubscribers.Store(hwnd, ch)
	defer networkSubscribers.Delete(hwnd)
	ready <- windowResult{hwnd: hwnd}
	get := moduser32.NewProc("GetMessageW")
	dispatch := moduser32.NewProc("DispatchMessageW")
	var msg [8]uintptr // MSG, including POINT and lPrivate
	for {
		more, _, _ := get.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(more) <= 0 {
			return
		}
		dispatch.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

type windowResult struct {
	hwnd uintptr
	err  error
}

// WatchNetwork watches both families. The caller owns ch and must not close it.
func WatchNetwork(ch chan<- struct{}) (func() error, error) {
	ready := make(chan windowResult, 1)
	done := make(chan struct{})
	go powerWindow(ch, ready, done)
	window := <-ready
	if window.err != nil {
		return nil, fmt.Errorf("注册唤醒通知：%w", window.err)
	}
	var iface, addr windows.Handle
	stop := sync.OnceValue(func() error {
		var err error
		for _, h := range []windows.Handle{addr, iface} {
			if h != 0 {
				err = errors.Join(err, windows.CancelMibChangeNotify2(h))
			}
		}
		if ok, _, e := procPostMessageW.Call(window.hwnd, wmStopWatch, 0, 0); ok == 0 {
			return errors.Join(err, e)
		}
		<-done
		return err
	})
	if err := windows.NotifyIpInterfaceChange(windows.AF_UNSPEC, ipChanged, nil, false, &iface); err != nil {
		return nil, errors.Join(err, stop())
	}
	if err := windows.NotifyUnicastIpAddressChange(windows.AF_UNSPEC, ipChanged, nil, false, &addr); err != nil {
		return nil, errors.Join(err, stop())
	}
	return stop, nil
}
