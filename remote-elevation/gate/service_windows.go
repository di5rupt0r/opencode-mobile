package main

import (
	"context"
	"net/http"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Minimal Windows service integration over advapi32, no external module.
// A plain console program never connects to the service control manager, so
// SCM times the start out (event 7009) and kills it. When run interactively,
// StartServiceCtrlDispatcher fails at once with
// ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063) and we fall back to console.

var advapi32 = syscall.NewLazyDLL("advapi32.dll")

var (
	procStartServiceCtrlDispatcherW = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerW = advapi32.NewProc("RegisterServiceCtrlHandlerW")
	procSetServiceStatus            = advapi32.NewProc("SetServiceStatus")
)

type serviceStatus struct {
	serviceType         uint32
	currentState        uint32
	controlsAccepted    uint32
	win32ExitCode       uint32
	serviceSpecificExit uint32
	checkPoint          uint32
	waitHint            uint32
}

const (
	serviceStopped        = 0x00000001
	serviceStartPending   = 0x00000002
	serviceRunning        = 0x00000004
	acceptStop            = 0x00000001
	acceptShutdown        = 0x00000004
	controlStop           = 1
	controlShutdown       = 5
	errorFailedController = 1063
)

var (
	svcStatusHandle uintptr
	svcStatus       serviceStatus
	svcStopOnce     sync.Once
	svcStop         = make(chan struct{})
	svcServiceMain  uintptr
	svcCtrlHandler  uintptr
)

func svcSetState(state uint32, waitHint uint32) {
	svcStatus.currentState = state
	svcStatus.waitHint = waitHint
	if state == serviceStartPending {
		svcStatus.checkPoint++
	} else {
		svcStatus.checkPoint = 0
	}
	if svcStatusHandle != 0 {
		procSetServiceStatus.Call(svcStatusHandle, uintptr(unsafe.Pointer(&svcStatus)))
	}
}

func svcControl(ctrl uint32) uint32 {
	if ctrl == controlStop || ctrl == controlShutdown {
		svcStopOnce.Do(func() { close(svcStop) })
	}
	return 0
}

// runWindowsServiceIfService reports whether this process was started by the
// service control manager (and then blocks until the service stops).
func runWindowsServiceIfService(g *gate, addr string) bool {
	svcServiceMain = syscall.NewCallback(func(argc uint32, argv uintptr) uintptr {
		namePtr, err := syscall.UTF16PtrFromString(serviceName)
		if err != nil {
			return 0
		}
		svcCtrlHandler = syscall.NewCallback(svcControl)
		handle, _, _ := procRegisterServiceCtrlHandlerW.Call(
			uintptr(unsafe.Pointer(namePtr)), svcCtrlHandler)
		svcStatusHandle = handle
		svcStatus.serviceType = 0x00000010 // SERVICE_WIN32_OWN_PROCESS
		svcStatus.controlsAccepted = acceptStop | acceptShutdown

		svcSetState(serviceStartPending, 3000)

		srv := &http.Server{Addr: addr, Handler: g.routes()}
		go func() {
			_ = srv.ListenAndServe()
		}()
		svcSetState(serviceRunning, 0)

		<-svcStop
		svcSetState(serviceStartPending, 3000)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		svcStatus.currentState = serviceStopped
		svcStatus.checkPoint = 0
		svcStatus.waitHint = 0
		procSetServiceStatus.Call(svcStatusHandle, uintptr(unsafe.Pointer(&svcStatus)))
		return 0
	})

	namePtr, err := syscall.UTF16PtrFromString(serviceName)
	if err != nil {
		return false
	}
	type serviceTableEntry struct {
		name *uint16
		proc uintptr
	}
	table := [2]serviceTableEntry{
		{name: namePtr, proc: svcServiceMain},
		{name: nil, proc: 0},
	}
	r1, _, errno := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r1 == 0 {
		if fe, ok := errno.(syscall.Errno); ok && uint32(fe) == errorFailedController {
			return false
		}
	}
	return true
}

const serviceName = "OpenCodeElevationGate"
