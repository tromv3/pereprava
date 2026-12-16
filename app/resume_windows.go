package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Keep the callback and its parameter block alive for the process lifetime.
// PBT_APMRESUMESUSPEND may follow the automatic event, so handle only the latter.
const resumeAutomatic = 0x12

var wakeQueue = make(chan struct{}, 1)

func powerEvent(_ uintptr, event uint32, _ uintptr) uintptr {
	if event == resumeAutomatic {
		select {
		case wakeQueue <- struct{}{}:
		default:
		}
	}
	return 0
}

var powerSubscription = struct{ callback, context uintptr }{callback: windows.NewCallback(powerEvent)}

func resumeEvents() (<-chan struct{}, func()) {
	dll := windows.NewLazySystemDLL("powrprof.dll")
	register := dll.NewProc("PowerRegisterSuspendResumeNotification")
	unregister := dll.NewProc("PowerUnregisterSuspendResumeNotification")
	fallback := func() {}
	if register.Find() != nil || unregister.Find() != nil {
		return nil, fallback
	}
	var handle uintptr
	const deviceNotifyCallback = 2
	rc, _, _ := register.Call(deviceNotifyCallback, uintptr(unsafe.Pointer(&powerSubscription)), uintptr(unsafe.Pointer(&handle)))
	if rc != 0 {
		return nil, fallback
	}
	return wakeQueue, func() { unregister.Call(handle) }
}
