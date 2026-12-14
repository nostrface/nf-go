//go:build windows

package cmd

import (
	"os"
	"syscall"
	"unsafe"
)

func fileDevInoKey(_ os.FileInfo) string {
	return "0:0"
}

func statfsFreeBytes(probe string) int64 {
	ptr, err := syscall.UTF16PtrFromString(probe)
	if err != nil {
		return 0
	}
	var freeBytesAvailable, totalBytes, totalFreeBytes uint64
	k32 := syscall.NewLazyDLL("kernel32.dll")
	proc := k32.NewProc("GetDiskFreeSpaceExW")
	r1, _, _ := proc.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(unsafe.Pointer(&freeBytesAvailable)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFreeBytes)),
	)
	if r1 == 0 {
		return 0
	}
	return int64(freeBytesAvailable)
}
