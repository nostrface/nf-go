//go:build windows

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modkernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procGetDiskFreeSpaceExW = modkernel32.NewProc("GetDiskFreeSpaceExW")
)

func fileDevInoKey(absPath string, _ os.FileInfo) string {
	if p, err := windows.UTF16PtrFromString(absPath); err == nil {
		h, cerr := windows.CreateFile(
			p,
			0, // metadata-only access
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS,
			0,
		)
		if cerr == nil {
			var info windows.ByHandleFileInformation
			ierr := windows.GetFileInformationByHandle(h, &info)
			_ = windows.CloseHandle(h)
			if ierr == nil && (info.FileIndexHigh != 0 || info.FileIndexLow != 0) {
				idx := (uint64(info.FileIndexHigh) << 32) | uint64(info.FileIndexLow)
				return fmt.Sprintf("%d:%d", info.VolumeSerialNumber, idx)
			}
		}
	}
	return "path:" + strings.ToLower(filepath.Clean(absPath))
}

func statfsFreeBytes(probe string) int64 {
	ptr, err := windows.UTF16PtrFromString(probe)
	if err != nil {
		return 0
	}
	var freeBytesAvailable, totalBytes, totalFreeBytes uint64
	r1, _, _ := procGetDiskFreeSpaceExW.Call(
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
