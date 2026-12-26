//go:build !windows

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func fileDevInoKey(absPath string, st os.FileInfo) string {
	if st != nil {
		if si, ok := st.Sys().(*syscall.Stat_t); ok {
			return fmt.Sprintf("%d:%d", uint64(si.Dev), uint64(si.Ino))
		}
	}
	return "path:" + filepath.Clean(absPath)
}

func statfsFreeBytes(probe string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(probe, &st); err != nil {
		return 0
	}
	return int64(st.Bavail) * int64(st.Bsize)
}
