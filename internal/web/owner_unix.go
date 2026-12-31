//go:build unix

package web

import (
	"os"
	"syscall"
)

// sameOwner gives a file to the user who owns like. It matters when root runs
// "nakadi passwd" for a service that runs as somebody else.
func sameOwner(file, like string) {
	if os.Geteuid() != 0 {
		return
	}
	if st, err := os.Stat(like); err == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			os.Chown(file, int(s.Uid), int(s.Gid))
		}
	}
}
