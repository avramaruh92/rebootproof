//go:build linux || darwin

package collect

import (
	"syscall"

	"github.com/avramaruh92/rebootproof/internal/snap"
)

func statfs(path string) snap.Disk {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return snap.Disk{Err: err.Error()}
	}
	bs := uint64(st.Bsize)
	return snap.Disk{Total: st.Blocks * bs, Free: st.Bfree * bs, Avail: st.Bavail * bs}
}
