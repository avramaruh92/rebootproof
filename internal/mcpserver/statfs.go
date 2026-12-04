//go:build linux || darwin

package mcpserver

import "syscall"

func statFS(path string) (FS, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return FS{}, err
	}
	bs := uint64(st.Bsize)
	return FS{
		Total: uint64(st.Blocks) * bs, Free: uint64(st.Bfree) * bs, Avail: uint64(st.Bavail) * bs,
		Files: uint64(st.Files), FilesFree: uint64(st.Ffree),
	}, nil
}
