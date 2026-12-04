package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) read(p string) string {
	b, err := os.ReadFile(filepath.Join(s.cfg.Root, p))
	if err != nil {
		return ""
	}
	return string(b)
}

func human(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTP"[exp])
}

func span(d time.Duration) string {
	d = d.Round(time.Minute)
	days := int(d.Hours()) / 24
	h := int(d.Hours()) % 24
	m := int(d.Minutes()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}

func meminfo(text string) map[string]uint64 {
	out := map[string]uint64{}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, _ := strconv.ParseUint(f[0], 10, 64)
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		out[k] = n
	}
	return out
}

// cpuTimes returns total and idle jiffies from the first line of /proc/stat.
func cpuTimes(stat string) (total, idle uint64) {
	line, _, _ := strings.Cut(stat, "\n")
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0
	}
	for i, v := range f[1:] {
		n, _ := strconv.ParseUint(v, 10, 64)
		total += n
		if i == 3 || i == 4 { // idle, iowait
			idle += n
		}
	}
	return total, idle
}

func osName(release string) string {
	for _, line := range strings.Split(release, "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

// temps reads hwmon and thermal zone sensors, in degrees Celsius.
func (s *Server) temps() []string {
	var out []string
	inputs, _ := filepath.Glob(filepath.Join(s.cfg.Root, "/sys/class/hwmon/hwmon*/temp*_input"))
	for _, in := range inputs {
		dir := filepath.Dir(in)
		chip := strings.TrimSpace(readAbs(filepath.Join(dir, "name")))
		label := strings.TrimSpace(readAbs(strings.TrimSuffix(in, "_input") + "_label"))
		milli, err := strconv.Atoi(strings.TrimSpace(readAbs(in)))
		if err != nil || milli <= 0 {
			continue
		}
		name := chip
		if label != "" {
			name += " " + label
		}
		out = append(out, fmt.Sprintf("%s %d C", name, milli/1000))
	}
	if len(out) == 0 {
		zones, _ := filepath.Glob(filepath.Join(s.cfg.Root, "/sys/class/thermal/thermal_zone*/temp"))
		for _, z := range zones {
			milli, err := strconv.Atoi(strings.TrimSpace(readAbs(z)))
			if err != nil || milli <= 0 {
				continue
			}
			typ := strings.TrimSpace(readAbs(filepath.Join(filepath.Dir(z), "type")))
			out = append(out, fmt.Sprintf("%s %d C", typ, milli/1000))
		}
	}
	sort.Strings(out)
	return out
}

func readAbs(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func hostStatus(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return "", err
	}
	var b strings.Builder
	host, _ := os.Hostname()
	fmt.Fprintf(&b, "host: %s\n", host)
	osn := osName(s.read("/etc/os-release"))
	kernel := strings.TrimSpace(s.read("/proc/sys/kernel/osrelease"))
	if osn != "" || kernel != "" {
		fmt.Fprintf(&b, "os: %s, kernel %s\n", osn, kernel)
	}
	if f := strings.Fields(s.read("/proc/uptime")); len(f) > 0 {
		if sec, err := strconv.ParseFloat(f[0], 64); err == nil {
			up := time.Duration(sec * float64(time.Second))
			boot := s.cfg.Now().Add(-up)
			fmt.Fprintf(&b, "uptime: %s (booted %s)\n", span(up), boot.Format("2006-01-02 15:04"))
		}
	}
	if f := strings.Fields(s.read("/proc/loadavg")); len(f) >= 3 {
		fmt.Fprintf(&b, "load: %s %s %s (1, 5, 15 min) on %d CPUs\n", f[0], f[1], f[2], s.cfg.CPUs)
	}
	t1, i1 := cpuTimes(s.read("/proc/stat"))
	if t1 > 0 {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(s.cfg.CPUSample):
		}
		t2, i2 := cpuTimes(s.read("/proc/stat"))
		if dt := t2 - t1; dt > 0 {
			busy := 100 * float64(dt-(i2-i1)) / float64(dt)
			fmt.Fprintf(&b, "cpu busy: %.0f%% (%s sample)\n", busy, s.cfg.CPUSample)
		}
	}
	if m := meminfo(s.read("/proc/meminfo")); m["MemTotal"] > 0 {
		total, avail := m["MemTotal"], m["MemAvailable"]
		used := total - min(avail, total)
		fmt.Fprintf(&b, "memory: %s used of %s (%.0f%%), %s available\n",
			human(used), human(total), 100*float64(used)/float64(total), human(avail))
		if st := m["SwapTotal"]; st > 0 {
			su := st - min(m["SwapFree"], st)
			fmt.Fprintf(&b, "swap: %s used of %s\n", human(su), human(st))
		} else {
			b.WriteString("swap: none\n")
		}
	}
	if t := s.temps(); len(t) > 0 {
		fmt.Fprintf(&b, "temperatures: %s\n", strings.Join(t, ", "))
	}
	if out, _, err := s.cfg.Run(ctx, "nvidia-smi",
		"--query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total",
		"--format=csv,noheader,nounits"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.Split(line, ",")
			if len(f) == 5 {
				for i := range f {
					f[i] = strings.TrimSpace(f[i])
				}
				fmt.Fprintf(&b, "gpu: %s, %s C, %s%% busy, %s of %s MiB memory\n", f[0], f[1], f[2], f[3], f[4])
			}
		}
	}
	return b.String(), nil
}

var realFS = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "fuseblk": true,
	"f2fs": true, "jfs": true, "reiserfs": true, "apfs": true, "nfs": true, "nfs4": true, "cifs": true,
}

func diskUsage(_ context.Context, s *Server, raw json.RawMessage) (string, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return "", err
	}
	type row struct {
		mount, fs                 string
		total, used, avail, pct   uint64
		inodes, inodesUsedPercent uint64
	}
	var rows []row
	seen := map[string]bool{}
	for _, line := range strings.Split(s.read("/proc/self/mounts"), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !realFS[f[2]] {
			continue
		}
		dev, mount := f[0], unescapeMount(f[1])
		if seen[dev] {
			continue // bind mounts of one device
		}
		st, err := s.cfg.Statfs(filepath.Join(s.cfg.Root, mount))
		if err != nil || st.Total == 0 {
			continue
		}
		seen[dev] = true
		used := st.Total - st.Free
		r := row{mount: mount, fs: f[2], total: st.Total, used: used, avail: st.Avail}
		if used+st.Avail > 0 {
			r.pct = (used*100 + used + st.Avail - 1) / (used + st.Avail)
		}
		if st.Files > 0 {
			r.inodes = st.Files
			r.inodesUsedPercent = 100 * (st.Files - st.FilesFree) / st.Files
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return "no disk filesystems found in /proc/self/mounts", nil
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].mount < rows[j].mount })
	var b strings.Builder
	b.WriteString("MOUNT | FS | SIZE | USED | AVAIL | USE% | INODES USED%\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "%s | %s | %s | %s | %s | %d%% | %d%%\n",
			r.mount, r.fs, human(r.total), human(r.used), human(r.avail), r.pct, r.inodesUsedPercent)
	}
	return b.String(), nil
}

// unescapeMount turns /proc/mounts octal escapes (\040 for a space) back.
func unescapeMount(p string) string {
	if !strings.Contains(p, `\`) {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '\\' && i+4 <= len(p) {
			if n, err := strconv.ParseUint(p[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(p[i])
	}
	return b.String()
}
