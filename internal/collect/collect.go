// Package collect reads facts from the live host into a Snapshot. It reads
// files, sends GET requests to the Docker API, runs "systemctl show" and
// "systemctl is-enabled", and (unless offline) sends one DNS query to each
// resolver. It writes nothing.
package collect

import (
	"bufio"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/avramaruh92/rebootproof/internal/snap"
)

type Collector struct {
	Root          string // filesystem root, "/" on a live host
	DockerHost    string
	Offline       bool
	BackupPaths   []string
	BackupExclude []string
	DiskPaths     []string
	Timeout       time.Duration

	// Hooks, replaced in tests.
	Systemctl func(args ...string) string
	Probe     func(server string, timeout time.Duration) snap.Probe
	Addrs     func() []string
	Statfs    func(path string) snap.Disk
	Docker    func() (Docker, error)
}

// Docker is what the collector needs from the Engine API.
type Docker interface {
	Info() (dockerInfo, error)
	Containers() ([]Inspect, error)
}

func New() *Collector {
	return &Collector{
		Root:      "/",
		Timeout:   2 * time.Second,
		Systemctl: systemctl,
		Probe:     ProbeDNS,
		Addrs:     hostAddrs,
		Statfs:    statfs,
	}
}

func (c *Collector) path(p string) string { return filepath.Join(c.Root, p) }

func (c *Collector) Collect() *snap.Snapshot {
	s := &snap.Snapshot{BackupPaths: c.BackupPaths, BackupExclude: c.BackupExclude}
	s.ResolvConf = c.resolvConf()
	s.Resolved = c.resolved()
	s.HostAddrs = c.Addrs()
	s.Docker = c.docker()
	s.Systemd = c.systemd()
	s.Watchdog = c.watchdog()
	s.Disks = c.disks(s)
	if !c.Offline {
		s.ProbesRun = true
		s.Probes = c.probes(s.ProbeTargets())
	}
	return s
}

func (c *Collector) resolvConf() snap.ResolvConf {
	var r snap.ResolvConf
	p := c.path("/etc/resolv.conf")
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		r.IsSymlink = true
		r.Target, _ = os.Readlink(p)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return r
	}
	r.Present = true
	r.Nameservers, r.Comments = ParseResolv(string(data))
	return r
}

// ParseResolv returns the nameservers and the comment lines of a
// resolv.conf file.
func ParseResolv(text string) ([]string, string) {
	var ns, comments []string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			comments = append(comments, line)
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			ns = append(ns, strings.SplitN(f[1], "%", 2)[0])
		}
	}
	return ns, strings.Join(comments, "\n")
}

var extServers = regexp.MustCompile(`(?m)^#\s*ExtServers:\s*\[(.*)\]`)

// ContainerServers returns the upstream servers in a container's
// resolv.conf. With Docker's embedded DNS (127.0.0.11) the real upstreams
// are on the "# ExtServers:" line, as "1.1.1.1" or "host(127.0.0.53)".
func ContainerServers(text string) []string {
	ns, _ := ParseResolv(text)
	embedded := false
	for _, n := range ns {
		if n == "127.0.0.11" {
			embedded = true
		}
	}
	if !embedded {
		return ns
	}
	m := extServers.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	var out []string
	for _, f := range strings.Fields(m[1]) {
		f = strings.TrimSuffix(strings.TrimPrefix(f, "host("), ")")
		if host, _, err := net.SplitHostPort(f); err == nil {
			f = host
		}
		out = append(out, f)
	}
	return out
}

func (c *Collector) resolved() snap.Resolved {
	r := snap.Resolved{StubListener: true}
	if _, err := os.Stat(c.path("/run/systemd/resolve")); err != nil {
		return r
	}
	r.Running = true
	if data, err := os.ReadFile(c.path("/run/systemd/resolve/resolv.conf")); err == nil {
		r.Upstream, _ = ParseResolv(string(data))
	}
	files := []string{c.path("/etc/systemd/resolved.conf")}
	drop, _ := filepath.Glob(c.path("/etc/systemd/resolved.conf.d/*.conf"))
	sort.Strings(drop)
	files = append(files, drop...)
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if ok && strings.TrimSpace(k) == "DNSStubListener" {
				v = strings.ToLower(strings.TrimSpace(v))
				r.StubListener = !(v == "no" || v == "false" || v == "0" || v == "off")
			}
		}
	}
	return r
}

func (c *Collector) docker() snap.Docker {
	var d snap.Docker
	var cli Docker
	var err error
	if c.Docker != nil {
		cli, err = c.Docker()
	} else {
		cli, err = NewDocker(c.DockerHost)
	}
	if err != nil {
		d.Err = err.Error()
		return d
	}
	info, err := cli.Info()
	if err != nil {
		d.Err = explainDockerErr(err)
		return d
	}
	d.Reachable = true
	d.RootDir = info.DockerRootDir
	d.LoggingDriver = info.LoggingDriver
	list, err := cli.Containers()
	if err != nil {
		d.Reachable = false
		d.Err = explainDockerErr(err)
		return d
	}
	for _, in := range list {
		d.Containers = append(d.Containers, c.container(in))
	}
	sort.Slice(d.Containers, func(i, j int) bool { return d.Containers[i].Name < d.Containers[j].Name })
	return d
}

func explainDockerErr(err error) string {
	msg := err.Error()
	switch {
	case errors.Is(err, fs.ErrPermission) || strings.Contains(msg, "permission denied"):
		return "permission denied on the Docker socket: run with sudo or as a member of the docker group"
	case strings.Contains(msg, "no such file") || strings.Contains(msg, "connection refused"):
		return "Docker is not running or DOCKER_HOST is wrong"
	}
	return msg
}

func (c *Collector) container(in Inspect) snap.Container {
	k := snap.Container{
		Name:          strings.TrimPrefix(in.Name, "/"),
		Image:         in.Config.Image,
		Running:       in.State.Running,
		Restarting:    in.State.Restarting,
		RestartPolicy: in.HostConfig.RestartPolicy.Name,
		RestartCount:  in.RestartCount,
		AutoRemove:    in.HostConfig.AutoRemove,
		LogDriver:     in.HostConfig.LogConfig.Type,
		LogOpts:       in.HostConfig.LogConfig.Config,
		NetworkMode:   in.HostConfig.NetworkMode,
		DNS:           in.HostConfig.DNS,
	}
	if in.State.Health != nil {
		k.Health = in.State.Health.Status
	}
	if hc := in.Config.Healthcheck; hc != nil && len(hc.Test) > 0 && hc.Test[0] != "NONE" {
		k.HasHealthcheck = true
	}
	for _, m := range in.Mounts {
		k.Mounts = append(k.Mounts, snap.Mount{Type: m.Type, Source: m.Source, Destination: m.Destination})
	}
	keys := make([]string, 0, len(in.NetworkSettings.Ports))
	for key := range in.NetworkSettings.Ports {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		port, proto := parsePortKey(key)
		for _, b := range in.NetworkSettings.Ports[key] {
			hp, _ := strconv.Atoi(b.HostPort)
			k.Ports = append(k.Ports, snap.Port{ContainerPort: port, Proto: proto, HostIP: b.HostIP, HostPort: hp})
		}
	}
	if in.HostConfig.NetworkMode == "host" {
		// Host-network containers share the host's resolv.conf.
		return k
	}
	if in.ResolvConfPath != "" {
		if data, err := os.ReadFile(c.path(in.ResolvConfPath)); err == nil {
			k.ResolvRead = true
			k.ResolvServers = ContainerServers(string(data))
		}
	}
	return k
}

func (c *Collector) systemd() snap.Systemd {
	var s snap.Systemd
	if _, err := os.Stat(c.path("/run/systemd/system")); err != nil {
		return s
	}
	s.Present = true
	s.DockerEnabled = c.Systemctl("is-enabled", "docker.service")
	s.RuntimeWatchdog = c.Systemctl("show", "-p", "RuntimeWatchdogUSec", "--value")
	return s
}

// systemctl runs a read-only systemctl query and returns its first line.
// is-enabled exits non-zero for "disabled", so the exit code is ignored.
func systemctl(args ...string) string {
	out, _ := exec.Command("systemctl", args...).Output()
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}

func (c *Collector) watchdog() snap.Watchdog {
	var w snap.Watchdog
	devs, _ := filepath.Glob(c.path("/dev/watchdog*"))
	for _, d := range devs {
		w.Devices = append(w.Devices, "/dev/"+filepath.Base(d))
	}
	states, _ := filepath.Glob(c.path("/sys/class/watchdog/*/state"))
	for _, st := range states {
		if data, err := os.ReadFile(st); err == nil && strings.TrimSpace(string(data)) == "active" {
			w.Active = append(w.Active, filepath.Base(filepath.Dir(st)))
		}
	}
	return w
}

func (c *Collector) disks(s *snap.Snapshot) []snap.Disk {
	paths := []string{"/"}
	if s.Docker.RootDir != "" {
		paths = append(paths, s.Docker.RootDir)
	}
	paths = append(paths, c.BackupPaths...)
	paths = append(paths, c.DiskPaths...)
	var out []snap.Disk
	seen := map[[2]uint64]bool{}
	for _, p := range snap.Unique(paths) {
		d := c.Statfs(c.path(p))
		d.Path = p
		if d.Err == "" {
			key := [2]uint64{d.Total, d.Free}
			if seen[key] {
				continue // same filesystem as one already listed
			}
			seen[key] = true
		}
		out = append(out, d)
	}
	return out
}

func (c *Collector) probes(servers []string) []snap.Probe {
	out := make([]snap.Probe, len(servers))
	var wg sync.WaitGroup
	for i, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = c.Probe(srv, c.Timeout)
		}()
	}
	wg.Wait()
	return out
}

func hostAddrs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP.String())
		}
	}
	return out
}
