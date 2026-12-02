// Package snap holds the facts rebootproof collects from a host. Checks read
// only a Snapshot, so they can run on a live host or on a saved JSON file.
package snap

import (
	"net"
	"strings"
)

type Snapshot struct {
	ResolvConf  ResolvConf `json:"resolvConf"`
	Resolved    Resolved   `json:"resolved"`
	HostAddrs   []string   `json:"hostAddrs"`
	Docker      Docker     `json:"docker"`
	Systemd     Systemd    `json:"systemd"`
	Watchdog    Watchdog   `json:"watchdog"`
	Disks       []Disk     `json:"disks"`
	Probes      []Probe    `json:"probes"`
	ProbesRun   bool       `json:"probesRun"`
	BackupPaths []string   `json:"backupPaths"`
	// BackupExclude lists paths kept out of backups on purpose.
	BackupExclude []string `json:"backupExclude,omitempty"`
}

// ResolvConf describes /etc/resolv.conf.
type ResolvConf struct {
	Present     bool     `json:"present"`
	IsSymlink   bool     `json:"isSymlink"`
	Target      string   `json:"target,omitempty"`
	Comments    string   `json:"comments,omitempty"`
	Nameservers []string `json:"nameservers"`
}

// Resolved describes systemd-resolved, when it runs.
type Resolved struct {
	Running      bool     `json:"running"`
	StubListener bool     `json:"stubListener"`
	Upstream     []string `json:"upstream"`
}

type Docker struct {
	Reachable     bool        `json:"reachable"`
	Err           string      `json:"err,omitempty"`
	RootDir       string      `json:"rootDir,omitempty"`
	LoggingDriver string      `json:"loggingDriver,omitempty"`
	Containers    []Container `json:"containers"`
}

type Container struct {
	Name           string            `json:"name"`
	Image          string            `json:"image"`
	Running        bool              `json:"running"`
	Restarting     bool              `json:"restarting"`
	Health         string            `json:"health,omitempty"`
	HasHealthcheck bool              `json:"hasHealthcheck"`
	RestartPolicy  string            `json:"restartPolicy"`
	RestartCount   int               `json:"restartCount"`
	AutoRemove     bool              `json:"autoRemove"`
	LogDriver      string            `json:"logDriver"`
	LogOpts        map[string]string `json:"logOpts,omitempty"`
	NetworkMode    string            `json:"networkMode,omitempty"`
	Mounts         []Mount           `json:"mounts,omitempty"`
	Ports          []Port            `json:"ports,omitempty"`
	DNS            []string          `json:"dns,omitempty"`
	// ResolvRead is true when the container's resolv.conf could be read
	// (it is root-only); ResolvServers then holds the upstream servers.
	ResolvRead    bool     `json:"resolvRead"`
	ResolvServers []string `json:"resolvServers,omitempty"`
}

type Mount struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type Port struct {
	ContainerPort int    `json:"containerPort"`
	Proto         string `json:"proto"`
	HostIP        string `json:"hostIp,omitempty"`
	HostPort      int    `json:"hostPort"`
}

type Systemd struct {
	Present         bool   `json:"present"`
	DockerEnabled   string `json:"dockerEnabled,omitempty"`
	RuntimeWatchdog string `json:"runtimeWatchdog,omitempty"`
}

type Watchdog struct {
	Devices []string `json:"devices"`
	Active  []string `json:"active"`
}

type Disk struct {
	Path  string `json:"path"`
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`
	Avail uint64 `json:"avail"`
	Err   string `json:"err,omitempty"`
}

// UsedPercent matches df: used / (used + available), rounded up.
func (d Disk) UsedPercent() int {
	used := d.Total - d.Free
	denom := used + d.Avail
	if denom == 0 {
		return 0
	}
	return int((used*100 + denom - 1) / denom)
}

type Probe struct {
	Server string `json:"server"`
	OK     bool   `json:"ok"`
	Result string `json:"result"`
}

// IsLoopback reports whether s is a loopback address.
func IsLoopback(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}

// IsResolvedStub reports whether s is a systemd-resolved stub address.
func IsResolvedStub(s string) bool {
	return s == "127.0.0.53" || s == "127.0.0.54"
}

// HostServers returns the servers the host itself sends queries to: the
// resolv.conf nameservers, plus resolved's upstream when resolv.conf points
// at resolved's stub.
func (s *Snapshot) HostServers() []string {
	out := append([]string{}, s.ResolvConf.Nameservers...)
	for _, ns := range s.ResolvConf.Nameservers {
		if IsResolvedStub(ns) {
			out = append(out, s.Resolved.Upstream...)
			break
		}
	}
	return Unique(out)
}

// DockerDefaultServers returns the servers Docker copies into a container on
// the default bridge: resolv.conf without loopback entries, else resolved's
// upstream list, else Docker's public fallback.
func (s *Snapshot) DockerDefaultServers() []string {
	var out []string
	for _, ns := range s.ResolvConf.Nameservers {
		if !IsLoopback(ns) {
			out = append(out, ns)
		}
	}
	if len(out) == 0 && s.Resolved.Running {
		out = append(out, s.Resolved.Upstream...)
	}
	if len(out) == 0 {
		out = []string{"8.8.8.8", "8.8.4.4"}
	}
	return Unique(out)
}

// ProbeTargets lists every resolver worth probing, in a stable order.
func (s *Snapshot) ProbeTargets() []string {
	all := s.HostServers()
	for _, c := range s.Docker.Containers {
		if !c.Running {
			continue
		}
		for _, ns := range append(append([]string{}, c.DNS...), c.ResolvServers...) {
			if ns == "127.0.0.11" {
				continue
			}
			all = append(all, ns)
		}
	}
	return Unique(all)
}

// Unique drops empty and repeated entries, keeping order.
func Unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
