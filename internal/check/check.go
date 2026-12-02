// Package check holds rebootproof's rules. Each rule reads a Snapshot and
// returns findings; none of them touches the host.
package check

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/avramaruh92/rebootproof/internal/snap"
)

type Severity string

const (
	Fail Severity = "fail"
	Warn Severity = "warn"
	Info Severity = "info"
)

// Rank orders severities: fail > warn > info.
func (s Severity) Rank() int {
	switch s {
	case Fail:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Targets  []string `json:"targets,omitempty"`
	Fix      string   `json:"fix"`
}

// Result is what one rule returns. Skip, when set, says why the rule could
// not run.
type Result struct {
	Findings []Finding
	Skip     string
}

type Check struct {
	ID    string
	About string
	Run   func(s *snap.Snapshot, o Options) Result
}

type Options struct {
	DiskWarn int
	DiskFail int
}

func DefaultOptions() Options { return Options{DiskWarn: 80, DiskFail: 90} }

// All lists the rules in report order.
func All() []Check {
	return []Check{
		{"resolv-conf", "/etc/resolv.conf is managed by the system resolver, not taken over by a VPN", resolvConf},
		{"dns-self-hosted", "the host's own DNS does not depend on a DNS container running on it", dnsSelfHosted},
		{"dns-dead", "every resolver the host and its containers use answers", dnsDead},
		{"dns-stale", "containers use the host's current DNS servers, not ones from an older start", dnsStale},
		{"docker-boot", "Docker starts at boot", dockerBoot},
		{"restart-policy", "running containers come back after a reboot", restartPolicy},
		{"restart-loop", "no container keeps restarting", restartLoop},
		{"healthcheck", "containers have a healthcheck and none is unhealthy", healthcheck},
		{"log-limits", "container logs have a size limit", logLimits},
		{"image-tag", "images are pinned to a version, not :latest", imageTag},
		{"backup-coverage", "every bind mount and volume sits under a backup path", backupCoverage},
		{"watchdog", "a hardware watchdog reboots the host if it freezes", watchdog},
		{"disk", "no filesystem is nearly full", disk},
	}
}

func needDocker(s *snap.Snapshot) string {
	if !s.Docker.Reachable {
		return "Docker not reachable"
	}
	return ""
}

// running lists live containers, leaving out throwaway --rm ones.
func running(s *snap.Snapshot) []snap.Container {
	var out []snap.Container
	for _, c := range s.Docker.Containers {
		if (c.Running || c.Restarting) && !c.AutoRemove {
			out = append(out, c)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// ---- DNS ----

func resolvConf(s *snap.Snapshot, _ Options) Result {
	r := s.ResolvConf
	if !r.Present {
		return Result{Findings: []Finding{{
			Severity: Fail,
			Title:    "/etc/resolv.conf is missing, so the host cannot resolve names",
			Fix:      "sudo ln -sf " + resolvedTarget(s) + " /etc/resolv.conf",
		}}}
	}
	comments := strings.ToLower(r.Comments)
	tailscale := strings.Contains(comments, "tailscale")
	for _, ns := range r.Nameservers {
		if ns == "100.100.100.100" {
			tailscale = true
		}
	}
	if tailscale {
		return Result{Findings: []Finding{{
			Severity: Warn,
			Title:    "Tailscale owns /etc/resolv.conf: every lookup on the host and in new containers goes through MagicDNS",
			Fix:      "sudo tailscale set --accept-dns=false, then sudo ln -sf " + resolvedTarget(s) + " /etc/resolv.conf",
		}}}
	}
	for _, vpn := range []string{"wg-quick", "openvpn", "netbird", "zerotier", "nordvpn", "mullvad"} {
		if strings.Contains(comments, vpn) {
			return Result{Findings: []Finding{{
				Severity: Warn,
				Title:    "a VPN (" + vpn + ") wrote /etc/resolv.conf: host DNS fails when the tunnel is down",
				Fix:      "let the VPN register DNS through systemd-resolved (resolvconf or resolvectl) instead of rewriting the file",
			}}}
		}
	}
	if s.Resolved.Running {
		if !r.IsSymlink {
			return Result{Findings: []Finding{{
				Severity: Warn,
				Title:    "systemd-resolved runs, but /etc/resolv.conf is a plain file it no longer updates",
				Fix:      "sudo ln -sf " + resolvedTarget(s) + " /etc/resolv.conf",
			}}}
		}
		if !strings.HasPrefix(r.Target, "/run/systemd/resolve/") && !strings.HasPrefix(r.Target, "../run/systemd/resolve/") {
			return Result{Findings: []Finding{{
				Severity: Info,
				Title:    "/etc/resolv.conf points at " + r.Target + ", not at systemd-resolved",
				Fix:      "sudo ln -sf " + resolvedTarget(s) + " /etc/resolv.conf",
			}}}
		}
	}
	return Result{}
}

func resolvedTarget(s *snap.Snapshot) string {
	if s.Resolved.Running && !s.Resolved.StubListener {
		return "/run/systemd/resolve/resolv.conf"
	}
	return "/run/systemd/resolve/stub-resolv.conf"
}

var dnsImage = regexp.MustCompile(`(?i)(adguard|pihole|pi-hole|technitium|unbound|blocky|coredns|bind9|dnsmasq|powerdns)`)

func dnsSelfHosted(s *snap.Snapshot, _ Options) Result {
	if why := needDocker(s); why != "" {
		return Result{Skip: why}
	}
	local := map[string]bool{}
	for _, a := range s.HostAddrs {
		local[a] = true
	}
	var via, other []string
	for _, ns := range s.HostServers() {
		if snap.IsResolvedStub(ns) {
			continue
		}
		if snap.IsLoopback(ns) || local[ns] {
			via = append(via, ns)
		} else {
			other = append(other, ns)
		}
	}
	if len(via) == 0 {
		return Result{}
	}
	var dns []string
	for _, c := range running(s) {
		if servesDNS(c) {
			dns = append(dns, c.Name)
		}
	}
	if len(dns) == 0 {
		return Result{}
	}
	if len(other) > 0 {
		return Result{Findings: []Finding{{
			Severity: Info,
			Title:    "a DNS container on this host is also one of its resolvers (" + strings.Join(via, ", ") + "); " + strings.Join(other, ", ") + " still answer when it stops",
			Targets:  dns,
			Fix:      "stop taking DNS from DHCP and router adverts on the host (netplan: dhcp4-overrides and dhcp6-overrides use-dns: false, or ipv6 RDNSS off) so only its own upstreams remain",
		}}}
	}
	return Result{Findings: []Finding{{
		Severity: Warn,
		Title:    "the host resolves only through a DNS container running on itself (" + strings.Join(via, ", ") + "): when it stops, the host cannot even pull its image back",
		Targets:  dns,
		Fix:      "give the host an upstream resolver of its own (DNS= in /etc/systemd/resolved.conf, for example your router or a public resolver) and keep the container for the rest of the network",
	}}}
}

func servesDNS(c snap.Container) bool {
	for _, p := range c.Ports {
		if p.HostPort == 53 {
			return true
		}
	}
	return c.NetworkMode == "host" && dnsImage.MatchString(c.Image)
}

func dnsDead(s *snap.Snapshot, _ Options) Result {
	if !s.ProbesRun {
		return Result{Skip: "probes off (--offline)"}
	}
	host := map[string]bool{}
	for _, ns := range s.HostServers() {
		host[ns] = true
	}
	var out []Finding
	for _, p := range s.Probes {
		if p.OK {
			continue
		}
		var users []string
		sev := Warn
		if host[p.Server] {
			users = append(users, "host")
			sev = Fail
		}
		for _, c := range running(s) {
			for _, ns := range append(append([]string{}, c.DNS...), c.ResolvServers...) {
				if ns == p.Server {
					users = append(users, c.Name)
					break
				}
			}
		}
		out = append(out, Finding{
			Severity: sev,
			Title:    "resolver " + p.Server + " does not answer (" + p.Result + ")",
			Targets:  users,
			Fix:      "point these at a working resolver; containers copy the host's DNS when they start, so restart them after fixing the host",
		})
	}
	return Result{Findings: out}
}

func dnsStale(s *snap.Snapshot, _ Options) Result {
	if why := needDocker(s); why != "" {
		return Result{Skip: why}
	}
	raw := setOf(s.ResolvConf.Nameservers)
	def := setOf(s.DockerDefaultServers())
	var stale []string
	read := 0
	for _, c := range running(s) {
		if !c.ResolvRead || len(c.DNS) > 0 || c.NetworkMode == "host" {
			continue
		}
		read++
		got := setOf(c.ResolvServers)
		if len(got) == 0 {
			continue
		}
		if !sameSet(got, raw) && !sameSet(got, def) {
			stale = append(stale, c.Name)
		}
	}
	if read == 0 && len(running(s)) > 0 {
		return Result{Skip: "container resolv.conf files are root-only: run with sudo"}
	}
	if len(stale) == 0 {
		return Result{}
	}
	return Result{Findings: []Finding{{
		Severity: Warn,
		Title:    plural(len(stale), "container still uses", "containers still use") + " DNS servers the host no longer has",
		Targets:  stale,
		Fix:      "restart them (docker compose up -d --force-recreate) so they copy the host's current DNS",
	}}}
}

func setOf(in []string) map[string]bool {
	m := map[string]bool{}
	for _, v := range in {
		m[v] = true
	}
	return m
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// ---- Reboot survival ----

func dockerBoot(s *snap.Snapshot, _ Options) Result {
	if !s.Systemd.Present {
		return Result{Skip: "no systemd"}
	}
	switch s.Systemd.DockerEnabled {
	case "enabled", "enabled-runtime", "alias", "static", "indirect", "generated":
		return Result{}
	case "", "not-found":
		return Result{Skip: "docker.service not found"}
	}
	return Result{Findings: []Finding{{
		Severity: Fail,
		Title:    "docker.service is " + s.Systemd.DockerEnabled + ": after a reboot no container starts until someone logs in",
		Fix:      "sudo systemctl enable docker.service",
	}}}
}

func restartPolicy(s *snap.Snapshot, _ Options) Result {
	if why := needDocker(s); why != "" {
		return Result{Skip: why}
	}
	var names []string
	for _, c := range running(s) {
		if c.RestartPolicy == "" || c.RestartPolicy == "no" {
			names = append(names, c.Name)
		}
	}
	if len(names) == 0 {
		return Result{}
	}
	return Result{Findings: []Finding{{
		Severity: Warn,
		Title:    plural(len(names), "running container has", "running containers have") + " no restart policy and will stay down after a reboot",
		Targets:  names,
		Fix:      "add restart: unless-stopped to each compose service (or docker update --restart unless-stopped NAME)",
	}}}
}

func restartLoop(s *snap.Snapshot, _ Options) Result {
	if why := needDocker(s); why != "" {
		return Result{Skip: why}
	}
	var looping, flaky []string
	for _, c := range s.Docker.Containers {
		switch {
		case c.Restarting:
			looping = append(looping, c.Name)
		case c.RestartCount >= 3:
			flaky = append(flaky, fmt.Sprintf("%s (%d restarts)", c.Name, c.RestartCount))
		}
	}
	var out []Finding
	if len(looping) > 0 {
		out = append(out, Finding{
			Severity: Fail,
			Title:    plural(len(looping), "container is", "containers are") + " stuck in a restart loop",
			Targets:  looping,
			Fix:      "docker logs --tail 50 NAME shows why it exits",
		})
	}
	if len(flaky) > 0 {
		out = append(out, Finding{
			Severity: Warn,
			Title:    plural(len(flaky), "container has", "containers have") + " restarted on its own since it was started",
			Targets:  flaky,
			Fix:      "docker logs --since 24h NAME around each restart shows the cause",
		})
	}
	return Result{Findings: out}
}

func healthcheck(s *snap.Snapshot, _ Options) Result {
	if why := needDocker(s); why != "" {
		return Result{Skip: why}
	}
	var sick, none []string
	for _, c := range running(s) {
		switch {
		case c.Health == "unhealthy":
			sick = append(sick, c.Name)
		case !c.HasHealthcheck:
			none = append(none, c.Name)
		}
	}
	var out []Finding
	if len(sick) > 0 {
		out = append(out, Finding{
			Severity: Warn,
			Title:    plural(len(sick), "container is", "containers are") + " unhealthy, and Docker does not restart unhealthy containers on its own",
			Targets:  sick,
			Fix:      "docker inspect --format '{{json .State.Health}}' NAME shows the failing probe",
		})
	}
	if len(none) > 0 {
		out = append(out, Finding{
			Severity: Info,
			Title:    plural(len(none), "container has", "containers have") + " no healthcheck, so a hung app still looks up",
			Targets:  none,
			Fix:      "add a healthcheck: block to the compose service (test, interval, retries)",
		})
	}
	return Result{Findings: out}
}

// ---- Slow failures ----

func logLimits(s *snap.Snapshot, _ Options) Result {
	if why := needDocker(s); why != "" {
		return Result{Skip: why}
	}
	var names []string
	for _, c := range running(s) {
		if c.LogDriver == "json-file" && c.LogOpts["max-size"] == "" {
			names = append(names, c.Name)
		}
	}
	if len(names) == 0 {
		return Result{}
	}
	return Result{Findings: []Finding{{
		Severity: Warn,
		Title:    plural(len(names), "container logs", "containers log") + " without a size limit and can fill the disk",
		Targets:  names,
		Fix:      "set \"log-opts\": {\"max-size\": \"10m\", \"max-file\": \"3\"} in /etc/docker/daemon.json, restart Docker, then recreate the containers",
	}}}
}

func imageTag(s *snap.Snapshot, _ Options) Result {
	if why := needDocker(s); why != "" {
		return Result{Skip: why}
	}
	var names []string
	for _, c := range running(s) {
		if Mutable(c.Image) {
			names = append(names, c.Name+" ("+c.Image+")")
		}
	}
	if len(names) == 0 {
		return Result{}
	}
	return Result{Findings: []Finding{{
		Severity: Info,
		Title:    plural(len(names), "container runs", "containers run") + " :latest or an untagged image: the next pull can bring a breaking version unannounced",
		Targets:  names,
		Fix:      "pin a version tag in the compose file (image: name:1.2.3) and update on purpose",
	}}}
}

var hexID = regexp.MustCompile(`^(sha256:)?[0-9a-f]{12,64}$`)

// Mutable reports whether an image reference floats: :latest or no tag.
func Mutable(ref string) bool {
	if ref == "" || strings.Contains(ref, "@") || hexID.MatchString(ref) {
		return false
	}
	last := ref[strings.LastIndex(ref, "/")+1:]
	i := strings.LastIndex(last, ":")
	return i < 0 || last[i+1:] == "latest"
}

var systemMounts = []string{
	"/var/run/docker.sock", "/run/", "/var/run/", "/dev/", "/proc/", "/sys/", "/tmp/",
	"/etc/localtime", "/etc/timezone", "/usr/share/zoneinfo", "/etc/ssl/certs", "/lib/modules",
}

func backupCoverage(s *snap.Snapshot, _ Options) Result {
	if why := needDocker(s); why != "" {
		return Result{Skip: why}
	}
	if len(s.BackupPaths) == 0 {
		return Result{Skip: "no --backup-path given"}
	}
	var miss []string
	for _, c := range running(s) {
		for _, m := range c.Mounts {
			if m.Type != "bind" && m.Type != "volume" {
				continue
			}
			if isSystemMount(m.Source) || Covered(m.Source, s.BackupPaths) || Covered(m.Source, s.BackupExclude) {
				continue
			}
			miss = append(miss, c.Name+": "+mountLabel(m.Source))
		}
	}
	if len(miss) == 0 {
		return Result{}
	}
	return Result{Findings: []Finding{{
		Severity: Warn,
		Title:    plural(len(miss), "mount sits", "mounts sit") + " outside every backup path",
		Targets:  miss,
		Fix:      "add the path to your backup job, move the data under a backed-up folder, or pass --backup-exclude PATH if it is meant to stay out",
	}}}
}

var anonVolume = regexp.MustCompile(`/volumes/([0-9a-f]{64})/_data$`)

// mountLabel shortens anonymous volume paths to their first 12 hex digits.
func mountLabel(p string) string {
	if m := anonVolume.FindStringSubmatch(p); m != nil {
		return "anonymous volume " + m[1][:12]
	}
	return p
}

func isSystemMount(p string) bool {
	for _, m := range systemMounts {
		if p == strings.TrimSuffix(m, "/") || strings.HasPrefix(p, m) {
			return true
		}
	}
	return false
}

// Covered reports whether path is inside one of roots.
func Covered(path string, roots []string) bool {
	p := filepath.Clean(path)
	for _, r := range roots {
		r = filepath.Clean(r)
		if r == "/" || p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

// ---- Host ----

func watchdog(s *snap.Snapshot, _ Options) Result {
	if len(s.Watchdog.Active) > 0 {
		return Result{}
	}
	armed := s.Systemd.RuntimeWatchdog != "" && s.Systemd.RuntimeWatchdog != "0" && s.Systemd.RuntimeWatchdog != "off"
	if len(s.Watchdog.Devices) == 0 {
		return Result{Findings: []Finding{{
			Severity: Info,
			Title:    "no hardware watchdog device: a frozen host stays frozen until someone power-cycles it",
			Fix:      "load your board's watchdog driver (for example iTCO_wdt or sp5100_tco) in /etc/modules-load.d/, then set RuntimeWatchdogSec=60s",
		}}}
	}
	if armed {
		return Result{}
	}
	return Result{Findings: []Finding{{
		Severity: Warn,
		Title:    "a watchdog device exists (" + strings.Join(s.Watchdog.Devices, ", ") + ") but nothing arms it",
		Fix:      "set RuntimeWatchdogSec=60s in /etc/systemd/system.conf.d/watchdog.conf, then sudo systemctl daemon-reexec",
	}}}
}

func disk(s *snap.Snapshot, o Options) Result {
	if len(s.Disks) == 0 {
		return Result{Skip: "no filesystems read"}
	}
	var fail, warn []string
	for _, d := range s.Disks {
		if d.Err != "" {
			continue
		}
		pct := d.UsedPercent()
		label := fmt.Sprintf("%s (%d%%)", d.Path, pct)
		switch {
		case pct >= o.DiskFail:
			fail = append(fail, label)
		case pct >= o.DiskWarn:
			warn = append(warn, label)
		}
	}
	var out []Finding
	fix := "sudo du -xh -d1 PATH | sort -h shows what grew; docker system df shows Docker's share"
	if len(fail) > 0 {
		out = append(out, Finding{Severity: Fail, Title: fmt.Sprintf("filesystem above %d%%", o.DiskFail), Targets: fail, Fix: fix})
	}
	if len(warn) > 0 {
		out = append(out, Finding{Severity: Warn, Title: fmt.Sprintf("filesystem above %d%%", o.DiskWarn), Targets: warn, Fix: fix})
	}
	return Result{Findings: out}
}

// ---- Running ----

type Skip struct {
	Check  string `json:"check"`
	Reason string `json:"reason"`
}

type Report struct {
	Version  string    `json:"version"`
	Findings []Finding `json:"findings"`
	Passed   []string  `json:"passed"`
	Skipped  []Skip    `json:"skipped"`
	Notes    []string  `json:"notes,omitempty"`
}

// Run runs the selected rules (all when only is empty) and sorts findings
// by severity, keeping rule order within a severity.
func Run(s *snap.Snapshot, o Options, only, skip map[string]bool) Report {
	r := Report{Findings: []Finding{}, Passed: []string{}, Skipped: []Skip{}}
	for _, c := range All() {
		if (len(only) > 0 && !only[c.ID]) || skip[c.ID] {
			continue
		}
		res := c.Run(s, o)
		if res.Skip != "" {
			r.Skipped = append(r.Skipped, Skip{c.ID, res.Skip})
			continue
		}
		if len(res.Findings) == 0 {
			r.Passed = append(r.Passed, c.ID)
			continue
		}
		for _, f := range res.Findings {
			f.Check = c.ID
			r.Findings = append(r.Findings, f)
		}
	}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		return r.Findings[i].Severity.Rank() > r.Findings[j].Severity.Rank()
	})
	return r
}

// Worst returns the highest severity in the report, or "".
func (r Report) Worst() Severity {
	var w Severity
	for _, f := range r.Findings {
		if f.Severity.Rank() > w.Rank() {
			w = f.Severity
		}
	}
	return w
}
