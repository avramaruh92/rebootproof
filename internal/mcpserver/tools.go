package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/avramaruh92/rebootproof/internal/check"
	"github.com/avramaruh92/rebootproof/internal/collect"
	"github.com/avramaruh92/rebootproof/internal/render"
)

type tool struct {
	name, title, desc, schema string
	tail                      bool // cap keeps the end (newest lines)
	slow                      bool // gets 3x the timeout
	fn                        func(ctx context.Context, s *Server, args json.RawMessage) (string, error)
}

const (
	noArgs    = `{"type":"object","properties":{},"additionalProperties":false}`
	maxLines  = 500
	scanLines = 5000 // read this many when grep filters them
	lineMax   = 2000 // bytes per log line
)

func tools() []tool {
	return []tool{
		{name: "host_status", title: "Host status",
			desc:   "Uptime and boot time, load, CPU busy, memory and swap, temperatures, and the GPU (NVIDIA) when present.",
			schema: noArgs, fn: hostStatus},
		{name: "disk_usage", title: "Disk usage",
			desc:   "Size, used, free and inode use for every disk filesystem.",
			schema: noArgs, fn: diskUsage},
		{name: "list_containers", title: "List containers",
			desc:   "Every container with state, health, restart count, restart policy, image and compose project.",
			schema: noArgs, fn: listContainers},
		{name: "container_details", title: "Container details",
			desc:   "One container in depth: state and last exit (code, OOM kill, times), restart count and policy, health check results, compose project, mounts, ports, networks, logging and limits. Environment variables and labels: names only.",
			schema: `{"type":"object","properties":{"name":{"type":"string","description":"Container name or ID."}},"required":["name"],"additionalProperties":false}`,
			fn:     containerDetails},
		{name: "container_logs", title: "Container logs", tail: true,
			desc: "Log lines of one container (stdout and stderr, with timestamps). Optionally only lines since a time, or only lines matching a pattern (searches the last 5000 lines).",
			schema: `{"type":"object","properties":{` +
				`"name":{"type":"string","description":"Container name or ID."},` +
				`"lines":{"type":"integer","minimum":1,"maximum":500,"default":100,"description":"How many lines, newest last."},` +
				`"since":{"type":"string","description":"Only newer lines: 30m, 6h, 2d, 1w, or a time like 2026-01-31 08:00 (at most 30 days back)."},` +
				`"grep":{"type":"string","maxLength":200,"description":"Only lines matching this case-insensitive regular expression (RE2)."}` +
				`},"required":["name"],"additionalProperties":false}`,
			fn: containerLogs},
		{name: "journal", title: "systemd journal", tail: true,
			desc: "System journal lines, optionally for one unit, by priority, since a time, from an earlier boot, or matching a pattern.",
			schema: `{"type":"object","properties":{` +
				`"unit":{"type":"string","description":"A systemd unit, for example docker.service or backup.timer."},` +
				`"since":{"type":"string","description":"30m, 6h, 2d, 1w, or a time like 2026-01-31 08:00 (at most 30 days back). Default 1h, or the whole boot when boot is set."},` +
				`"priority":{"type":"string","enum":["emerg","alert","crit","err","warning","notice","info","debug"],"description":"This priority and more severe."},` +
				`"boot":{"type":"integer","minimum":-10,"maximum":0,"description":"0 this boot, -1 the previous boot, and so on."},` +
				`"lines":{"type":"integer","minimum":1,"maximum":500,"default":100},` +
				`"grep":{"type":"string","maxLength":200,"description":"Only lines matching this case-insensitive regular expression (RE2)."}` +
				`},"additionalProperties":false}`,
			fn: journal},
		{name: "systemd_units", title: "systemd units and timers",
			desc:   "Without a unit: overall state, failed units and all timers with their last and next run. With a unit: its state, result, restarts and timestamps.",
			schema: `{"type":"object","properties":{"unit":{"type":"string","description":"Optional: one unit, for example docker.service."}},"additionalProperties":false}`,
			fn:     systemdUnits},
		{name: "docker_events", title: "Docker events",
			desc: "What Docker did recently: container starts, stops, dies (with exit code), OOM kills, restarts, health changes, image pulls. Health-check exec noise is left out.",
			schema: `{"type":"object","properties":{` +
				`"since":{"type":"string","description":"30m, 6h, 1d, or a time (at most 7 days back). Default 1h."},` +
				`"type":{"type":"string","enum":["container","image","network","volume","daemon"]}` +
				`},"additionalProperties":false}`,
			fn: dockerEvents},
		{name: "compose_projects", title: "Compose projects",
			desc:   "Docker Compose projects with their folder, compose files and services, and how many are running.",
			schema: noArgs, fn: composeProjects},
		{name: "reliability_check", title: "Reliability check", slow: true,
			desc:   "rebootproof's checks: will this host come back on its own after a reboot? DNS setup, Docker on boot, restart policies, restart loops, health checks, log limits, image tags, backup coverage, watchdog, disk.",
			schema: `{"type":"object","properties":{"offline":{"type":"boolean","description":"Skip the DNS probes."}},"additionalProperties":false}`,
			fn:     reliabilityCheck},
	}
}

// ---- argument helpers ----

func decode(raw json.RawMessage, v any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad arguments: %v", err)
	}
	return nil
}

var relRe = regexp.MustCompile(`^(\d{1,4})\s*(m|min|h|d|w)$`)

// since turns 30m, 6h, 2d, 1w or a timestamp into a time, no further back
// than maxBack.
func since(v string, now time.Time, maxBack time.Duration) (time.Time, error) {
	v = strings.TrimSpace(v)
	var t time.Time
	if m := relRe.FindStringSubmatch(v); m != nil {
		n, _ := strconv.Atoi(m[1])
		unit := map[string]time.Duration{"m": time.Minute, "min": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
		t = now.Add(-time.Duration(n) * unit)
	} else {
		var err error
		for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:04", "2006-01-02"} {
			if t, err = time.ParseInLocation(layout, v, now.Location()); err == nil {
				break
			}
		}
		if err != nil {
			return t, fmt.Errorf("since %q: use 30m, 6h, 2d, 1w or a time like 2026-01-31 08:00", v)
		}
	}
	if t.After(now) {
		return t, fmt.Errorf("since %q is in the future", v)
	}
	if now.Sub(t) > maxBack {
		return t, fmt.Errorf("since %q is more than %s back", v, span(maxBack))
	}
	return t, nil
}

func grepRe(p string) (*regexp.Regexp, error) {
	if p == "" {
		return nil, nil
	}
	if len(p) > 200 {
		return nil, errors.New("grep: at most 200 characters")
	}
	re, err := regexp.Compile("(?i)" + p)
	if err != nil {
		return nil, fmt.Errorf("grep: %v", err)
	}
	return re, nil
}

func lineCount(n int) (int, error) {
	if n == 0 {
		return 100, nil
	}
	if n < 1 || n > maxLines {
		return 0, fmt.Errorf("lines must be 1 to %d", maxLines)
	}
	return n, nil
}

// filterLines keeps lines matching re (all when nil), the last n of them,
// each cut to lineMax bytes.
func filterLines(lines []string, re *regexp.Regexp, n int) []string {
	var out []string
	for _, l := range lines {
		if re == nil || re.MatchString(l) {
			out = append(out, l)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	for i, l := range out {
		if len(l) > lineMax {
			out[i] = strings.ToValidUTF8(l[:lineMax], "") + " [line cut]"
		}
	}
	return out
}

func (s *Server) docker() (*collect.DockerClient, error) {
	if s.cfg.Docker == nil {
		if s.cfg.DockerErr != nil {
			return nil, fmt.Errorf("docker is not reachable: %v", s.cfg.DockerErr)
		}
		return nil, errors.New("docker is not configured")
	}
	return s.cfg.Docker, nil
}

func dockerErr(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "permission denied"):
		return errors.New("permission denied on the Docker socket: point DOCKER_HOST at a read-only socket proxy")
	case strings.Contains(msg, "connection refused") || strings.Contains(msg, "no such file"):
		return errors.New("docker is not reachable: is it running, and is DOCKER_HOST right?")
	case strings.Contains(msg, "403"):
		return fmt.Errorf("the socket proxy refused this request (%s): allow it in the proxy's settings", msg)
	}
	return err
}

// ---- Docker tools ----

const (
	lProject = "com.docker.compose.project"
	lService = "com.docker.compose.service"
	lDir     = "com.docker.compose.project.working_dir"
	lFiles   = "com.docker.compose.project.config_files"
)

func shortTime(v string) string {
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil || t.Year() < 2000 {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func listContainers(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return "", err
	}
	d, err := s.docker()
	if err != nil {
		return "", err
	}
	ds, err := d.Details(ctx)
	if err != nil {
		return "", dockerErr(err)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].Name < ds[j].Name })
	states := map[string]int{}
	unhealthy := 0
	var b strings.Builder
	b.WriteString("NAME | STATE | HEALTH | RESTARTS | POLICY | IMAGE | PROJECT | SINCE\n")
	for _, c := range ds {
		states[c.State.Status]++
		health := "-"
		if c.State.Health != nil {
			health = c.State.Health.Status
			if health == "unhealthy" && c.State.Running {
				unhealthy++
			}
		}
		state := c.State.Status
		when := shortTime(c.State.StartedAt)
		if !c.State.Running {
			when = shortTime(c.State.FinishedAt)
			if c.State.Status == "exited" {
				state = fmt.Sprintf("exited (%d)", c.State.ExitCode)
				if c.State.OOMKilled {
					state += " OOM"
				}
			}
		}
		if s.containerHidden(c) {
			state += " (hidden)"
		}
		fmt.Fprintf(&b, "%s | %s | %s | %d | %s | %s | %s | %s\n", c.Name, state, health, c.RestartCount,
			orDash(c.HostConfig.RestartPolicy.Name), c.Config.Image, orDash(c.Config.Labels[lProject]), orDash(when))
	}
	var parts []string
	for _, st := range []string{"running", "restarting", "exited", "created", "paused", "dead"} {
		if states[st] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", states[st], st))
		}
	}
	head := fmt.Sprintf("%d containers: %s", len(ds), strings.Join(parts, ", "))
	if unhealthy > 0 {
		head += fmt.Sprintf("; %d unhealthy", unhealthy)
	}
	return head + "\n" + b.String(), nil
}

func orDash(s string) string {
	if s == "" || s == "no" {
		if s == "no" {
			return "no"
		}
		return "-"
	}
	return s
}

func healthCmd(test []string) string {
	if len(test) == 0 {
		return ""
	}
	switch test[0] {
	case "NONE":
		return "disabled"
	case "CMD-SHELL":
		return strings.Join(test[1:], " ")
	case "CMD":
		return strings.Join(test[1:], " ")
	}
	return strings.Join(test, " ")
}

func containerDetails(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	if !collect.ValidName(a.Name) {
		return "", fmt.Errorf("name: give a container name or ID (letters, digits, _ . -)")
	}
	d, err := s.docker()
	if err != nil {
		return "", err
	}
	c, err := d.Detail(ctx, a.Name)
	if err != nil {
		return "", dockerErr(err)
	}
	if s.containerHidden(c) {
		return "", errHidden("container " + c.Name)
	}
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("name: %s (id %s)", c.Name, c.ID[:min(12, len(c.ID))])
	w("image: %s", c.Config.Image)
	if t := shortTime(c.Created); t != "" {
		w("created: %s", t)
	}
	switch {
	case c.State.Running:
		w("state: %s since %s", c.State.Status, shortTime(c.State.StartedAt))
	default:
		w("state: %s", c.State.Status)
	}
	if fin := shortTime(c.State.FinishedAt); fin != "" {
		w("last exit: code %d at %s, OOM killed: %t", c.State.ExitCode, fin, c.State.OOMKilled)
	}
	if c.State.Error != "" {
		w("error: %s", c.State.Error)
	}
	pol := c.HostConfig.RestartPolicy
	polText := orDash(pol.Name)
	if pol.Name == "on-failure" && pol.MaximumRetryCount > 0 {
		polText += fmt.Sprintf(" (max %d)", pol.MaximumRetryCount)
	}
	w("restarts: %d (policy %s)", c.RestartCount, polText)
	if hc := c.Config.Healthcheck; hc != nil && len(hc.Test) > 0 {
		cmd := healthCmd(hc.Test)
		if cmd == "disabled" {
			w("healthcheck: disabled")
		} else {
			w("healthcheck: %s (every %s, timeout %s, retries %d)", cmd,
				nsDur(hc.Interval, "30s"), nsDur(hc.Timeout, "30s"), hc.Retries)
		}
	} else {
		w("healthcheck: none")
	}
	if h := c.State.Health; h != nil {
		w("health: %s, failing streak %d", h.Status, h.FailingStreak)
		logs := h.Log
		if len(logs) > 5 {
			logs = logs[len(logs)-5:]
		}
		for _, l := range logs {
			out := strings.Join(strings.Fields(l.Output), " ")
			if len(out) > 300 {
				out = strings.ToValidUTF8(out[:300], "") + " [cut]"
			}
			w("  %s exit %d: %s", shortTime(l.Start), l.ExitCode, out)
		}
	}
	if p := c.Config.Labels[lProject]; p != "" {
		w("compose: project %s, service %s, folder %s", p, orDash(c.Config.Labels[lService]), orDash(c.Config.Labels[lDir]))
	}
	var nets []string
	for n := range c.NetworkSettings.Networks {
		nets = append(nets, n)
	}
	sort.Strings(nets)
	w("network mode: %s; networks: %s", orDash(c.HostConfig.NetworkMode), orDash(strings.Join(nets, ", ")))
	var ports []string
	for k, binds := range c.NetworkSettings.Ports {
		for _, bnd := range binds {
			ports = append(ports, fmt.Sprintf("%s:%s->%s", orDash(bnd.HostIP), bnd.HostPort, k))
		}
		if len(binds) == 0 {
			ports = append(ports, k+" (not published)")
		}
	}
	sort.Strings(ports)
	if len(ports) > 0 {
		w("ports: %s", strings.Join(ports, ", "))
	}
	for _, m := range c.Mounts {
		src := m.Source
		if m.Type == "volume" && m.Name != "" {
			src = m.Name
		}
		mode := "ro"
		if m.RW {
			mode = "rw"
		}
		w("mount: %s %s -> %s (%s)", m.Type, src, m.Destination, mode)
	}
	lc := c.HostConfig.LogConfig
	var opts []string
	for k, v := range lc.Config {
		opts = append(opts, k+"="+v)
	}
	sort.Strings(opts)
	w("logging: %s %s", orDash(lc.Type), strings.Join(opts, " "))
	if c.HostConfig.Memory > 0 || c.HostConfig.NanoCpus > 0 {
		w("limits: memory %s, cpus %.2f", human(uint64(c.HostConfig.Memory)), float64(c.HostConfig.NanoCpus)/1e9)
	}
	var keys []string
	for _, kv := range c.Config.Env {
		k, _, _ := strings.Cut(kv, "=")
		keys = append(keys, k)
	}
	sort.Strings(keys)
	w("environment (names only): %s", orDash(strings.Join(keys, ", ")))
	var labels []string
	for k := range c.Config.Labels {
		if !strings.HasPrefix(k, "com.docker.compose.") {
			labels = append(labels, k)
		}
	}
	sort.Strings(labels)
	if len(labels) > 0 {
		w("labels (names only): %s", strings.Join(labels, ", "))
	}
	return b.String(), nil
}

func nsDur(ns int64, def string) string {
	if ns <= 0 {
		return def
	}
	return time.Duration(ns).String()
}

func containerLogs(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	var a struct {
		Name  string `json:"name"`
		Lines int    `json:"lines"`
		Since string `json:"since"`
		Grep  string `json:"grep"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	if !collect.ValidName(a.Name) {
		return "", fmt.Errorf("name: give a container name or ID (letters, digits, _ . -)")
	}
	n, err := lineCount(a.Lines)
	if err != nil {
		return "", err
	}
	re, err := grepRe(a.Grep)
	if err != nil {
		return "", err
	}
	q := collect.LogQuery{Tail: n}
	if re != nil {
		q.Tail = scanLines
	}
	if a.Since != "" {
		if q.Since, err = since(a.Since, s.cfg.Now(), 30*24*time.Hour); err != nil {
			return "", err
		}
	}
	d, err := s.docker()
	if err != nil {
		return "", err
	}
	c, err := d.Detail(ctx, a.Name)
	if err != nil {
		return "", dockerErr(err)
	}
	if s.containerHidden(c) {
		return "", errHidden("container " + c.Name)
	}
	if t := c.HostConfig.LogConfig.Type; t != "" && t != "json-file" && t != "local" && t != "journald" {
		return "", fmt.Errorf("container %s logs to %q, which Docker cannot read back", c.Name, t)
	}
	lines, err := d.Logs(ctx, c.ID, c.Config.Tty, q)
	if err != nil {
		return "", dockerErr(err)
	}
	lines = filterLines(lines, re, n)
	if len(lines) == 0 {
		return "(no matching log lines)", nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// dockerEventBuffer is how many events dockerd keeps in memory.
const dockerEventBuffer = 256

var skipActions = map[string]bool{"exec_create": true, "exec_start": true, "exec_die": true, "exec_detach": true}

func dockerEvents(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	var a struct {
		Since string `json:"since"`
		Type  string `json:"type"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	switch a.Type {
	case "", "container", "image", "network", "volume", "daemon":
	default:
		return "", fmt.Errorf("type must be container, image, network, volume or daemon")
	}
	now := s.cfg.Now()
	from := now.Add(-time.Hour)
	if a.Since != "" {
		var err error
		if from, err = since(a.Since, now, 7*24*time.Hour); err != nil {
			return "", err
		}
	}
	d, err := s.docker()
	if err != nil {
		return "", err
	}
	evs, err := d.Events(ctx, from, now, a.Type)
	if err != nil && len(evs) == 0 {
		return "", dockerErr(err)
	}
	var lines []string
	skipped := 0
	for _, e := range evs {
		if skipActions[strings.SplitN(e.Action, ":", 2)[0]] {
			skipped++
			continue
		}
		line := fmt.Sprintf("%s %s %s %s", e.Time.Local().Format("2006-01-02 15:04:05"), e.Type, e.Action, e.Name)
		if e.Exit != "" {
			line += " (exit " + e.Exit + ")"
		}
		if e.Image != "" && (e.Action == "create" || e.Action == "pull") {
			line += " image " + e.Image
		}
		lines = append(lines, line)
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	// Docker keeps only its last 256 events in memory; health-check execs
	// can push everything else out within minutes.
	var note []string
	if skipped > 0 {
		note = append(note, fmt.Sprintf("%d health-check exec events left out", skipped))
	}
	if len(evs) >= dockerEventBuffer-6 {
		note = append(note, fmt.Sprintf("Docker keeps only its last %d events and the oldest it still has is from %s, so older events are gone: for restarts and exits use container_details (restart count, last exit) or list_containers",
			dockerEventBuffer, evs[0].Time.Local().Format("2006-01-02 15:04:05")))
	}
	if len(lines) == 0 {
		lines = []string{fmt.Sprintf("no Docker events since %s", from.Local().Format("2006-01-02 15:04"))}
	}
	if len(note) > 0 {
		lines = append(lines, "note: "+strings.Join(note, "; "))
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func composeProjects(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return "", err
	}
	d, err := s.docker()
	if err != nil {
		return "", err
	}
	list, err := d.List(ctx)
	if err != nil {
		return "", dockerErr(err)
	}
	type proj struct {
		dir, files string
		services   []string
		running    int
	}
	projects := map[string]*proj{}
	var loose []string
	for _, c := range list {
		name := c.Labels[lProject]
		if name == "" {
			loose = append(loose, c.Name()+" ("+c.State+")")
			continue
		}
		p := projects[name]
		if p == nil {
			p = &proj{dir: c.Labels[lDir], files: c.Labels[lFiles]}
			projects[name] = p
		}
		if c.State == "running" {
			p.running++
		}
		p.services = append(p.services, fmt.Sprintf("%s: %s, %s", orDash(c.Labels[lService]), c.Name(), c.Status))
	}
	names := make([]string, 0, len(projects))
	for n := range projects {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		p := projects[n]
		sort.Strings(p.services)
		fmt.Fprintf(&b, "%s: %d of %d running, folder %s, files %s\n", n, p.running, len(p.services), orDash(p.dir), orDash(p.files))
		for _, sv := range p.services {
			fmt.Fprintf(&b, "  %s\n", sv)
		}
	}
	if len(loose) > 0 {
		sort.Strings(loose)
		fmt.Fprintf(&b, "not from compose: %s\n", strings.Join(loose, ", "))
	}
	return b.String(), nil
}

// ---- systemd ----

var unitRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,127}$`)

var priorities = map[string]bool{"emerg": true, "alert": true, "crit": true, "err": true, "warning": true, "notice": true, "info": true, "debug": true}

func journal(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	var a struct {
		Unit     string `json:"unit"`
		Since    string `json:"since"`
		Priority string `json:"priority"`
		Boot     *int   `json:"boot"`
		Lines    int    `json:"lines"`
		Grep     string `json:"grep"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	n, err := lineCount(a.Lines)
	if err != nil {
		return "", err
	}
	re, err := grepRe(a.Grep)
	if err != nil {
		return "", err
	}
	fetch := n
	if re != nil {
		fetch = scanLines
	}
	args := []string{"--no-pager", "-o", "short-iso", "-n", strconv.Itoa(fetch)}
	if a.Unit != "" {
		if !unitRe.MatchString(a.Unit) {
			return "", fmt.Errorf("unit: not a unit name: %q", a.Unit)
		}
		if s.hidden(a.Unit) {
			return "", errHidden("unit " + a.Unit)
		}
		args = append(args, "-u", a.Unit)
	}
	if a.Priority != "" {
		if !priorities[a.Priority] {
			return "", fmt.Errorf("priority must be one of emerg, alert, crit, err, warning, notice, info, debug")
		}
		args = append(args, "-p", a.Priority)
	}
	if a.Boot != nil {
		if *a.Boot < -10 || *a.Boot > 0 {
			return "", fmt.Errorf("boot must be 0 to -10")
		}
		args = append(args, "-b", strconv.Itoa(*a.Boot))
	}
	if a.Since != "" || a.Boot == nil {
		v := a.Since
		if v == "" {
			v = "1h"
		}
		t, err := since(v, s.cfg.Now(), 30*24*time.Hour)
		if err != nil {
			return "", err
		}
		args = append(args, "--since", t.Format("2006-01-02 15:04:05"))
	}
	out, stderr, err := s.cfg.Run(ctx, "journalctl", args...)
	if err != nil && len(out) == 0 {
		if stderr != "" {
			return "", fmt.Errorf("journalctl: %s", stderr)
		}
		return "", fmt.Errorf("journalctl: %v", err)
	}
	text := strings.TrimRight(string(out), "\n")
	var lines []string
	if text != "" {
		for _, l := range strings.Split(text, "\n") {
			if l != "-- No entries --" && !s.hidden(journalIdent(l)) {
				lines = append(lines, l)
			}
		}
	}
	lines = filterLines(lines, re, n)
	if len(lines) == 0 {
		msg := "(no matching journal lines)"
		if strings.Contains(stderr, "insufficient permissions") || strings.Contains(stderr, "not seeing messages") {
			msg += "\nnote: this user cannot read the system journal; add it to the systemd-journal group"
		}
		return msg, nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}

var unitProps = []string{"Id", "Description", "LoadState", "UnitFileState", "ActiveState", "SubState", "Result",
	"NRestarts", "Restart", "ExecMainStatus", "ExecMainStartTimestamp", "ExecMainExitTimestamp",
	"ActiveEnterTimestamp", "InactiveEnterTimestamp", "StateChangeTimestamp", "MemoryCurrent", "MemoryPeak",
	"TriggeredBy", "Triggers", "LastTriggerUSec", "NextElapseUSecRealtime", "FragmentPath"}

func systemdUnits(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	var a struct {
		Unit string `json:"unit"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	var b strings.Builder
	if a.Unit != "" {
		if !unitRe.MatchString(a.Unit) {
			return "", fmt.Errorf("unit: not a unit name: %q", a.Unit)
		}
		out, stderr, err := s.cfg.Run(ctx, "systemctl", "show", "--no-pager", "-p", strings.Join(unitProps, ","), "--", a.Unit)
		if err != nil {
			return "", fmt.Errorf("systemctl: %s", firstNonEmpty(stderr, err.Error()))
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok || v == "" || v == "[not set]" || v == "infinity" {
				continue
			}
			if (k == "MemoryCurrent" || k == "MemoryPeak") && v != "" {
				if n, err := strconv.ParseUint(v, 10, 64); err == nil {
					v = human(n)
				} else {
					continue
				}
			}
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
		if strings.Contains(b.String(), "LoadState: not-found") {
			return "", fmt.Errorf("unit %s not found", a.Unit)
		}
		return b.String(), nil
	}
	state, _, _ := s.cfg.Run(ctx, "systemctl", "is-system-running")
	fmt.Fprintf(&b, "system: %s\n", firstNonEmpty(strings.TrimSpace(string(state)), "unknown"))
	failed, stderr, err := s.cfg.Run(ctx, "systemctl", "list-units", "--failed", "--all", "--no-legend", "--plain", "--no-pager")
	if err != nil && len(failed) == 0 {
		return "", fmt.Errorf("systemctl: %s", firstNonEmpty(stderr, err.Error()))
	}
	if f := strings.TrimSpace(string(failed)); f != "" {
		b.WriteString("failed units:\n" + indent(f))
	} else {
		b.WriteString("failed units: none\n")
	}
	timers, _, _ := s.cfg.Run(ctx, "systemctl", "list-timers", "--all", "--no-pager")
	if t := strings.TrimSpace(string(timers)); t != "" {
		b.WriteString("timers:\n" + indent(t))
	}
	return b.String(), nil
}

func indent(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		b.WriteString("  " + strings.TrimRight(l, " ") + "\n")
	}
	return b.String()
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// ---- rebootproof ----

func reliabilityCheck(ctx context.Context, s *Server, raw json.RawMessage) (string, error) {
	var a struct {
		Offline bool `json:"offline"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	if s.cfg.Collector == nil {
		return "", errors.New("reliability checks are not configured")
	}
	c := s.cfg.Collector()
	c.Offline = c.Offline || a.Offline
	done := make(chan string, 1)
	go func() {
		snap := c.Collect()
		r := check.Run(snap, check.DefaultOptions(), nil, nil)
		r.Version = s.cfg.Version
		if !snap.Docker.Reachable && snap.Docker.Err != "" {
			r.Notes = append(r.Notes, "container checks skipped: "+snap.Docker.Err)
		}
		var b bytes.Buffer
		render.Markdown(&b, r)
		done <- b.String()
	}()
	select {
	case out := <-done:
		return out, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
