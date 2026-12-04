// Command rebootproof is a read-only reliability check for a Docker host:
// will it come back on its own after a reboot, and keep running quietly?
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/avramaruh92/rebootproof/internal/check"
	"github.com/avramaruh92/rebootproof/internal/collect"
	"github.com/avramaruh92/rebootproof/internal/render"
	"github.com/avramaruh92/rebootproof/internal/snap"
)

var version = "1.1.1"

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "mcp" {
		return runMCP(args[1:], os.Stdin, stdout, stderr)
	}
	fl := flag.NewFlagSet("rebootproof", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		backup, backupExclude, diskPaths, only, skip listFlag
		format                                       = fl.String("format", "text", "output: text, json or markdown")
		asJSON                                       = fl.Bool("json", false, "same as --format json")
		offline                                      = fl.Bool("offline", false, "do not send DNS probes")
		failOn                                       = fl.String("fail-on", "warn", "exit 1 when a finding is at least: fail, warn or info")
		diskWarn                                     = fl.Int("disk-warn", 80, "warn when a filesystem is at least this full (percent)")
		diskFail                                     = fl.Int("disk-fail", 90, "fail when a filesystem is at least this full (percent)")
		snapshot                                     = fl.String("snapshot", "", "check a saved snapshot (from --dump) instead of this host")
		dump                                         = fl.Bool("dump", false, "print the collected facts as JSON and exit")
		list                                         = fl.Bool("list", false, "list the checks and exit")
		noColor                                      = fl.Bool("no-color", false, "plain text output")
		root                                         = fl.String("root", "/", "filesystem root to read (for testing)")
		showVersion                                  = fl.Bool("version", false, "print the version")
	)
	fl.Var(&backup, "backup-path", "a folder your backups cover (repeat or comma-separate)")
	fl.Var(&backupExclude, "backup-exclude", "a path left out of backups on purpose (repeat or comma-separate)")
	fl.Var(&diskPaths, "disk-path", "an extra path whose filesystem to check")
	fl.Var(&only, "only", "run only these checks (comma-separated IDs)")
	fl.Var(&skip, "skip", "skip these checks (comma-separated IDs)")
	fl.Usage = func() {
		fmt.Fprintf(stderr, "rebootproof %s: will this Docker host survive a reboot?\n\nUsage: rebootproof [flags]\n       rebootproof mcp [flags]   (read-only MCP server on stdio, see rebootproof mcp --help)\n\n", version)
		fl.PrintDefaults()
		fmt.Fprintf(stderr, "\nExit codes: 0 nothing at --fail-on or above, 1 findings, 2 error.\n")
	}
	if err := fl.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fl.NArg() > 0 {
		fmt.Fprintf(stderr, "rebootproof: unexpected argument %q\n", fl.Arg(0))
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}
	if *list {
		for _, c := range check.All() {
			fmt.Fprintf(stdout, "%-16s %s\n", c.ID, c.About)
		}
		return 0
	}
	if *asJSON {
		*format = "json"
	}
	if *format != "text" && *format != "json" && *format != "markdown" {
		fmt.Fprintf(stderr, "rebootproof: unknown --format %q\n", *format)
		return 2
	}
	threshold := check.Severity(*failOn)
	if threshold.Rank() == 0 {
		fmt.Fprintf(stderr, "rebootproof: --fail-on must be fail, warn or info\n")
		return 2
	}
	known := map[string]bool{}
	for _, c := range check.All() {
		known[c.ID] = true
	}
	onlySet, skipSet := map[string]bool{}, map[string]bool{}
	for _, pair := range []struct {
		in  listFlag
		out map[string]bool
	}{{only, onlySet}, {skip, skipSet}} {
		for _, id := range pair.in {
			if !known[id] {
				fmt.Fprintf(stderr, "rebootproof: unknown check %q (see --list)\n", id)
				return 2
			}
			pair.out[id] = true
		}
	}
	if env := os.Getenv("REBOOTPROOF_BACKUP_PATHS"); env != "" && len(backup) == 0 {
		_ = backup.Set(strings.ReplaceAll(env, ":", ","))
	}

	var s *snap.Snapshot
	if *snapshot != "" {
		data, err := os.ReadFile(*snapshot)
		if err != nil {
			fmt.Fprintf(stderr, "rebootproof: %v\n", err)
			return 2
		}
		s = &snap.Snapshot{}
		if err := json.Unmarshal(data, s); err != nil {
			fmt.Fprintf(stderr, "rebootproof: %s: %v\n", *snapshot, err)
			return 2
		}
		if len(backup) > 0 {
			s.BackupPaths = backup
		}
		if len(backupExclude) > 0 {
			s.BackupExclude = backupExclude
		}
	} else {
		c := collect.New()
		c.Root = *root
		c.DockerHost = os.Getenv("DOCKER_HOST")
		c.Offline = *offline
		c.BackupPaths = backup
		c.BackupExclude = backupExclude
		c.DiskPaths = diskPaths
		s = c.Collect()
	}
	if *dump {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(s)
		return 0
	}

	r := check.Run(s, check.Options{DiskWarn: *diskWarn, DiskFail: *diskFail}, onlySet, skipSet)
	r.Version = version
	if *snapshot == "" && runtime.GOOS != "linux" {
		r.Notes = append(r.Notes, "rebootproof checks Linux Docker hosts; host checks on "+runtime.GOOS+" are only a rough guide")
	}
	if !s.Docker.Reachable && s.Docker.Err != "" {
		r.Notes = append(r.Notes, "container checks skipped: "+s.Docker.Err)
	}
	switch *format {
	case "json":
		_ = render.JSON(stdout, r)
	case "markdown":
		render.Markdown(stdout, r)
	default:
		render.Text(stdout, r, useColor(stdout, *noColor))
	}
	if w := r.Worst(); w != "" && w.Rank() >= threshold.Rank() {
		return 1
	}
	return 0
}

func useColor(w io.Writer, off bool) bool {
	if off || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
