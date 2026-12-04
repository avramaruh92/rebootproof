package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/avramaruh92/rebootproof/internal/collect"
	"github.com/avramaruh92/rebootproof/internal/mcpserver"
	"github.com/avramaruh92/rebootproof/internal/scrub"
)

// runMCP serves the read-only MCP tools on stdin and stdout.
func runMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("rebootproof mcp", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var deny, keep, hide, backup, backupExclude listFlag
	var (
		denyFile = fl.String("deny-file", configFile("deny.txt"), "file with extra words to scrub, one per line")
		hideFile = fl.String("hide-file", configFile("hide.txt"), "file with containers or units to hide, one per line")
		maxKiB   = fl.Int("max-output", 32, "largest reply in KiB, after scrubbing (4 to 256)")
		perMin   = fl.Int("rate", 60, "tool calls per minute (1 to 600)")
		timeout  = fl.Duration("timeout", 15*time.Second, "time limit per tool call (reliability_check gets 3x)")
		offline  = fl.Bool("offline", false, "reliability_check sends no DNS probes")
		root     = fl.String("root", "/", "filesystem root to read (for testing)")
	)
	fl.Var(&deny, "deny", "words to scrub as PRIVATE (repeat or comma-separate); the host name is always added")
	fl.Var(&keep, "keep", "values never to scrub (repeat or comma-separate)")
	fl.Var(&hide, "hide", "containers, compose projects or services, or systemd units whose details, logs and journal stay on the host; globs allowed (repeat or comma-separate)")
	fl.Var(&backup, "backup-path", "for reliability_check: a folder your backups cover")
	fl.Var(&backupExclude, "backup-exclude", "for reliability_check: a path left out of backups on purpose")
	fl.Usage = func() {
		fmt.Fprintf(stderr, `rebootproof %s mcp: a read-only MCP server for this Docker host.

Speaks MCP on stdin and stdout, so a client starts it over SSH:
  ssh my-server rebootproof mcp

Ten fixed, read-only tools; no shell, no free-form commands. Every reply,
errors included, is scrubbed (IPs, hostnames, tailnet names, emails, home
folders, URL tokens, credentials, container env values) and capped.
Container environment values are never shown, only their names.
Scrubbing replaces identifiers, not what a log line says: --hide keeps
whole containers and units (finance, documents, health, mail) out of reach.

Docker: set DOCKER_HOST to a GET-only socket proxy on a Unix socket only
this user can open (unix:///path/proxy.sock), instead of the docker group,
which is root in all but name. See the README.

Flags:
`, version)
		fl.PrintDefaults()
	}
	if err := fl.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fl.NArg() > 0 {
		fmt.Fprintf(stderr, "rebootproof mcp: unexpected argument %q\n", fl.Arg(0))
		return 2
	}
	if *maxKiB < 4 || *maxKiB > 256 {
		fmt.Fprintln(stderr, "rebootproof mcp: --max-output must be 4 to 256 (KiB)")
		return 2
	}
	if *perMin < 1 || *perMin > 600 {
		fmt.Fprintln(stderr, "rebootproof mcp: --rate must be 1 to 600")
		return 2
	}
	if *timeout < time.Second || *timeout > 5*time.Minute {
		fmt.Fprintln(stderr, "rebootproof mcp: --timeout must be 1s to 5m")
		return 2
	}
	words, err := readDenyFile(*denyFile)
	if err != nil {
		fmt.Fprintf(stderr, "rebootproof mcp: %v\n", err)
		return 2
	}
	deny = append(deny, words...)
	hidden, err := readDenyFile(*hideFile)
	if err != nil {
		fmt.Fprintf(stderr, "rebootproof mcp: %v\n", err)
		return 2
	}
	hide = append(hide, hidden...)
	if h, err := os.Hostname(); err == nil && h != "" {
		short, _, _ := strings.Cut(h, ".")
		deny = append(deny, h, short)
	}
	if env := os.Getenv("REBOOTPROOF_BACKUP_PATHS"); env != "" && len(backup) == 0 {
		_ = backup.Set(strings.ReplaceAll(env, ":", ","))
	}
	if os.Geteuid() == 0 {
		fmt.Fprintln(stderr, "rebootproof mcp: running as root; a dedicated user with a read-only Docker socket proxy is safer")
	}

	dockerHost := os.Getenv("DOCKER_HOST")
	dc, derr := collect.NewDocker(dockerHost)
	cfg := mcpserver.Config{
		Version:   version,
		Docker:    dc,
		DockerErr: derr,
		Root:      *root,
		Scrub:     scrub.Options{Deny: deny, Keep: keep},
		Hide:      hide,
		MaxBytes:  *maxKiB << 10,
		Timeout:   *timeout,
		PerMinute: *perMin,
		CPUs:      runtime.NumCPU(),
		Collector: func() *collect.Collector {
			c := collect.New()
			c.Root = *root
			c.DockerHost = dockerHost
			c.Offline = *offline
			c.BackupPaths = backup
			c.BackupExclude = backupExclude
			return c
		},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := mcpserver.New(cfg)
	if err := srv.Serve(ctx, io.NopCloser(stdin), nopWriteCloser{stdout}); err != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "rebootproof mcp: %v\n", err)
		return 1
	}
	return 0
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func configFile(name string) string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "rebootproof", name)
}

// readDenyFile reads one word per line; # starts a comment. A missing
// file is fine.
func readDenyFile(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}
