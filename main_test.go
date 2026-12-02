package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/avramaruh92/rebootproof/internal/check"
)

func runArgs(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestExitCodes(t *testing.T) {
	if code, out, _ := runArgs("--snapshot", "testdata/healthy.json"); code != 0 || !strings.Contains(out, "No findings") {
		t.Fatalf("healthy: %d\n%s", code, out)
	}
	if code, _, _ := runArgs("--snapshot", "testdata/broken.json"); code != 1 {
		t.Fatalf("broken: %d", code)
	}
	// Only info findings left: below the default --fail-on warn.
	if code, _, _ := runArgs("--snapshot", "testdata/broken.json", "--only", "image-tag"); code != 0 {
		t.Fatalf("info only: %d", code)
	}
	if code, _, _ := runArgs("--snapshot", "testdata/broken.json", "--only", "image-tag", "--fail-on", "info"); code != 1 {
		t.Fatalf("fail-on info: %d", code)
	}
	for _, bad := range [][]string{
		{"--only", "nope"}, {"--format", "xml"}, {"--fail-on", "maybe"}, {"--snapshot", "testdata/missing.json"}, {"extra"},
	} {
		if code, _, _ := runArgs(bad...); code != 2 {
			t.Errorf("%v: exit %d, want 2", bad, code)
		}
	}
}

func TestJSONOutput(t *testing.T) {
	_, out, _ := runArgs("--snapshot", "testdata/broken.json", "--json")
	var r check.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if r.Version != version || len(r.Findings) == 0 || r.Findings[0].Severity != check.Fail || r.Findings[0].Fix == "" {
		t.Fatalf("report %+v", r)
	}
}

func TestMarkdownOutput(t *testing.T) {
	_, out, _ := runArgs("--snapshot", "testdata/broken.json", "--format", "markdown")
	for _, want := range []string{"## rebootproof report", "| | Check | Finding | Fix |", "| FAIL | `docker-boot` |", "Passed: dns-self-hosted"} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown lacks %q\n%s", want, out)
		}
	}
	// A pipe in a value must not break the table.
	if strings.Contains(out, "{{json .State.Health}}' NAME |") {
		t.Error("fix cell not closed")
	}
}

func TestTextHasNoColorWhenPiped(t *testing.T) {
	_, out, _ := runArgs("--snapshot", "testdata/broken.json")
	if strings.Contains(out, "\x1b[") {
		t.Fatal("ANSI codes in piped output")
	}
	if !strings.Contains(out, "FAIL  docker-boot") || !strings.Contains(out, "fix: sudo systemctl enable docker.service") {
		t.Fatalf("text output:\n%s", out)
	}
}

func TestBackupPathOverridesSnapshot(t *testing.T) {
	_, out, _ := runArgs("--snapshot", "testdata/broken.json", "--json", "--backup-path", "/home,/var/lib/docker/volumes")
	if strings.Contains(out, "outside every backup path") {
		t.Fatal("--backup-path ignored with --snapshot")
	}
}

func TestListAndVersion(t *testing.T) {
	_, out, _ := runArgs("--list")
	if n := strings.Count(out, "\n"); n != len(check.All()) {
		t.Fatalf("--list printed %d lines", n)
	}
	if _, out, _ := runArgs("--version"); strings.TrimSpace(out) != version {
		t.Fatalf("--version %q", out)
	}
}

func TestDumpRoundTrip(t *testing.T) {
	_, out, _ := runArgs("--snapshot", "testdata/broken.json", "--dump")
	if !strings.Contains(out, `"resolvConf"`) || !strings.Contains(out, `"containers"`) {
		t.Fatalf("dump:\n%s", out)
	}
}

// The README example is the real output for testdata/demo.json.
func TestReadmeExample(t *testing.T) {
	_, out, _ := runArgs("--snapshot", "testdata/demo.json", "--no-color")
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "$ sudo rebootproof --backup-path /srv\n"+out+"```") {
		t.Fatalf("README example is out of date; paste this:\n%s", out)
	}
}
