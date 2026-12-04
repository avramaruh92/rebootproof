package scrub

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type sharedCase struct {
	Name   string   `json:"name"`
	Inputs []string `json:"inputs"`
	Deny   []string `json:"deny"`
	Keep   []string `json:"keep"`
	Wants  []string `json:"wants"`
}

// The expected outputs in testdata/cases.json come from pasteproof itself
// (scripts/scrub-cases.mjs), so this keeps the port identical to it.
func TestSharedCasesMatchPasteproof(t *testing.T) {
	data, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []sharedCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 30 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		s := New(Options{Deny: c.Deny, Keep: c.Keep, IgnoreMarkers: true})
		for i, in := range c.Inputs {
			if got := s.Scrub(in); got != c.Wants[i] {
				t.Errorf("%s [%d]\n got: %q\nwant: %q", c.Name, i, got, c.Wants[i])
			}
		}
	}
}

func TestIgnoreMarkersOnlyWhenAsked(t *testing.T) {
	text := "10.0.0.1 # " + mark
	if got := Text(text, Options{IgnoreMarkers: true}); got != text {
		t.Errorf("markers on: %q", got)
	}
	if got := Text(text, Options{}); got != "IP_1 # "+mark {
		t.Errorf("markers off: %q", got)
	}
}

func TestSecretsAndPatterns(t *testing.T) {
	o := Options{Secrets: []string{"hunter2-value"}, SecretPatterns: true}
	in := strings.Join([]string{
		"login with hunter2-value ok",
		"DB_PASSWORD=supersecret1 next",
		`"api_key": "abcdef123456"`, // gitleaks:allow (fake sample)
		"Authorization: Bearer abcdefghijklmnop",
		"token ghp_abcdefghijklmnopqrstuvwxyz0123",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
		"retries=3 key: short",
	}, "\n")
	got := Text(in, o)
	for _, leak := range []string{"hunter2-value", "supersecret1", "abcdef123456", "abcdefghijklmnop", "ghp_", "AAAA"} { // gitleaks:allow (fake samples)
		if strings.Contains(got, leak) {
			t.Errorf("%q left in:\n%s", leak, got)
		}
	}
	if !strings.Contains(got, "retries=3 key: short") {
		t.Errorf("short or harmless values changed:\n%s", got)
	}
}

func TestConsistentAcrossCalls(t *testing.T) {
	s := New(Options{})
	if got := s.Scrub("a 10.0.0.5"); got != "a IP_1" {
		t.Fatal(got)
	}
	if got := s.Scrub("b 10.0.0.6 10.0.0.5"); got != "b IP_2 IP_1" { // pasteproof-ignore
		t.Fatal(got)
	}
	if s.Count()[IP] != 2 {
		t.Fatal(s.Count())
	}
}

func FuzzScrubNeverPanics(f *testing.F) {
	for _, s := range []string{"10.0.0.5", "a@b.co", "::", "x.ts.net", "/home/x", "IP_1"} { // pasteproof-ignore
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		_ = Text(in, Options{Deny: []string{"x"}, SecretPatterns: true})
	})
}
