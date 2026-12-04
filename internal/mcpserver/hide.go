package mcpserver

import (
	"fmt"
	"path"
	"strings"

	"github.com/avramaruh92/rebootproof/internal/collect"
)

// Hidden containers and units: scrubbing replaces identifiers, not what a
// log line says, so the host owner can keep whole services out of reach
// (finance, documents, health, mail). A hidden container still shows in
// lists with its state; its details and logs are refused. A hidden unit's
// journal is refused, and its lines are dropped from the general journal.

// hidden reports whether any of names matches a --hide pattern (shell
// glob, case-insensitive). A unit matches with or without ".service".
func (s *Server) hidden(names ...string) bool {
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		for _, cand := range []string{n, strings.TrimSuffix(n, ".service")} {
			for _, p := range s.cfg.Hide {
				if ok, _ := path.Match(strings.ToLower(p), cand); ok {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) containerHidden(c collect.Detail) bool {
	return s.hidden(c.Name, c.Config.Labels[lProject], c.Config.Labels[lService])
}

func errHidden(what string) error {
	return fmt.Errorf("%s is hidden on this host (rebootproof mcp --hide): its details and logs stay on the server", what)
}

// journalIdent returns the syslog identifier of a short-iso journal line:
// "2026-01-02T10:00:00+0000 host ident[123]: message".
func journalIdent(line string) string {
	f := strings.SplitN(line, " ", 4)
	if len(f) < 4 {
		return ""
	}
	id := f[2]
	if i := strings.IndexAny(id, "[:"); i >= 0 {
		id = id[:i]
	}
	return id
}
