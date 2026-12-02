// Package render prints a report as text, JSON or Markdown.
package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/avramaruh92/rebootproof/internal/check"
)

func JSON(w io.Writer, r check.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

type style struct{ on bool }

func (s style) wrap(code, text string) string {
	if !s.on {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func label(s style, sev check.Severity) string {
	switch sev {
	case check.Fail:
		return s.wrap("1;31", "FAIL")
	case check.Warn:
		return s.wrap("1;33", "WARN")
	default:
		return s.wrap("1;36", "INFO")
	}
}

// Text prints the terminal report. Targets wrap under the title so long
// container lists stay readable.
func Text(w io.Writer, r check.Report, color bool) {
	s := style{color}
	fmt.Fprintf(w, "%s %s\n\n", s.wrap("1", "rebootproof"), r.Version)
	for _, n := range r.Notes {
		fmt.Fprintf(w, "%s %s\n\n", s.wrap("2", "note:"), n)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "%s  %s  %s\n", label(s, f.Severity), s.wrap("2", pad(f.Check, 15)), f.Title)
		if len(f.Targets) > 0 {
			for _, line := range wrapList(f.Targets, 70) {
				fmt.Fprintf(w, "      %s\n", line)
			}
		}
		fmt.Fprintf(w, "      %s %s\n\n", s.wrap("32", "fix:"), f.Fix)
	}
	if len(r.Passed) > 0 {
		fmt.Fprintf(w, "%s    %s\n", s.wrap("32", "ok"), strings.Join(r.Passed, ", "))
	}
	for _, sk := range r.Skipped {
		fmt.Fprintf(w, "%s  %s: %s\n", s.wrap("2", "skip"), sk.Check, sk.Reason)
	}
	fmt.Fprintf(w, "\n%s\n", summary(r))
}

func pad(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}

func wrapList(items []string, width int) []string {
	var lines []string
	cur := ""
	for i, it := range items {
		part := it
		if i < len(items)-1 {
			part += ","
		}
		if cur != "" && len(cur)+1+len(part) > width {
			lines = append(lines, cur)
			cur = part
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur += " " + part
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func summary(r check.Report) string {
	n := map[check.Severity]int{}
	for _, f := range r.Findings {
		n[f.Severity]++
	}
	if len(r.Findings) == 0 {
		return fmt.Sprintf("No findings: %s passed, %d skipped.", checks(len(r.Passed)), len(r.Skipped))
	}
	return fmt.Sprintf("%d fail, %d warn, %d info. %s passed, %d skipped.",
		n[check.Fail], n[check.Warn], n[check.Info], checks(len(r.Passed)), len(r.Skipped))
}

func checks(n int) string {
	if n == 1 {
		return "1 check"
	}
	return fmt.Sprintf("%d checks", n)
}

// Markdown prints a report for a GitHub issue or a forum post.
func Markdown(w io.Writer, r check.Report) {
	fmt.Fprintf(w, "## rebootproof report\n\n")
	fmt.Fprintf(w, "rebootproof %s. %s\n\n", r.Version, summary(r))
	for _, n := range r.Notes {
		fmt.Fprintf(w, "> %s\n\n", n)
	}
	if len(r.Findings) > 0 {
		fmt.Fprintf(w, "| | Check | Finding | Fix |\n|---|---|---|---|\n")
		for _, f := range r.Findings {
			title := f.Title
			if len(f.Targets) > 0 {
				title += ": " + strings.Join(f.Targets, ", ")
			}
			fmt.Fprintf(w, "| %s | `%s` | %s | `%s` |\n",
				strings.ToUpper(string(f.Severity)), f.Check, cell(title), strings.ReplaceAll(cell(f.Fix), "`", "'"))
		}
		fmt.Fprintln(w)
	}
	if len(r.Passed) > 0 {
		fmt.Fprintf(w, "Passed: %s\n\n", strings.Join(r.Passed, ", "))
	}
	if len(r.Skipped) > 0 {
		var parts []string
		for _, sk := range r.Skipped {
			parts = append(parts, sk.Check+" ("+sk.Reason+")")
		}
		fmt.Fprintf(w, "Skipped: %s\n", strings.Join(parts, ", "))
	}
}

func cell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}
