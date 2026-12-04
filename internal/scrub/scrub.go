// Package scrub is a Go port of pasteproof's scrub engine: it finds
// infrastructure and personal identifiers (IPs, MACs, hostnames, tailnet
// names, emails, home-folder user names, URL tokens, a deny list) and swaps
// them for consistent placeholders (IP_1, HOST_2, ...).
//
// The rules match pasteproof (https://github.com/avramaruh92/pasteproof);
// testdata/cases.json holds expected outputs made by pasteproof itself, so
// the two engines cannot drift apart silently. Go's regexp has no
// look-around, so each JavaScript look-behind becomes a check on the byte
// before the match, and each look-ahead becomes a consumed tail group that
// is not part of the match.
package scrub

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Kind is the type of a replaced value; it names the placeholder.
type Kind string

const (
	Private Kind = "PRIVATE"
	Token   Kind = "TOKEN"
	Email   Kind = "EMAIL"
	Tailnet Kind = "TAILNET"
	MAC     Kind = "MAC"
	IP      Kind = "IP"
	User    Kind = "USER"
	Host    Kind = "HOST"
)

var kinds = []Kind{Private, Token, Email, Tailnet, MAC, IP, User, Host}

// Options tune a Scrubber.
type Options struct {
	// Deny lists words or names to always replace (case-insensitive, whole word).
	Deny []string
	// Keep lists values to never replace (case-insensitive, exact).
	Keep []string
	// Secrets lists exact values (such as container environment values)
	// replaced as TOKEN wherever they appear. Not in pasteproof.
	Secrets []string
	// SecretPatterns also replaces common credential shapes (password=...,
	// Bearer ..., well-known token prefixes, private key blocks). Not in
	// pasteproof, which leaves secrets to gitleaks.
	SecretPatterns bool
	// IgnoreMarkers honours pasteproof-ignore lines and blocks, as pasteproof
	// does. Leave it off for text from untrusted sources such as logs.
	IgnoreMarkers bool
}

type candidate struct {
	start, end int
	kind       Kind
	value      string
	priority   int
}

// Scrubber keeps placeholders consistent across every text it scrubs.
type Scrubber struct {
	opts         Options
	deny         *regexp.Regexp
	keep         map[string]bool
	values       map[Kind]map[string]string
	counters     map[Kind]int
	learnedUsers map[string]bool
	learnedHosts map[string]bool
	userOrder    []string
	hostOrder    []string
}

// New returns a Scrubber with its own placeholder map.
func New(o Options) *Scrubber {
	s := &Scrubber{
		opts:         o,
		deny:         wordRe(o.Deny),
		keep:         map[string]bool{},
		values:       map[Kind]map[string]string{},
		counters:     map[Kind]int{},
		learnedUsers: map[string]bool{},
		learnedHosts: map[string]bool{},
	}
	for _, k := range o.Keep {
		s.keep[strings.ToLower(k)] = true
	}
	return s
}

// Text scrubs one text with a fresh placeholder map.
func Text(text string, o Options) string { return New(o).Scrub(text) }

// Scrub replaces every finding in text with its placeholder.
func (s *Scrubber) Scrub(text string) string {
	s.bumpCountersPast(text)
	chosen := pickNonOverlapping(s.collect(text))
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, c := range chosen {
		b.WriteString(text[pos:c.start])
		b.WriteString(s.placeholderFor(c.kind, c.value))
		pos = c.end
	}
	b.WriteString(text[pos:])
	return b.String()
}

// Count returns how many distinct values of each kind were replaced so far.
func (s *Scrubber) Count() map[Kind]int {
	out := map[Kind]int{}
	for k, m := range s.values {
		out[k] = len(m)
	}
	return out
}

// ---- tables (same as pasteproof) ----

func set(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

var genericUsers = set("root", "admin", "administrator", "ubuntu", "debian", "user", "pi", "git",
	"runner", "node", "nobody", "www-data", "ec2-user", "shared", "public",
	"default", "all users", "guest")

var genericHosts = set("localhost", "ip6-localhost", "host", "hostname",
	"string", "str", "number", "int", "boolean", "bool", "any", "null", "none",
	"true", "false", "undefined", "value", "required", "optional", "auto")

var notHosts = set("latest", "next", "beta", "alpha", "canary", "stable", "lts", "main",
	"master", "sha256", "sha512", "sha1", "md5")

var keepHosts = set("example.com", "example.net", "example.org", "localhost", "localhost.localdomain",
	"github.com", "api.github.com", "raw.githubusercontent.com", "gist.github.com",
	"objects.githubusercontent.com", "docker.io", "registry-1.docker.io",
	"hub.docker.com", "docker.com", "ghcr.io", "quay.io", "gcr.io", "mcr.microsoft.com",
	"registry.npmjs.org", "npmjs.com", "www.npmjs.com", "pypi.org", "files.pythonhosted.org",
	"archive.ubuntu.com", "security.ubuntu.com", "ubuntu.com", "deb.debian.org",
	"debian.org", "google.com", "www.google.com", "cloudflare.com", "one.one.one.one",
	"tailscale.com", "login.tailscale.com", "pkgs.tailscale.com", "ts.net",
	"letsencrypt.org", "acme-v02.api.letsencrypt.org", "nodejs.org", "deno.land",
	"brew.sh", "formulae.brew.sh", "wikipedia.org", "en.wikipedia.org",
	"img.shields.io", "shields.io", "npmjs.org",
	"www.w3.org", "w3.org", "schemas.xmlsoap.org", "json-schema.org", "schema.org")

var keepHostSuffixes = []string{".example", ".example.com", ".example.net", ".example.org", ".invalid", ".localhost", ".test"}

var tlds = set("com", "net", "org", "io", "dev", "app", "ai", "co", "me", "cloud", "xyz",
	"info", "biz", "tech", "site", "online", "live", "pro", "tv", "us", "uk",
	"de", "fr", "nl", "eu", "ca", "au", "br", "es", "it", "pl", "ch", "se",
	"no", "fi", "dk", "at", "be", "pt", "tr", "ru", "jp", "cn", "in", "kr",
	"sg", "nz", "ie", "cz", "gr", "hu", "ro", "il", "za", "mx", "ar", "cl",
	"sh", "gg", "so", "cc", "to", "ly", "fm", "lan", "local", "home",
	"internal", "localdomain", "corp", "intranet", "private", "arpa", "test",
	"example", "invalid", "localhost", "network", "systems", "services", "email")

var ambiguousTLDs = set("ai", "sh", "so", "cc", "pl", "md", "rs", "py", "ps", "tf", "in")

var codeReceivers = set("this", "self", "cls", "super", "ctx", "context", "req", "request", "res",
	"response", "resp", "cli", "cmd", "command", "app", "cfg", "conf", "config",
	"opts", "options", "args", "argv", "params", "props", "state", "check",
	"checks", "console", "logger", "log", "logging", "os", "sys", "process",
	"window", "document", "module", "exports", "err", "error", "event", "evt",
	"msg", "result", "env", "settings", "flags", "util", "utils", "conn", "fs",
	"json", "t", "e", "m", "r", "s", "x", "c", "p")

var lanTLDs = set("lan", "local", "home", "internal", "localdomain", "corp", "intranet", "private", "arpa")

var docIPv4Prefixes = []string{"192.0.2.", "198.51.100.", "203.0.113."}

// ---- patterns ----

// pattern is a regexp whose group 1 is the match; anything after group 1
// is a consumed look-ahead. notBefore rejects a match by the byte before it.
type pattern struct {
	re        *regexp.Regexp
	notBefore func(byte) bool
}

func isWord(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func notIn(extra string) func(byte) bool {
	return func(b byte) bool { return isWord(b) || strings.IndexByte(extra, b) >= 0 }
}

func pat(expr string, notBefore func(byte) bool) pattern {
	return pattern{re: regexp.MustCompile(expr), notBefore: notBefore}
}

// each calls fn with the submatch indexes (absolute) of every match, the way
// a JavaScript global regexp with look-around would find them.
func (p pattern) each(text string, fn func(loc []int)) {
	pos := 0
	for pos <= len(text) {
		loc := p.re.FindStringSubmatchIndex(text[pos:])
		if loc == nil {
			return
		}
		for i := range loc {
			if loc[i] >= 0 {
				loc[i] += pos
			}
		}
		start, end := loc[2], loc[3]
		if start > 0 && p.notBefore != nil && p.notBefore(text[start-1]) {
			pos = start + 1
			continue
		}
		fn(loc)
		if end > start {
			pos = end
		} else {
			pos = end + 1
		}
	}
}

const oct = `(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)`
const hex = `[0-9A-Fa-f]`

var (
	ipv4Re    = pat(`((?:`+oct+`\.){3}`+oct+`)(?:$|[^\w.]|\.(?:$|\D))`, notIn("."))
	ipv6Re    = pat(`((?:`+hex+`{0,4}:){2,7}`+hex+`{0,4})(?:$|[^\w:])`, notIn(":."))
	macRe     = pat(`(`+hex+`{2}(?::`+hex+`{2}){5}|`+hex+`{2}(?:-`+hex+`{2}){5})(?:$|[^\w:-])`, notIn(":-"))
	emailRe   = pat(`(([A-Za-z0-9._%+-]+)@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}))(?:$|[^\w-])`, notIn(".%+-"))
	tailnetRe = pat(`(?i)(((?:[A-Za-z0-9-]+\.)+)ts\.net)(?:$|[^\w-])`, notIn(".-"))
	fqdnRe    = pat(`((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,63}))(?:$|[^\w.-]|\.(?:$|[^\w-]))`, notIn(".-"))
	userinfo  = pat(`(?i)([a-z][a-z0-9+.-]*://([^\s/:@]+:[^\s/@]+)@)`, isWord)
	urlToken  = pat(`(?i)([?&#;](?:access_token|refresh_token|id_token|token|api_key|apikey|api-key|key|secret|client_secret|sig|signature|password|passwd|pwd|auth|code|session|sessionid|sid|jwt|x-amz-signature|x-amz-credential|x-amz-security-token)=([A-Za-z0-9._~%+/=-]+))`, nil)
	homeRe    = pat(`((?:/Users/|/home/|[A-Za-z]:\\Users\\|[A-Za-z]:/Users/)([^/\\\s:"'*?<>|]+))`, nil) // pasteproof-ignore
	promptRe  = pat(`(([a-z_][a-z0-9_.-]*)@([A-Za-z][A-Za-z0-9-]*))(?:$|[^\w.@-])`, notIn(".%+/@-"))
	kvHostRe  = pat(`(?im)(^[ \t]*(?:-[ \t]+)?(?:export[ \t]+)?["']?(?:hostname|host_name|server_name|servername|host)["']?[ \t]*[:=][ \t]*["']?([A-Za-z][A-Za-z0-9-]*)["']?[ \t]*,?[ \t]*(?:#.*)?\r?$)`, nil)
	sshHostRe = pat(`(?im)(^[ \t]*(?:Host|HostName)[ \t]+([A-Za-z][\w-]*)[ \t]*\r?$)`, nil)

	kindAlt       = `(?:PRIVATE|TOKEN|EMAIL|TAILNET|MAC|IP|USER|HOST)`
	placeholderRe = pat(`((`+kindAlt+`)_(\d+))(?:$|[^\w-])`, notIn("-"))
	isPlaceholder = regexp.MustCompile(`^` + kindAlt + `_\d+$`)

	// Go-only secret shapes (Options.SecretPatterns). Group 2 is the value.
	secretRes = []pattern{
		pat(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth|credentials?)["']?[ \t]*[:=][ \t]*["']?([^\s"',;&]{6,}))`, isAlnum),
		pat(`(?i)(bearer[ \t]+([A-Za-z0-9._~+/=-]{12,}))`, isWord),
		pat(`((ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gh[ousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}))`, isWord),
		pat(`((-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----))`, nil),
	}
)

func wordRe(words []string) *regexp.Regexp {
	seen := map[string]bool{}
	var list []string
	for _, w := range words {
		w = strings.TrimSpace(w)
		if w != "" && !seen[w] {
			seen[w] = true
			list = append(list, w)
		}
	}
	if len(list) == 0 {
		return nil
	}
	sort.SliceStable(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	for i, w := range list {
		list[i] = regexp.QuoteMeta(w)
	}
	return regexp.MustCompile(`(?i)((?:` + strings.Join(list, "|") + `))(?:$|[^A-Za-z0-9_])`)
}

func wordPattern(words []string) *pattern {
	re := wordRe(words)
	if re == nil {
		return nil
	}
	return &pattern{re: re, notBefore: isWord}
}

// ---- helpers ----

func isKeptHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if keepHosts[h] {
		return true
	}
	for _, s := range keepHostSuffixes {
		if strings.HasSuffix(h, s) || h == s[1:] {
			return true
		}
	}
	return false
}

func isIPv4Kept(ip string) bool {
	if ip == "0.0.0.0" || strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "255.") {
		return true
	}
	for _, p := range docIPv4Prefixes {
		if strings.HasPrefix(ip, p) {
			return true
		}
	}
	return false
}

var (
	reDoc2001 = regexp.MustCompile(`^0{0,3}2001$`)
	reDocDb8  = regexp.MustCompile(`^0{0,2}db8$`)
	reHexGrp  = regexp.MustCompile(`^[0-9A-Fa-f]{1,4}$`)
	reDigit   = regexp.MustCompile(`\d`)
	reUpper   = regexp.MustCompile(`[A-Z]`)
	reLower   = regexp.MustCompile(`[a-z]`)
	reCamel   = regexp.MustCompile(`[a-z][A-Z]`)
)

func isIPv6Doc(ip string) bool {
	g := strings.Split(strings.ToLower(ip), ":")
	return len(g) > 2 && reDoc2001.MatchString(g[0]) && reDocDb8.MatchString(g[1])
}

func isIPv6(s string) bool {
	if !reDigit.MatchString(s) {
		return false
	}
	doubles := strings.Count(s, "::")
	if doubles > 1 {
		return false
	}
	var groups []string
	for _, g := range strings.Split(s, ":") {
		if g != "" {
			groups = append(groups, g)
		}
	}
	for _, g := range groups {
		if !reHexGrp.MatchString(g) {
			return false
		}
	}
	if doubles == 0 {
		return len(groups) == 8
	}
	return len(groups) >= 1 && len(groups) <= 7
}

func looksLikeCode(name string, next byte) bool {
	if next == '(' {
		return true
	}
	labels := strings.Split(name, ".")
	last := labels[len(labels)-1]
	if lanTLDs[strings.ToLower(last)] {
		return false
	}
	rest := strings.Join(labels[:len(labels)-1], ".")
	if reUpper.MatchString(last) && reLower.MatchString(rest+last) {
		return true
	}
	if len(labels) == 2 {
		first := labels[0]
		if reCamel.MatchString(first) && !strings.Contains(first, "-") {
			return true
		}
		if codeReceivers[first] {
			return true
		}
	}
	return false
}

// ---- engine ----

func (s *Scrubber) bumpCountersPast(text string) {
	placeholderRe.each(text, func(loc []int) {
		k := Kind(text[loc[4]:loc[5]])
		n, _ := strconv.Atoi(text[loc[6]:loc[7]])
		if n > s.counters[k] {
			s.counters[k] = n
		}
	})
}

func normalize(k Kind, v string) string {
	switch k {
	case MAC:
		return strings.ReplaceAll(strings.ToLower(v), "-", ":")
	case Token:
		return v
	}
	return strings.ToLower(v)
}

func (s *Scrubber) placeholderFor(k Kind, v string) string {
	key := normalize(k, v)
	m := s.values[k]
	if m == nil {
		m = map[string]string{}
		s.values[k] = m
	}
	p, ok := m[key]
	if !ok {
		s.counters[k]++
		p = string(k) + "_" + strconv.Itoa(s.counters[k])
		m[key] = p
	}
	return p
}

func (s *Scrubber) collect(text string) []candidate {
	var out []candidate
	add := func(start int, value string, k Kind, prio int) {
		if value == "" || s.keep[strings.ToLower(value)] || isPlaceholder.MatchString(value) {
			return
		}
		out = append(out, candidate{start, start + len(value), k, value, prio})
	}
	g := func(loc []int, i int) (int, string) { return loc[2*i], text[loc[2*i]:loc[2*i+1]] }

	// Go-only: exact secret values and credential shapes come first.
	for _, v := range s.opts.Secrets {
		if len(v) < 4 {
			continue
		}
		for i := 0; ; {
			j := strings.Index(text[i:], v)
			if j < 0 {
				break
			}
			add(i+j, v, Token, 0)
			i += j + len(v)
		}
	}
	if s.opts.SecretPatterns {
		for _, p := range secretRes {
			p.each(text, func(loc []int) {
				st, v := g(loc, 2)
				add(st, v, Token, 1)
			})
		}
	}

	// 0. The deny list wins over everything.
	if s.deny != nil {
		(&pattern{re: s.deny, notBefore: isWord}).each(text, func(loc []int) {
			st, v := g(loc, 1)
			add(st, v, Private, 0)
		})
	}

	// 1. Credentials and tokens inside URLs.
	userinfo.each(text, func(loc []int) {
		st, v := g(loc, 2)
		add(st, v, Token, 1)
	})
	urlToken.each(text, func(loc []int) {
		st, v := g(loc, 2)
		add(st, v, Token, 1)
	})

	// 2. Emails.
	emailRe.each(text, func(loc []int) {
		st, whole := g(loc, 1)
		_, local := g(loc, 2)
		_, domain := g(loc, 3)
		if strings.ToLower(local) == "git" || isKeptHost(domain) {
			return
		}
		add(st, whole, Email, 2)
	})

	// 3. Tailscale names, keeping the .ts.net suffix.
	tailnetRe.each(text, func(loc []int) {
		st, labels := g(loc, 2)
		name := labels[:len(labels)-1]
		if isKeptHost(name + ".ts.net") {
			return
		}
		add(st, name, Tailnet, 3)
	})

	// 4. MACs, then IPs.
	macRe.each(text, func(loc []int) {
		st, v := g(loc, 1)
		switch strings.ToLower(v) {
		case "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "00-00-00-00-00-00", "ff-ff-ff-ff-ff-ff":
			return
		}
		add(st, v, MAC, 4)
	})
	ipv4Re.each(text, func(loc []int) {
		st, v := g(loc, 1)
		if !isIPv4Kept(v) {
			add(st, v, IP, 5)
		}
	})
	ipv6Re.each(text, func(loc []int) {
		st, v := g(loc, 1)
		if v == "::" || v == "::1" || !isIPv6(v) || isIPv6Doc(v) {
			return
		}
		add(st, v, IP, 5)
	})

	// 5. Context that names a user or host.
	homeRe.each(text, func(loc []int) {
		st, name := g(loc, 2)
		if genericUsers[strings.ToLower(name)] {
			return
		}
		add(st, name, User, 6)
		s.learnUser(name)
	})
	promptRe.each(text, func(loc []int) {
		ust, user := g(loc, 2)
		hst, host := g(loc, 3)
		if notHosts[strings.ToLower(host)] {
			return
		}
		if !genericUsers[strings.ToLower(user)] {
			add(ust, user, User, 6)
			s.learnUser(user)
		}
		if !genericHosts[strings.ToLower(host)] {
			add(hst, host, Host, 6)
			s.learnHost(host)
		}
	})
	for _, p := range []pattern{kvHostRe, sshHostRe} {
		p.each(text, func(loc []int) {
			mst, whole := g(loc, 1)
			_, host := g(loc, 2)
			lh := strings.ToLower(host)
			if genericHosts[lh] || notHosts[lh] {
				return
			}
			add(mst+strings.LastIndex(whole, host), host, Host, 6)
			s.learnHost(host)
		})
	}

	// 6. Fully qualified names.
	fqdnRe.each(text, func(loc []int) {
		st, name := g(loc, 1)
		_, tld := g(loc, 2)
		tld = strings.ToLower(tld)
		if !tlds[tld] {
			return
		}
		if strings.Count(name, ".")+1 < 3 && ambiguousTLDs[tld] {
			return
		}
		if isKeptHost(name) {
			return
		}
		var next byte
		if e := st + len(name); e < len(text) {
			next = text[e]
		}
		if looksLikeCode(name, next) {
			return
		}
		add(st, name, Host, 7)
	})

	// 7. Every other mention of a learned user or host.
	if p := wordPattern(longEnough(s.userOrder)); p != nil {
		p.each(text, func(loc []int) {
			st, v := g(loc, 1)
			add(st, v, User, 8)
		})
	}
	if p := wordPattern(longEnough(s.hostOrder)); p != nil {
		p.each(text, func(loc []int) {
			st, v := g(loc, 1)
			add(st, v, Host, 8)
		})
	}

	if !s.opts.IgnoreMarkers {
		return out
	}
	ignored := IgnoredRanges(text)
	if len(ignored) == 0 {
		return out
	}
	kept := out[:0]
	for _, c := range out {
		skip := false
		for _, r := range ignored {
			if c.start < r[1] && c.end > r[0] {
				skip = true
				break
			}
		}
		if !skip {
			kept = append(kept, c)
		}
	}
	return kept
}

func (s *Scrubber) learnUser(u string) {
	if !s.learnedUsers[u] {
		s.learnedUsers[u] = true
		s.userOrder = append(s.userOrder, u)
	}
}

func (s *Scrubber) learnHost(h string) {
	if !s.learnedHosts[h] {
		s.learnedHosts[h] = true
		s.hostOrder = append(s.hostOrder, h)
	}
}

func longEnough(words []string) []string {
	var out []string
	for _, w := range words {
		if len(w) >= 3 {
			out = append(out, w)
		}
	}
	return out
}

func pickNonOverlapping(cs []candidate) []candidate {
	sorted := append([]candidate(nil), cs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if la, lb := a.end-a.start, b.end-b.start; la != lb {
			return la > lb
		}
		return a.start < b.start
	})
	var chosen []candidate
	for _, c := range sorted {
		overlap := false
		for _, t := range chosen {
			if c.start < t.end && c.end > t.start {
				overlap = true
				break
			}
		}
		if !overlap {
			chosen = append(chosen, c)
		}
	}
	sort.Slice(chosen, func(i, j int) bool { return chosen[i].start < chosen[j].start })
	return chosen
}

// Built by concatenation so this file does not mark itself.
const (
	mark      = "pasteproof-" + "ignore"
	markStart = mark + "-start"
	markEnd   = mark + "-end"
)

// IgnoredRanges returns the byte ranges pasteproof skips: lines holding the
// ignore marker, and blocks between the start and end markers.
func IgnoredRanges(text string) [][2]int {
	var ranges [][2]int
	if !strings.Contains(text, mark) {
		return ranges
	}
	blockStart, pos := -1, 0
	for _, line := range strings.Split(text, "\n") {
		end := pos + len(line)
		opens := strings.Contains(line, markStart)
		closes := strings.Contains(line, markEnd)
		switch {
		case opens && !closes:
			if blockStart < 0 {
				blockStart = pos
			}
		case closes && !opens && blockStart >= 0:
			ranges = append(ranges, [2]int{blockStart, end})
			blockStart = -1
		case blockStart < 0 && strings.Contains(line, mark):
			ranges = append(ranges, [2]int{pos, end})
		}
		pos = end + 1
	}
	if blockStart >= 0 {
		ranges = append(ranges, [2]int{blockStart, len(text)})
	}
	return ranges
}

// Kinds lists the placeholder kinds in priority order.
func Kinds() []Kind { return append([]Kind(nil), kinds...) }

// isAlnum is isWord without the underscore, so DB_PASSWORD= still matches.
func isAlnum(b byte) bool { return b != '_' && isWord(b) }

// AddSecrets adds exact values to replace as TOKEN from now on.
func (s *Scrubber) AddSecrets(values ...string) {
	have := map[string]bool{}
	for _, v := range s.opts.Secrets {
		have[v] = true
	}
	for _, v := range values {
		if len(v) >= 4 && !have[v] {
			have[v] = true
			s.opts.Secrets = append(s.opts.Secrets, v)
		}
	}
	// Longest first, so a secret that contains another wins.
	sort.SliceStable(s.opts.Secrets, func(i, j int) bool { return len(s.opts.Secrets[i]) > len(s.opts.Secrets[j]) })
}
