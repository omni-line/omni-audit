package lockfile

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

// PublicHosts are well-known public registry / CDN hostnames. Resolutions to
// these hosts indicate the lockfile is pulling from the public internet rather
// than an internal proxy.
var PublicHosts = map[string]struct{}{
	"registry.npmjs.org":               {},
	"registry.npmjs.com":               {},
	"registry.yarnpkg.com":             {},
	"pypi.org":                         {},
	"pypi.python.org":                  {},
	"files.pythonhosted.org":           {},
	"repo.packagist.org":               {},
	"packagist.org":                    {},
	"proxy.golang.org":                 {},
	"sum.golang.org":                   {},
	"index.crates.io":                  {},
	"static.crates.io":                 {},
	"repo1.maven.org":                  {},
	"central.maven.org":                {},
	"repo.maven.apache.org":            {},
	"rubygems.org":                     {},
	"index.rubygems.org":               {},
	"center.conan.io":                  {},
	"docker.io":                        {},
	"registry-1.docker.io":             {},
	"production.cloudflare.docker.com": {},
}

// skipURLPrefixes are resolution schemes that never go through a package registry.
var skipURLPrefixes = []string{
	"file:", "link:", "workspace:", "portal:",
	"git:", "git+", "github:", "gitlab:", "bitbucket:", "gist:",
	"ssh:", "hg+", "bzr+", "svn+",
}

// skippedURL reports whether a lowercased URL uses a scheme that never goes
// through a package registry.
func skippedURL(lower string) bool {
	for _, p := range skipURLPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// secretQueryKeys are query parameter names commonly used for registry tokens.
var secretQueryKeys = map[string]struct{}{
	"token":         {},
	"access_token":  {},
	"auth":          {},
	"auth_token":    {},
	"api_key":       {},
	"apikey":        {},
	"key":           {},
	"password":      {},
	"secret":        {},
	"client_secret": {},
}

// RedactURL strips credentials from a URL for safe emission in findings and
// reports. Userinfo passwords become "xxxxx" (same as url.URL.Redacted);
// bare usernames are also replaced (tokens are often passed as the username).
// Known secret query parameters are replaced with "xxxxx". In input that does
// not parse as a URL with a host, a query and anything up to an "@" are
// replaced instead, as a client may still read credentials there.
func RedactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return redactUnparsed(raw)
	}
	if u.User != nil {
		if name := u.User.Username(); name != "" {
			if _, hasPass := u.User.Password(); hasPass {
				u.User = url.UserPassword(name, "xxxxx")
			} else {
				u.User = url.User("xxxxx")
			}
		}
	}
	q := u.Query()
	changed := false
	for k := range q {
		if _, secret := secretQueryKeys[strings.ToLower(k)]; secret {
			q.Set(k, "xxxxx")
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// redactUnparsed hides what may be credentials in a value that is not a
// readable URL: a query or fragment, and anything between the scheme and the
// last "@".
func redactUnparsed(raw string) string {
	tail := ""
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw, tail = raw[:i], raw[i:i+1]+"xxxxx"
	}
	at := strings.LastIndexByte(raw, '@')
	if at < 0 {
		return raw + tail
	}
	start := strings.IndexByte(raw, ':') + 1
	for start < at && (raw[start] == '/' || raw[start] == '\\') {
		start++
	}
	if start > at {
		start = 0
	}
	return raw[:start] + "xxxxx" + raw[at:] + tail
}

// Host extracts the lowercase hostname from a resolution URL.
// Returns ("", false) when the value is not an auditable registry URL.
//
// Only ASCII letters are lowercased. A client maps any other character
// through IDNA before it connects ("regİstry.example" is not
// "registry.example" to it), so folding them could make a host match one it
// is not. Violation flags a host that is not plain ASCII.
func Host(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	lower := strings.ToLower(raw)
	if skippedURL(lower) {
		return "", false
	}
	// Bare paths / relative refs are not registry resolutions.
	if !strings.Contains(lower, "://") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	host := asciiLower(u.Hostname())
	if host == "" {
		return "", false
	}
	return host, true
}

// asciiLower lowercases the ASCII letters of s and leaves every other
// character as it is.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// webURL reports whether raw is an http or https URL to a client. Clients
// parse URLs as browsers do: they drop tabs and line breaks anywhere, trim
// control characters and spaces around the value, and match the scheme in
// any case.
func webURL(raw string) bool {
	v := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, raw)
	v = strings.TrimLeft(v, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	scheme, _, found := strings.Cut(v, ":")
	if !found {
		return false
	}
	scheme = asciiLower(scheme)
	return scheme == "http" || scheme == "https"
}

// plainHost reports whether host is plain ASCII, as package managers write
// it (an internationalized name in its xn-- form).
func plainHost(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// Violation reports whether a resolved URL violates source policy.
//
// Without expectedHosts, only known public registry hosts are flagged.
// With expectedHosts, any host not in that set is flagged (after skip filters).
// A host that is not plain ASCII is always flagged: offline, it cannot be
// mapped to the host a client connects to, which may be a public registry.
// So is an http(s) URL whose host cannot be read, such as one with a
// percent-escape or a missing "//", which clients still download from.
func Violation(raw string, expectedHosts []string) (host string, public bool, ok bool) {
	host, auditable := Host(raw)
	if !auditable {
		return "", false, webURL(raw)
	}
	if !plainHost(host) {
		return host, false, true
	}
	_, isPublic := PublicHosts[host]
	if len(expectedHosts) == 0 {
		if !isPublic {
			return host, false, false
		}
		return host, true, true
	}
	for _, want := range expectedHosts {
		if host == normalizeHost(want) {
			return host, isPublic, false
		}
	}
	return host, isPublic, true
}

// NormalizeHosts parses --expected-host values into lowercase hostnames. A
// host that is not plain ASCII is an error: give an internationalized name in
// its xn-- form, as lockfiles hold it.
func NormalizeHosts(raw []string) ([]string, error) {
	var out []string
	seen := make(map[string]struct{})
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		h := normalizeHost(r)
		if h == "" || !plainHost(h) {
			return nil, &HostError{Value: r}
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out, nil
}

// HostError is an invalid --expected-host value.
type HostError struct{ Value string }

func (e *HostError) Error() string {
	return fmt.Sprintf("invalid registry host %q", e.Value)
}

func normalizeHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return asciiLower(u.Hostname())
}
