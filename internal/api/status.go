package api

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"luci-nginx-web-ui/internal/acme"
	"luci-nginx-web-ui/internal/nginx"
)

// Do not forward arbitrary filesystem errors, typed decoder errors, stderr,
// or private state as a diagnostic. Only operator-safe component messages and
// their strictly formatted object IDs are public, including rollback failures.
var qualifiedDiagnostic = regexp.MustCompile(`^(?:certificate [A-Za-z0-9][A-Za-z0-9_-]{0,63} is unavailable|stream rule [A-Za-z0-9][A-Za-z0-9_-]{0,63} requires (?:matching )?nginx-mod-stream|site [A-Za-z0-9][A-Za-z0-9_-]{0,63}: missing immutable certificate material)$`)

func diagnostic(s string) string {
	if s == "" {
		return ""
	}
	if before, after, ok := strings.Cut(s, "; confirmed runtime recovery failed: "); ok {
		return diagnostic(before) + "; confirmed runtime recovery failed: " + diagnostic(after)
	}
	if cause, ok := strings.CutSuffix(s, "; could not stop unconfirmed instance"); ok {
		return diagnostic(cause) + "; could not stop unconfirmed instance"
	}
	if strings.Contains(s, "\n") {
		var parts []string
		for _, line := range strings.Split(s, "\n") {
			v := diagnostic(line)
			if len(parts) == 0 || parts[len(parts)-1] != v {
				parts = append(parts, v)
			}
		}
		return strings.Join(parts, "; ")
	}
	if head, tail, ok := strings.Cut(s, ": "); ok {
		if head == "certificate leaf" || head == "certificate chain" || strings.HasPrefix(head, "certificate ") && idPattern.MatchString(strings.TrimPrefix(head, "certificate ")) {
			return head + ": " + diagnostic(tail)
		}
	}
	switch s {
	case "draft revision conflict", "draft revision exhausted", "saved draft is invalid",
		"cannot read validated draft", "no confirmed generation", "generation is active; old files could not be cleaned",
		"cannot control named proxy instance via procd", "cannot access private deployment state",
		"cannot establish draft certificate references", "cannot prepare private nginx runtime",
		"private nginx log receiver unavailable", "cannot inspect nginx build configuration",
		"nginx build configuration missing", "unsupported nginx build option encoding",
		"ambiguous nginx build configuration", "ambiguous nginx module exclusions", "cannot durably restore confirmed selection",
		"nginx could not bind candidate listener", "nginx listener address is not available", "nginx could not resolve configured backend",
		"nginx rejected candidate configuration", "new connection did not confirm nginx generation",
		"confirmed configuration no longer matches nginx build; explicitly enable last", "named proxy did not stop",
		"unexpected private generation socket", "private generation socket is still accepting",
		"cannot verify stale generation socket", "cannot reclaim stale generation socket",
		"cannot establish UDP listener ownership", "UDP endpoint already belongs to another socket",
		"cannot import production material into a staging ID", "certificate is referenced by sites",
		"certificate is referenced by a pending job", "invalid certificate ID", "invalid TLS certificate chain",
		"invalid or mismatched TLS private key", "invalid or uncovered TLS domain name",
		"cannot access private certificate repository", "certificate ID already reserved",
		"cannot reserve unused certificate ID", "certificate ID is already referenced",
		"invalid or unavailable DNS credentials", "private ACME storage unavailable",
		"certificate operation in progress", "invalid certificate domain names", "CA rate limit in effect",
		"ACME certificate capacity reached (128); remove a certificate before requesting another",
		"not a managed ACME certificate", "invalid certificate action", "certificate retry backoff in effect",
		"action incompatible with certificate material", "unknown certificate job", "imported certificates cannot renew",
		"file does not exist", "context canceled", "context deadline exceeded":
		return s
	}
	if qualifiedDiagnostic.MatchString(s) {
		return s
	}
	return "private operation failed"
}
func executable(p string) bool {
	st, e := os.Stat(p)
	return e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0
}

type capabilities struct {
	Nginx   bool `json:"nginx"`
	TLS     bool `json:"tls"`
	Stream  bool `json:"stream"`
	ACME    bool `json:"acme"`
	DNSHook bool `json:"dnsHook"`
}

func components(parent context.Context, l nginx.Layout) capabilities {
	const bin = "/usr/sbin/nginx"
	v := capabilities{Nginx: executable(bin), ACME: executable(acme.ClientBinary), DNSHook: executable(acme.HookBinary)}
	if !v.Nginx {
		return v
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, bin, "-V").CombinedOutput()
	if e != nil {
		return v
	}
	_, args, _ := strings.Cut(string(b), "configure arguments:")
	self := l.StreamBuiltin
	for _, opt := range strings.Fields(args) {
		if opt == "--with-http_ssl_module" {
			v.TLS = true
		}
	}
	// Check ABI with the actual binary. No HTTP block, backend, Nginx service
	// command, default PID/log/temp paths, or business listener is involved.
	directives := "pid /dev/null; error_log /dev/null; events {} stream {}"
	if !self {
		if l.StreamModule == "" {
			return v
		}
		directives = "load_module " + l.StreamModule + "; " + directives
	}
	f, e := os.CreateTemp(filepath.Dir(l.PID), ".check-stream-*")
	if e != nil {
		return v
	}
	defer os.Remove(f.Name())
	_, writeErr := f.WriteString(directives)
	if closeErr := f.Close(); writeErr != nil || closeErr != nil {
		return v
	}
	v.Stream = exec.CommandContext(ctx, bin, "-p", l.Prefix, "-e", "/dev/null", "-c", f.Name(), "-t").Run() == nil
	return v
}
