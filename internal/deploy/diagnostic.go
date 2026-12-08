package deploy

import (
	"regexp"
	"strings"

	"luci-nginx-web-ui/internal/directive"
)

// Do not forward arbitrary filesystem errors, typed decoder errors, stderr,
// or private state as a diagnostic. Only operator-safe component messages and
// their strictly formatted object IDs are public, including rollback failures.
var qualifiedDiagnostic = regexp.MustCompile(`^(?:certificate [A-Za-z0-9][A-Za-z0-9_-]{0,63} is unavailable|stream rule [A-Za-z0-9][A-Za-z0-9_-]{0,63} requires (?:matching )?nginx-mod-stream|site [A-Za-z0-9][A-Za-z0-9_-]{0,63}: missing immutable certificate material)$`)

// PublicMessage is the allowlist shared by deployment persistence and RPC.
func PublicMessage(s string) string {
	return safeMessage(s, "; ")
}

// Persist joined components with their original line boundary. Existing
// atomic messages can contain semicolons, so the display string is not a
// serialization format. Revalidate each component when reading the record.
func safeMessage(s, separator string) string {
	if s == "" {
		return ""
	}
	if before, after, ok := strings.Cut(s, "; confirmed runtime recovery failed: "); ok {
		return safeMessage(before, separator) + "; confirmed runtime recovery failed: " + safeMessage(after, separator)
	}
	if cause, ok := strings.CutSuffix(s, "; could not stop unconfirmed instance"); ok {
		return safeMessage(cause, separator) + "; could not stop unconfirmed instance"
	}
	if strings.Contains(s, "\n") {
		var parts []string
		for _, line := range strings.Split(s, "\n") {
			v := safeMessage(line, separator)
			if len(parts) == 0 || parts[len(parts)-1] != v {
				parts = append(parts, v)
			}
		}
		return strings.Join(parts, separator)
	}
	if head, tail, ok := strings.Cut(s, ": "); ok {
		if head == "certificate leaf" || head == "certificate chain" || strings.HasPrefix(head, "certificate ") && identifier.MatchString(strings.TrimPrefix(head, "certificate ")) {
			return head + ": " + safeMessage(tail, separator)
		}
	}
	if directive.Code(s).Public() {
		return s
	}
	switch s {
	case "draft revision conflict", "draft revision exhausted", "saved draft is invalid",
		"cannot read validated draft", "no confirmed generation", "generation is active; old files could not be cleaned",
		"cannot control named proxy instance via procd", "cannot access private deployment state",
		"cannot establish draft certificate references", "cannot prepare private nginx runtime",
		"private nginx log receiver unavailable", "cannot inspect nginx build configuration",
		"cannot run private nginx configuration check",
		"generated configuration exceeds size limit",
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

