package directive

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestReviewedPolicy(t *testing.T) {
	data, err := os.ReadFile("../../tools/locationcatalog/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var groups []struct {
		Grammar, Sample, Reason string
		Names                   []string
		Alternatives            []struct {
			Sample, MinVersion string
			Edition            Edition
		}
	}
	if err = json.Unmarshal(data, &groups); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, g := range groups {
		for _, n := range g.Names {
			s, ok := Lookup(n)
			if !ok || s.DocURL == "" || seen[n] {
				t.Fatalf("unexpected policy: %s", n)
			}
			seen[n] = true
			_, err := Check(Location, n, g.Sample)
			if g.Reason != "" {
				if err != RestrictedResource && err != ManagedConflict {
					t.Errorf("%s restriction: %v", n, err)
				}
			} else if err != nil {
				t.Errorf("%s sample: %v", n, err)
			}
			for _, a := range g.Alternatives {
				form, err := Check(Location, n, a.Sample)
				if err != nil || form.MinVersion != a.MinVersion || form.Edition != a.Edition {
					t.Errorf("%s alternative: floor=%s edition=%s err=%v", n, form.MinVersion, form.Edition, err)
				}
			}
		}
	}
	for _, s := range catalog {
		if s.Direct() && !seen[s.Name] {
			t.Errorf("unreviewed: %s", s.Name)
		}
	}
}
func TestPolicyBoundaries(t *testing.T) {
	for _, tc := range []struct {
		scope       Context
		name, value string
		want        error
	}{
		{Location, "listen", "80", WrongContext}, {IfLocation, "gzip_buffers", "4 8k", WrongContext}, {LimitExcept, "deny", "all", nil}, {Types, "text/plain", "txt text", nil}, {Types, "include", "sample", RestrictedResource},
		{Location, "if", "($scheme = https)", nil}, {Location, "if", "(-f /private)", RestrictedResource}, {Location, "location", "/child/", nil},
		{Location, "access_log", "off", nil}, {Location, "access_log", "other", RestrictedResource}, {Location, "proxy_store", "off", nil}, {Location, "proxy_store", "$host", RestrictedResource},
		{Location, "proxy_pass", "http://example.test", ManagedConflict}, {Location, "proxy_ssl_verify", "off", ManagedConflict}, {Location, "include", "/private", RestrictedResource},
		{Location, "proxy_set_header", "X-Test $scheme", nil}, {Location, "proxy_set_header", "X-Test $request_body", RestrictedResource}, {Location, "proxy_set_header", "hOsT test", ManagedConflict}, {Location, "proxy_set_header", "X-Forwarded-For other", ManagedConflict},
		{Location, "proxy_set_header", "Content-Length 13", ManagedConflict}, {Location, "proxy_set_header", "Transfer-Encoding identity", ManagedConflict},
		{Location, "proxy_pass_request_body", "on", nil}, {Location, "proxy_pass_request_body", "off", ManagedConflict},
		{Location, "slice", "0", nil}, {Location, "slice", "1k", ManagedConflict},
		{Location, "proxy_set_header", "X-Test ok; break", InvalidArguments}, {Location, "proxy_set_header", "X-Test one two", InvalidArguments}, {Location, "keepalive_requests", "text", InvalidArguments},
		{Location, "return", "404", nil}, {Location, "set", "$nw_authority bad", ManagedConflict}, {Location, "perl", "private", RestrictedResource},
		{Location, "proxy_set_header", "X-Test $schemeOTHER", RestrictedResource}, {Location, "if", "($scheme ~* ^http)", nil}, {Location, "proxy_set_header", "X-Test ${scheme}OTHER", nil},
		{Location, "grpc_ssl_trusted_certificate", "@system-ca", nil}, {Location, "grpc_ssl_certificate_key", "@system-ca", RestrictedResource}, {Location, "grpc_ssl_trusted_certificate", "/private/key", RestrictedResource},
		{Location, "proxy_buffers", "10000 8m", InvalidArguments}, {Location, "fastcgi_cache_valid", "200 invalid", InvalidArguments}, {Location, "add_header", "Content-Length 123", ManagedConflict},
		{Location, "keepalive_timeout", "50ms 5ms", InvalidArguments}, {Location, "keepalive_timeout", "50ms 5s", nil}, {Location, "types_hash_max_size", "4k", InvalidArguments}, {Location, "expires", "modified -1h", nil}, {Location, "expires", "@25h", InvalidArguments}, {Location, "proxy_cookie_flags", "session", InvalidArguments},
		{Location, "set", "$nw_user_b $nw_user_a$nw_user_a", RestrictedResource}, {Location, "set", "$nw_user_b $scheme", nil}, {Location, "proxy_method", "CONNECT", ManagedConflict}, {Location, "proxy_buffers", "1 8k", InvalidArguments},
	} {
		_, err := Check(tc.scope, tc.name, tc.value)
		if err != tc.want {
			t.Errorf("%s in %v: got %v want %v", tc.name, tc.scope, err, tc.want)
		}
	}
}

func TestTypedArgumentParts(t *testing.T) {
	s, err := Check(Location, "proxy_set_header", `X-Example "via ${scheme}X"`)
	if err != nil {
		t.Fatal(err)
	}
	parts := s.Args[1].Parts
	if s.Merge != Keyed || s.Key != "proxy_set_header:x-example" || len(parts) != 3 || parts[0] != (Part{Text: "via "}) || parts[1] != (Part{Text: "scheme", Variable: true}) || parts[2] != (Part{Text: "X"}) {
		t.Fatalf("lost literal/variable boundaries: %+v", s)
	}
}

func TestReviewedTargetForms(t *testing.T) {
	for _, tc := range []struct {
		n, v string
		ok   bool
	}{
		{"return", "HTTP://example.test/", false}, {"rewrite", "^/old HtTpS://example.test/new", false}, {"return", "0302 private", false}, {"return", "0302 https://example.test/", true},
		{"proxy_cookie_flags", "session secure httponly samesite=lax", true}, {"proxy_cookie_flags", "session secure httponly samesite=lax nosecure", false}, {"keepalive_disable", "msie6 safari msie6", false},
		{"gzip_disable", `'MSIE [4-6]\.'`, true}, {"if", `($scheme ~ ^(http|https)[0-9]?\.)`, true}, {"gzip_disable", `^(ab+)+$`, false}, {"gzip_disable", `(?=hello)`, false}, {"gzip_disable", `"^a{1,1000}$"`, false},
		{"gzip_types", "*", true}, {"default_type", "*", false}, {"proxy_cache_use_stale", "http_502 http_504", true}, {"fastcgi_cache_use_stale", "http_502", false},
		{"client_body_timeout", "1m30s", true}, {"client_body_timeout", "1s3m", false}, {"client_body_timeout", "7d1s", false}, {"expires", "modified -1h30m", true}, {"keepalive_timeout", "30s 1s5ms", false},
		{"proxy_redirect", "https://example.test/ /", true}, {"proxy_redirect", "https://example.test/ //other.test/", false}, {"rewrite", "^/old /local", false},
	} {
		s, err := Check(Location, tc.n, tc.v)
		if (err == nil) != tc.ok {
			t.Errorf("%s %s: %v", tc.n, tc.v, err)
		}
		if tc.n == "return" && tc.ok && err == nil && (s.Args[0].Text != "302" || s.Args[1].Kind != "externalURL") {
			t.Errorf("redirect was not typed canonically: %+v", s)
		}
	}
}

func TestReviewedVersionFloors(t *testing.T) {
	for _, tc := range []struct{ n, v, floor string }{{"proxy_limit_rate", "4k", ""}, {"proxy_limit_rate", "$server_port", "1.27.0"}, {"fastcgi_limit_rate", "$proxy_port", "1.27.0"}, {"limit_rate_after", "$server_port", "1.17.0"}, {"auth_jwt_key_cache", "1m refresh_on_miss", "1.31.8"}} {
		s, e := Check(Location, tc.n, tc.v)
		if e != nil || s.MinVersion != tc.floor {
			t.Errorf("%s %s: version=%s err=%v", tc.n, tc.v, s.MinVersion, e)
		}
	}
	if _, err := Check(Location, "proxy_limit_rate", "$request_body"); err != RestrictedResource {
		t.Errorf("version alternative expanded unsafe variable: %v", err)
	}
}

func TestRegexBranchBudget(t *testing.T) {
	nine := "(aa|bb|cc|dd|ee|ff|gg|hh|ii)"
	eight := "(a|b|c|d|e|f|g|h)"
	for _, tc := range []struct {
		p  string
		ok bool
	}{{nine, true}, {strings.Repeat("a??", 7), true}, {nine + nine, true}, {nine + nine + nine, false}, {strings.Repeat("(a|b)", 7), true}, {strings.Repeat("(a|b)", 8), false}, {eight + eight + "(x|y)", true}, {eight + eight + "(x|y)?", false}, {"(" + nine + "|" + nine + ")?", true}, {strings.Repeat("a?", 100), false}} {
		if _, err := Check(Location, "gzip_disable", tc.p); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.p, err)
		}
	}
}

func TestRegexClassPathBudget(t *testing.T) {
	// Each class matches one character. Its punctuation is never a branch,
	// quantifier, group, or the end of the surrounding expression.
	for _, class := range []string{`[[:space:])|?]`, `[])(?|]`, `[^])|?]`, `[\])|?]`, `[[:digit:][:space:])|?]`} {
		for _, tc := range []struct {
			pattern string
			ok      bool
		}{{class, true}, {strings.Repeat(class+"?", 7), true}, {strings.Repeat(class+"?", 8), false}, {strings.Repeat(class, 10), true}} {
			if _, err := Check(Location, "gzip_disable", tc.pattern); (err == nil) != tc.ok {
				t.Errorf("gzip_disable %q: %v", tc.pattern, err)
			}
		}
	}
	for _, bad := range []string{`[[:space:]`, `[]`, `[\]`, `[[:bogus:])]`, `(?i)foo`} {
		if _, err := Check(Location, "gzip_disable", bad); err != InvalidArguments {
			t.Errorf("invalid pattern %q: %v", bad, err)
		}
	}
}
func TestCommercialRetryAvailability(t *testing.T) {
	for _, tc := range []struct {
		name, value, version string
		edition              Edition
	}{{"tunnel_next_upstream", "error denied", "", Commercial}, {"tunnel_next_upstream", "error timeout", "", ""}, {"proxy_next_upstream", "denied", "1.29.3", Commercial}, {"proxy_limit_rate", "$status", "1.27.0", ""}} {
		s, err := Check(Location, tc.name, tc.value)
		if err != nil || s.Edition != tc.edition || s.MinVersion != tc.version {
			t.Errorf("%s %s: edition=%q version=%q err=%v", tc.name, tc.value, s.Edition, s.MinVersion, err)
		}
	}
	if _, err := Check(Location, "tunnel_pass", "example.test:443"); err != ManagedConflict {
		t.Fatalf("managed tunnel handler: %v", err)
	}
}
