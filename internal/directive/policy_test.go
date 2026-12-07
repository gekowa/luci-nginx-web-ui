package directive

import (
	"encoding/json"
	"os"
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
