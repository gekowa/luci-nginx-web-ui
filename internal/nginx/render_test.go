package nginx

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/directive"
	"luci-nginx-web-ui/internal/model"
)

func TestLocationRuleOrder(t *testing.T) {
	c := model.DefaultConfig()
	ep := model.Endpoint{Host: "127.0.0.1", Port: 8081}
	path := model.PathRule{Prefix: "/only/", Scheme: "http", Backend: ep, ExtraParams: []model.HTTPParam{
		{Name: "deny", Value: "all"}, {Name: "proxy_cookie_domain", Value: "off"},
	}}
	c.Sites = []model.Site{{ID: "one", Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Enabled: true,
		Paths: []model.PathRule{path}, ExtraParams: []model.HTTPParam{
			{Name: "allow", Value: "127.0.0.1"}, {Name: "deny", Value: "192.0.2.1"}, {Name: "allow", Value: "192.0.2.2"},
			{Name: "proxy_cookie_domain", Value: "example.org example.test"},
			{Name: "grpc_ssl_trusted_certificate", Value: "@system-ca"},
		}}}
	layout := NewLayout("/var/run/nginx-webui")
	live, check, err := RenderCandidate(c, nil, layout, "g1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{live, check} {
		conf := string(data)
		start := strings.Index(conf, "location ^~ /only/ {")
		last := start
		for _, line := range []string{"allow 127.0.0.1;", "deny 192.0.2.1;", "allow 192.0.2.2;", "grpc_ssl_trusted_certificate " + layout.TrustedCA + ";", "deny all;", "proxy_cookie_domain off;"} {
			i := strings.Index(conf, line)
			if i <= last || strings.Count(conf, line) != 1 {
				t.Fatalf("misplaced or duplicated %q", line)
			}
			last = i
		}
		if strings.Contains(conf, "example.org") || strings.Contains(conf, "@system-ca") {
			t.Fatal("unmerged rule or unresolved resource")
		}
	}
	if strings.Contains(string(check), layout.Prefix) {
		t.Fatal("check twin uses live output paths")
	}
	c.Sites[0].Paths[0].ExtraParams = []model.HTTPParam{{Name: "proxy_set_header", Value: "Host example.test"}}
	_, _, err = RenderCandidate(c, nil, layout, "g1", nil)
	var pos *model.DirectiveError
	if !errors.As(err, &pos) || pos.Code != directive.ManagedConflict || pos.SiteIndex != 0 || pos.PathIndex != 0 || len(pos.RowPath) != 1 || pos.RowPath[0] != 0 {
		t.Fatal("missing managed-field error location", err)
	}
}

func TestLocationMergedTypeConflict(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Enabled: true}
	s.ExtraParams = []model.HTTPParam{{Name: "types", Children: []model.HTTPParam{{Name: "text/plain", Value: "txt"}}}}
	s.Paths = []model.PathRule{
		{Prefix: "/z", Scheme: "http", Backend: s.Listen},
		{Prefix: "/", Scheme: "http", Backend: s.Listen, ExtraParams: []model.HTTPParam{{Name: "types", Children: []model.HTTPParam{
			{Name: "image/jpeg", Value: "jpg"}, {Name: "text/html", Value: "Txt"},
		}}}},
	}
	c.Sites = []model.Site{s}
	live, check, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
	var pos *model.DirectiveError
	if len(live) != 0 || len(check) != 0 || !errors.As(err, &pos) || pos.Code != directive.ManagedConflict ||
		pos.SiteIndex != 0 || pos.PathIndex != 1 || len(pos.RowPath) != 2 || pos.RowPath[0] != 0 || pos.RowPath[1] != 1 {
		t.Fatal("overlapping site and path MIME tables did not identify the conflicting entry", err)
	}
}

func TestLocationProjectionBounds(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Enabled: true}
	for i := 0; i < 40; i++ {
		s.Paths = append(s.Paths, model.PathRule{Prefix: fmt.Sprintf("/p%d/", i), Scheme: "http", Backend: s.Listen})
		s.ExtraParams = append(s.ExtraParams, model.HTTPParam{Name: "proxy_set_header", Value: fmt.Sprintf("X-%d %s", i, strings.Repeat("a", 2048))})
	}
	c.Sites = []model.Site{s}
	_, _, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
	var pos *model.DirectiveError
	if !errors.As(err, &pos) || pos.SiteIndex != 0 || pos.Code != directive.InvalidBlock {
		t.Fatalf("unbounded projection: %v", err)
	}
}

func TestLocationTokenBounds(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Enabled: true}
	s.Paths = []model.PathRule{{Prefix: "/", Scheme: "http", Backend: s.Listen}}
	s.ExtraParams = []model.HTTPParam{{Name: "proxy_set_header", Value: "X-Variable " + strings.Repeat("$host", 810)}}
	c.Sites = []model.Site{s}
	b, err := Render(c, nil, NewLayout("/var/run/nginx-webui"), "g1")
	if err != nil || !strings.Contains(string(b), strings.Repeat("$host", 810)) {
		t.Fatal("representable variable token expanded past lexer limit", err)
	}
	c.Sites[0].Paths[0].ExtraParams = []model.HTTPParam{{Name: "if", Value: "($scheme)", Children: []model.HTTPParam{{Name: "add_header", Value: "X-Ok ok"}}},
		{Name: "location", Value: "/nested", Children: []model.HTTPParam{{Name: "proxy_set_body", Value: strings.Repeat("a", 4096)}}}}
	_, _, err = RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
	var pos *model.DirectiveError
	if !errors.As(err, &pos) || pos.Code != directive.InvalidArguments || pos.PathIndex != 0 || len(pos.RowPath) != 2 || pos.RowPath[0] != 1 || pos.RowPath[1] != 0 {
		t.Fatalf("missing oversized token location: %v", err)
	}
}

func TestLocationExclusiveModes(t *testing.T) {
	site := []model.HTTPParam{{Name: "image_filter", Value: "rotate 90"}, {Name: "image_filter", Value: "resize 10 20"}}
	for _, tc := range []struct {
		parent, local []model.HTTPParam
		want          string
	}{
		{site, []model.HTTPParam{{Name: "image_filter", Value: "crop 30 40"}}, "      image_filter rotate 90;\n      image_filter crop 30 40;\n"},
		{site, []model.HTTPParam{{Name: "image_filter", Value: "off"}}, "      image_filter off;\n"},
		{[]model.HTTPParam{{Name: "image_filter", Value: "off"}}, site, "      image_filter rotate 90;\n      image_filter resize 10 20;\n"},
	} {
		rows, err := effectiveLocationParams(tc.parent, tc.local)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := writeLocationParams(&b, rows, NewLayout("/var/run/nginx-webui")); err != nil || b.String() != tc.want {
			t.Fatalf("mode merge: %q, %v", b.String(), err)
		}
	}
}

func TestLocationUnavailableOwners(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Enabled: true}
	s.Paths = []model.PathRule{{Prefix: "/", Scheme: "http", Backend: s.Listen}}
	c.Sites = []model.Site{s}
	for _, tc := range []struct {
		name, value string
		code        directive.Code
	}{
		{"auth_basic", "members", directive.RestrictedResource}, {"js_var", "$nw_user_test", directive.ManagedConflict},
		{"proxy_cache_purge", "1", directive.ManagedConflict}, {"fastcgi_cache_purge", "1", directive.ManagedConflict},
		{"uwsgi_cache_purge", "1", directive.ManagedConflict}, {"scgi_cache_purge", "1", directive.ManagedConflict},
	} {
		c.Sites[0].Paths[0].ExtraParams = []model.HTTPParam{{Name: tc.name, Value: tc.value}}
		_, _, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
		var pos *model.DirectiveError
		if !errors.As(err, &pos) || pos.Code != tc.code || pos.SiteIndex != 0 || pos.PathIndex != 0 || len(pos.RowPath) != 1 || pos.RowPath[0] != 0 {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestLocationMethodPhaseConflict(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Enabled: true}
	s.ExtraParams = []model.HTTPParam{{Name: "limit_except", Value: "GET", Children: []model.HTTPParam{{Name: "deny", Value: "all"}}}}
	s.Paths = []model.PathRule{{Prefix: "/", Scheme: "http", Backend: s.Listen, ExtraParams: []model.HTTPParam{
		{Name: "location", Value: "/child", Children: []model.HTTPParam{{Name: "if", Value: "($scheme)", Children: []model.HTTPParam{{Name: "return", Value: "200 ok"}}}}},
	}}}
	c.Sites = []model.Site{s}
	_, _, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
	var pos *model.DirectiveError
	if !errors.As(err, &pos) || pos.Code != directive.ManagedConflict || pos.PathIndex != 0 || len(pos.RowPath) != 3 || pos.RowPath[0] != 0 || pos.RowPath[1] != 0 || pos.RowPath[2] != 0 {
		t.Fatal("rewrite response precedes the inherited method gate", err)
	}
}

func TestLocationNativePhaseConflicts(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Enabled: true, Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}}
	s.Paths = []model.PathRule{{Prefix: "/", Scheme: "http", Backend: s.Listen}}
	for _, tc := range []struct {
		parent, child model.HTTPParam
		path          int
		coords        []int
	}{
		{model.HTTPParam{Name: "return", Value: "200 ok"}, model.HTTPParam{Name: "deny", Value: "all"}, -1, []int{0}},
		{model.HTTPParam{Name: "deny", Value: "all"}, model.HTTPParam{Name: "if", Value: "($scheme)", Children: []model.HTTPParam{{Name: "return", Value: "200 ok"}}}, 0, []int{0, 0, 0}},
		{model.HTTPParam{Name: "return", Value: "204"}, model.HTTPParam{Name: "auth_require", Value: "$scheme"}, -1, []int{0}},
		{model.HTTPParam{Name: "auth_require", Value: "$scheme"}, model.HTTPParam{Name: "if", Value: "($scheme)", Children: []model.HTTPParam{{Name: "rewrite", Value: "^/old https://example.test/new redirect"}}}, 0, []int{0, 0, 0}},
		{model.HTTPParam{Name: "limit_except", Value: "GET", Children: []model.HTTPParam{{Name: "allow", Value: "127.0.0.1"}}}, model.HTTPParam{Name: "set", Value: "$nw_user_mode active"}, 0, []int{0, 0}},
	} {
		s.ExtraParams = []model.HTTPParam{tc.parent}
		s.Paths[0].ExtraParams = []model.HTTPParam{{Name: "location", Value: "/child", Children: []model.HTTPParam{tc.child}}}
		c.Sites = []model.Site{s}
		live, check, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
		var pos *model.DirectiveError
		if len(live) != 0 || len(check) != 0 || !errors.As(err, &pos) || pos.Code != directive.ManagedConflict || pos.SiteIndex != 0 || pos.PathIndex != tc.path || !slices.Equal(pos.RowPath, tc.coords) {
			t.Errorf("%s/%s: expected originating row, got %v", tc.parent.Name, tc.child.Name, err)
		}
	}
}

func TestLocationAuthorizationPhasesIndependent(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Enabled: true, Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}}
	s.Paths = []model.PathRule{{Prefix: "/", Scheme: "http", Backend: s.Listen}}
	s.ExtraParams = []model.HTTPParam{{Name: "auth_require", Value: "$scheme"}, {Name: "location", Value: "/child", Children: []model.HTTPParam{{Name: "set", Value: "$nw_user_mode active"}}}}
	c.Sites = []model.Site{s}
	live, check, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range [][]byte{live, check} {
		if strings.Count(string(out), "auth_require $scheme;") != 1 || !strings.Contains(string(out), "set $nw_user_mode active;") {
			t.Fatal("non-terminating rewrite must coexist with native inherited authorization")
		}
	}
	s.ExtraParams = []model.HTTPParam{{Name: "auth_basic", Value: "off"}, {Name: "auth_request", Value: "off"}, {Name: "auth_jwt", Value: "off"}, {Name: "auth_jwt_require", Value: "$scheme"}, {Name: "satisfy", Value: "any"}, {Name: "return", Value: "204"}}
	c.Sites[0] = s
	live, check, err = RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
	if err != nil || !strings.Contains(string(live), "return 204;") || !strings.Contains(string(check), "return 204;") {
		t.Fatal("inactive access-module settings must not block an early response", err)
	}
}

func TestLocationNativeHeaderModes(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Enabled: true, Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}}
	s.Paths = []model.PathRule{{Prefix: "/", Scheme: "http", Backend: s.Listen}}
	s.ExtraParams = []model.HTTPParam{{Name: "add_header", Value: "X-Parent one"}, {Name: "add_trailer", Value: "X-Trailer one"},
		{Name: "location", Value: "/child/", Children: []model.HTTPParam{{Name: "add_header_inherit", Value: "off"}, {Name: "add_trailer_inherit", Value: "merge"}, {Name: "add_header", Value: "X-Local local"}, {Name: "add_trailer", Value: "X-Child two"}, {Name: "location", Value: "/child/deep/"}}}}
	c.Sites = []model.Site{s}
	live, check, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range [][]byte{live, check} {
		for _, line := range []string{"add_header X-Parent one;", "add_trailer X-Trailer one;", "add_header_inherit off;", "add_trailer_inherit merge;", "add_trailer X-Child two;"} {
			if strings.Count(string(out), line) != 1 {
				t.Errorf("replayed or missing native directive %s", line)
			}
		}
		_, shim, ok := strings.Cut(string(out), "location = /child/deep {")
		shim, _, _ = strings.Cut(shim, "location /child/deep/ {")
		if !ok || !strings.Contains(shim, "add_header X-Local local;") || strings.Contains(shim, "add_trailer X-Child two;") || strings.Count(string(out), "add_header X-Local local;") != 2 {
			t.Error("parent-mirroring exact scope lost local off-mode metadata or replayed merge-mode rows")
		}
	}
}

func TestLocationAmbiguousSlashlessOwner(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Enabled: true, Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}}
	s.Paths = []model.PathRule{{Prefix: "/", Scheme: "http", Backend: s.Listen, ExtraParams: []model.HTTPParam{
		{Name: "location", Value: "/a", Children: []model.HTTPParam{{Name: "add_header", Value: "X-Middle one"}, {Name: "location", Value: "/ab", Children: []model.HTTPParam{{Name: "add_header", Value: "X-Leaf two"}}}}},
		{Name: "location", Value: "/abc/"},
	}}}
	c.Sites = []model.Site{s}
	_, _, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1", nil)
	var pos *model.DirectiveError
	if !errors.As(err, &pos) || pos.Code != directive.ManagedConflict || pos.PathIndex != 0 || !slices.Equal(pos.RowPath, []int{1}) {
		t.Fatal("cannot mirror several native ancestors at a synthetic sibling", err)
	}
}

func TestRenderRejectsUnsafeInputs(t *testing.T) {
	layout := NewLayout("/var/run/nginx-webui")
	c := model.DefaultConfig()
	for _, gen := range []string{"", "$request_uri", "x;\nerror_log stderr"} {
		if _, err := Render(c, nil, layout, gen); err == nil {
			t.Errorf("accepted generation %q", gen)
		}
	}
	s := model.Site{ID: "a", Enabled: true, Domains: []string{"one.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 10443}, TLS: true, CertificateID: "cert"}
	c.Sites = []model.Site{s}
	if _, err := Render(c, nil, layout, "v1"); err == nil {
		t.Fatal("rendered without immutable certificate")
	}
	bad := map[string]cert.Material{"cert": {ID: "other", Version: "v1", ChainPath: "/cert/a", KeyPath: "/cert/b"}}
	if _, err := Render(c, bad, layout, "v1"); err == nil {
		t.Fatal("accepted wrong certificate ID")
	}
	c.Sites[0].Redirect = &model.Endpoint{Host: "127.0.0.1", Port: 65536}
	valid := map[string]cert.Material{"cert": {ID: "cert", Version: "v1", ChainPath: "/cert/a", KeyPath: "/cert/b"}}
	if _, err := Render(c, valid, layout, "v1"); err == nil {
		t.Fatal("accepted invalid redirect")
	}
}

func TestValidationListenersPreserveGroups(t *testing.T) {
	l := NewLayout("/var/run/nginx-webui")
	c := model.DefaultConfig()
	ep := model.Endpoint{Host: "::", Port: 443}
	red := model.Endpoint{Host: "::", Port: 80}
	for _, name := range []string{"one", "two"} {
		c.Sites = append(c.Sites, model.Site{ID: name, Enabled: true, Domains: []string{name + ".test"}, Listen: ep, Redirect: &red, TLS: true, CertificateID: "cert"})
	}
	stream := model.Endpoint{Host: "127.0.0.1", Port: 23456}
	for _, p := range []string{"tcp", "udp"} {
		c.Streams = append(c.Streams, model.Stream{ID: p, Enabled: true, Protocol: p, Listen: stream, Backend: model.Endpoint{Host: "127.0.0.1", Port: 34567}, TimeoutSeconds: 30})
	}
	m := map[string]cert.Material{"cert": {ID: "cert", Version: "v1", ChainPath: "/cert/chain", KeyPath: "/cert/key"}}
	live, check, err := RenderCandidate(c, m, l, "gen", nil)
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string]string{}
	liveLines := strings.Split(string(live), "\n")
	for i, line := range strings.Split(string(check), "\n") {
		b := strings.Fields(line)
		if len(b) < 2 || b[0] != "listen" {
			continue
		}
		a := strings.Fields(liveLines[i])
		value := strings.TrimSuffix(b[1], ";")
		if !strings.HasPrefix(value, "unix:") || strings.Contains(value, "/") || strings.Contains(line, "ipv6only") {
			t.Fatalf("unsafe validation endpoint %q", line)
		}
		identity := strings.TrimSuffix(a[1], ";")
		if strings.Contains(line, " udp ") {
			identity += " udp"
		}
		if last := groups[value]; last != "" && last != identity {
			t.Fatalf("collapsed %s and %s", identity, last)
		}
		groups[value] = identity
	}
	if len(groups) != 5 {
		t.Fatalf("expected probe, TLS group, redirect group and two distinct streams, got %v", groups)
	}
	if !strings.Contains(string(check), "ssl_certificate /cert/chain;") || !strings.Contains(string(check), " udp reuseport;") || !strings.Contains(string(check), "load_module "+l.StreamModule+";") || !strings.Contains(string(check), "proxy_pass 127.0.0.1:34567;") {
		t.Fatal("validation dropped real TLS, dynamic Stream or backend configuration")
	}
}

func TestLogBound(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	out, err := openBounded(path, 180)
	if err != nil {
		t.Fatal(err)
	}
	defer out.file.Close()
	for i := 0; i < 50; i++ {
		if err := out.append("access 201\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := out.append("access 499\n"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 180 || !strings.HasSuffix(string(b), "access 499\n") {
		t.Fatalf("bounded recent log: %q, %v", b, err)
	}
}

func TestTempModuleIsolation(t *testing.T) {
	for _, tc := range []struct{ flags, absent string }{
		{"", ""},
		{"--without-http_scgi_module", "scgi"},
		{"--without-http_uwsgi_module --with-cc-opt='-O2 --without-http_fastcgi_module -g'", "uwsgi"},
		{"--without-http_fastcgi_module --without-http_uwsgi_module --without-http_scgi_module", "fastcgi uwsgi scgi"},
	} {
		l := NewLayout("/var/run/nginx-webui")
		if err := l.readBuildOptions("nginx version: nginx/1.25.0\nconfigure arguments: " + tc.flags + "\n"); err != nil {
			t.Fatal(err)
		}
		b, err := Render(model.DefaultConfig(), nil, l, "v1")
		if err != nil {
			t.Fatal(err)
		}
		for _, mod := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
			directive := mod + "_temp_path "
			if strings.Contains(" "+tc.absent+" ", " "+mod+" ") {
				if strings.Contains(string(b), directive) {
					t.Errorf("%q: directive for absent %s module", tc.flags, mod)
				}
			} else if !strings.Contains(string(b), directive+l.TempDir+"/"+mod+";") {
				t.Errorf("%q: %s could use compiled-in temp path", tc.flags, mod)
			}
		}
	}
}

func TestAmbiguousBuildOptionsFailClosed(t *testing.T) {
	for _, opts := range []string{
		"--build='SDK 'compatible with --without-http_fastcgi_module builds''",
		"--build='SDK ' --without-http_fastcgi_module --with-cc-opt=' compatible'",
		"--build=SDK\u00a0--without-http_fastcgi_module",
		"--build=SDK\v--without-http_fastcgi_module",
		"--build=SDK\xff --without-http_fastcgi_module",
		"--without-http_fastcgi_module\nunexpected continuation",
	} {
		l := NewLayout("/var/run/nginx-webui")
		// Re-inspecting a different binary must not retain an earlier exclusion.
		if err := l.readBuildOptions("nginx\nconfigure arguments: --without-http_fastcgi_module"); err != nil {
			t.Fatal(err)
		}
		if err := l.readBuildOptions("nginx\nconfigure arguments: " + opts); err == nil {
			t.Error("accepted ambiguous build label")
		}
		b, err := Render(model.DefaultConfig(), nil, l, "v1")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "fastcgi_temp_path "+l.TempDir+"/fastcgi;") {
			t.Error("lost private FastCGI temp path")
		}
	}
}

func TestDirectiveBuildEvidence(t *testing.T) {
	c := model.DefaultConfig()
	ep := model.Endpoint{Host: "127.0.0.1", Port: 8080}
	c.Sites = []model.Site{{ID: "test", Enabled: true, Domains: []string{"fixture.invalid"}, Listen: ep, Paths: []model.PathRule{{Prefix: "/", Scheme: "http", Backend: ep}}}}
	for _, tc := range []struct{ build, flags, name, value, reason string; want directive.Code }{
		{"1.25.0", "--without-http_access_module", "deny", "all", `unknown directive "deny"`, directive.ModuleUnavailable},
		{"1.25.0", "", "http2_chunk_size", "4k", `unknown directive "http2_chunk_size"`, directive.ModuleUnavailable},
		{"1.25.0", "--with-http_v2_module", "http2_chunk_size", "4k", `unknown directive "http2_chunk_size"`, directive.CandidateRejected},
		{"1.25.0", "--with-cc-opt='-g --without-http_access_module -O2'", "deny", "all", `unknown directive "deny"`, directive.CandidateRejected},
		{"1.30.0", "--with-http_image_filter_module", "image_filter_buffer", "517k", `unknown directive "image_filter_buffer"`, directive.CandidateRejected},
		{"1.30.0", "", "add_header_inherit", "merge", `unknown directive "add_header_inherit"`, directive.CandidateRejected},
		{"vendor", "", "add_header_inherit", "merge", `unknown directive "add_header_inherit"`, directive.CandidateRejected},
		{"1.25.0", "", "keepalive_min_timeout", "1s", `unknown directive "keepalive_min_timeout"`, directive.VersionUnavailable},
		{"1.27.4", "", "keepalive_min_timeout", "1s", `unknown directive "keepalive_min_timeout"`, directive.CandidateRejected},
		{"1.25.0", "", "keepalive_min_timeout", "1s", `unknown directive "keepalive_timeout"`, directive.CandidateRejected},
		{"1.25.0", "", "early_hints", "1", `unknown directive "early_hints"`, directive.VersionUnavailable},
		{"1.25.0", "", "proxy_pass_trailers", "on", `unknown directive "proxy_pass_trailers"`, directive.VersionUnavailable},
		{"1.25.0", "", "js_engine", "qjs", `unknown directive "js_engine"`, directive.CandidateRejected},
		{"1.25.0", "", "proxy_request_dynamic", "on", `unknown directive "proxy_request_dynamic"`, directive.CandidateRejected},
		{"1.30.0", "", "proxy_next_upstream", "denied", `invalid value "denied"`, directive.CandidateRejected},
		{"1.22.1", "", "proxy_limit_rate", "$server_port", `unknown directive "proxy_limit_rate"`, directive.CandidateRejected},
		{"1.22.1", "", "proxy_limit_rate", "$server_port", `unrelated fixture diagnostic`, directive.CandidateRejected},
	} {
		l := NewLayout("/var/run/nginx-webui")
		if err := l.readBuildOptions("nginx version: nginx/"+tc.build+"\nconfigure arguments: "+tc.flags+"\n"); err != nil {
			t.Fatal("test profile not recognized")
		}
		c.Sites[0].ExtraParams = []model.HTTPParam{{Name: tc.name, Value: tc.value}}
		var lines CheckLines
		_, check, err := RenderCandidate(c, nil, l, "gen", &lines)
		if err != nil { t.Fatal("rejected before private check") }
		pos := bytes.Index(check, []byte("\n      "+tc.name+" "))
		if pos < 0 { t.Fatal("missing site default") }
		n := 2 + bytes.Count(check[:pos], []byte{'\n'})
		at := lines.Rejection(l, n, tc.reason)
		if at == nil || at.Code != tc.want || at.SiteIndex != 0 || at.PathIndex != -1 || !slices.Equal(at.RowPath, []int{0}) {
			t.Fatalf("%s on %s: expected %s at site defaults, got %+v", tc.name, tc.build, tc.want, at)
		}
	}
}

func TestDirectiveGeneratedOverflowUnlocated(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Domains: []string{"one.invalid"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Enabled: true}
	// Each submitted slash path also produces a generated slashless exact.
	for i := 0; i < 384; i++ {
		s.Paths = append(s.Paths, model.PathRule{Prefix: fmt.Sprintf("/%d/%s/", i, strings.Repeat("a", 3072)), Scheme: "http", Backend: s.Listen})
	}
	c.Sites = []model.Site{s, {ID: "two", Domains: []string{"two.invalid"}, Listen: s.Listen, Enabled: true,
		ExtraParams: []model.HTTPParam{{Name: "add_header", Value: "X-Fixture sample"}}}}
	live, check, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "gen", nil)
	var at *model.DirectiveError
	if err == nil || err.Error() != "generated configuration exceeds size limit" || live != nil || check != nil || errors.As(err, &at) {
		t.Fatal("generated overflow leaked a twin or blamed an unrelated row")
	}
}

func TestDirectiveSyntheticSource(t *testing.T) {
	c := model.DefaultConfig()
	ep := model.Endpoint{Host: "127.0.0.1", Port: 8080}
	c.Sites = []model.Site{{ID: "one", Domains: []string{"one.invalid"}, Listen: ep, Enabled: true,
		ExtraParams: []model.HTTPParam{{Name: "proxy_set_header", Value: "X-Fixture sample"}},
		Paths: []model.PathRule{{Prefix: "/", Scheme: "http", Backend: ep, ExtraParams: []model.HTTPParam{{Name: "location", Value: "/child/"}}}}}}
	l := NewLayout("/var/run/nginx-webui")
	var lines CheckLines
	_, check, err := RenderCandidate(c, nil, l, "gen", &lines)
	if err != nil {
		t.Fatal("fixture failed to render")
	}
	inShim, copied, closed := false, false, false
	for i, text := range strings.Split(string(check), "\n") {
		s := strings.TrimSpace(text)
		at := lines.Rejection(l, i+1, "")
		switch {
		case s == "location = /child {":
			inShim = true
			if at != nil { t.Fatal("synthetic opener claimed a source row") }
		case inShim && s == "proxy_set_header X-Fixture sample;":
			copied = at != nil && at.PathIndex == -1 && slices.Equal(at.RowPath, []int{0})
		case inShim && s == "}":
			if at != nil { t.Fatal("synthetic closer claimed a source row") }
			inShim, closed = false, true
		case s == "location /child/ {":
			if at == nil || at.PathIndex != 0 || !slices.Equal(at.RowPath, []int{0}) { t.Fatal("authored opener lost its source") }
		}
	}
	if !closed || !copied {
		t.Fatal("missing synthetic projection or its authored source")
	}
}
