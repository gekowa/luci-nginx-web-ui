package nginx

import (
	"errors"
	"os"
	"path/filepath"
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
	live, check, err := RenderCandidate(c, nil, layout, "g1")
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
	_, _, err = RenderCandidate(c, nil, layout, "g1")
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
	live, check, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1")
	var pos *model.DirectiveError
	if len(live) != 0 || len(check) != 0 || !errors.As(err, &pos) || pos.Code != directive.ManagedConflict ||
		pos.SiteIndex != 0 || pos.PathIndex != 1 || len(pos.RowPath) != 2 || pos.RowPath[0] != 0 || pos.RowPath[1] != 1 {
		t.Fatal("overlapping site and path MIME tables did not identify the conflicting entry", err)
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
	live, check, err := RenderCandidate(c, m, l, "gen")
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
