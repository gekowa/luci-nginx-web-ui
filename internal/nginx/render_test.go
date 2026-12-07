package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/model"
)

func TestTypedStatementsCannotEnterLegacyWriter(t *testing.T) {
	c := model.DefaultConfig()
	s := model.Site{ID: "one", Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Enabled: true}
	s.ExtraParams = []model.HTTPParam{{Name: "proxy_set_header", Value: `X-Scheme "literal; text"`}}
	c.Sites = []model.Site{s}
	if err := model.Validate(c); err != nil {
		t.Fatal(err)
	}
	live, check, err := RenderCandidate(c, nil, NewLayout("/var/run/nginx-webui"), "g1")
	if err == nil || len(live) != 0 || len(check) != 0 {
		t.Fatal("untyped writer used for new form")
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
