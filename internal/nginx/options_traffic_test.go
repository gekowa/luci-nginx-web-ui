package nginx

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"luci-nginx-web-ui/internal/model"
)

func TestLocationHeaderTraffic(t *testing.T) {
	f := newFixture(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s|%s|%s|%s|%s|%s", r.Host, r.Header.Get("X-Scheme"), r.Header.Get("X-Text"),
			r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-For"), r.Header.Get("Upgrade"), r.Header.Get("Connection"))
	}))
	defer up.Close()
	front := f.reserve(t, false)
	root := model.PathRule{Prefix: "/", Scheme: "http", Backend: endpoint(up.Listener.Addr())}
	child := root
	child.Prefix, child.WebSocket, child.HostMode = "/child/", true, "$http_host"
	child.ExtraParams = []model.HTTPParam{{Name: "proxy_set_header", Value: "x-scheme http"}}
	other := root
	root.ExtraParams = []model.HTTPParam{{Name: "location", Value: "= /inside", Children: []model.HTTPParam{
		{Name: "proxy_set_header", Value: "X-Text nested"},
	}}, {Name: "if", Value: `($request_method = POST)`, Children: []model.HTTPParam{{Name: "return", Value: `403 "not allowed"`}}}}
	f.cfg.Sites = []model.Site{
		{ID: "one", Enabled: true, Domains: []string{"one.test"}, Listen: front, Paths: []model.PathRule{child, root},
			ExtraParams: []model.HTTPParam{{Name: "proxy_set_header", Value: "X-Scheme https"}, {Name: "proxy_set_header", Value: `X-Text "a; # ${scheme}Suffix \"ok\""`}}},
		{ID: "two", Enabled: true, Domains: []string{"two.test"}, Listen: front, Paths: []model.PathRule{other}},
	}
	f.start(t)
	cl := f.client(front, "")
	for _, tc := range []struct {
		method, host, path, want string
		code                     int
	}{
		{"GET", "one.test", "/", `one.test|https|a; # httpSuffix "ok"|http|127.0.0.1||`, 200},
		{"GET", "one.test", "/child", `one.test|https|a; # httpSuffix "ok"|http|127.0.0.1||`, 200},
		{"POST", "one.test", "/child", "not allowed", 403},
		{"GET", "one.test", "/child/", `one.test:9999|http|a; # httpSuffix "ok"|http|127.0.0.1|websocket|upgrade`, 200},
		{"GET", "one.test", "/inside", `one.test|https|nested|http|127.0.0.1||`, 200},
		{"GET", "two.test", "/", `two.test|||http|127.0.0.1||`, 200},
	} {
		req, err := http.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.host + ":9999"
		req.Header.Set("X-Forwarded-Proto", "spoof")
		req.Header.Set("X-Forwarded-For", "spoof")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "upgrade")
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != tc.code || string(data) != tc.want {
			t.Errorf("%s %s%s: %d %q (%v), want %d %q", tc.method, tc.host, tc.path, resp.StatusCode, data, err, tc.code, tc.want)
		}
	}
}

func TestLocationVariableTraffic(t *testing.T) {
	f := newFixture(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin-Mode", r.Header.Get("X-Mode"))
		fmt.Fprint(w, r.Header.Get("X-Long"))
	}))
	defer up.Close()
	ep := f.reserve(t, false)
	parent := model.PathRule{Prefix: "/", Scheme: "http", Backend: endpoint(up.Listener.Addr())}
	child := parent
	parent.ExtraParams = []model.HTTPParam{{Name: "location", Value: "/inside", Children: []model.HTTPParam{{Name: "proxy_set_header", Value: "X-Mode $nw_user_mode"}}}}
	child.Prefix = "/override"
	child.ExtraParams = []model.HTTPParam{
		{Name: "set", Value: "$nw_user_mode changed"},
		{Name: "if", Value: "($nw_user_mode = changed)", Children: []model.HTTPParam{{Name: "return", Value: "204"}}},
		{Name: "set", Value: "$nw_user_mode final"},
	}
	f.cfg.Sites = []model.Site{{ID: "one", Enabled: true, Domains: []string{"one.test"}, Listen: ep, Paths: []model.PathRule{parent, child},
		ExtraParams: []model.HTTPParam{
			{Name: "set", Value: "$nw_user_mode base"},
			{Name: "if", Value: "($nw_user_mode != base)", Children: []model.HTTPParam{{Name: "return", Value: "409"}}},
			{Name: "proxy_set_header", Value: "X-Long " + strings.Repeat("$scheme", 580)},
		}}}
	f.start(t)
	cl := f.client(ep, "")
	status, body, _ := request(t, cl, "http://one.test/", "one.test")
	if status != 200 || body != strings.Repeat("http", 580) {
		t.Fatal("long checked complex value did not reach the origin", status)
	}
	status, _, h := request(t, cl, "http://one.test/inside", "one.test")
	if status != 200 || h.Get("X-Origin-Mode") != "base" {
		t.Fatal("authored child lost its inherited rewrite assignment", status)
	}
	status, _, _ = request(t, cl, "http://one.test/override", "one.test")
	if status != 204 {
		t.Fatal("ordered assignments did not run around the inherited and local conditions", status)
	}
}

func TestLocationBlockTraffic(t *testing.T) {
	f := newFixture(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin:"+r.Header.Get("X-Scope"))
	}))
	defer up.Close()
	back := endpoint(up.Listener.Addr())
	front, redirect, stream := f.reserve(t, false), f.reserve(t, false), f.reserve(t, false)
	path := model.PathRule{Prefix: "/app/", Scheme: "http", Backend: back}
	s := site("one", front, path)
	s.Redirect = &redirect
	s.ExtraParams = []model.HTTPParam{
		{Name: "add_header", Value: "X-Owner business always"},
		{Name: "proxy_set_header", Value: "X-Scope business"},
		{Name: "limit_except", Value: "GET", Children: []model.HTTPParam{{Name: "deny", Value: "all"}}},
		{Name: "location", Value: "/app/nested/", Children: []model.HTTPParam{{Name: "add_header", Value: "X-Nested yes"}}},
		{Name: "location", Value: "= /app/exact/"},
	}
	typed := site("two", front, path)
	typed.ExtraParams = []model.HTTPParam{
		{Name: "types", Children: []model.HTTPParam{{Name: "application/x-fixture", Value: "fixture"}}},
		{Name: "location", Value: "= /app/type.fixture", Children: []model.HTTPParam{{Name: "return", Value: `200 "typed response"`}}},
	}
	f.cfg.Sites = []model.Site{s, typed}
	f.cfg.Streams = []model.Stream{{ID: "tcp", Enabled: true, Protocol: "tcp", Listen: stream, Backend: back, TimeoutSeconds: 2}}
	f.start(t)
	cl := f.client(front, "one.test")
	status, body, h := request(t, f.client(front, "two.test"), "https://two.test/app/type.fixture", "two.test")
	if status != 200 || body != "typed response" || h.Get("Content-Type") != "application/x-fixture" || h.Get("X-Owner") != "" {
		t.Fatalf("typed child response: %d %q %v", status, body, h)
	}
	for _, uri := range []string{"/app/", "/app/nested/item", "/app/exact/"} {
		resp, err := cl.Post("https://one.test"+uri, "text/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("%s method restriction lost: %d", uri, resp.StatusCode)
		}
	}
	for _, tc := range []struct {
		client *http.Client
		url    string
		status int
		body   string
		owner  string
	}{
		{cl, "https://one.test/app/", 200, "origin:business", "business"},
		{cl, "https://one.test/app/nested/item", 200, "origin:business", ""},
		{cl, "https://one.test/app/nested", 200, "origin:business", "business"},
		{cl, "https://one.test/app/exact", 200, "origin:business", "business"},
		{cl, "https://one.test/app", 404, "", ""},
		{cl, "https://one.test/missing", 404, "", ""},
		{f.client(redirect, ""), "http://one.test/app/", 308, "", ""},
		{f.client(stream, ""), "http://one.test/app/", 200, "origin:", ""},
	} {
		status, body, h := request(t, tc.client, tc.url, "one.test")
		if status != tc.status || h.Get("X-Owner") != tc.owner || tc.body != "" && body != tc.body {
			t.Errorf("%s: %d %q %v", tc.url, status, body, h)
		}
	}
}

func TestLocationNativeScopeTraffic(t *testing.T) {
	f := newFixture(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin:"+r.Header.Get("X-Mode"))
	}))
	defer up.Close()
	ep := f.reserve(t, false)
	path := model.PathRule{Prefix: "/", Scheme: "http", Backend: endpoint(up.Listener.Addr())}
	plain := func(id string, rows []model.HTTPParam) model.Site {
		return model.Site{ID: id, Enabled: true, Domains: []string{id + ".test"}, Listen: ep, Paths: []model.PathRule{path}, ExtraParams: rows}
	}
	acl := plain("acl", []model.HTTPParam{
		{Name: "allow", Value: "127.0.0.1"}, {Name: "deny", Value: "all"},
		{Name: "location", Value: "/sub", Children: []model.HTTPParam{{Name: "deny", Value: "all"}}},
		{Name: "location", Value: "/subitem/", Children: []model.HTTPParam{{Name: "allow", Value: "127.0.0.1"}}},
	})
	types := plain("types", []model.HTTPParam{
		{Name: "types", Children: []model.HTTPParam{{Name: "application/x-parent", Value: "fixture"}}},
		{Name: "return", Value: "200 typed"},
		{Name: "location", Value: "/custom", Children: []model.HTTPParam{{Name: "types", Children: []model.HTTPParam{{Name: "application/x-child", Value: "fixture"}}}}},
		{Name: "location", Value: "/empty", Children: []model.HTTPParam{{Name: "types"}}},
	})
	quoted := "a " + strings.Repeat("b", 4092)
	body := plain("body", []model.HTTPParam{{Name: "proxy_set_body", Value: `"` + quoted + `"`}})
	reader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", 500)
			return
		}
		w.Write(data)
	}))
	defer reader.Close()
	body.Paths[0].Backend = endpoint(reader.Listener.Addr())
	method := plain("method", []model.HTTPParam{
		{Name: "limit_except", Value: "GET", Children: []model.HTTPParam{{Name: "allow", Value: "127.0.0.1"}, {Name: "deny", Value: "all"}}},
		{Name: "proxy_set_header", Value: "X-Mode accepted"},
		{Name: "location", Value: "/child"},
	})
	f.cfg.Sites = []model.Site{acl, types, body, method}
	f.start(t)
	cl := f.client(ep, "")
	for _, tc := range []struct {
		host, uri string
		status    int
		ct, body  string
	}{
		{"acl.test", "/", 200, "", "origin:"}, {"acl.test", "/sub/path", 403, "", ""},
		{"acl.test", "/subitem", 403, "", ""}, {"acl.test", "/subitem/", 200, "", "origin:"},
		{"types.test", "/root.fixture", 200, "application/x-parent", "typed"}, {"types.test", "/custom/a.fixture", 200, "application/x-child", "typed"},
		{"types.test", "/empty/a.fixture", 200, "text/plain", "typed"}, {"body.test", "/", 200, "", quoted},
	} {
		code, b, h := request(t, cl, "http://"+tc.host+tc.uri, tc.host)
		if code != tc.status || tc.body != "" && b != tc.body || tc.ct != "" && h.Get("Content-Type") != tc.ct {
			t.Errorf("%s%s: status=%d type=%q bytes=%d", tc.host, tc.uri, code, h.Get("Content-Type"), len(b))
		}
	}
	resp, err := cl.Post("http://method.test/child", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(data) != "origin:accepted" {
		t.Fatal("request admitted by method controls lost its upstream settings", resp.StatusCode, err)
	}
}

func TestHTTPOptionTraffic(t *testing.T) {
	f := newFixture(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s", r.Host, r.Header.Get("X-Forwarded-Host"))
	}))
	defer up.Close()
	b := endpoint(up.Listener.Addr())
	front := f.reserve(t, false)
	paths := []model.PathRule{}
	for i, m := range []string{"", "$http_host", "$host:$proxy_port", "$host:$server_port"} {
		p := model.PathRule{Prefix: []string{"/", "/raw/", "/proxy/", "/server/"}[i], Scheme: "http", Backend: b, HostMode: m}
		paths = append(paths, p)
	}
	paths[1].ExtraParams = []model.HTTPParam{{Name: "client_max_body_size", Value: "1m"}}
	f.cfg.Sites = []model.Site{{ID: "one", Enabled: true, Domains: []string{"one.test"}, Listen: front, Paths: paths, ExtraParams: []model.HTTPParam{{Name: "client_max_body_size", Value: "2m"}}}}
	f.cfg.HTTP.UploadLimitMiB = 3
	f.cfg.Sites = append(f.cfg.Sites, model.Site{ID: "two", Enabled: true, Domains: []string{"two.test"}, Listen: front, Paths: []model.PathRule{{Prefix: "/only/", Scheme: "http", Backend: b}}})
	f.layout.StreamBuiltin = false
	f.layout.StreamModule = ""
	f.start(t)
	cl := f.client(front, "")
	for path, host := range map[string]string{"/": "one.test", "/raw": "one.test", "/raw/": "one.test:9999", "/proxy/": fmt.Sprintf("one.test:%d", b.Port), "/server/": fmt.Sprintf("one.test:%d", front.Port)} {
		code, body, _ := request(t, cl, "http://one.test"+path, "one.test:9999")
		if code != 200 || body != host+"|one.test" {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if code, _, _ := request(t, cl, "http://two.test/", "two.test"); code != 404 {
		t.Fatal("missing root was forwarded:", code)
	}
	for _, tc := range []struct {
		url  string
		want int
	}{{"http://one.test/other", 413}, {"http://two.test/only/", 200}} {
		resp, e := cl.Post(tc.url, "text/plain", strings.NewReader(strings.Repeat("x", 2<<20+1)))
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s: %d", tc.url, resp.StatusCode)
		}
	}
	for path, want := range map[string]int{"/raw/": 413, "/other": 200} {
		resp, e := cl.Post("http://one.test"+path, "text/plain", strings.NewReader(strings.Repeat("a", 1<<20+1)))
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
}

// Restore compares the immutable file byte-for-byte. The checksum is from the v1.0.0-4 renderer.
func TestLegacyGenerationBytes(t *testing.T) {
	c := model.DefaultConfig()
	c.Sites = []model.Site{{ID: "legacy", Enabled: true, Domains: []string{"legacy.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}, Paths: []model.PathRule{{Prefix: "/", Scheme: "http", Backend: model.Endpoint{Host: "127.0.0.1", Port: 8081}}}}}
	b, e := Render(c, nil, NewLayout("/var/run/nginx-webui"), "generation")
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != "ace511cc2cd4752142a19bd8875e806aefce7398475afa5a52a1f4d0504e5720" {
		t.Fatalf("legacy configuration no longer restorable: %v", e)
	}
}
