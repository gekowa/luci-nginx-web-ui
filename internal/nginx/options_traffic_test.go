package nginx

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"luci-nginx-web-ui/internal/model"
)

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
