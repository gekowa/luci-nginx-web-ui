package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"luci-nginx-web-ui/internal/directive"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestHTTPOptions(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{{"proxy_read_timeout", "2m", "120s"}, {"proxy_connect_timeout", "24h", "86400s"}, {"proxy_send_timeout", "0s", ""}, {"proxy_read_timeout", "25h", ""}, {"client_max_body_size", "65536M", "65536m"}, {"client_max_body_size", "65537m", ""}, {"client_max_body_size", "+2m", ""}, {"proxy_buffering", "off", "off"}, {"proxy_buffering", "on\n", ""}, {"include", "2m", ""}} {
		p, e := NormalizeHTTPParam(HTTPParam{Name: tc.name, Value: tc.value})
		if tc.want == "" {
			if e == nil {
				t.Fatal(tc)
			}
		} else if e != nil || p.Value != tc.want {
			t.Fatal(tc, p, e)
		}
	}
	c := DefaultConfig()
	c.Sites = []Site{{ID: "nas", Listen: Endpoint{"127.0.0.1", 8080}, Domains: []string{"nas.test"}, Paths: []PathRule{{Prefix: "/", Scheme: "http", Backend: Endpoint{"nas.test", 80}}}}}
	p := &c.Sites[0].Paths[0]
	for _, m := range []string{"", "$host", "$http_host", "$host:$proxy_port", "$host:$server_port"} {
		p.HostMode = m
		if err := Validate(c); err != nil {
			t.Fatal(err)
		}
	}
	p.HostMode = "$remote_addr"
	if Validate(c) == nil {
		t.Fatal("accepted unknown Host mode")
	}
	p.HostMode = ""
	p.ExtraParams = []HTTPParam{{Name: "proxy_read_timeout", Value: "2m"}}
	c.Sites[0].ExtraParams = p.ExtraParams
	if Validate(c) != nil {
		t.Fatal("cross-scope override rejected")
	}
	d := c.Canonical()
	if d.Sites[0].Paths[0].ExtraParams[0].Value != "120s" || p.ExtraParams[0].Value != "2m" {
		t.Fatal("mutated source or not normalized")
	}
	p.ExtraParams = append(p.ExtraParams, p.ExtraParams[0])
	if Validate(c) == nil {
		t.Fatal("duplicate accepted")
	}
}
func TestLegacyDraftHTTPOptions(t *testing.T) {
	var p Site
	if e := json.Unmarshal([]byte(`{"id":"nas","paths":[{"prefix":"/"}]}`), &p); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "hostMode") || strings.Contains(string(b), "extraParams") {
		t.Fatal(string(b))
	}
}

func TestDirectiveTreeBudget(t *testing.T) {
	leaf := `{"name":"break","value":""}`
	decode := func(site, path string) error {
		var c Config
		return json.Unmarshal([]byte(`{"sites":[{"extraParams":[`+site+`],"paths":[{"extraParams":[`+path+`]}]}]}`), &c)
	}
	chain := leaf
	for i := 1; i < 8; i++ {
		chain = `{"name":"location","children":[` + chain + `]}`
	}
	if err := decode(chain, ""); err != nil {
		t.Fatal(err)
	}
	if err := decode(`{"children":[`+chain+`]}`, ""); err == nil {
		t.Fatal("decoded nine-level tree")
	}
	rows := strings.Repeat(leaf+",", 1023) + leaf
	if err := decode(rows, ""); err != nil {
		t.Fatal(err)
	}
	if err := decode(rows, leaf); err == nil {
		t.Fatal("decoder reset budget at a path")
	}
}

func TestHistoricalBudgetOnlyForFlatLegacySites(t *testing.T) {
	ep := Endpoint{"127.0.0.1", 8080}
	newSite := func() Config {
		c := DefaultConfig()
		s := Site{ID: "old", Listen: ep, Domains: []string{"old.test"}}
		for i := 0; i < 205; i++ {
			s.Paths = append(s.Paths, PathRule{Prefix: "/" + strconv.Itoa(i), Scheme: "http", Backend: ep,
				ExtraParams: []HTTPParam{{Name: "proxy_connect_timeout", Value: "1s"}, {Name: "proxy_read_timeout", Value: "2s"},
					{Name: "proxy_send_timeout", Value: "3s"}, {Name: "client_max_body_size", Value: "4m"}, {Name: "proxy_buffering", Value: "off"}}})
		}
		c.Sites = []Site{s}
		return c
	}
	for _, tc := range []struct {
		name string
		path int
		row  HTTPParam
	}{
		{"native-first", 0, HTTPParam{Name: "gzip", Value: "on"}},
		{"native-last", 204, HTTPParam{Name: "gzip", Value: "on"}},
		{"nested-last", 204, HTTPParam{Name: "location", Value: "/204/a", Children: []HTTPParam{{Name: "proxy_buffering", Value: "off"}}}},
		{"empty-children", 204, HTTPParam{Name: "proxy_connect_timeout", Value: "1s", Children: []HTTPParam{}}},
		{"duplicate", 0, HTTPParam{Name: "proxy_read_timeout", Value: "2s"}},
		{"overlong-token", 204, HTTPParam{Name: "proxy_connect_timeout", Value: "0000000000001s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newSite()
			c.Sites[0].Paths[tc.path].ExtraParams[0] = tc.row
			if Validate(c) == nil {
				t.Fatal("nonhistorical site received the legacy exemption")
			}
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "empty-children" { // omitempty would erase the distinction.
				b = bytes.Replace(b, []byte(`"name":"proxy_connect_timeout"`), []byte(`"children":[],"name":"proxy_connect_timeout"`), 1)
			}
			var decoded Config
			if json.Unmarshal(b, &decoded) == nil {
				t.Fatal("decoded an oversized nonhistorical site")
			}
		})
	}
}

func TestNestedDirectiveOwnership(t *testing.T) {
	c := DefaultConfig()
	c.HTTP.AccessLog = true
	ep := Endpoint{Host: "127.0.0.1", Port: 8080}
	c.Sites = []Site{{ID: "site", Domains: []string{"app.test"}, Listen: ep, Paths: []PathRule{{Prefix: "/", Scheme: "http", Backend: ep}, {Prefix: "/api/", Scheme: "http", Backend: ep}}}}
	p := &c.Sites[0].Paths[0]
	for _, tc := range []struct {
		n    HTTPParam
		path []int
		code directive.Code
	}{
		{HTTPParam{Name: "location", Value: "/api/sub"}, []int{0}, directive.ManagedConflict},
		{HTTPParam{Name: "location", Value: "/other", Children: []HTTPParam{{Name: "access_log", Value: "off"}}}, []int{0, 0}, directive.ManagedConflict},
		{HTTPParam{Name: "location", Value: "/other", Children: []HTTPParam{{Name: "proxy_set_header", Value: "X-Forwarded-For confidential"}}}, []int{0, 0}, directive.ManagedConflict},
		{HTTPParam{Name: "limit_except", Value: "GET", Children: []HTTPParam{{Name: "gzip", Value: "on"}}}, []int{0, 0}, directive.WrongContext},
		{HTTPParam{Name: "gzip", Value: "on", Children: []HTTPParam{}}, []int{0}, directive.InvalidBlock},
	} {
		p.ExtraParams = []HTTPParam{tc.n}
		var e *DirectiveError
		if err := Validate(c); !errors.As(err, &e) || e.Code != tc.code || e.SiteIndex != 0 || e.PathIndex != 0 || !reflect.DeepEqual(e.RowPath, tc.path) || strings.Contains(err.Error(), "confidential") {
			t.Errorf("%s: %v", tc.n.Name, err)
		}
	}
	p.ExtraParams = []HTTPParam{{Name: "location", Value: "/other", Children: []HTTPParam{{Name: "limit_except", Value: "GET", Children: []HTTPParam{{Name: "allow", Value: "192.0.2.1"}, {Name: "deny", Value: "all"}}}}}}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
}

func TestDirectiveRepeatSemantics(t *testing.T) {
	rows := []HTTPParam{{Name: "types", Children: []HTTPParam{{Name: "text/plain", Value: "txt"}}}, {Name: "types", Children: []HTTPParam{{Name: "image/png", Value: "png"}}}, {Name: "allow", Value: "192.0.2.1"}, {Name: "deny", Value: "all"}, {Name: "location", Value: "/one"}, {Name: "location", Value: "= /one"}}
	parent := HTTPParam{Name: "location", Value: "/", Children: rows}
	p, err := NormalizeHTTPParam(parent)
	if err != nil || !reflect.DeepEqual(p, parent) {
		t.Fatalf("lost repeatable rules: %v", err)
	}
	for _, vals := range [][]string{{"off", "/a /b"}, {"/a /b", "off"}} {
		parent.Children = nil
		for _, v := range vals {
			parent.Children = append(parent.Children, HTTPParam{Name: "proxy_cookie_path", Value: v})
		}
		if _, err := NormalizeHTTPParam(parent); !errors.Is(err, directive.ManagedConflict) {
			t.Errorf("mixed disabled and active rule: %v", err)
		}
	}
}

func TestReviewScopeSemantics(t *testing.T) {
	types := func(ext string) HTTPParam {
		return HTTPParam{Name: "types", Children: []HTTPParam{{Name: "text/plain", Value: ext}}}
	}
	block := HTTPParam{Name: "location", Value: "/app", Children: []HTTPParam{types("txt"), types("TXT")}}
	var row *DirectiveError
	if _, err := NormalizeHTTPParam(block); !errors.As(err, &row) || row.Code != directive.ManagedConflict || !reflect.DeepEqual(row.RowPath, []int{0, 1, 0}) {
		t.Errorf("sibling types conflict: %v", err)
	}
	for _, rows := range [][]HTTPParam{{{Name: "fastcgi_catch_stderr", Value: "first"}, {Name: "fastcgi_catch_stderr", Value: "second"}}, {{Name: "image_filter", Value: "rotate 90"}, {Name: "image_filter", Value: "resize 80 80"}}, {{Name: "image_filter", Value: "crop 80 80"}, {Name: "image_filter", Value: "rotate 270"}}, {types("txt"), {Name: "location", Value: "/app/sub", Children: []HTTPParam{types("txt")}}}} {
		block.Children = rows
		if _, err := NormalizeHTTPParam(block); err != nil {
			t.Errorf("independent operations: %v", err)
		}
	}
	for _, pair := range [][2]string{{"rotate 90", "rotate 180"}, {"resize 16 16", "crop 8 8"}, {"off", "rotate 90"}, {"rotate 90", "test"}} {
		block.Children = []HTTPParam{{Name: "image_filter", Value: pair[0]}, {Name: "image_filter", Value: pair[1]}}
		if _, err := NormalizeHTTPParam(block); !errors.Is(err, directive.ManagedConflict) {
			t.Errorf("conflicting image operations %v: %v", pair, err)
		}
	}
	ep := Endpoint{Host: "127.0.0.1", Port: 8080}
	c := DefaultConfig()
	c.Sites = []Site{{ID: "site", Domains: []string{"a.test"}, Listen: ep, Paths: []PathRule{{Prefix: "/", Scheme: "http", Backend: ep}, {Prefix: "/app/admin/", Scheme: "http", Backend: ep}}}}
	for _, tc := range []struct {
		child string
		ok    bool
	}{{"= /app", true}, {"/app", false}, {"= /app/admin", false}, {"= /app/admin/sub", false}} {
		c.Sites[0].Paths[0].ExtraParams = []HTTPParam{{Name: "location", Value: tc.child}}
		if err := Validate(c); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.child, err)
		}
	}
}
