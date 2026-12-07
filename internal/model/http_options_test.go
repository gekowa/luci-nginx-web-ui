package model

import (
	"encoding/json"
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
	p.ExtraParams = []HTTPParam{{"proxy_read_timeout", "2m"}}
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
