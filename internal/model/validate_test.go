package model

import (
	"encoding/json"
	"testing"
)

func site(id, domain string, ep Endpoint) Site {
	return Site{ID: id, Enabled: true, Domains: []string{domain}, Listen: ep, TLS: true, CertificateID: "cert-1", Paths: []PathRule{{Prefix: "/", Scheme: "http", Backend: Endpoint{"app.test", 8080}}}}
}

func TestListenMatrix(t *testing.T) {
	ep := Endpoint{"::", 8443}
	for _, tt := range []struct {
		name    string
		change  func(*Config)
		invalid bool
	}{
		{"shared TLS", func(*Config) {}, false},
		{"duplicate canonical DNS", func(c *Config) { c.Sites[1].Domains = []string{"ONE.TEST."} }, true},
		{"IPv6 wildcard overlaps", func(c *Config) { c.Sites[1].Listen.Host = "::1" }, true},
		{"IPv6 wildcard independent of IPv4", func(c *Config) { c.Sites[1].Listen.Host = "0.0.0.0" }, false},
		{"TCP overlaps HTTPS", func(c *Config) { c.Streams[0].Listen = ep }, true},
		{"redirect overlaps TLS", func(c *Config) { c.Sites[0].Redirect = &ep }, true},
		{"disabled ignores occupancy", func(c *Config) { c.Streams[0].Listen = ep; c.Streams[0].Enabled = false }, false},
		{"duplicate disabled ID", func(c *Config) { c.Streams[0].ID = "one"; c.Streams[0].Enabled = false }, true},
		{"UDP collision", func(c *Config) { c.Streams[0].Protocol = "udp" }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := DefaultConfig()
			c.Sites = []Site{site("one", "one.test", ep), site("two", "two.test", ep)}
			s := Stream{ID: "tcp", Enabled: true, Protocol: "tcp", Listen: Endpoint{"::1", 8081}, Backend: Endpoint{"app.test", 8082}, TimeoutSeconds: 15}
			u := s
			u.ID, u.Protocol = "udp", "udp"
			c.Streams = []Stream{s, u}
			tt.change(&c)
			if err := Validate(c); (err != nil) != tt.invalid {
				t.Fatalf("Validate: %v, want invalid=%v", err, tt.invalid)
			}
		})
	}
}

func TestFormGuards(t *testing.T) {
	for _, change := range []func(*Config){
		func(c *Config) { c.Basic.WorkerProcesses = "+2" }, func(c *Config) { c.Basic.WorkerConnections = 0 },
		func(c *Config) { c.HTTP.UploadLimitMiB = -1 }, func(c *Config) { c.HTTP.ProxySendTimeoutSeconds = 0 },
		func(c *Config) { c.Basic.ErrorLogLevel = "off" }, func(c *Config) { c.Sites[0].Domains[0] = "*.test" },
		func(c *Config) { c.Sites[0].Paths[0].Prefix = "/$uri" }, func(c *Config) { c.Sites[0].CertificateID = "../key" },
		func(c *Config) { c.Sites[0].Listen.Port = 65536 }, func(c *Config) { c.Sites[0].Paths[0].Backend.Host = "app\ntest" },
		func(c *Config) { p := &c.Sites[0].Paths[0]; p.Scheme, p.Backend.Host = "https", "::1" },
	} {
		c := DefaultConfig()
		c.Sites = []Site{site("one", "one.test", Endpoint{"::1", 8443})}
		change(&c)
		if Validate(c) == nil {
			t.Fatalf("accepted invalid form: %+v", c)
		}
	}
	var c Config
	if err := json.Unmarshal([]byte(`{"sites":[{"raw":"include x;"}]}`), &c); err == nil {
		t.Fatal("accepted unknown nested property")
	}
}

func TestExactConfigKeys(t *testing.T) {
	for _, input := range []string{
		`{"Sites":[]}`,
		`{"sites":[{"enabled":false,"Enabled":true}]}`,
		`{"sites":[{"enabled":false,"en\u0061bled":true}]}`,
		`{"sites":[{"redirect":{"Host":"::1"}}]}`,
		`{"basic":{},"basic":{}}`,
	} {
		var c Config
		if err := json.Unmarshal([]byte(input), &c); err == nil {
			t.Errorf("accepted ambiguous or unknown key: %s", input)
		}
	}
}
