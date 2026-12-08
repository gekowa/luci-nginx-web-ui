package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"luci-nginx-web-ui/internal/directive"
)

type Config struct {
	Basic   Basic    `json:"basic"`
	HTTP    HTTP     `json:"http"`
	Sites   []Site   `json:"sites"`
	Streams []Stream `json:"streams"`
}

type Basic struct {
	WorkerProcesses   string `json:"workerProcesses"`
	WorkerConnections int    `json:"workerConnections"`
	ErrorLogLevel     string `json:"errorLogLevel"`
}

type HTTP struct {
	UploadLimitMiB             int  `json:"uploadLimitMiB"`
	KeepaliveTimeoutSeconds    int  `json:"keepaliveTimeoutSeconds"`
	ProxyConnectTimeoutSeconds int  `json:"proxyConnectTimeoutSeconds"`
	ProxyReadTimeoutSeconds    int  `json:"proxyReadTimeoutSeconds"`
	ProxySendTimeoutSeconds    int  `json:"proxySendTimeoutSeconds"`
	Gzip                       bool `json:"gzip"`
	AccessLog                  bool `json:"accessLog"`
}

// Endpoint.Host is an unbracketed IP literal for listeners; backends may also use DNS.
type Endpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type Site struct {
	ID            string      `json:"id"`
	Enabled       bool        `json:"enabled"`
	Domains       []string    `json:"domains"`
	Listen        Endpoint    `json:"listen"`
	TLS           bool        `json:"tls"`
	CertificateID string      `json:"certificateId,omitempty"`
	Redirect      *Endpoint   `json:"redirect,omitempty"`
	ExtraParams   []HTTPParam `json:"extraParams,omitempty"`
	Paths         []PathRule  `json:"paths"`
}

type PathRule struct {
	Prefix      string      `json:"prefix"`
	Scheme      string      `json:"scheme"`
	Backend     Endpoint    `json:"backend"`
	VerifyName  string      `json:"verifyName,omitempty"`
	WebSocket   bool        `json:"webSocket"`
	HostMode    string      `json:"hostMode,omitempty"`
	ExtraParams []HTTPParam `json:"extraParams,omitempty"`
}

type Stream struct {
	ID             string   `json:"id"`
	Enabled        bool     `json:"enabled"`
	Note           string   `json:"note,omitempty"`
	Protocol       string   `json:"protocol"`
	Listen         Endpoint `json:"listen"`
	Backend        Endpoint `json:"backend"`
	TimeoutSeconds int      `json:"timeoutSeconds"`
}

func DefaultConfig() Config {
	return Config{Basic: Basic{WorkerProcesses: "auto", WorkerConnections: 512, ErrorLogLevel: "warn"}, HTTP: HTTP{UploadLimitMiB: 16, KeepaliveTimeoutSeconds: 60, ProxyConnectTimeoutSeconds: 10, ProxyReadTimeoutSeconds: 60, ProxySendTimeoutSeconds: 60}, Sites: []Site{}, Streams: []Stream{}}
}

func (c *Config) UnmarshalJSON(data []byte) error {
	var v Config
	if err := DecodeObject(json.NewDecoder(bytes.NewReader(data)), &v); err != nil {
		return err
	}
	*c = v
	return nil
}

// DecodeObject reads one fixed-schema JSON object into a pointer to a fresh
// tagged struct. Unlike encoding/json, key matching is exact and unique.
func DecodeObject(d *json.Decoder, dst any) error {
	var budget directiveBudget
	return decodeValue(d, reflect.ValueOf(dst).Elem(), position{site: -1, path: -1}, &budget)
}

func decodeValue(d *json.Decoder, v reflect.Value, pos position, budget *directiveBudget) error {
	switch v.Kind() {
	case reflect.Struct, reflect.Pointer, reflect.Slice:
	default:
		// Decode through a *T initialized to the destination. JSON null clears
		// that pointer instead of silently becoming false, zero, or "".
		field := reflect.New(v.Addr().Type())
		field.Elem().Set(v.Addr())
		if err := d.Decode(field.Interface()); err != nil {
			return err
		}
		if field.Elem().IsNil() {
			return fmt.Errorf("expected non-null %s", v.Type())
		}
		return nil
	}
	start, err := d.Token()
	if err != nil {
		return err
	}
	if start == nil && (v.Kind() == reflect.Pointer || v.Kind() == reflect.Slice) {
		return nil
	}
	if v.Kind() == reflect.Pointer {
		v.Set(reflect.New(v.Type().Elem()))
		v = v.Elem()
	}
	if v.Kind() == reflect.Slice {
		if start != json.Delim('[') {
			return fmt.Errorf("expected array for %s", v.Type())
		}
		v.Set(reflect.MakeSlice(v.Type(), 0, 0))
		params, _ := v.Addr().Interface().(*[]HTTPParam)
		for d.More() {
			child := pos
			remaining := budget
			switch v.Type().Elem() {
			case reflect.TypeOf(Site{}):
				child.site = v.Len()
				child.path = -1
				remaining = new(directiveBudget)
			case reflect.TypeOf(PathRule{}):
				child.path = v.Len()
			case reflect.TypeOf(HTTPParam{}):
				child = pos.row(v.Len())
				if err := remaining.enter(child); err != nil {
					return err
				}
			}
			v.Grow(1)
			v.SetLen(v.Len() + 1)
			if err := decodeValue(d, v.Index(v.Len()-1), child, remaining); err != nil {
				if child.depth != 0 {
					if _, ok := err.(*DirectiveError); !ok {
						return child.failure(directive.InvalidArguments)
					}
				}
				return err
			}
			if params != nil && !remaining.native {
				i := v.Len() - 1
				if !legacyWireRow((*params)[i], (*params)[:i]) {
					remaining.native = true
					if err := remaining.limit(child); err != nil {
						return err
					}
				}
			}
		}
	} else {
		if start != json.Delim('{') {
			return fmt.Errorf("expected object for %s", v.Type())
		}
		seen := make([]bool, v.NumField())
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			i := 0
			for ; i < v.NumField(); i++ {
				name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
				if key == name {
					break
				}
			}
			if i == len(seen) || seen[i] {
				if pos.depth != 0 {
					return pos.failure(directive.InvalidArguments)
				}
				return fmt.Errorf("unknown or duplicate %s field %q", v.Type(), key)
			}
			seen[i] = true
			if err := decodeValue(d, v.Field(i), pos, budget); err != nil {
				if pos.depth != 0 {
					if _, ok := err.(*DirectiveError); !ok {
						if key == "children" {
							return pos.failure(directive.InvalidBlock)
						}
						return pos.failure(directive.InvalidArguments)
					}
				}
				return err
			}
			if pos.depth != 0 && key == "children" && v.Field(i).IsNil() {
				return pos.failure(directive.InvalidBlock)
			}
		}
	}
	_, err = d.Token() // Decoder checks the matching closing delimiter.
	return err
}

func canonicalHost(s string) string {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.String()
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// Canonical returns a detached copy of a validated form for persistence or rendering.
func (c Config) Canonical() Config {
	c.Sites = slices.Clone(c.Sites)
	c.Streams = slices.Clone(c.Streams)
	for i := range c.Sites {
		s := &c.Sites[i]
		s.ExtraParams = canonicalParams(s.ExtraParams)
		s.Listen.Host = canonicalHost(s.Listen.Host)
		if s.Redirect != nil {
			ep := *s.Redirect
			ep.Host = canonicalHost(ep.Host)
			s.Redirect = &ep
		}
		s.Domains = slices.Clone(s.Domains)
		for k, name := range s.Domains {
			s.Domains[k] = canonicalHost(name)
		}
		s.Paths = slices.Clone(s.Paths)
		for j := range s.Paths {
			p := &s.Paths[j]
			p.ExtraParams = canonicalParams(p.ExtraParams)
			if p.HostMode == "$host" {
				p.HostMode = ""
			}
			p.Backend.Host = canonicalHost(p.Backend.Host)
			p.VerifyName = canonicalHost(p.VerifyName)
		}
	}
	for i := range c.Streams {
		s := &c.Streams[i]
		s.Listen.Host = canonicalHost(s.Listen.Host)
		s.Backend.Host = canonicalHost(s.Backend.Host)
	}
	return c
}
