package acme

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const HookBinary = "/usr/libexec/nginx-webui-dns"
const hookName = "dns_nginx_webui"

// acme.sh 3.0.7 looks for this file in --home, not just --config-home.
const bridge = `dns_nginx_webui_add() {
  printf '%s\n%s\n' "$1" "$2" | ` + HookBinary + ` add
}
dns_nginx_webui_rm() {
  printf '%s\n%s\n' "$1" "$2" | ` + HookBinary + ` remove
}
`

var challenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var jobIDPattern = regexp.MustCompile(`^j[0-9a-f]{32}$`)

type manifest struct {
	Provider   Provider
	Names      []string
	Records    []record
	Diagnostic string
	Removed    bool `json:",omitempty"`
}

func manifestPath(root, job string) string {
	return filepath.Join(root, "acme", "challenges", job+".json")
}
func (m manifest) pending() []string {
	var out []string
	for _, r := range m.Records {
		n := r.Name + "." + r.Zone
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// DNSHook is used only by the private helper; it never returns provider data.
func DNSHook(ctx context.Context, root, job, action string, in io.Reader) error {
	if !jobIDPattern.MatchString(job) || (action != "add" && action != "remove") {
		return errDNS
	}
	b, e := io.ReadAll(io.LimitReader(in, 512))
	if e != nil {
		return errDNS
	}
	name, rest, ok := strings.Cut(string(b), "\n")
	value, ok2 := strings.CutSuffix(rest, "\n")
	if !ok || !ok2 || !challenge.MatchString(value) {
		return errDNS
	}
	path := manifestPath(root, job)
	var m manifest
	if load(path, &m) != nil {
		return errPrivate
	}
	allowed := false
	for _, d := range m.Names {
		if name == "_acme-challenge."+strings.TrimPrefix(d, "*.") {
			allowed = true
			break
		}
	}
	if !allowed {
		return errDNS
	}
	c, e := loadCredentials(root)
	if e != nil || c.Provider != m.Provider {
		return errCredentials
	}
	a := dnsAPI{c, providerHTTP}
	e = m.apply(ctx, path, a, action, name, value)
	// A remove failure retains its receipt; it is not the reason the CA
	// rejected an order. Only an add failure supplies an issuance diagnosis.
	if e != nil && action == "add" {
		m.Diagnostic = "dns-provider"
		if errors.Is(e, errAuth) {
			m.Diagnostic = "dns-authentication"
		}
		if save(path, m) != nil {
			return errPrivate
		}
	}
	return e
}
func (m *manifest) apply(ctx context.Context, path string, a dnsAPI, action, name, value string) error {
	for i, r := range m.Records {
		if r.Name+"."+r.Zone != name || r.Value != value {
			continue
		}
		if action == "add" {
			if r.ID != "" {
				return nil
			}
			return errDNS
		}
		if e := a.remove(ctx, r); e != nil {
			return e
		}
		m.Removed = true
		m.Records = slices.Delete(m.Records, i, i+1)
		return save(path, m)
	}
	if action != "add" {
		return errDNS
	}
	r, e := a.zone(ctx, name, value)
	if e != nil {
		return e
	}
	m.Records = append(m.Records, r)
	if e = save(path, m); e != nil {
		return e
	}
	id, e := a.create(ctx, r)
	if e != nil {
		return e
	}
	m.Records[len(m.Records)-1].ID = id
	return save(path, m)
}
