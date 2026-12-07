package model

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"luci-nginx-web-ui/internal/directive"
)

var (
	identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	label      = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	prefix     = regexp.MustCompile(`^/[a-zA-Z0-9/_.~-]*$`)
)

func dnsName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	parts := strings.Split(s, ".")
	for _, p := range parts {
		if !label.MatchString(p) {
			return false
		}
	}
	// A numeric final label can be interpreted as an IPv4 literal.
	return strings.Trim(parts[len(parts)-1], "0123456789") != ""
}

func endpoint(ep Endpoint, listen bool) error {
	if ep.Port < 1 || ep.Port > 65535 {
		return errors.New("port must be 1..65535")
	}
	ip, err := netip.ParseAddr(ep.Host)
	if err == nil && ip.Zone() == "" && !ip.Is4In6() {
		return nil
	}
	if !listen && dnsName(ep.Host) {
		return nil
	}
	return errors.New("invalid endpoint host")
}

func positive(n, max int) bool { return n > 0 && n <= max }

func Validate(c Config) error {
	b, h := c.Basic, c.HTTP
	if b.WorkerProcesses != "auto" {
		n, err := strconv.Atoi(b.WorkerProcesses)
		if err != nil || !positive(n, 1024) || strconv.Itoa(n) != b.WorkerProcesses {
			return errors.New("workerProcesses must be auto or 1..1024")
		}
	}
	if !positive(b.WorkerConnections, 1048576) {
		return errors.New("workerConnections must be 1..1048576")
	}
	if !slices.Contains([]string{"debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"}, b.ErrorLogLevel) {
		return errors.New("invalid errorLogLevel")
	}
	if !positive(h.UploadLimitMiB, 65536) {
		return errors.New("uploadLimitMiB must be 1..65536")
	}
	if h.KeepaliveTimeoutSeconds < 0 || h.KeepaliveTimeoutSeconds > 86400 || !positive(h.ProxyConnectTimeoutSeconds, 86400) || !positive(h.ProxyReadTimeoutSeconds, 86400) || !positive(h.ProxySendTimeoutSeconds, 86400) {
		return errors.New("HTTP timeouts must be 1..86400 seconds (keepalive also allows 0)")
	}
	ids := map[string]bool{}
	claimID := func(id string) error {
		if !identifier.MatchString(id) || ids[id] {
			return errors.New("invalid or duplicate ID")
		}
		ids[id] = true
		return nil
	}
	var bindings listeners = make(listeners)
	for i, s := range c.Sites {
		if err := claimID(s.ID); err != nil {
			return err
		}
		if err := validateSite(s, bindings, i, h.AccessLog); err != nil {
			if _, ok := err.(*DirectiveError); ok {
				return err
			}
			return fmt.Errorf("site %s: %w", s.ID, err)
		}
	}
	for _, s := range c.Streams {
		if err := claimID(s.ID); err != nil {
			return err
		}
		if err := validateStream(s, bindings); err != nil {
			return fmt.Errorf("stream %s: %w", s.ID, err)
		}
	}
	return nil
}

func validateSite(s Site, bindings listeners, siteIndex int, accessLog bool) error {
	budget := maxDirectiveNodes
	pos := position{site: siteIndex, path: -1}
	tree := treeScope{paths: s.Paths, defaults: true, accessLog: accessLog}
	if len(s.Paths) == 1 {
		tree.owner = s.Paths[0].Prefix
		tree.parent = tree.owner
	}
	if err := checkRows(s.ExtraParams, directive.Location, pos, &budget, tree); err != nil {
		return err
	}
	if err := endpoint(s.Listen, true); err != nil {
		return err
	}
	if s.TLS && !identifier.MatchString(s.CertificateID) || !s.TLS && (s.CertificateID != "" || s.Redirect != nil) {
		return errors.New("TLS requires a certificate; cleartext allows neither certificate nor redirect listener")
	}
	names := map[string]bool{}
	if len(s.Domains) == 0 {
		return errors.New("at least one exact domain is required")
	}
	for _, d := range s.Domains {
		name := canonicalHost(d)
		if !dnsName(d) || names[name] {
			return errors.New("invalid or duplicate exact domain")
		}
		names[name] = true
	}
	paths := map[string]bool{}
	for i, p := range s.Paths {
		switch p.HostMode {
		case "", "$host", "$http_host", "$host:$proxy_port", "$host:$server_port":
		default:
			return errors.New("unsupported upstream Host mode")
		}
		pos.path = i
		tree.defaults = false
		tree.owner, tree.parent = p.Prefix, p.Prefix
		if err := checkRows(p.ExtraParams, directive.Location, pos, &budget, tree); err != nil {
			return err
		}
		if !prefix.MatchString(p.Prefix) || strings.Contains(p.Prefix, "//") || slices.Contains(strings.Split(p.Prefix, "/"), ".") || slices.Contains(strings.Split(p.Prefix, "/"), "..") || paths[p.Prefix] {
			return errors.New("invalid or duplicate path prefix")
		}
		paths[p.Prefix] = true
		if err := endpoint(p.Backend, false); err != nil {
			return err
		}
		switch p.Scheme {
		case "http":
			if p.VerifyName != "" {
				return errors.New("verifyName requires HTTPS")
			}
		case "https":
			name := p.VerifyName
			if name == "" {
				name = p.Backend.Host
			}
			if !dnsName(name) {
				return errors.New("HTTPS requires a DNS verification name")
			}
		default:
			return errors.New("backend scheme must be http or https")
		}
	}
	if s.Redirect != nil {
		if err := endpoint(*s.Redirect, true); err != nil {
			return fmt.Errorf("redirect: %w", err)
		}
	}
	if !s.Enabled {
		return nil
	}
	mode := "http"
	if s.TLS {
		mode = "https"
	}
	if err := bindings.add(s.Listen, "tcp", mode, names); err != nil {
		return err
	}
	if s.Redirect != nil {
		return bindings.add(*s.Redirect, "tcp", "http", names)
	}
	return nil
}

func validateStream(s Stream, bindings listeners) error {
	if len(s.Note) > 512 || !utf8.ValidString(s.Note) || strings.IndexFunc(s.Note, unicode.IsControl) >= 0 || strings.ContainsAny(s.Note, "{};") {
		return errors.New("invalid note")
	}
	if s.Protocol != "tcp" && s.Protocol != "udp" {
		return errors.New("protocol must be tcp or udp")
	}
	if !positive(s.TimeoutSeconds, 86400) {
		return errors.New("timeoutSeconds must be 1..86400")
	}
	if err := endpoint(s.Listen, true); err != nil {
		return err
	}
	if err := endpoint(s.Backend, false); err != nil {
		return err
	}
	if s.Enabled {
		return bindings.add(s.Listen, s.Protocol, "stream", nil)
	}
	return nil
}

type socket struct {
	proto  string
	port   int
	family int
}
type binding struct {
	mode  string
	names map[string]bool
}
type listeners map[socket]map[netip.Addr]binding

func (l listeners) add(ep Endpoint, proto, mode string, names map[string]bool) error {
	ip := netip.MustParseAddr(ep.Host)
	key := socket{proto, ep.Port, ip.BitLen()}
	group := l[key]
	if group == nil {
		group = make(map[netip.Addr]binding)
		l[key] = group
	}
	for addr, bind := range group {
		if ip != addr && !ip.IsUnspecified() && !addr.IsUnspecified() {
			continue
		}
		if ip != addr || mode == "stream" || bind.mode != mode {
			return fmt.Errorf("overlapping %s listener on %s", proto, netip.AddrPortFrom(ip, uint16(ep.Port)))
		}
		for name := range names {
			if bind.names[name] {
				return fmt.Errorf("duplicate listener domain %s", name)
			}
			bind.names[name] = true
		}
		return nil
	}
	// A site's domain set may also be used on its redirect listener.
	group[ip] = binding{mode: mode, names: make(map[string]bool, len(names))}
	for name := range names {
		group[ip].names[name] = true
	}
	return nil
}
