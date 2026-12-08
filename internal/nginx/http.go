package nginx

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/directive"
	"luci-nginx-web-ui/internal/model"
)

func writeHTTP(b *configBuffer, c model.Config, materials map[string]cert.Material, l Layout, generation string, sockets validationListeners) error {
	b.WriteString("http {\n  server_tokens off;\n  server_names_hash_bucket_size 512;\n  map_hash_bucket_size 512;\n")
	h := c.HTTP
	for _, mod := range []struct {
		name   string
		absent bool
	}{
		{"client_body", false}, {"proxy", false}, {"fastcgi", l.absent.fastcgi}, {"uwsgi", l.absent.uwsgi}, {"scgi", l.absent.scgi},
	} {
		if !mod.absent {
			fmt.Fprintf(b, "  %s_temp_path %s/%s;\n", mod.name, l.TempDir, mod.name)
		}
	}
	fmt.Fprintf(b, "  client_max_body_size %dm;\n  keepalive_timeout %ds;\n  proxy_connect_timeout %ds;\n  proxy_read_timeout %ds;\n  proxy_send_timeout %ds;\n  gzip %s;\n", h.UploadLimitMiB, h.KeepaliveTimeoutSeconds, h.ProxyConnectTimeoutSeconds, h.ProxyReadTimeoutSeconds, h.ProxySendTimeoutSeconds, onOff(h.Gzip))
	if h.AccessLog {
		fmt.Fprintf(b, "  log_format nwaccess '$status';\n  access_log syslog:server=unix:%s,tag=nwaccess,nohostname nwaccess;\n", l.LogSocket)
	} else {
		b.WriteString("  access_log off;\n")
	}
	// $host can fall back to server_name or come from an absolute request
	// target. Independently require a real Host authority; normalize case,
	// optional port and terminal dot to the configured DNS name.
	var domains []string
	seen := make(map[string]bool)
	tlsEnabled := false
	upstreamTLS := false
	for _, s := range c.Sites {
		if s.Enabled {
			tlsEnabled = tlsEnabled || s.TLS
			upstreamTLS = upstreamTLS || slices.ContainsFunc(s.Paths, func(p model.PathRule) bool { return p.Scheme == "https" })
			for _, d := range s.Domains {
				if !seen[d] {
					domains = append(domains, d)
					seen[d] = true
				}
			}
		}
	}
	if upstreamTLS {
		// Let all servers and locations inherit one upstream SSL context.
		// Only proxy_ssl_name varies by route.
		fmt.Fprintf(b, "  proxy_ssl_verify on;\n  proxy_ssl_verify_depth 10;\n  proxy_ssl_trusted_certificate %s;\n  proxy_ssl_server_name on;\n", l.TrustedCA)
	}
	b.WriteString("  map $http_host $nw_name { default ''; ~^([A-Za-z0-9.-]+?)[.]?(?::[0-9]+)?$ $1; }\n")
	b.WriteString("  map h:$nw_name $nw_authority {\n    default '';\n")
	for _, d := range domains {
		fmt.Fprintf(b, "    h:%s %s;\n", d, d)
	}
	b.WriteString("  }\n")
	if tlsEnabled {
		b.WriteString("  map h:$ssl_server_name $nw_sni {\n    default '';\n")
		for _, d := range domains {
			fmt.Fprintf(b, "    h:%s %s;\n    h:%s. %s;\n", d, d, d, d)
		}
		b.WriteString("  }\n")
	}
	b.WriteString("  map $http_upgrade $nw_connection { default upgrade; '' close; }\n")
	fmt.Fprintf(b, "  server {\n    listen unix:%s;\n    server_name '';\n    access_log off;\n    location = /generation { default_type text/plain; return 200 %s; }\n    location / { return 404; }\n  }\n", l.ProbeSocket, generation)
	listeners := make(map[model.Endpoint]bool)
	defaultHost := func(ep model.Endpoint, tls bool) {
		if listeners[ep] {
			return
		}
		listeners[ep] = true
		fmt.Fprintf(b, "  server {\n    listen %s default_server%s", sockets.address(ep, "tcp"), sockets.v6Option(ep))
		if tls {
			b.WriteString(" ssl;\n    ssl_reject_handshake on")
		}
		b.WriteString(";\n    server_name '';\n    return 421;\n  }\n")
	}
	for siteIndex, s := range c.Sites {
		if !s.Enabled {
			continue
		}
		defaultHost(s.Listen, s.TLS)
		fmt.Fprintf(b, "  server {\n    listen %s", sockets.address(s.Listen, "tcp"))
		if s.TLS {
			b.WriteString(" ssl")
		}
		fmt.Fprintf(b, ";\n    server_name %s;\n", strings.Join(s.Domains, " "))
		b.WriteString("    if ($nw_authority != $host) { return 421; }\n")
		if s.TLS {
			m := materials[s.CertificateID]
			if m.ID != s.CertificateID || m.Version == "" || !validPath(m.ChainPath) || !validPath(m.KeyPath) {
				return fmt.Errorf("site %s: missing immutable certificate material", s.ID)
			}
			fmt.Fprintf(b, "    ssl_certificate %s;\n    ssl_certificate_key %s;\n    if ($nw_sni != $host) { return 421; }\n", m.ChainPath, m.KeyPath)
		}
		// Preserve the old server-inherited tokens byte for byte. All other
		// defaults belong only to the site's managed business locations.
		rules, err := compileRows(s.ExtraParams, directive.Location, model.DirectiveError{SiteIndex: siteIndex, PathIndex: -1}, l)
		if err != nil {
			return err
		}
		var defaults []*rule
		w := statementWriter{b: b}
		for _, r := range rules {
			if directive.IsLegacy(r.Name) {
				b.mark(r)
				b.WriteString("      ")
				b.WriteString(r.line)
				b.WriteString(";\n")
				b.at = nil
			} else {
				defaults = append(defaults, r)
			}
		}
		if err := w.locations(siteIndex, s.Paths, defaults, l); err != nil {
			return err
		}
		b.WriteString("  }\n")
		if s.Redirect != nil {
			defaultHost(*s.Redirect, false)
			port := ""
			if s.Listen.Port != 443 {
				port = ":" + strconv.Itoa(s.Listen.Port)
			}
			fmt.Fprintf(b, "  server {\n    listen %s;\n    server_name %s;\n    if ($nw_authority != $host) { return 421; }\n    return 308 https://$host%s$request_uri;\n  }\n", sockets.address(*s.Redirect, "tcp"), strings.Join(s.Domains, " "), port)
		}
	}
	b.WriteString("}\n")
	return nil
}
func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

type scopedPath struct {
	*model.PathRule
	local []*rule
}

func (w statementWriter) locations(siteIndex int, paths []model.PathRule, defaults []*rule, l Layout) error {
	ordered := make([]scopedPath, len(paths))
	for i := range paths {
		local, err := compileRows(paths[i].ExtraParams, directive.Location, model.DirectiveError{SiteIndex: siteIndex, PathIndex: i}, l)
		if err != nil {
			return err
		}
		ordered[i] = scopedPath{&paths[i], local}
	}
	// Keep only original rows across iterations, not one expanded copy
	// of all site defaults for every path before checking the output budget.
	slices.SortFunc(ordered, func(a, b scopedPath) int { return strings.Compare(a.Prefix, b.Prefix) })
	var parents []int
	for i, p := range ordered {
		if w.b.err != nil {
			return w.b.err
		}
		for len(parents) > 0 && !strings.HasPrefix(p.Prefix, ordered[parents[len(parents)-1]].Prefix) {
			parents = parents[:len(parents)-1]
		}
		if bare, ok := strings.CutSuffix(p.Prefix, "/"); ok && bare != "" {
			// Nginx otherwise issues a synthetic 301 for a proxy location
			// ending in '/'. The model instead routes the original URI.
			if len(parents) == 0 {
				fmt.Fprintf(w.b, "    location = %s { return 404; }\n", bare)
			} else if parent := ordered[parents[len(parents)-1]]; parent.Prefix != bare {
				if err := w.location("=", bare, parent, defaults); err != nil {
					return err
				}
			}
		}
		if err := w.location("^~", p.Prefix, p, defaults); err != nil {
			return err
		}
		parents = append(parents, i)
	}
	if len(ordered) == 0 || ordered[0].Prefix != "/" {
		w.b.WriteString("    location / { return 404; }\n")
	}
	return nil
}

func (w statementWriter) location(modifier, prefix string, p scopedPath, defaults []*rule) error {
	rows, err := mergeRules(defaults, p.local)
	if err != nil {
		return err
	}
	fmt.Fprintf(w.b, "    location %s %s {\n", modifier, prefix)
	w.route = p.PathRule
	if err := w.proxyBody(rows, modifier == "=", "      "); err != nil {
		return err
	}
	w.b.WriteString("    }\n")
	return w.b.err
}

func writeManagedProxy(b *configBuffer, p model.PathRule, indent string) {
	host := p.HostMode
	if host == "" {
		host = "$host"
	}
	fmt.Fprintf(b, "%sproxy_http_version 1.1;\n%sproxy_set_header Host %s;\n", indent, indent, host)
	header := func(args string) {
		b.WriteString(indent)
		b.WriteString("proxy_set_header ")
		b.WriteString(args)
		b.WriteString(";\n")
	}
	for _, args := range [...]string{
		"Forwarded ''", "X-Real-IP $remote_addr", "X-Forwarded-For $remote_addr", "X-Forwarded-Host $host",
		"X-Forwarded-Port $server_port", "X-Forwarded-Proto $scheme", "X-Forwarded-Server ''", "X-Forwarded-Ssl ''",
		"X-Forwarded-Client-Cert ''", "X-Forwarded-User ''", "X-Forwarded-Groups ''", "X-Forwarded-Email ''",
		"X-Forwarded-Preferred-Username ''", "True-Client-IP ''", "CF-Connecting-IP ''",
	} {
		header(args)
	}
	if p.WebSocket {
		header("Upgrade $http_upgrade")
		header("Connection $nw_connection")
	} else {
		header("Upgrade ''")
		header("Connection ''")
	}
	if p.Scheme == "https" {
		name := p.VerifyName
		if name == "" {
			name = p.Backend.Host
		}
		fmt.Fprintf(b, "%sproxy_ssl_name %s;\n", indent, name)
	}
}
