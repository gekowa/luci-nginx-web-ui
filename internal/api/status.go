package api

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"luci-nginx-web-ui/internal/acme"
	"luci-nginx-web-ui/internal/nginx"
)

func executable(p string) bool {
	st, e := os.Stat(p)
	return e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0
}

type capabilities struct {
	Nginx   bool `json:"nginx"`
	TLS     bool `json:"tls"`
	Stream  bool `json:"stream"`
	ACME    bool `json:"acme"`
	DNSHook bool `json:"dnsHook"`
}

func components(parent context.Context, l nginx.Layout) capabilities {
	const bin = "/usr/sbin/nginx"
	v := capabilities{Nginx: executable(bin), ACME: executable(acme.ClientBinary), DNSHook: executable(acme.HookBinary)}
	if !v.Nginx {
		return v
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, bin, "-V").CombinedOutput()
	if e != nil {
		return v
	}
	_, args, _ := strings.Cut(string(b), "configure arguments:")
	self := l.StreamBuiltin
	for _, opt := range strings.Fields(args) {
		if opt == "--with-http_ssl_module" {
			v.TLS = true
		}
	}
	// Check ABI with the actual binary. No HTTP block, backend, Nginx service
	// command, default PID/log/temp paths, or business listener is involved.
	directives := "pid /dev/null; error_log /dev/null; events {} stream {}"
	if !self {
		if l.StreamModule == "" {
			return v
		}
		directives = "load_module " + l.StreamModule + "; " + directives
	}
	f, e := os.CreateTemp(filepath.Dir(l.PID), ".check-stream-*")
	if e != nil {
		return v
	}
	defer os.Remove(f.Name())
	_, writeErr := f.WriteString(directives)
	if closeErr := f.Close(); writeErr != nil || closeErr != nil {
		return v
	}
	v.Stream = exec.CommandContext(ctx, bin, "-p", l.Prefix, "-e", "/dev/null", "-c", f.Name(), "-t").Run() == nil
	return v
}
