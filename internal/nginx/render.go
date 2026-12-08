// Package nginx compiles only the validated proxy model. It does not open
// listeners, resolve backend names, or modify the system nginx installation.
package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/model"
)

// Layout contains trusted, process-selected paths, never RPC fields. Prefix
// must have a trusted parent. Pass the same Prefix to nginx -p and use -e
// /dev/null to prevent startup from opening the compiled-in system error log.
type Layout struct {
	Prefix, PID, LogSocket, TempDir, ProbeSocket, TrustedCA string
	// Empty StreamModule means unavailable unless StreamBuiltin is true.
	StreamModule  string
	StreamBuiltin bool
	WorkerGroup   string
	absent        absentModules
	profile       buildProfile
}

type absentModules struct{ fastcgi, uwsgi, scgi bool }

// InspectHTTPModules reads -V from the same trusted executable that will
// load the config. Without inspection, all private paths are emitted: a
// reduced build fails closed rather than writing to shared directories.
func (l *Layout) InspectHTTPModules(ctx context.Context, binary string) error {
	output, err := exec.CommandContext(ctx, binary, "-V").CombinedOutput()
	if err != nil {
		l.absent = absentModules{}
		l.profile = buildProfile{}
		return errors.New("cannot inspect nginx build configuration")
	}
	return l.readBuildOptions(string(output))
}

func (l *Layout) readBuildOptions(output string) error {
	l.absent = absentModules{} // Inspection failure must leave every private override in force.
	l.profile = buildProfile{}
	_, opts, ok := strings.Cut(output, "\nconfigure arguments:")
	if !ok {
		return errors.New("nginx build configuration missing")
	}
	// auto/options separates arguments with literal ASCII spaces. Reject
	// non-ASCII and controls rather than treating bytes in a label as separators.
	opts = strings.TrimSuffix(opts, "\n")
	profile := inspectProfile(output, opts)
	for i := 0; i < len(opts); i++ {
		if opts[i] < ' ' || opts[i] > '~' {
			return errors.New("unsupported nginx build option encoding")
		}
	}
	// auto/options puts single quotes around multi-word values without
	// escaping embedded quotes. Only the prefix before the first quote and
	// the suffix after the last quote are unambiguously standalone options.
	if before, rest, quoted := strings.Cut(opts, "'"); quoted {
		last := strings.LastIndexByte(rest, '\'')
		if last < 0 || !strings.HasSuffix(before, "=") || strings.Count(rest, "'")%2 == 0 {
			return errors.New("ambiguous nginx build configuration")
		}
		middle, after := rest[:last], rest[last+1:]
		if after != "" && after[0] != ' ' {
			return errors.New("ambiguous nginx build configuration")
		}
		if strings.Contains(middle, "'") {
			var uncertain absentModules
			uncertain.scan(middle)
			if uncertain != (absentModules{}) {
				return errors.New("ambiguous nginx module exclusions")
			}
		}
		l.absent.scan(before)
		profile.exclude(before)
		opts = after
	}
	l.absent.scan(opts)
	profile.exclude(opts)
	l.profile = profile
	return nil
}

func (a *absentModules) scan(options string) {
	for options != "" {
		var flag string
		flag, options, _ = strings.Cut(options, " ")
		switch flag {
		case "--without-http_fastcgi_module":
			a.fastcgi = true
		case "--without-http_uwsgi_module":
			a.uwsgi = true
		case "--without-http_scgi_module":
			a.scgi = true
		}
	}
}

// NewLayout describes the OpenWrt package layout without probing or creating
// anything. nginx -t reports a missing or incompatible selected module.
func NewLayout(prefix string) Layout {
	return Layout{Prefix: prefix, PID: filepath.Join(prefix, "control", "nginx.pid"), ProbeSocket: filepath.Join(prefix, "control", "generation.sock"), TempDir: filepath.Join(prefix, "temp"), LogSocket: filepath.Join(prefix, "log.sock"), TrustedCA: "/etc/ssl/certs/ca-certificates.crt", StreamModule: "/usr/lib/nginx/modules/ngx_stream_module.so", WorkerGroup: "nogroup"}
}
func (l Layout) AccessLog() string { return filepath.Join(l.Prefix, "control", "access.log") }
func (l Layout) ErrorLog() string  { return filepath.Join(l.Prefix, "control", "error.log") }

var safePath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)
var safeToken = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

func validPath(p string) bool { return safePath.MatchString(p) && filepath.Clean(p) == p && p != "/" }
func (l Layout) validate() error {
	if !validPath(l.Prefix) || !validPath(l.TrustedCA) || !safeToken.MatchString(l.WorkerGroup) {
		return errors.New("invalid nginx layout")
	}
	for _, p := range []string{l.PID, l.ProbeSocket, l.TempDir, l.LogSocket} {
		if !validPath(p) || !strings.HasPrefix(p, l.Prefix+"/") {
			return errors.New("runtime paths must stay inside the private nginx prefix")
		}
	}
	return nil
}

// Prepare creates the root-controlled runtime tree. Workers can traverse but
// cannot list or modify the prefix; only nginx-created temp children are
// worker-owned. PID, generation probe and log files have a root-only parent.
func (l Layout) Prepare() error {
	if err := l.validate(); err != nil {
		return err
	}
	for _, d := range []struct {
		p    string
		mode os.FileMode
	}{{l.Prefix, 0711}, {filepath.Dir(l.AccessLog()), 0700}, {l.TempDir, 0711}} {
		if err := os.Mkdir(d.p, d.mode); err != nil && !os.IsExist(err) {
			return err
		}
		st, err := os.Lstat(d.p)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return errors.New("nginx runtime path is not a directory")
		}
		if err = os.Chmod(d.p, d.mode); err != nil {
			return err
		}
	}
	return nil
}

// Render returns a complete config for one immutable generation. Materials
// must have been resolved by the certificate repository for the site's names.
func Render(c model.Config, materials map[string]cert.Material, paths Layout, generation string) ([]byte, error) {
	b, _, err := renderConfigs(c, materials, paths, generation, false, nil)
	return b, err
}

// RenderCandidate returns the live configuration and its syntax-check twin.
// Run the latter only with a fresh private working directory AND -p prefix:
// nginx -t really binds its listen directives, and may unlink Unix sockets.
// lines, if requested, describes only authored rows in the successful check twin.
func RenderCandidate(c model.Config, materials map[string]cert.Material, paths Layout, generation string, lines *CheckLines) ([]byte, []byte, error) {
	if lines != nil {
		*lines = CheckLines{}
	}
	return renderConfigs(c, materials, paths, generation, true, lines)
}

func renderConfigs(c model.Config, materials map[string]cert.Material, paths Layout, generation string, check bool, lines *CheckLines) ([]byte, []byte, error) {
	if err := model.Validate(c); err != nil {
		return nil, nil, err
	}
	if err := paths.validate(); err != nil {
		return nil, nil, err
	}
	if !safeToken.MatchString(generation) {
		return nil, nil, errors.New("invalid nginx generation")
	}
	c = c.Canonical()
	owner := projectionOwner(c)
	live, err := renderConfig(c, materials, paths, generation, nil, owner, nil)
	if err != nil || !check {
		return live, nil, err
	}
	validation, err := renderConfig(c, materials, paths, generation, make(validationListeners), owner, lines)
	if err != nil {
		if lines != nil {
			*lines = CheckLines{}
		}
		return nil, nil, err
	}
	return live, validation, nil
}

type listenerKey struct {
	model.Endpoint
	protocol string
}
type validationListeners map[listenerKey]string

func (v validationListeners) address(ep model.Endpoint, protocol string) string {
	if v == nil {
		return socketAddress(ep)
	}
	key := listenerKey{ep, protocol}
	if name, ok := v[key]; ok {
		return name
	}
	// Relative Unix names avoid sockaddr_un length limits even when the
	// caller's absolute private validation directory is long.
	name := "unix:l" + strconv.Itoa(len(v))
	v[key] = name
	return name
}

func renderConfig(c model.Config, materials map[string]cert.Material, paths Layout, generation string, listeners validationListeners, owner *model.DirectiveError, lines *CheckLines) ([]byte, error) {
	b := configBuffer{buf: new(bytes.Buffer), at: owner, lines: lines}
	hasStream := false
	for _, s := range c.Streams {
		if s.Enabled {
			hasStream = true
			if !paths.StreamBuiltin {
				if !validPath(paths.StreamModule) {
					return nil, fmt.Errorf("stream rule %s requires nginx-mod-stream", s.ID)
				}
				fmt.Fprintf(&b, "load_module %s;\n", paths.StreamModule)
			}
			break
		}
	}
	lock := paths.Prefix + "/control/nginx.lock"
	if listeners != nil {
		paths.PID, paths.ProbeSocket, paths.LogSocket, lock = "nginx.pid", "probe", "log", "nginx.lock"
		paths.TempDir = "."
	}
	fmt.Fprintf(&b, "user nobody %s;\nworker_processes %s;\npid %s;\nlock_file %s;\nerror_log syslog:server=unix:%s,tag=nwerror,nohostname %s;\nevents { worker_connections %d; }\n", paths.WorkerGroup, c.Basic.WorkerProcesses, paths.PID, lock, paths.LogSocket, c.Basic.ErrorLogLevel, c.Basic.WorkerConnections)
	if err := writeHTTP(&b, c, materials, paths, generation, listeners); err != nil {
		return nil, err
	}
	if hasStream {
		writeStream(&b, c.Streams, listeners)
	}
	if b.err != nil {
		return nil, b.err
	}
	return b.buf.Bytes(), nil
}
func socketAddress(ep model.Endpoint) string { return net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)) }
func backendAddress(ep model.Endpoint) string {
	// A DNS name is a name, not nginx's special "unix:" URL prefix or
	// a named upstream group. Use the validated endpoint directly.
	if ep.Host == "unix" {
		ep.Host += "."
	}
	return socketAddress(ep)
}
func (v validationListeners) v6Option(ep model.Endpoint) string {
	if v == nil && ep.Host == "::" {
		return " ipv6only=on"
	}
	return ""
}
