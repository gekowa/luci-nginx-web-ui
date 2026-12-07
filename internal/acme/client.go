package acme

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"luci-nginx-web-ui/internal/cert"
)

const ClientBinary = "/usr/lib/acme/client/acme.sh"
const productionURL = "https://acme-v02.api.letsencrypt.org/directory"
const stagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"

var errNoOutput = errors.New("certificate output missing")

type orderRequest struct {
	root, job, id string
	config        Policy
	action        Action
	email         string
	retryIssue    bool
	lock          *os.File
}

func (r orderRequest) base() string {
	return filepath.Join(r.root, "acme", string(r.config.Environment))
}
func (r orderRequest) certHome() string { return filepath.Join(r.base(), "certs", r.id) }
func readOutput(r orderRequest) ([]byte, []byte, error) {
	domain := r.config.Domains[0]
	p := filepath.Join(r.certHome(), domain)
	chain, e := privateFile(filepath.Join(p, "fullchain.cer"), 1<<20)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil, errNoOutput
	}
	if e != nil {
		return nil, nil, e
	}
	key, e := privateFile(filepath.Join(p, domain+".key"), 64<<10)
	return chain, key, e
}
func fingerprint(chain []byte) string {
	b, _ := pem.Decode(chain)
	if b == nil {
		return ""
	}
	return hash(b.Bytes)
}
func issued(chain []byte, names []string) bool {
	b, _ := pem.Decode(chain)
	if b == nil {
		return false
	}
	c, e := x509.ParseCertificate(b.Bytes)
	if e != nil {
		return false
	}
	k, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok || k.N.BitLen() != 2048 || len(c.DNSNames) != len(names) {
		return false
	}
	for _, n := range names {
		if !slices.Contains(c.DNSNames, n) {
			return false
		}
	}
	return true
}

type failure struct {
	code        string
	after       time.Time
	httpLimited bool // confirmed HTTP 429, independent of the public diagnosis
}

func (f failure) Error() string { return f.code }

// Only retain a bounded suffix in RAM. Neither stream is logged or persisted.
type tail struct{ buf []byte }

func (t *tail) Write(p []byte) (int, error) {
	const limit = 16 << 10
	n := len(p)
	if n >= limit {
		t.buf = append(t.buf[:0], p[n-limit:]...)
	} else {
		if excess := len(t.buf) + n - limit; excess > 0 {
			t.buf = t.buf[:copy(t.buf, t.buf[excess:])]
		}
		t.buf = append(t.buf, p...)
	}
	return n, nil
}

var retryDate = regexp.MustCompile(`(?i)retry after\s+(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)`)

func classify(out, header []byte, now time.Time) failure {
	s := strings.ToLower(string(out))
	httpLimited := regexp429.Match(header)
	switch {
	case strings.Contains(s, "urn:ietf:params:acme:error:ratelimited"), strings.Contains(s, "too many certificates"), strings.Contains(s, "too many requests"), httpLimited:
		f := failure{code: "ca-rate-limit", after: now.Add(time.Hour), httpLimited: httpLimited}
		for _, line := range strings.Split(string(header), "\n") {
			k, v, _ := strings.Cut(line, ":")
			if !strings.EqualFold(k, "retry-after") {
				continue
			}
			v = strings.TrimSpace(v)
			if n, e := strconv.ParseInt(v, 10, 32); e == nil && n >= 0 {
				f.after = now.Add(time.Duration(n) * time.Second)
			} else if d, e := http.ParseTime(v); e == nil {
				f.after = d
			}
		}
		if m := retryDate.FindStringSubmatch(s); len(m) > 1 {
			if d, e := time.Parse("2006-01-02 15:04:05", strings.ReplaceAll(m[1], "t", " ")); e == nil && d.After(f.after) {
				f.after = d
			}
		}
		return f
	case strings.Contains(s, "incorrect txt"), strings.Contains(s, "nxdomain"), strings.Contains(s, "no txt record"), strings.Contains(s, "dns problem"):
		return failure{code: "dns-propagation"}
	case strings.Contains(s, "unauthorized"), strings.Contains(s, "invalid response"):
		return failure{code: "ca-validation"}
	default:
		return failure{code: "acme-client"}
	}
}

var regexp429 = regexp.MustCompile(`(?im)^http/\S+\s+429\b`)

func clientOrder(ctx context.Context, r orderRequest, sleep int) error {
	env := string(r.config.Environment)
	server := productionURL
	if r.config.Environment == cert.Staging {
		server = stagingURL
	} else if r.config.Environment != cert.Production {
		return errPrivate
	}
	home, e := directory(r.root, "acme", env, "home")
	if e != nil {
		return e
	}
	account, e := directory(r.root, "acme", env, "account")
	if e != nil {
		return e
	}
	if _, e = directory(r.root, "acme", env, "certs", r.id); e != nil {
		return e
	}
	// _findHook prefers the shared script directory. Never run an installed
	// hook of the same name instead of our receipt-tracking private bridge.
	for _, file := range []string{hookName, hookName + ".sh"} {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(ClientBinary), "dnsapi", file)); !os.IsNotExist(err) {
			return failure{code: "dns-hook-conflict"}
		}
	}
	if e = atomicFile(filepath.Join(home, hookName+".sh"), []byte(bridge)); e != nil {
		return e
	}
	if _, e = os.Stat(HookBinary); e != nil {
		return failure{code: "missing-dns-hook"}
	}
	if _, e = os.Stat(ClientBinary); e != nil {
		return failure{code: "missing-acme-client"}
	}
	const runRoot = "/var/run/nginx-webui"
	if e = os.Mkdir(runRoot, 0711); e != nil && !os.IsExist(e) {
		return errPrivate
	}
	st, e := os.Lstat(runRoot)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errPrivate
	}
	tmp, e := os.MkdirTemp(runRoot, "acme-")
	if e != nil {
		return errPrivate
	}
	defer os.RemoveAll(tmp)
	run := func(args ...string) error {
		hdr := filepath.Join(tmp, "http.header")
		if e := os.Remove(hdr); e != nil && !os.IsNotExist(e) {
			return errPrivate
		}
		base := []string{"-c", `umask 077; exec "$@"`, "acme", ClientBinary, "--home", home, "--config-home", account, "--cert-home", r.certHome(), "--server", server, "--accountemail", r.email}
		cmd := exec.CommandContext(ctx, "/bin/sh", append(base, args...)...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + home, "TMPDIR=" + tmp, "HTTP_HEADER=" + hdr, "LC_ALL=C", "NGINX_WEBUI_ROOT=" + r.root, "NGINX_WEBUI_JOB=" + r.job}
		cmd.Dir = tmp
		cmd.ExtraFiles = []*os.File{r.lock}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = 2 * time.Second
		var output tail
		cmd.Stdout = &output
		cmd.Stderr = &output
		if e := cmd.Run(); e != nil {
			var exit *exec.ExitError
			if errors.As(e, &exit) && exit.ExitCode() == 2 {
				return failure{code: "acme-skipped"}
			}
			header, _ := privateFile(hdr, 64<<10)
			return classify(output.buf, header, time.Now())
		}
		return nil
	}
	marker := filepath.Join(account, "registered-email")
	registered, e := privateFile(marker, 254)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if !bytes.Equal(registered, []byte(r.email)) {
		op := "--register-account"
		if len(registered) > 0 {
			op = "--update-account"
		}
		if e = run(op); e != nil {
			return e
		}
		if e = atomicFile(marker, []byte(r.email)); e != nil {
			return e
		}
	}
	args := []string{"--issue", "--dns", hookName, "--dnssleep", strconv.Itoa(sleep), "--keylength", "2048"}
	// Recovery/deployment never places an order. On a later requested
	// renewal, acme.sh requires its domain config for --renew; if it was
	// lost, reconstruct that order from our saved SAN and DNS policy.
	domain := r.config.Domains[0]
	renewFromClient := r.action == Renew
	if renewFromClient {
		st, err := os.Lstat(filepath.Join(r.certHome(), domain, domain+".conf"))
		if os.IsNotExist(err) {
			renewFromClient = false
		} else if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return errPrivate
		}
	}
	if renewFromClient {
		args = []string{"--renew", "--force", "--dnssleep", strconv.Itoa(sleep), "--keylength", "2048", "-d", r.config.Domains[0]}
	} else {
		if r.retryIssue || r.action == Renew {
			args = append(args, "--force")
		}
		for _, name := range r.config.Domains {
			args = append(args, "-d", name)
		}
	}
	return run(args...)
}
