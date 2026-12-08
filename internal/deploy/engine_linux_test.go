package deploy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/nginx"
	"luci-nginx-web-ui/internal/store"
)

// The container lacks procd. Only process supervision changes there: the
// executable, reload/stop, fresh socket probes and all business traffic are real.
type child struct {
	layout nginx.Layout
	binary string
	cmd    *exec.Cmd
	done   chan error
}

func (c *child) state(context.Context) (int, error) {
	if c.cmd == nil {
		return 0, nil
	}
	select {
	case <-c.done:
		c.cmd = nil
		return 0, nil
	default:
		return c.cmd.Process.Pid, nil
	}
}
func (c *child) start(context.Context) error {
	binary := c.binary
	if binary == "" {
		binary = nginxBin
	}
	c.cmd = exec.Command(binary, "-p", c.layout.Prefix, "-c", filepath.Join(c.layout.Prefix, "control", "run.conf"), "-e", "/dev/null", "-g", "daemon off;")
	if err := c.cmd.Start(); err != nil {
		c.cmd = nil
		return err
	}
	c.done = make(chan error, 1)
	go func(cmd *exec.Cmd, done chan error) { done <- cmd.Wait() }(c.cmd, c.done)
	return nil
}
func (c *child) reload(context.Context) error { return c.cmd.Process.Signal(syscall.SIGHUP) }
func (c *child) stop(ctx context.Context) error {
	if pid, _ := c.state(ctx); pid == 0 {
		return nil
	}
	return c.cmd.Process.Signal(syscall.SIGTERM)
}

type rig struct {
	e      *Engine
	cfg    model.Config
	ep     model.Endpoint
	repo   *cert.Repository
	drafts *store.Drafts
}

func port(t *testing.T) (net.Listener, model.Endpoint) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l, model.Endpoint{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
}
func newRig(t *testing.T) *rig {
	t.Helper()
	base, err := os.MkdirTemp("", "nw-tx-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err = os.Chmod(base, 0711); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "private")
	layout := nginx.NewLayout(filepath.Join(base, "run"))
	u, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Fatal(err)
	}
	layout.WorkerGroup = g.Name
	if _, err = os.Stat(layout.StreamModule); os.IsNotExist(err) {
		layout.StreamBuiltin = true
	}
	if err = layout.Prepare(); err != nil {
		t.Fatal(err)
	}
	logs, err := nginx.OpenLogs(layout, 65536)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- logs.Serve() }()
	t.Cleanup(func() { logs.Close(); <-done })
	e, err := New(root, layout)
	if err != nil {
		t.Fatal(err)
	}
	r := e.repo
	if os.Getenv("NGINX_WEBUI_DISPOSABLE_PROCD") != "1" {
		e.service = &child{layout: layout}
	} else if pid, err := e.service.state(context.Background()); err != nil || pid != 0 {
		t.Fatalf("named lab instance not free: %d %v", pid, err)
	}
	t.Cleanup(func() {
		if err := e.Stop(context.Background()); err != nil {
			t.Error(err)
		}
	})
	a, ep := port(t)
	defer a.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "origin A") }))
	t.Cleanup(origin.Close)
	c := model.DefaultConfig()
	c.Basic.WorkerProcesses = "1"
	c.Sites = []model.Site{{ID: "a", Enabled: true, Listen: ep, Domains: []string{"a.test"}, Paths: []model.PathRule{{Prefix: "/", Scheme: "http", Backend: model.Endpoint{Host: "127.0.0.1", Port: origin.Listener.Addr().(*net.TCPAddr).Port}}}}}
	return &rig{e, c, ep, r, store.NewDrafts(root)}
}
func (r *rig) save(t *testing.T, rev uint64) uint64 {
	t.Helper()
	s, err := r.drafts.Save(rev, r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s.Revision
}
func (r *rig) response(t *testing.T) {
	t.Helper()
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/", r.ep.Port), nil)
	req.Host = "a.test"
	req.Close = true
	cl := http.Client{Timeout: 2 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "origin A" {
		t.Fatalf("unexpected origin: %s", b)
	}
}

func TestManagedRequestBodyTraffic(t *testing.T) {
	r := newRig(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, "incomplete body", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "%s:%d:%s", req.Method, req.ContentLength, b)
	}))
	defer up.Close()
	path := &r.cfg.Sites[0].Paths[0]
	path.Backend.Port = up.Listener.Addr().(*net.TCPAddr).Port
	path.ExtraParams = []model.HTTPParam{{Name: "proxy_pass_request_body", Value: "on"}}
	// On the prepared Linux fixture, also deploy the supported zero form.
	// Other installations need not have the optional static slice module.
	build, err := exec.Command(nginxBin, "-V").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(strings.Fields(string(build)), "--with-http_slice_module") {
		path.ExtraParams = append(path.ExtraParams, model.HTTPParam{Name: "slice", Value: "0"})
	}
	rev := r.save(t, 0)
	if err := r.e.Apply(context.Background(), rev); err != nil {
		t.Fatal(err)
	}
	post := func() {
		t.Helper()
		req, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/", r.ep.Port), strings.NewReader("ordinary body"))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "a.test"
		cl := http.Client{Timeout: 2 * time.Second}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK || string(data) != "POST:13:ordinary body" {
			t.Fatal("origin did not read the complete ordinary POST")
		}
	}
	post()
	before, err := r.e.Status()
	if err != nil || !before.Running || before.MasterPID == 0 {
		t.Fatal("no confirmed service")
	}
	for _, row := range []model.HTTPParam{{Name: "proxy_pass_request_body", Value: "off"}, {Name: "slice", Value: "1k"}} {
		path.ExtraParams = []model.HTTPParam{row}
		_, err := r.drafts.Save(rev, r.cfg)
		var at *model.DirectiveError
		if !errors.As(err, &at) || at.Code != "managed-conflict" || at.PathIndex != 0 {
			t.Fatalf("expected managed-framing rejection for %s, got %v", row.Name, err)
		}
		after, err := r.e.Status()
		if err != nil || after.MasterPID != before.MasterPID || after.ActiveGeneration != before.ActiveGeneration || after.DraftRevision != rev || after.Pending {
			t.Fatal("rejected edit changed confirmed service or draft")
		}
		post()
	}
}

// This profile is independently identified from the check under test: the
// image filter is a dynamic module, and the managed HTTP config never loads it.
func TestDirectiveDiagnosticRetainsService(t *testing.T) {
	profile, err := exec.Command(nginxBin, "-V").CombinedOutput()
	if err != nil || !bytes.Contains(profile, []byte("nginx version: nginx/1.22.1\n")) || !bytes.Contains(profile, []byte("--with-http_image_filter_module=dynamic")) {
		t.Skip("requires the isolated 1.22.1 dynamic image-filter fixture")
	}
	ctx := context.Background()
	r := newRig(t)
	r.cfg.Sites[0].ExtraParams = []model.HTTPParam{{Name: "add_header", Value: "X-Fixture accepted"}}
	rev := r.save(t, 0)
	if err := r.e.Apply(ctx, rev); err != nil {
		t.Fatal("could not establish confirmed fixture")
	}
	a, err := r.e.Status()
	if err != nil || !a.Running || a.ActiveGeneration == "" {
		t.Fatal("fixture not serving")
	}
	r.response(t)
	for _, tc := range []struct{ name, value, code string }{
		{"image_filter_buffer", "517k", "module-unavailable"},
		{"add_header_inherit", "merge", "version-unavailable"},
		{"keepalive_min_timeout", "1s", "version-unavailable"},
		{"proxy_limit_rate", "$server_port", "version-unavailable"},
		{"js_engine", "qjs", "candidate-rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r.cfg.Sites[0].Paths[0].ExtraParams = []model.HTTPParam{{Name: "location", Value: "/fixture", Children: []model.HTTPParam{{Name: "add_header", Value: "X-Fixture sample"}, {Name: tc.name, Value: tc.value}}}}
			rev = r.save(t, rev)
			err := r.e.Apply(ctx, rev)
			var at *model.DirectiveError
			if !errors.As(err, &at) || err.Error() != tc.code || at.SiteIndex != 0 || at.PathIndex != 0 || fmt.Sprint(at.RowPath) != "[0 1]" {
				t.Fatal("rejection missing its safe code or original nested position")
			}
			data, err := os.ReadFile(r.e.diagnosticPath())
			var fields map[string]any
			if err != nil || json.Unmarshal(data, &fields) != nil || len(fields) != 4 || fields["code"] != tc.code || fields["siteIndex"] != float64(0) || fields["pathIndex"] != float64(0) || fmt.Sprint(fields["rowPath"]) != "[0 1]" {
				t.Fatal("private diagnostic contains more than the public coordinates and code")
			}
			b, err := r.e.Status()
			if err != nil || b.ActiveGeneration != a.ActiveGeneration || b.MasterPID != a.MasterPID || !b.Pending || b.LastError != tc.code {
				t.Fatal("rejected candidate changed confirmed service or lost diagnostic")
			}
			r.response(t)
		})
	}
}

func TestDirectiveDiagnosticDifferentMaster(t *testing.T) {
	profile, err := exec.Command(nginxBin, "-V").CombinedOutput()
	if err != nil || !bytes.Contains(profile, []byte("nginx version: nginx/1.22.1\n")) {
		t.Skip("requires the isolated 1.22.1 fixture")
	}
	ctx := context.Background()
	r := newRig(t)
	// Launch a real master from another inode, as after a package replaces
	// nginx on disk. Do not modify the installed executable or any service.
	exe, err := os.ReadFile(nginxBin)
	if err != nil {
		t.Fatal("cannot read fixture executable")
	}
	copyPath := filepath.Join(t.TempDir(), "nginx")
	if err := os.WriteFile(copyPath, exe, 0700); err != nil {
		t.Fatal("cannot create fixture executable")
	}
	r.e.service = &child{layout: r.e.layout, binary: copyPath}
	rev := r.save(t, 0)
	if err := r.e.Apply(ctx, rev); err != nil {
		t.Fatal("could not establish alternative master")
	}
	before, err := r.e.Status()
	if err != nil || !before.Running {
		t.Fatal("fixture not serving")
	}
	r.response(t)
	r.cfg.Sites[0].ExtraParams = []model.HTTPParam{{Name: "add_header_inherit", Value: "merge"}}
	err = r.e.Apply(ctx, r.save(t, rev))
	var at *model.DirectiveError
	if !errors.As(err, &at) || at.Error() != "candidate-rejected" || at.SiteIndex != 0 || at.PathIndex != -1 || fmt.Sprint(at.RowPath) != "[0]" {
		t.Fatal("check attributed a different executable's capability to the master")
	}
	after, err := r.e.Status()
	if err != nil || after.MasterPID != before.MasterPID || after.ActiveGeneration != before.ActiveGeneration || after.LastError != "candidate-rejected" {
		t.Fatal("mismatched master lost its selection or safe status")
	}
	r.response(t)
}

// An unassigned business IP must fail when the named instance really tries to
// listen, not when a transient syntax-check process tries to reserve it first.
func TestUnassignedListenerFailsAtActivation(t *testing.T) {
	r := newRig(t)
	r.cfg.Sites[0].Listen.Host = "192.0.2.81"
	ctx := context.Background()
	err := r.e.Apply(ctx, r.save(t, 0))
	if err != errAddress {
		t.Fatalf("wrong validation/activation boundary: %v", err)
	}
	status, err := r.e.Status()
	if err != nil || status.Enabled || status.Running || status.ActiveGeneration != "" {
		t.Fatalf("failed first activation changed selection: %+v %v", status, err)
	}
}

func TestFailedReloadRetainsActive(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	sa, err := r.e.Status()
	if err != nil || !sa.Enabled || !sa.Running || sa.MasterPID <= 0 || sa.ActiveGeneration == "" {
		t.Fatalf("first status %#v %v", sa, err)
	}
	r.response(t)
	busy, ep := port(t)
	defer busy.Close()
	r.cfg.Sites[0].Listen = ep
	b := r.save(t, a)
	if err := r.e.Apply(ctx, b); err == nil {
		t.Fatal("reported occupied port as active")
	}
	s, err := r.e.Status()
	if err != nil || s.ActiveGeneration != sa.ActiveGeneration || !s.Pending || s.LastError == "" {
		t.Fatalf("lost confirmed state %#v %v", s, err)
	}
	r.response(t)
	if err := r.e.service.stop(ctx); err != nil {
		t.Fatal(err)
	}
	waitStopped(t, r.e)
	if err := r.e.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	r.response(t)
	s, _ = r.e.Status()
	if s.ActiveGeneration != sa.ActiveGeneration {
		t.Fatalf("boot advanced to unconfirmed generation: %#v", s)
	}
}

// Simulate management-process loss after B is reachable but before its
// selection rename: B's immutable directory, run entry and nginx workers
// exist, while disk still points to A.
func TestRecoverInterruptedCandidate(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	committed, err := os.ReadFile(r.e.statePath())
	if err != nil {
		t.Fatal(err)
	}
	issue(t, r, 5)
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = "leaf"
	b := r.save(t, a)
	if err := r.e.Apply(ctx, b); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 105)
	if err = atomicFile(r.e.statePath(), committed); err != nil {
		t.Fatal(err)
	}
	r.cfg.Sites = nil
	r.save(t, b)
	if err = r.e.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	r.response(t)
	if sites, err := r.e.RemoveCertificate(ctx, "leaf"); err != nil {
		t.Fatalf("interrupted candidate still pins %v: %v", sites, err)
	}
}
func waitStopped(t *testing.T, e *Engine) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		pid, err := e.service.state(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if pid == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("named instance did not exit")
}
func TestFirstFailureDoesNotSelect(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	busy, ep := port(t)
	defer busy.Close()
	r.cfg.Sites[0].Listen = ep
	if err := r.e.Apply(ctx, r.save(t, 0)); err == nil {
		t.Fatal("activated occupied port")
	}
	s, err := r.e.Status()
	if err != nil || s.Running || s.Enabled || s.ActiveGeneration != "" {
		t.Fatalf("bad initial failure state %#v %v", s, err)
	}
	if err = r.e.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	waitStopped(t, r.e)
}
func TestStopWithInvalidDraft(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	if err := r.e.Apply(ctx, r.save(t, 0)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.e.root, "draft.json"), []byte(`{"invalid":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.e.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.e.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := r.e.Status()
	if err != nil || s.Enabled || s.Running || s.ActiveGeneration == "" {
		t.Fatalf("bad stopped status %#v %v", s, err)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(r.ep.Host, strconv.Itoa(r.ep.Port)), time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("listener survived stop/restore")
	}
	if err = r.e.EnableLast(ctx); err != nil {
		t.Fatal(err)
	}
	r.response(t)
}

func issue(t *testing.T, r *rig, serial int64) cert.Material {
	t.Helper()
	return issueAt(t, r.repo, "leaf", serial, time.Now(), []string{"a.test"})
}
func issueAt(t *testing.T, repo *cert.Repository, id string, serial int64, now time.Time, names []string) cert.Material {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "local CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cak, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &cak.PublicKey, cak)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial + 100), DNSNames: names, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	l, err := x509.CreateCertificate(rand.Reader, leaf, tmpl, &k.PublicKey, cak)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca})...)
	m, err := repo.Stage(id, chain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}), leaf.DNSNames, now)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func servedSerial(t *testing.T, r *rig, want int64) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", r.ep.Port), &tls.Config{ServerName: "a.test", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != want {
		t.Fatalf("served serial %d want %d", got, want)
	}
}
func TestCertificateActivationAndRetention(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	one := issue(t, r, 1)
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = "leaf"
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 101)
	r.cfg.Sites = nil
	b := r.save(t, a)
	two := issue(t, r, 2)
	marker := r.e.genDir("unexpected-retention-entry")
	if err := os.Mkdir(marker, 0700); err != nil {
		t.Fatal(err)
	}
	if live, err := r.e.DeployCertificate(ctx, two); err != nil || !live {
		t.Fatal("rotation lacked live witness", err)
	}
	servedSerial(t, r, 102)
	if d, err := os.ReadFile(r.e.diagnosticPath()); err != nil || string(d) != errCleanup.Error() {
		t.Fatal("missing separate maintenance warning", err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, err := r.repo.Get(one.ID, one.Version); err != nil {
		t.Fatal("rollback cert lost", err)
	}
	if sites, err := r.e.RemoveCertificate(ctx, "leaf"); err == nil || len(sites) != 1 || sites[0] != "a" {
		t.Fatalf("missing active reference %v %v", sites, err)
	}
	if err := r.e.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	three := issue(t, r, 3)
	if live, err := r.e.DeployCertificate(ctx, three); err != nil || live {
		t.Fatal("stopped instance reported live rotation", err)
	}
	waitStopped(t, r.e)
	if err := r.e.EnableLast(ctx); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 103)
	if _, err := r.repo.Get(one.ID, one.Version); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("obsolete cert not collected", err)
	}
	if err := r.e.Apply(ctx, b); err != nil {
		t.Fatal(err)
	}
	if refs, err := r.e.RemoveCertificate(ctx, "leaf"); err == nil || len(refs) != 1 {
		t.Fatalf("rollback not protected %v %v", refs, err)
	}
	if err := r.e.Apply(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := r.e.PinCertificate(ctx, "leaf", "job1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.RemoveCertificate(ctx, "leaf"); err == nil {
		t.Fatal("deleted pending certificate")
	}
	if err := r.e.UnpinCertificate(ctx, "leaf", "job1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.RemoveCertificate(ctx, "leaf"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.repo.Latest("leaf"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("deleted cert still visible", err)
	}
}

func TestPendingUnboundMaterial(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	if err := r.e.PinCertificate(ctx, "leaf", "retry1"); err != nil {
		t.Fatal(err)
	}
	first := issue(t, r, 20)
	second := issue(t, r, 21)
	if _, err := r.e.DeployCertificate(ctx, second); err != nil {
		t.Fatal(err)
	}
	if _, err := r.repo.Get(first.ID, first.Version); err != nil {
		t.Fatal("pending material removed", err)
	}
	waitStopped(t, r.e)
	if err := r.e.UnpinCertificate(ctx, "leaf", "retry1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.repo.Get(first.ID, first.Version); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("released unbound material retained", err)
	}
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = "other"
	r.cfg.Sites[0].Domains = []string{"other.test"}
	r.save(t, 0)
	chain, err := os.ReadFile(second.ChainPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(second.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.ImportCertificate(ctx, "other", chain, key); err == nil {
		t.Fatal("import with wrong draft SAN accepted")
	}
	if _, err := r.repo.Latest("other"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid import advanced latest", err)
	}
}

func TestReloadKeepsOpenStream(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	origin, up := port(t)
	defer origin.Close()
	server := make(chan error, 1)
	go func() {
		c, err := origin.Accept()
		if err == nil {
			_, err = io.Copy(c, c)
			c.Close()
		}
		server <- err
	}()
	reservation, ep := port(t)
	reservation.Close()
	r.cfg.Streams = []model.Stream{{ID: "stream", Enabled: true, Protocol: "tcp", Listen: ep, Backend: up, TimeoutSeconds: 30}}
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo := func(s string) {
		t.Helper()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, s); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(s))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != s {
			t.Fatalf("stream interrupted: %q %v", b, err)
		}
	}
	echo("before reload")
	r.cfg.HTTP.Gzip = true
	if err := r.e.Apply(ctx, r.save(t, a)); err != nil {
		t.Fatal(err)
	}
	echo("after reload")
	c.Close()
	if err := <-server; err != nil {
		t.Fatal(err)
	}
}
