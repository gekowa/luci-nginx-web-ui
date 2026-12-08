package deploy

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"io"
	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/nginx"
	"luci-nginx-web-ui/internal/store"
)

// On the explicitly disposable guest rc.common invokes the actual init script.
// Until the task-6 binary is packaged, its CLI entry is this test executable
// dispatching to the production engine, using the fixture's private paths.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "nginx-webui" && len(os.Args) == 2 && os.Getenv("NGINX_WEBUI_DISPOSABLE_PROCD") == "1" {
		root := os.Getenv("NW_TEST_ROOT")
		l := nginx.NewLayout(os.Getenv("NW_TEST_PREFIX"))
		e, err := New(root, l)
		if err == nil {
			err = e.Control(context.Background(), os.Args[1])
		}
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Select the historical optional-module lines, independently of the current
// renderer. A flag inside a quoted compiler argument is not a module switch.
func legacyFixtureForBuild(conf, build string) string {
	_, options, _ := strings.Cut(build, "\nconfigure arguments:")
	parts := strings.Split(options, "'")
	for i := 0; i < len(parts); i += 2 {
		for _, flag := range strings.Fields(parts[i]) {
			for _, mod := range []string{"fastcgi", "uwsgi", "scgi"} {
				if flag == "--without-http_"+mod+"_module" {
					conf = strings.Replace(conf, "  "+mod+"_temp_path /legacy-prefix/temp/"+mod+";\n", "", 1)
				}
			}
		}
	}
	return conf
}

func TestRestoreLegacyFixtureBuildProfile(t *testing.T) {
	data, err := os.ReadFile("testdata/legacy-options.conf")
	if err != nil {
		t.Fatal(err)
	}
	conf := legacyFixtureForBuild(string(data), "\nconfigure arguments: --without-http_scgi_module --with-cc-opt='-O2 --without-http_fastcgi_module -g' --without-http_uwsgi_module\n")
	if !strings.Contains(conf, "  fastcgi_temp_path ") || strings.Contains(conf, "  scgi_temp_path ") ||
		strings.Contains(conf, "  uwsgi_temp_path ") || !strings.Contains(conf, "      proxy_buffering off;\n") {
		t.Fatal("wrong historical profile or missing option bytes")
	}
}

// The saved bytes were captured from the original five-option writer, not
// produced by the renderer being tested. Only machine/instance values vary.
func TestRestoreLegacyOptionGeneration(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	s := &r.cfg.Sites[0]
	s.ExtraParams = []model.HTTPParam{
		{Name: "proxy_send_timeout", Value: "5s"}, {Name: "client_max_body_size", Value: "4m"},
		{Name: "proxy_buffering", Value: "off"}, {Name: "proxy_connect_timeout", Value: "60s"}, {Name: "proxy_read_timeout", Value: "9s"},
	}
	child := s.Paths[0]
	child.Prefix = "/child/"
	s.Paths[0].ExtraParams = []model.HTTPParam{{Name: "proxy_read_timeout", Value: "120s"}}
	s.Paths = append(s.Paths, child)
	// Expand the captured root location below for additional paths. Use
	// slashless prefixes so each adds exactly one historical location.
	for i := 0; i < 205; i++ {
		p := child
		p.Prefix = "/p" + strconv.Itoa(1000+i)
		p.ExtraParams = s.ExtraParams
		s.Paths = append(s.Paths, p)
	}
	// Seed disk directly: no current Save, Apply, render, live worker or
	// pre-existing runtime entry may prepare this boot.
	id := "g-00000000000000000000000000000001"
	dir := r.e.genDir(id)
	snapshot := store.Snapshot{Revision: 17, Config: r.cfg}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, v := range map[string]any{
		filepath.Join(dir, "snapshot.json"):   generation{Snapshot: snapshot, Versions: map[string]string{}},
		filepath.Join(r.e.root, "draft.json"): snapshot,
		r.e.statePath():                       selection{Enabled: true, Active: id},
	} {
		if err := saveJSON(file, v); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile("testdata/legacy-options.conf")
	if err != nil {
		t.Fatal(err)
	}
	build, err := exec.Command(nginxBin, "-V").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	template := string(data)
	_, locations, _ := strings.Cut(template, "    location ^~ / {\n")
	body, _, _ := strings.Cut(locations, "    }\n")
	_, defaults, _ := strings.Cut(template, "    if ($nw_authority != $host) { return 421; }\n")
	defaults, _, _ = strings.Cut(defaults, "    location ^~ / {\n")
	body = strings.Replace(body, "      proxy_read_timeout 120s;\n", defaults, 1)
	var extra strings.Builder
	for _, path := range s.Paths[2:] {
		extra.WriteString("    location ^~ " + path.Prefix + " {\n" + body + "    }\n")
	}
	template = strings.TrimSuffix(template, "  }\n}\n") + extra.String() + "  }\n}\n"
	saved := strings.NewReplacer("/legacy-prefix", r.e.layout.Prefix, "legacy-generation", id,
		"user nobody nogroup;", "user nobody "+r.e.layout.WorkerGroup+";", ":18080", ":"+strconv.Itoa(r.ep.Port),
		":18081", ":"+strconv.Itoa(child.Backend.Port)).Replace(legacyFixtureForBuild(template, string(build)))
	if err := atomicFile(filepath.Join(dir, "nginx.conf"), []byte(saved)); err != nil {
		t.Fatal(err)
	}
	if err := r.e.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	r.response(t)
	status, err := r.e.Status()
	if err != nil || !status.Enabled || !status.Running || status.ActiveGeneration != id || status.DraftRevision != 17 || status.Pending {
		t.Fatal("cold start did not recover the confirmed historical selection and draft")
	}

	// A newer generation that cannot be published must roll back to these
	// same historical bytes, not simply select a newly rendered generation.
	r.cfg.Sites = nil
	persist := r.e.persist
	r.e.persist = func(string, any) error { return syscall.ENOSPC }
	err = r.e.Apply(ctx, r.save(t, snapshot.Revision))
	r.e.persist = persist
	if err == nil {
		t.Fatal("published a generation after failed persistence")
	}
	after, err := r.e.Status()
	if err != nil || after.ActiveGeneration != status.ActiveGeneration || !after.Running {
		t.Fatalf("lost historical generation: %v %v", after, err)
	}
	r.response(t)
}
func TestRestartPreservesIntent(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.e.Apply(ctx, r.save(t, 0)); err != nil {
		t.Fatal(err)
	}
	before, _ := r.e.Status()
	restart := func() {
		t.Helper()
		if os.Getenv("NGINX_WEBUI_DISPOSABLE_PROCD") == "1" {
			script := os.Getenv("NW_TEST_INIT")
			if script == "" {
				t.Fatal("need disposable copy of real proxy init")
			}
			cmd := exec.Command("/bin/sh", "/etc/rc.common", script, "restart")
			cmd.Env = append(os.Environ(), "NW_TEST_ROOT="+r.e.root, "NW_TEST_PREFIX="+r.e.layout.Prefix)
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
		} else if err := r.e.Restart(ctx); err != nil {
			t.Fatal(err)
		}
	}
	restart()
	after, err := r.e.Status()
	if err != nil || !after.Enabled || !after.Running || after.MasterPID == before.MasterPID || after.ActiveGeneration != before.ActiveGeneration {
		t.Fatalf("restart lost intent/master: %#v %v", after, err)
	}
	r.response(t)
	if err := r.e.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	restart()
	after, err = r.e.Status()
	if err != nil || after.Enabled || after.Running {
		t.Fatalf("restart enabled disabled proxy: %#v %v", after, err)
	}
}
func TestSelectionWriteFailureRestoresTraffic(t *testing.T) {
	ctx := context.Background()
	for _, first := range []bool{false, true} {
		name := "reload"
		if first {
			name = "initial"
		}
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			var rev uint64
			var active string
			if !first {
				rev = r.save(t, 0)
				if err := r.e.Apply(ctx, rev); err != nil {
					t.Fatal(err)
				}
				s, _ := r.e.Status()
				active = s.ActiveGeneration
				r.cfg.Sites = nil
			}
			rev = r.save(t, rev)
			original := r.e.persist
			r.e.persist = func(string, any) error { return syscall.ENOSPC }
			err := r.e.Apply(ctx, rev)
			r.e.persist = original
			if err == nil {
				t.Fatal("reported successful publication")
			}
			s, err := r.e.Status()
			if err != nil || s.ActiveGeneration != active || s.Running == first {
				t.Fatalf("failed publication changed selection/instance: %#v %v", s, err)
			}
			if s.LastError != "private operation failed; cannot durably restore confirmed selection" {
				t.Fatal("status lost the sanitized compound publication failure")
			}
			if !first {
				r.response(t)
			} else {
				waitStopped(t, r.e)
			}
		})
	}
}
func TestFailedBarrierStopsUnverifiedInstance(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	busy, ep := port(t)
	defer busy.Close()
	r.cfg.Sites[0].Listen = ep
	b := r.save(t, a)
	if err := os.Mkdir(filepath.Join(r.e.layout.Prefix, "control", "recovery.conf"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := r.e.Apply(ctx, b); err == nil {
		t.Fatal("reported successful rollback")
	}
	s, err := r.e.Status()
	if err != nil || s.Running || !s.Enabled || s.ActiveGeneration == "" {
		t.Fatalf("unverified worker survived: %#v %v", s, err)
	}
}
func TestRestoreReclaimsOnlyStaleSocket(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	if err := r.e.Apply(ctx, r.save(t, 0)); err != nil {
		t.Fatal(err)
	}
	if err := r.e.service.stop(ctx); err != nil {
		t.Fatal(err)
	}
	waitStopped(t, r.e)
	addr := &net.UnixAddr{Name: r.e.layout.ProbeSocket, Net: "unix"}
	dead, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	dead.SetUnlinkOnClose(false)
	dead.Close()
	if err := r.e.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	r.response(t)
	if err := r.e.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	live, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if err := r.e.EnableLast(ctx); err == nil {
		t.Fatal("replaced live socket")
	}
	if _, err := os.Lstat(addr.Name); err != nil {
		t.Fatal("unlinked live socket", err)
	}
}
func materialPEM(t *testing.T, m cert.Material) ([]byte, []byte) {
	t.Helper()
	b, err := os.ReadFile(m.ChainPath)
	if err != nil {
		t.Fatal(err)
	}
	k, err := os.ReadFile(m.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	return b, k
}
func TestRollbackNameDoesNotBlockImport(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	now := time.Now()
	issueAt(t, r.repo, "leaf", 1, now, []string{"a.test", "retired.test"})
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = "leaf"
	r.cfg.Sites[0].Domains = []string{"a.test", "retired.test"}
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	r.cfg.Sites[0].Domains = []string{"a.test"}
	if err := r.e.Apply(ctx, r.save(t, a)); err != nil {
		t.Fatal(err)
	}
	replacement := issueAt(t, r.repo, "unused", 2, now, []string{"a.test"})
	b, k := materialPEM(t, replacement)
	if _, err := r.e.ImportCertificate(ctx, "leaf", b, k); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 102)
}
func secondSite(t *testing.T, r *rig, id string) model.Endpoint {
	t.Helper()
	l, ep := port(t)
	defer l.Close()
	second := r.cfg.Sites[0]
	second.ID = "second"
	second.Listen = ep
	second.CertificateID = id
	r.cfg.Sites = append(r.cfg.Sites, second)
	return ep
}
func TestIndependentExpiredRotations(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	now := time.Now()
	issueAt(t, r.repo, "leaf", 1, now, []string{"a.test"})
	issueAt(t, r.repo, "other", 2, now, []string{"a.test"})
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = "leaf"
	second := secondSite(t, r, "other")
	rev := r.save(t, 0)
	if err := r.e.Apply(ctx, rev); err != nil {
		t.Fatal(err)
	}
	future := now.Add(3 * time.Hour)
	r.e.now = func() time.Time { return future }
	a := issueAt(t, r.repo, "leaf", 3, future, []string{"a.test"})
	if err := r.e.Apply(ctx, rev); err == nil {
		t.Fatal("explicit apply accepted expired other certificate")
	}
	if _, err := r.e.DeployCertificate(ctx, a); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 103)
	r.ep = second
	servedSerial(t, r, 102)
	b := issueAt(t, r.repo, "other", 4, future, []string{"a.test"})
	if _, err := r.e.DeployCertificate(ctx, b); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 104)
}
func TestSeparateStagingListener(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	now := time.Now()
	prod := issueAt(t, r.repo, "stg-preexisting", 1, now, []string{"a.test"})
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = prod.ID
	id, err := r.e.NewCertificateID(ctx, cert.Staging)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.e.PinCertificate(ctx, id, "job1"); err != nil {
		t.Fatal(err)
	}
	src := issueAt(t, r.repo, "source", 2, now, []string{"a.test"})
	b, k := materialPEM(t, src)
	if _, err := r.e.StageIssued(ctx, prod.ID, cert.Staging, b, k, []string{"a.test"}, now); err == nil {
		t.Fatal("staging replaced production namespace")
	}
	m, err := r.e.StageIssued(ctx, id, cert.Staging, b, k, []string{"a.test"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.ImportCertificate(ctx, id, b, k); err == nil {
		t.Fatal("production import replaced staging namespace")
	}
	second := secondSite(t, r, id)
	if err := r.e.Apply(ctx, r.save(t, 0)); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 101)
	productionListener := r.ep
	r.ep = second
	servedSerial(t, r, 102)
	oldVersion := m.Version
	replacement := issueAt(t, r.repo, "source", 3, now, []string{"a.test"})
	b, k = materialPEM(t, replacement)
	m, err = r.e.StageIssued(ctx, id, cert.Staging, b, k, []string{"a.test"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.DeployCertificate(ctx, cert.Material{ID: prod.ID, Version: m.Version}); err == nil {
		t.Fatal("production accepted staging deployment token")
	}
	if _, err := r.e.DeployCertificate(ctx, m); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 103)
	r.ep = productionListener
	servedSerial(t, r, 101)
	r.ep = second
	original := r.e
	reopened, err := New(original.root, original.layout)
	if err != nil {
		t.Fatal(err)
	}
	reopened.service = original.service
	if err := reopened.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 103)
	old, err := reopened.LookupCertificate(ctx, id, oldVersion)
	if err != nil || old.Environment != cert.Staging || old.Version != oldVersion {
		t.Fatalf("lost immutable staging rollback metadata: %#v %v", old, err)
	}
	info, err := reopened.LatestCertificate(ctx, id)
	if err != nil || info.Environment != cert.Staging || info.Version != m.Version {
		t.Fatalf("lost staging identity %#v %v", info, err)
	}
	if _, err := r.repo.Latest(id); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staged into production", err)
	}
	infos, err := reopened.ListCertificates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]cert.Environment{}
	for _, i := range infos {
		found[i.ID] = i.Environment
	}
	if found[id] != cert.Staging || found[prod.ID] != cert.Production {
		t.Fatalf("mislabelled public metadata: %v", found)
	}
}

// Open the stat file while the child exists, then reap it before reading.
// This is the read-side procfs ESRCH race, not an invented ENOENT pathname.
func TestProcExitDuringEnumeration(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "read x")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(proc(cmd.Process.Pid, "stat"))
	input.Close()
	_ = cmd.Wait() // read exits nonzero at EOF
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected reaped procfs read to return ESRCH, got %v", err)
	}
	fields, err := parseProcessStat(b, err)
	if err != nil || fields != nil {
		t.Fatalf("vanished process blocked lifecycle: %v %v", fields, err)
	}
	if _, err := parseProcessStat(nil, syscall.EACCES); err == nil {
		t.Fatal("suppressed a procfs permission failure")
	}
}

func TestStopDespiteEntryFailure(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	if err := r.e.Apply(ctx, r.save(t, 0)); err != nil {
		t.Fatal(err)
	}
	path := r.e.runEntry()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(path)
	if err := os.WriteFile(filepath.Join(path, "occupied"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.e.Stop(ctx); err == nil {
		t.Fatal("did not report failed entry cleanup")
	}
	s, err := r.e.Status()
	if err != nil || s.Enabled || s.Running {
		t.Fatalf("runtime write failure prevented named stop: %#v %v", s, err)
	}
}

func TestColdRollbackValidatesPinnedCertificate(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	now := time.Now()
	issueAt(t, r.repo, "leaf", 1, now, []string{"a.test"})
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = "leaf"
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	active, err := r.e.Status()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.e.service.stop(ctx); err != nil {
		t.Fatal(err)
	}
	waitStopped(t, r.e)
	r.e.now = func() time.Time { return now.Add(3 * time.Hour) }
	if err := r.e.Restore(ctx); err == nil {
		t.Fatal("cold boot accepted expired A")
	}
	busy, ep := port(t)
	defer busy.Close()
	r.cfg.Sites[0].TLS = false
	r.cfg.Sites[0].CertificateID = ""
	r.cfg.Sites[0].Listen = ep
	b := r.save(t, a)
	if err := r.e.Apply(ctx, b); err == nil {
		t.Fatal("accepted occupied candidate")
	}
	s, err := r.e.Status()
	if err != nil || s.Running || !s.Enabled || s.ActiveGeneration != active.ActiveGeneration {
		t.Fatalf("cold rollback served expired A or lost its selection: %#v %v", s, err)
	}
	r.e.now = func() time.Time { return now }
	if err := r.e.Apply(ctx, b); err == nil {
		t.Fatal("accepted occupied candidate")
	}
	servedSerial(t, r, 101) // cold recovery can start a normally valid A
	// With that same A now live, losing publication of a new reachable
	// candidate must recover A even if its pinned certificate has expired.
	r.e.now = func() time.Time { return now.Add(3 * time.Hour) }
	r.cfg.Sites = nil
	next := r.save(t, b)
	persist := r.e.persist
	r.e.persist = func(string, any) error { return syscall.ENOSPC }
	err = r.e.Apply(ctx, next)
	r.e.persist = persist
	if err == nil {
		t.Fatal("accepted failed publication")
	}
	servedSerial(t, r, 101)
}

func TestHotManagerRestorePreservesHealthySite(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	now := time.Now()
	issueAt(t, r.repo, "leaf", 1, now, []string{"a.test"})
	secondSite(t, r, "leaf")
	r.cfg.Sites[1].TLS = true
	if err := r.e.Apply(ctx, r.save(t, 0)); err != nil {
		t.Fatal(err)
	}
	before, err := r.e.Status()
	if err != nil {
		t.Fatal(err)
	}
	manager, err := New(r.e.root, r.e.layout)
	if err != nil {
		t.Fatal(err)
	}
	manager.service = r.e.service
	manager.now = func() time.Time { return now.Add(3 * time.Hour) }
	if err := manager.Restore(ctx); err != nil {
		t.Fatal("manager restart took down healthy HTTP", err)
	}
	s, err := manager.Status()
	if err != nil || !s.Running || s.MasterPID != before.MasterPID || s.ActiveGeneration != before.ActiveGeneration {
		t.Fatalf("lost confirmed hot generation: %#v %v", s, err)
	}
	r.response(t)
	if err := os.Mkdir(filepath.Join(r.e.layout.Prefix, "control", "recovery.conf"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(ctx); err == nil {
		t.Fatal("hot restore bypassed its recovery barrier")
	}
	waitStopped(t, r.e)
}

func TestDisabledConfirmedSiteDoesNotBlockReplacement(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	now := time.Now()
	issueAt(t, r.repo, "leaf", 1, now, []string{"a.test", "retired.test"})
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = "leaf"
	retired := r.cfg.Sites[0]
	retired.ID = "retired"
	retired.Enabled = false
	retired.Domains = []string{"retired.test"}
	r.cfg.Sites = append(r.cfg.Sites, retired)
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	b, k := materialPEM(t, issueAt(t, r.repo, "source", 2, now, []string{"a.test"}))
	if _, err := r.e.ImportCertificate(ctx, "leaf", b, k); err == nil {
		t.Fatal("ignored disabled draft site")
	}
	r.cfg.Sites = r.cfg.Sites[:1]
	r.save(t, a)
	sites, err := r.e.RemoveCertificate(ctx, "leaf")
	if err == nil || len(sites) != 2 || sites[1] != "retired" {
		t.Fatalf("lost disabled confirmed deletion reference: %v %v", sites, err)
	}
	if _, err := r.e.ImportCertificate(ctx, "leaf", b, k); err != nil {
		t.Fatal(err)
	}
	servedSerial(t, r, 102)
}
