// Package deploy controls only the named plugin instance. One persistent root
// directory flock serializes selection, renewal, stop, boot and draft CAS.
package deploy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/directive"
	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/nginx"
	"luci-nginx-web-ui/internal/store"
)

type Engine struct {
	root           string
	layout         nginx.Layout
	repo           *cert.Repository
	staging        *cert.Repository
	now            func() time.Time
	persist        func(string, any) error
	service        supervisor
	catalogueIndex atomic.Pointer[siteIndex]
}

// root and layout are trusted installation paths, never RPC inputs. The
// manager owns nginx.OpenLogs for its lifetime, not for one transaction.
func New(root string, l nginx.Layout) (*Engine, error) {
	return NewOnBus(root, l, ubus)
}

func NewOnBus(root string, l nginx.Layout, call ServiceCall) (*Engine, error) {
	if call == nil {
		return nil, errProcd
	}
	prod, err := cert.NewRepository(root, cert.Production)
	if err != nil {
		return nil, err
	}
	staging, err := cert.NewRepository(root, cert.Staging)
	if err != nil {
		return nil, err
	}
	return &Engine{root: root, layout: l, repo: prod, staging: staging, service: procd{l, call}, now: time.Now, persist: saveJSON}, nil
}

type Status struct {
	Instance         string `json:"instance"`
	Enabled          bool   `json:"enabled"`
	Running          bool   `json:"running"`
	MasterPID        int    `json:"masterPID"`
	ActiveGeneration string `json:"activeGeneration"`
	DraftRevision    uint64 `json:"draftRevision"`
	Pending          bool   `json:"pending"`
	LastError        string `json:"lastError"`
	LastDiagnostic   *model.DirectiveError `json:"lastDiagnostic,omitempty"`
	AccessLogging    *bool  `json:"accessLogging,omitempty"`
}

func (e *Engine) Status() (out Status, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = e.locked(ctx, func(s *selection) error {
		out.Instance = instanceName
		out.Enabled = s.Enabled
		out.ActiveGeneration = s.Active
		pid, err := e.service.state(ctx)
		if err != nil {
			return err
		}
		out.MasterPID = pid
		out.Running = pid > 0
		if !out.Running {
			disabled := false
			out.AccessLogging = &disabled
		}
		var rev uint64
		if s.Active != "" {
			g, err := e.readGen(s.Active)
			if err != nil {
				return errStore
			}
			rev = g.Revision
			if out.Running {
				if pid, _ := e.witness(ctx, pid, s.Active); pid != 0 {
					out.AccessLogging = &g.Config.HTTP.AccessLog
				}
			}
		}
		out.LastError, out.LastDiagnostic = e.lastError()
		d, err := store.NewDrafts(e.root).Load()
		if err != nil {
			out.Pending = true
			if out.LastError == "" {
				out.LastError = "saved draft is invalid"
			}
			return nil
		}
		out.DraftRevision = d.Revision
		out.Pending = d.Revision != rev
		return nil
	})
	return
}
func (e *Engine) diagnosticPath() string {
	return filepath.Join(e.layout.Prefix, "control", "deployment-error")
}

// Publication, selection restore, runtime recovery and containment can all
// fail in one transaction. Bound the sanitized record, not one component.
const maxDiagnosticBytes = 512

func (e *Engine) lastError() (string, *model.DirectiveError) {
	f, err := os.Open(e.diagnosticPath())
	if err != nil {
		return "", nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxDiagnosticBytes+1))
	if err != nil || len(b) > maxDiagnosticBytes {
		return "", nil
	}
	if len(b) > 0 && b[0] == '{' {
		var at model.DirectiveError
		if json.Unmarshal(b, &at) == nil && at.Public() {
			// Accept only a complete canonical record, not a corrupt record
			// with absent/extra fields, duplicate keys or default coordinates.
			if canonical, _ := json.Marshal(&at); bytes.Equal(b, canonical) {
				return at.Error(), &at
			}
		}
		return "private operation failed", nil
	}
	return PublicMessage(string(b)), nil // Includes pre-upgrade text records.
}

var errCleanup = errors.New("generation is active; old files could not be cleaned")

func (e *Engine) operation(ctx context.Context, f func(*selection) error) error {
	return e.locked(ctx, func(s *selection) error { return e.record(f(s)) })
}

func (e *Engine) record(err error) error {
	if err == nil {
		os.Remove(e.diagnosticPath())
		return nil
	}
	if e.layout.Prepare() == nil {
		var data []byte
		if at, ok := err.(*model.DirectiveError); ok && at.Public() {
			data, _ = json.Marshal(at)
		} else {
			message := safeMessage(err.Error(), "\n")
			if len(message) > maxDiagnosticBytes {
				message = "private operation failed"
			}
			data = []byte(message)
		}
		_ = atomicFile(e.diagnosticPath(), data)
	}
	if errors.Is(err, errCleanup) {
		return nil // Selection is committed; expose maintenance separately in Status.
	}
	return err
}
func (e *Engine) Apply(ctx context.Context, revision uint64) error {
	return e.operation(ctx, func(s *selection) error {
		d, err := store.NewDrafts(e.root).Load()
		if err != nil {
			return errors.New("cannot read validated draft")
		}
		if d.Revision != revision {
			return store.ErrConflict
		}
		return e.activate(ctx, s, generation{Snapshot: d}, nil)
	})
}
func (e *Engine) EnableLast(ctx context.Context) error {
	return e.operation(ctx, func(s *selection) error {
		if s.Active == "" {
			return errors.New("no confirmed generation")
		}
		g, err := e.readGen(s.Active)
		if err != nil {
			return errStore
		}
		g.Versions = nil
		return e.activate(ctx, s, g, nil)
	})
}
func (e *Engine) Stop(ctx context.Context) error {
	return e.operation(ctx, func(s *selection) error {
		s.Enabled = false
		if err := e.persist(e.statePath(), s); err != nil {
			return err
		}
		if err := e.stopAndClear(ctx); err != nil {
			return err
		}
		return e.collect(s)
	})
}

// Restore never selects the draft or a staged certificate. Boot is driven by
// the manager after its log receiver is ready, independent of the proxy init.
func (e *Engine) Restore(ctx context.Context) error {
	_, err := e.reconcile(ctx, false, "")
	return err
}

// RestoreOnBoot makes the initial attempt before the manager accepts writes.
// Only a contained, cold network failure returns work for its lifecycle group.
// Sleeping never holds the deployment lock or blocks management.
func (e *Engine) RestoreOnBoot(ctx context.Context) func() {
	gen, _ := e.reconcile(ctx, false, "")
	if gen == "" {
		return nil
	}
	return func() {
		delay := 2 * time.Second
		for n := 0; n < 8; n++ {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if next, _ := e.reconcile(ctx, false, gen); next == "" {
				return
			}
			delay = min(delay*2, time.Minute)
		}
	}
}

// Restart replaces the named master but never changes enabled intent.
func (e *Engine) Restart(ctx context.Context) error {
	_, err := e.reconcile(ctx, true, "")
	return err
}

// Control is the fixed local CLI contract for the packaged proxy init.
func (e *Engine) Control(ctx context.Context, mode string) error {
	switch mode {
	case "proxy-restore":
		return e.Restore(ctx)
	case "proxy-restart":
		return e.Restart(ctx)
	case "proxy-stop":
		return e.Stop(ctx)
	case "proxy-shutdown":
		return e.withLock(ctx, func() error { return e.stopAndClear(ctx) })
	default:
		return errors.New("unknown proxy control operation")
	}
}
func (e *Engine) reconcile(ctx context.Context, restart bool, expected string) (next string, err error) {
	err = e.locked(ctx, func(s *selection) (result error) {
		if expected != "" && (!s.Enabled || s.Active != expected) {
			return nil // Superseded; preserve the newer operation's diagnostic.
		}
		if expected != "" {
			pid, err := e.service.state(ctx)
			if err != nil || pid != 0 {
				return err // Never turn a cold retry into a hot reload.
			}
		}
		defer func() { result = e.record(result) }()
		if restart || !s.Enabled {
			if err := e.stopAndClear(ctx); err != nil {
				return err
			}
			if !s.Enabled {
				return e.collect(s)
			}
		}
		g, err := e.readGen(s.Active)
		if err != nil {
			return e.containUnconfirmed(errStore)
		}
		pid, err := e.service.state(ctx)
		if err != nil {
			return err
		}
		witness, err := e.witness(ctx, pid, s.Active)
		if err != nil {
			return err
		}
		if err := e.restoreGeneration(ctx, s, g, witness); err != nil {
			err = e.containUnconfirmed(err)
			if pid == 0 && (err == errAddress || err == errDNS) {
				next = s.Active
			}
			return err
		}
		return e.collect(s)
	})
	return next, err
}

// DeployCertificate reports live only when the active proxy has confirmed this material.
func (e *Engine) DeployCertificate(ctx context.Context, m cert.Material) (live bool, err error) {
	err = e.operation(ctx, func(s *selection) error { var e1 error; live, e1 = e.deployCertificate(ctx, s, m); return e1 })
	return live && err == nil, err
}

// ImportCertificate stages a validated replacement under the same lock as
// draft edits, reference checks and deployment. If activation fails, m
// identifies the immutable staged material available for a retry.
func (e *Engine) ImportCertificate(ctx context.Context, id string, chain, key []byte) (m cert.Material, err error) {
	return e.importCertificate(ctx, id, chain, key, false)
}

// ReplaceCertificate cannot recreate an ID deleted after a catalogue read.
// Use ImportCertificate for anonymous imports and for an existing ACME policy
// held under the jobs mutex, which may not have produced its first leaf yet.
func (e *Engine) ReplaceCertificate(ctx context.Context, id string, chain, key []byte) (cert.Material, error) {
	return e.importCertificate(ctx, id, chain, key, true)
}

func (e *Engine) importCertificate(ctx context.Context, id string, chain, key []byte, replace bool) (m cert.Material, err error) {
	err = e.operation(ctx, func(s *selection) error {
		if s.environment(id) != cert.Production {
			return errors.New("cannot import production material into a staging ID")
		}
		if replace {
			v, err := e.repo.PublishedVersion(id)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if v == "" {
				return os.ErrNotExist
			}
		}
		fresh := id == ""
		var names []string
		var err error
		if fresh {
			id, err = e.unusedCertificateID(s, cert.Production)
		} else {
			_, names, err = e.references(s, id)
		}
		if err != nil {
			return err
		}
		m, err = e.repo.Stage(id, chain, key, names, e.now())
		if err != nil {
			return err
		}
		// An unregistered material ID already belongs exclusively to production.
		// Do not make a permanent reservation until validation and staging succeed.
		if fresh {
			if err = e.reserveID(s, id, cert.Production); err != nil {
				return err
			}
		}
		_, err = e.deployCertificate(ctx, s, m)
		return err
	})
	return
}
func (e *Engine) deployCertificate(ctx context.Context, s *selection, m cert.Material) (bool, error) {
	var g generation
	var err error
	if s.Active != "" {
		g, err = e.readGen(s.Active)
		if err != nil {
			return false, errStore
		}
	}
	names := assigned(g.Config, m.ID)
	if _, err = e.pool(s, m.ID).Resolve(m.ID, m.Version, names, e.now()); err != nil {
		return false, err
	}
	if !s.Enabled || len(names) == 0 {
		return false, e.pruneCertificate(s, m.ID)
	}
	pid, err := e.service.state(ctx)
	if err != nil {
		return false, err
	}
	witness, err := e.witness(ctx, pid, s.Active)
	if err != nil {
		return false, err
	}
	if g.Versions[m.ID] == m.Version && witness != 0 {
		return true, nil // Already witnessed after an interrupted publication.
	}
	g.Versions[m.ID] = m.Version
	var validate func(string) bool
	if witness != 0 {
		validate = func(id string) bool { return id == m.ID }
	}
	err = e.activate(ctx, s, g, validate)
	// Collection runs after the witnessed selection is durable. Keep its maintenance diagnostic.
	return err == nil || errors.Is(err, errCleanup), err
}
func assigned(c model.Config, id string) []string {
	var names []string
	for _, s := range c.Sites {
		if s.Enabled && s.TLS && s.CertificateID == id {
			names = append(names, s.Domains...)
		}
	}
	return names
}
func (e *Engine) resolve(s *selection, g *generation, validate func(string) bool) (map[string]cert.Material, error) {
	versions := g.Versions
	if versions == nil {
		g.Versions = map[string]string{}
	}
	names := map[string][]string{}
	for _, s := range g.Config.Sites {
		if s.Enabled && s.TLS {
			names[s.CertificateID] = append(names[s.CertificateID], s.Domains...)
		}
	}
	out := make(map[string]cert.Material, len(names))
	now := e.now()
	for id, domains := range names {
		repo := e.pool(s, id)
		v := versions[id]
		if versions == nil {
			info, err := repo.Latest(id)
			if err != nil {
				return nil, fmt.Errorf("certificate %s is unavailable", id)
			}
			v = info.Version
			g.Versions[id] = v
		}
		var m cert.Material
		var err error
		if validate == nil || validate(id) {
			m, err = repo.Resolve(id, v, domains, now)
		} else {
			m, err = repo.Get(id, v)
		}
		if err != nil {
			return nil, fmt.Errorf("certificate %s: %w", id, err)
		}
		out[id] = m
	}
	return out, nil
}
// Pin the trusted executable for both private subprocesses. If procfs is
// unavailable the normal private check still runs, without capability claims.
type instanceCheck struct {
	nginx.Layout
	binary *os.File
}

func (l instanceCheck) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, nginxBin, args...)
	if l.binary != nil {
		cmd.Path = "/proc/self/fd/3"
		cmd.ExtraFiles = []*os.File{l.binary}
	}
	return cmd
}

func (l instanceCheck) close() {
	if l.binary != nil {
		l.binary.Close()
	}
}

func (e *Engine) checkedInstance(ctx context.Context, l instanceCheck) bool {
	if l.binary == nil {
		return false
	}
	pid, err := e.service.state(ctx)
	if err != nil {
		return false
	}
	target := nginxBin // Cold start uses the installed executable.
	if pid > 0 {
		target = fmt.Sprintf("/proc/%d/exe", pid)
	}
	check, err := l.binary.Stat()
	if err != nil {
		return false
	}
	instance, err := os.Stat(target)
	return err == nil && os.SameFile(check, instance)
}

func (e *Engine) prepare(ctx context.Context) (instanceCheck, error) {
	l := instanceCheck{Layout: e.layout}
	if l.Prepare() != nil {
		return l, errors.New("cannot prepare private nginx runtime")
	}
	log, err := (&net.Dialer{}).DialContext(ctx, "unixgram", l.LogSocket)
	if err != nil {
		return l, errors.New("private nginx log receiver unavailable")
	}
	log.Close()
	if _, err := os.Stat("/proc/self/fd"); err == nil {
		l.binary, _ = os.Open(nginxBin)
	}
	if err := l.InspectHTTPModules(l.command(ctx, "-V")); err != nil {
		l.close()
		return l, err
	}
	return l, nil
}
func (e *Engine) activate(ctx context.Context, s *selection, g generation, validate func(string) bool) error {
	l, err := e.prepare(ctx)
	if err != nil {
		return err
	}
	defer l.close()
	if err = model.Validate(g.Config); err != nil {
		return err
	}
	materials, err := e.resolve(s, &g, validate)
	if err != nil {
		return err
	}
	id, err := nonce()
	if err != nil {
		return errStore
	}
	var lines nginx.CheckLines
	conf, check, err := nginx.RenderCandidate(g.Config, materials, l.Layout, id, &lines)
	if err != nil {
		return err
	}
	if err = privateDir(e.genDir("")); err != nil {
		return err
	}
	dir := e.genDir(id)
	if err = os.Mkdir(dir, 0700); err != nil {
		return errStore
	}
	path := filepath.Join(dir, "nginx.conf") // Never discard a possibly-live candidate after an uncertain rollback.
	discard := true
	defer func() {
		if discard {
			os.RemoveAll(dir)
		}
	}()
	if saveJSON(filepath.Join(dir, "snapshot.json"), g) != nil || atomicFile(path, conf) != nil || syncDir(filepath.Dir(dir)) != nil {
		return errStore
	}
	if err = e.syntax(ctx, check, g.Config, l, lines); err != nil {
		return err
	}
	pid, err := e.service.state(ctx)
	if err != nil {
		return err
	}
	if err = udpOwnership(g.Config, pid, false); err != nil {
		return err
	}
	if pid == 0 {
		if err = e.reclaimProbe(); err != nil {
			return err
		}
	}
	// Record whether A was actually serving before changing the run entry.
	// Enabled intent alone does not make its pinned material hot.
	var witness int
	if s.Enabled {
		witness, err = e.witness(ctx, pid, s.Active)
		if err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = e.entry(path); err != nil {
		return err
	}
	discard = false
	err = e.switchAndProve(ctx, id, g.Config, pid)
	selectionKnown := true
	if err == nil {
		err = ctx.Err()
	} // A canceled confirmation must roll back, not publish.
	if err == nil {
		next := *s
		next.Active, next.Previous, next.Enabled = id, s.Active, true
		err = e.persist(e.statePath(), &next)
		if err == nil {
			*s = next
			return e.collect(s)
		} // rename may have succeeded even if directory fsync failed.
		if e.persist(e.statePath(), s) != nil {
			selectionKnown = false
			err = errors.Join(err, errors.New("cannot durably restore confirmed selection"))
		}
	}
	rollback, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	var restore error
	if s.Enabled && s.Active != "" {
		var old generation
		old, restore = e.readGen(s.Active)
		if restore == nil {
			restore = e.restoreGeneration(rollback, s, old, witness)
		}
	} else {
		restore = e.stopAndClear(rollback)
	}
	if restore != nil {
		return e.containUnconfirmed(fmt.Errorf("%w; confirmed runtime recovery failed: %w", err, restore))
	}
	discard = selectionKnown // An ambiguous durable rename might still refer to this candidate.
	return err
}

// Do not leave an unconfirmed candidate serving if rollback failed too.
// Retain the durable selection and its files for explicit recovery.
func (e *Engine) containUnconfirmed(cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	if err := e.stopAndClear(ctx); err != nil {
		return fmt.Errorf("%w; could not stop unconfirmed instance", cause)
	}
	return cause
}
func (e *Engine) syntax(ctx context.Context, check []byte, c model.Config, layout instanceCheck, lines nginx.CheckLines) error {
	dir, err := os.MkdirTemp(filepath.Dir(e.layout.ProbeSocket), "check-")
	if err != nil {
		return errStore
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(path, check, 0600); err != nil {
		return errStore
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var diagnostic capped
	cmd := layout.command(ctx, "-p", dir, "-c", path, "-e", "/dev/null", "-g", "daemon off;", "-t")
	cmd.Dir = dir
	cmd.Stderr = &diagnostic
	err = cmd.Run()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() <= 0 {
		return errors.New("cannot run private nginx configuration check")
	}
	err = syntaxFailure(diagnostic.b, path, c, layout.Layout, lines)
	if at, ok := err.(*model.DirectiveError); ok && (at.Code == directive.ModuleUnavailable || at.Code == directive.VersionUnavailable) && !e.checkedInstance(ctx, layout) {
		at.Code = directive.CandidateRejected
	}
	return err
}

func syntaxFailure(output []byte, path string, c model.Config, layout nginx.Layout, lines nginx.CheckLines) error {
	for len(output) > 0 {
		line, rest, complete := bytes.Cut(output, []byte{'\n'})
		if !complete {
			break // Never interpret a capped or incomplete diagnostic.
		}
		output = rest
		reason, fatal := strings.CutPrefix(string(line), "nginx: [emerg] ")
		if !fatal {
			continue
		}
		suffix := " in " + path + ":"
		end := strings.LastIndex(reason, suffix)
		if end < 0 {
			break
		}
		n, err := strconv.Atoi(reason[end+len(suffix):])
		if err != nil || n <= 0 {
			break
		}
		reason = reason[:end]
		if at := lines.Rejection(layout, n, reason); at != nil {
			return at
		}
		if strings.HasPrefix(reason, "dlopen() ") || strings.HasPrefix(reason, "module ") && strings.Contains(reason, " is not binary compatible") || reason == `unknown directive "stream"` {
			for _, s := range c.Streams {
				if s.Enabled {
					return fmt.Errorf("stream rule %s requires matching nginx-mod-stream", s.ID)
				}
			}
		}
		if strings.HasPrefix(reason, "host not found in upstream ") {
			return errDNS
		}
		break
	}
	return directive.CandidateRejected
}

type capped struct{ b []byte }

func (w *capped) Write(p []byte) (int, error) {
	n := len(p)
	room := 4096 - len(w.b)
	if len(p) > room {
		p = p[:room]
	}
	w.b = append(w.b, p...)
	return n, nil
}

var (
	errAddress = errors.New("nginx listener address is not available")
	errBind    = errors.New("nginx could not bind candidate listener")
	errDNS     = errors.New("nginx could not resolve configured backend")
)

func (e *Engine) probeDiagnostic(since time.Time) error {
	f, err := os.Open(e.layout.ErrorLog())
	if err != nil {
		return errProbe
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return errProbe
	}
	if st.Size() > 4096 {
		f.Seek(-4096, io.SeekEnd)
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		stamp, _, _ := strings.Cut(line, " ")
		ts, err := time.Parse(time.RFC3339, stamp)
		if err != nil || ts.Before(since) {
			continue
		}
		switch {
		case strings.HasSuffix(line, " emerg listener address unavailable"):
			return errAddress
		case strings.HasSuffix(line, " emerg listener bind"):
			return errBind
		}
	}
	return errProbe
}

var errProbe = errors.New("new connection did not confirm nginx generation")

// A valid different token is a negative witness; an incomplete probe is
// inconclusive. Never use a timeout to infer cold-start certificate policy.
func (e *Engine) witness(ctx context.Context, pid int, id string) (int, error) {
	if pid == 0 {
		return 0, ctx.Err()
	}
	match, err := e.probe(ctx, id)
	if canceled := ctx.Err(); canceled != nil {
		return 0, canceled
	}
	if err != nil || !match {
		return 0, err
	}
	return pid, nil
}
func (e *Engine) probe(ctx context.Context, id string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", e.layout.ProbeSocket)
	if err != nil {
		return false, errProbe
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	dl, _ := ctx.Deadline()
	conn.SetDeadline(dl)
	if _, err = io.WriteString(conn, "GET /generation HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return false, errProbe
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return false, errProbe
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, errProbe
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 129))
	if err != nil || !generationID.Match(b) {
		return false, errProbe
	}
	return string(b) == id, nil
}
func (e *Engine) switchAndProve(ctx context.Context, id string, c model.Config, pid int) error {
	before, err := workers(pid)
	if err != nil {
		return err
	}
	started := time.Now()
	if pid == 0 {
		err = e.service.start(ctx)
	} else {
		err = e.service.reload(ctx)
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		done, err := retired(before, true)
		if err != nil {
			return err
		}
		if done {
			match, _ := e.probe(ctx, id)
			if match {
				actual, err := e.service.state(ctx)
				if err != nil {
					return err
				}
				if actual > 0 && (pid == 0 || pid == actual) {
					return udpOwnership(c, actual, true)
				}
			}
		}
		if !pause(ctx) {
			return e.probeDiagnostic(started)
		}
	}
}

// A worker left over from before a failed HUP can still answer the old token.
// A fresh recovery token is a barrier: it rules out an in-flight candidate
// HUP and proves that the master accepted the restored content, without
// killing existing business connections. Finish on the immutable old entry.
func (e *Engine) restoreGeneration(ctx context.Context, s *selection, g generation, witnessedPID int) error {
	id := s.Active
	l, err := e.prepare(ctx)
	if err != nil {
		return err
	}
	defer l.close()
	path := filepath.Join(e.genDir(id), "nginx.conf")
	if err := e.entry(path); err != nil {
		return err
	}
	pid, err := e.service.state(ctx)
	if err != nil {
		return err
	}
	var validate func(string) bool
	if pid != 0 && pid == witnessedPID {
		// A hot reconciliation preserves the already-serving immutable material.
		// The recovery barrier below, not this eligibility check, proves cutover.
		validate = func(string) bool { return false }
	}
	m, err := e.resolve(s, &g, validate)
	if err != nil {
		return err
	}
	// A firmware/build change must not silently reintroduce system temp paths
	// absent from the build that wrote this immutable configuration.
	var lines nginx.CheckLines
	expected, check, err := nginx.RenderCandidate(g.Config, m, l.Layout, id, &lines)
	if err != nil {
		return err
	}
	saved, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(saved, expected) {
		return errors.New("confirmed configuration no longer matches nginx build; explicitly enable last")
	}
	if err = e.syntax(ctx, check, g.Config, l, lines); err != nil {
		return err
	}
	if err = udpOwnership(g.Config, pid, false); err != nil {
		return err
	}
	if pid != 0 {
		barrier, err := nonce()
		if err != nil {
			return errStore
		}
		b, err := nginx.Render(g.Config, m, l.Layout, barrier)
		if err != nil {
			return err
		}
		p := filepath.Join(l.Prefix, "control", "recovery.conf")
		if atomicFile(p, b) != nil {
			return errStore
		}
		if err = e.entry(p); err != nil {
			return err
		}
		err = e.switchAndProve(ctx, barrier, g.Config, pid)
		if linkErr := e.entry(path); linkErr != nil {
			return linkErr
		}
		if err != nil {
			return err
		}
		defer os.Remove(p)
	}
	if pid == 0 {
		if err := e.reclaimProbe(); err != nil {
			return err
		}
	}
	return e.switchAndProve(ctx, id, g.Config, pid)
}
func (e *Engine) stopAndClear(ctx context.Context) error {
	entryErr := e.entry("")
	pid, err := e.service.state(ctx)
	if err != nil {
		return errors.Join(entryErr, err, e.service.stop(ctx))
	}
	identity, err := processID(pid)
	if err != nil {
		return errors.Join(entryErr, err, e.service.stop(ctx))
	}
	before, err := workers(pid)
	if err != nil {
		return errors.Join(entryErr, err, e.service.stop(ctx))
	}
	if err = e.service.stop(ctx); err != nil {
		return errors.Join(entryErr, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for {
		p, err := e.service.state(ctx)
		if err != nil {
			return err
		}
		alive, err := processID(pid)
		if err != nil {
			return err
		}
		done, err := retired(before, false)
		if err != nil {
			return err
		}
		if done && p == 0 && (identity == "" || identity != alive) {
			return errors.Join(entryErr, e.reclaimProbe())
		}
		if !pause(ctx) {
			return errors.New("named proxy did not stop")
		}
	}
}

// Called under the deployment lock, only after procd reports no running
// master. Never remove a live listener, symlink or unexpected inode.
func (e *Engine) reclaimProbe() error {
	path := e.layout.ProbeSocket
	had, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || had.Mode()&os.ModeSocket == 0 || had.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("unexpected private generation socket")
	}
	c, err := net.DialTimeout("unix", path, 150*time.Millisecond)
	if err == nil {
		c.Close()
		return errors.New("private generation socket is still accepting")
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return errors.New("cannot verify stale generation socket")
	}
	now, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !os.SameFile(had, now) || os.Remove(path) != nil {
		return errors.New("cannot reclaim stale generation socket")
	}
	return nil
}
