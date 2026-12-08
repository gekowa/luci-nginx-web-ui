package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"luci-nginx-web-ui/internal/acme"
	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/deploy"
	"luci-nginx-web-ui/internal/directive"
	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/nginx"
	"luci-nginx-web-ui/internal/store"
)

type Paths struct {
	Root   string
	Layout nginx.Layout
	bus    deploy.ServiceCall
}

func Target() Paths {
	return Paths{Root: "/etc/nginx-webui", Layout: nginx.NewLayout("/var/run/nginx-webui")}
}
func (p Paths) socket() string { return filepath.Join(p.Layout.Prefix, "control", "rpc.sock") }

type manager struct {
	p        Paths
	engine   *deploy.Engine
	drafts   *store.Drafts
	jobs     *acme.Jobs
	capMu    sync.Mutex
	caps     capabilities
	capUntil time.Time
}

func newManager(p Paths) (*manager, error) {
	var e *deploy.Engine
	var err error
	if p.bus == nil {
		e, err = deploy.New(p.Root, p.Layout)
	} else {
		e, err = deploy.NewOnBus(p.Root, p.Layout, p.bus)
	}
	if err != nil {
		return nil, err
	}
	j, _ := acme.NewJobs(p.Root, e) // nil disables ACME, not proxy control
	m := &manager{p: p, engine: e, drafts: store.NewDrafts(p.Root), jobs: j}
	return m, nil
}

// Serve owns the two sockets and the scheduler, even when proxy intent is off.
// The volatile directory lock excludes a second manager *before* stale socket
// cleanup; each Engine transaction separately locks the persistent directory.
func Serve(parent context.Context, p Paths) error {
	if e := p.Layout.Prepare(); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(p.socket()))
	if e != nil {
		return e
	}
	defer dir.Close()
	if e = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("manager already running")
	}
	m, e := newManager(p)
	if e != nil {
		return e
	}
	logs, e := nginx.OpenLogs(p.Layout, 256<<10)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if logs.Serve() != nil {
			cancel()
		}
	}()
	defer func() { cancel(); logs.Close(); wg.Wait() }()
	if retry := m.engine.RestoreOnBoot(ctx); retry != nil {
		wg.Add(1)
		go func() { defer wg.Done(); retry() }()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if st, e := os.Lstat(p.socket()); e == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return errors.New("unexpected management socket path")
		}
		if e = os.Remove(p.socket()); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: p.socket(), Net: "unix"})
	if e != nil {
		return e
	}
	defer ln.Close()
	if e = os.Chmod(p.socket(), 0600); e != nil {
		return e
	}
	if m.jobs != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = m.jobs.Run(ctx)
		}()
		<-m.jobs.Ready()
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		c, e := ln.AcceptUnix()
		if e != nil {
			if ctx.Err() != nil {
				if parent.Err() != nil {
					return nil
				}
				return errors.New("log collector stopped")
			}
			return e
		}
		wg.Add(1)
		go func(c *net.UnixConn) {
			defer wg.Done()
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, e := bounded(c, maxRequest+512)
			var r request
			result := invalid()
			if e == nil && json.Unmarshal(b, &r) == nil {
				op, cancel := context.WithTimeout(ctx, callTimeout)
				result = m.call(op, r.Method, r.Args)
				cancel()
			}
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = json.NewEncoder(c).Encode(result)
		}(c)
	}
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var sessionPattern = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
var jobPattern = regexp.MustCompile(`^j[0-9a-f]{32}$`)

func done(err error) response {
	if err == nil {
		return response{"ok": true}
	}
	if r := directiveFailure(err); r != nil {
		return r
	}
	code := "operation-failed"
	switch {
	case errors.Is(err, acme.ErrSchedulerStopped):
		return failure("unavailable", "certificate scheduler stopped; restart manager after correcting storage")
	case errors.Is(err, store.ErrConflict):
		code = "conflict"
	case errors.Is(err, acme.ErrBusy):
		code = "busy"
	case errors.Is(err, os.ErrNotExist):
		code = "not-found"
	}
	return failure(code, deploy.PublicMessage(err.Error()))
}

func directiveFailure(err error) response {
	// A compound rollback error must still report both failures, not treat
	// a nested recovery diagnostic as a simple pre-selection rejection.
	if at, ok := err.(*model.DirectiveError); ok && at.Public() {
		r := failure(string(at.Code), "Location directive rejected.")
		r["diagnostic"] = at
		return r
	}
	if err == directive.CandidateRejected {
		return failure(string(directive.CandidateRejected), "Nginx rejected the candidate configuration.")
	}
	return nil
}

func (m *manager) call(ctx context.Context, method string, b json.RawMessage) response {
	a, ok := parse(method, b)
	if !ok {
		return invalid()
	}
	id := a.text("id")
	if a["id"] != nil && !idPattern.MatchString(id) {
		return invalid()
	}
	switch method {
	case "listCerts", "getJob", "setCredentials", "requestCert", "setRenewal", "importCert", "removeCert":
		if m.jobs == nil {
			return failure("unavailable", "private ACME storage unavailable")
		}
	}
	switch method {
	case "addressChoices":
		return addressChoices(ctx)
	case "getLogs":
		return m.logs(a)
	case "status":
		s, err := m.engine.Status()
		r := done(err)
		r["instance"] = s.Instance
		r["masterPID"] = s.MasterPID
		r["enabled"] = s.Enabled
		r["running"] = s.Running
		r["activeGeneration"] = s.ActiveGeneration
		r["pending"] = s.Pending
		r["draftRevision"] = s.DraftRevision
		r["lastError"] = s.LastError
		if s.LastDiagnostic != nil {
			r["lastDiagnostic"] = s.LastDiagnostic
		}
		m.capMu.Lock()
		if !time.Now().Before(m.capUntil) {
			m.caps = components(ctx, m.p.Layout)
			m.capUntil = time.Now().Add(30 * time.Second)
		}
		r["components"] = m.caps
		m.capMu.Unlock()
		r["schedulerRunning"] = m.jobs != nil && !m.jobs.Stopped()
		return r
	case "getDraft":
		s, e := m.drafts.Load()
		if e != nil {
			return failure("draft-unavailable", "cannot read validated draft")
		}
		return response{"ok": true, "revision": s.Revision, "config": s.Config}
	case "saveDraft":
		var c model.Config
		if !a.exact("config", "revision") {
			return invalid()
		}
		if err := json.Unmarshal(a["config"], &c); err != nil {
			if r := directiveFailure(err); r != nil {
				return r
			}
			return invalid()
		}
		if e := model.Validate(c); e != nil {
			if r := directiveFailure(e); r != nil {
				return r
			}
			return failure("invalid-config", "Invalid proxy configuration.")
		}
		s, e := m.drafts.Save(a.revision(), c)
		if e != nil {
			return done(e)
		}
		return response{"ok": true, "revision": s.Revision}
	case "apply":
		if !a.exact("revision") {
			return invalid()
		}
		return done(m.engine.Apply(ctx, a.revision()))
	case "stop":
		return done(m.engine.Stop(ctx))
	case "enableLast":
		return done(m.engine.EnableLast(ctx))
	case "listCerts":
		return m.certificates(ctx, a.text("cursor"))
	case "getJob":
		job := a.text("jobID")
		if !jobPattern.MatchString(job) {
			return invalid()
		}
		s, e := m.jobs.Lookup(job)
		if e != nil {
			return done(e)
		}
		return jobResponse(s)
	case "setCredentials":
		if a.exact("remove") && a.flag("remove") {
			return done(m.jobs.RemoveCredentials())
		}
		c := acme.Credentials{Provider: acme.Provider(a.text("provider")), Email: a.text("email"), Terms: a.flag("terms")}
		switch c.Provider {
		case acme.Legacy:
			if !a.exact("provider", "email", "terms", "tokenId", "tokenKey") {
				return invalid()
			}
			c.TokenID, c.TokenKey = a.text("tokenId"), a.text("tokenKey")
		case acme.Tencent:
			if !a.exact("provider", "email", "terms", "secretId", "secretKey") {
				return invalid()
			}
			c.SecretID, c.SecretKey = a.text("secretId"), a.text("secretKey")
		default:
			return invalid()
		}
		return done(m.jobs.SetCredentials(c))
	case "requestCert":
		action := acme.Action(a.text("action"))
		var job string
		var e error
		if action == acme.Issue && id == "" {
			if !a.exact("action", "domains", "environment", "autoRenew") {
				return invalid()
			}
			var domains []string
			env := cert.Environment(a.text("environment"))
			if json.Unmarshal(a["domains"], &domains) != nil || env != cert.Staging && env != cert.Production {
				return invalid()
			}
			id, job, e = m.jobs.Request(ctx, domains, env, a.flag("autoRenew"))
		} else {
			if !a.exact("action", "id") || action != acme.Issue && action != acme.Renew && action != acme.Deploy {
				return invalid()
			}
			job, e = m.jobs.Enqueue(id, action)
		}
		if e != nil {
			return done(e)
		}
		return response{"ok": true, "id": id, "jobID": job}
	case "setRenewal":
		if !a.exact("id", "enabled") {
			return invalid()
		}
		return done(m.jobs.SetRenewal(id, a.flag("enabled")))
	case "importCert":
		if !a.exact("id", "chainPEM", "keyPEM") && !a.exact("chainPEM", "keyPEM") {
			return invalid()
		}
		chain, key := a.text("chainPEM"), a.text("keyPEM")
		if chain == "" || key == "" {
			return invalid()
		}
		v, e := m.jobs.ImportCertificate(ctx, id, []byte(chain), []byte(key))
		r := done(e)
		if v.Version != "" {
			r["id"], r["version"] = v.ID, v.Version
		}
		return r
	case "removeCert":
		if !a.exact("id") {
			return invalid()
		}
		sites, e := m.jobs.RemoveCertificate(ctx, id)
		r := done(e)
		if len(sites) > 0 {
			r["code"], r["sites"] = "referenced", sites
		}
		return r
	}
	return invalid()
}
func jobResponse(s acme.JobStatus) response {
	r := response{"ok": true, "id": s.ID, "jobID": s.JobID, "action": s.Action, "phase": s.Phase}
	if s.Version != "" {
		r["version"] = s.Version
	}
	if s.Diagnostic != "" {
		r["diagnostic"] = s.Diagnostic
	}
	if len(s.Cleanup) > 0 {
		r["pendingTXT"] = s.Cleanup
	}
	if !s.NextAttempt.IsZero() {
		r["nextAttempt"] = s.NextAttempt
	}
	return r
}
