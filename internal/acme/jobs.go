package acme

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/deploy"
)

type Action string

const (
	Issue  Action = "issue"
	Renew  Action = "renew"
	Deploy Action = "deploy"
)

type Phase string

const (
	Queued   Phase = "queued"
	Issuing  Phase = "issuing"
	Pending  Phase = "pending-deployment"
	Deployed Phase = "deployed"
	Failed   Phase = "failed"
)

type JobStatus struct {
	JobID       string    `json:"jobID"`
	ID          string    `json:"id"`
	Action      Action    `json:"action"`
	Phase       Phase     `json:"phase"`
	Version     string    `json:"version,omitempty"`
	Diagnostic  string    `json:"diagnostic,omitempty"`
	Cleanup     []string  `json:"pendingTXT,omitempty"`
	NextAttempt time.Time `json:"nextAttempt,omitempty"`
}
type Policy struct {
	Domains          []string         `json:"domains"`
	Environment      cert.Environment `json:"environment"`
	AutoRenew        bool             `json:"autoRenew"`
	LastJob          string           `json:"lastJob"`
	CurrentJob       JobStatus        `json:"-"` // public snapshot only; never duplicate job state on disk
	RetryDeployment  bool             `json:"-"` // local material may be retried without a new order
	AutomaticRetryAt *time.Time       `json:"-"` // catalogue projection, not a manual action or a new order
}
type entry struct {
	JobStatus
	Before                          string
	Received                        string // fingerprint of downloaded material awaiting local validation
	Release                         bool
	Attempts                        int
	CleanupConfirmed                bool       `json:",omitempty"`
	liveDeployment, retryDeployment bool       // evidence for this transition only; not journaled
	automaticRetry                  *time.Time // event projection at failure, not persistent admission state
}
type queue struct {
	Policies        map[string]Policy
	Jobs            map[string]entry
	Limited         map[cert.Environment]time.Time
	Recent          []string `json:",omitempty"`
	changedJob      string
	retryDeployment bool
}

var ErrSchedulerStopped = errors.New("certificate scheduler unavailable")

type Jobs struct {
	root            string
	engine          *deploy.Engine
	mu              sync.Mutex
	commitMu        sync.Mutex // leaf: orders durable admission against worker exit
	started         bool       // protected by mu; one consumer per manager lifetime
	stopped         atomic.Bool
	ready           chan struct{}
	wake            chan struct{}
	now             func() time.Time
	order           func(context.Context, orderRequest) error
	output          func(orderRequest) ([]byte, []byte, error)
	deploy          func(context.Context, cert.Material) (bool, error)
	syncManifestDir func(string) error
	events          []JobEvent
	nextEvent       int
}

func NewJobs(root string, e *deploy.Engine) (*Jobs, error) {
	if !filepath.IsAbs(root) || e == nil {
		return nil, errPrivate
	}
	if _, err := directory(root, "acme", "challenges"); err != nil {
		return nil, err
	}
	return &Jobs{root: root, engine: e, ready: make(chan struct{}), wake: make(chan struct{}, 1), now: time.Now, order: func(ctx context.Context, r orderRequest) error { return clientOrder(ctx, r, 120) }, output: readOutput, deploy: e.DeployCertificate, syncManifestDir: syncDir}, nil
}
func (j *Jobs) journal() string { return filepath.Join(j.root, "acme", "jobs.json") }
func (j *Jobs) read() (q queue, err error) {
	q.Policies = map[string]Policy{}
	q.Jobs = map[string]entry{}
	q.Limited = map[cert.Environment]time.Time{}
	err = load(j.journal(), &q)
	if os.IsNotExist(err) {
		err = nil
	}
	return
}

// ENOENT can mean a previous unlink succeeded but its directory sync failed.
// Always make absence durable before the journal drops its retry marker.
func (j *Jobs) retireManifest(job string) error {
	if !jobIDPattern.MatchString(job) {
		return errPrivate
	}
	path := manifestPath(j.root, job)
	if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
		return errPrivate
	}
	return j.syncManifestDir(filepath.Dir(path))
}

// Keep the live queue proportional to managed certificates, not total
// orders ever placed. Outstanding cleanup evidence must outlive retention.
func (j *Jobs) persist(q queue) error {
	for job, s := range q.Jobs {
		if s.Release || s.Phase != Deployed && s.Phase != Failed || q.Policies[s.ID].LastJob == job {
			continue
		}
		if len(s.Cleanup) != 0 {
			if !jobIDPattern.MatchString(job) {
				return errPrivate
			}
			dir, e := directory(j.root, "acme", "cleanup-history")
			if e != nil {
				return e
			}
			if e = save(filepath.Join(dir, job+".json"), s.JobStatus); e != nil {
				return e
			}
			delete(q.Jobs, job)
			continue
		}
		if s.Received != "" {
			// Cleanup is confirmed and this candidate is being superseded. A
			// crash before the journal rename can still revalidate the old job
			// from its durably recorded fingerprint and cleanup status.
			if e := j.retireManifest(job); e != nil {
				return e
			}
			s.Received = ""
			q.Jobs[job] = s
		}
		if slices.Contains(q.Recent, job) {
			continue
		}
		const keepRecent = 32
		if len(q.Recent) == keepRecent {
			delete(q.Jobs, q.Recent[0])
			q.Recent = q.Recent[1:]
		}
		q.Recent = append(q.Recent, job)
	}
	if err := save(j.journal(), q); err != nil {
		return err
	}
	if q.changedJob != "" {
		e := q.Jobs[q.changedJob]
		e.retryDeployment = q.retryDeployment
		j.recordEvent(e)
	}
	return nil
}
func (j *Jobs) signal() {
	select {
	case j.wake <- struct{}{}:
	default:
	}
}

var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func names(input []string) ([]string, error) {
	bad := errors.New("invalid certificate domain names")
	if len(input) == 0 || len(input) > 100 {
		return nil, bad
	}
	out := make([]string, 0, len(input))
	for _, n := range input {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		parts := strings.Split(strings.TrimPrefix(n, "*."), ".")
		if len(n) > 253 || len(parts) < 2 || slices.Contains(out, n) || strings.Trim(parts[len(parts)-1], "0123456789") == "" {
			return nil, bad
		}
		for _, s := range parts {
			if !label.MatchString(s) {
				return nil, bad
			}
		}
		out = append(out, n)
	}
	return out, nil
}
func (q *queue) add(id string, a Action, attempts int) (string, error) {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return "", errPrivate
	}
	job := "j" + hex.EncodeToString(nonce[:])
	p := q.Policies[id]
	p.LastJob = job
	q.Policies[id] = p
	q.Jobs[job] = entry{JobStatus: JobStatus{JobID: job, ID: id, Action: a, Phase: Queued}, Attempts: attempts}
	q.changedJob = job
	return job, nil
}

// Bound admissions, not recovery. Each slot can grow to 100 x (253-byte
// SAN + 269-byte TXT name + JSON delimiters), plus <2 KiB of fixed fields.
// 128 worst-case slots and 32 settled summaries fit the 8 MiB journal.
const maxManagedPolicies = 128

// Request allocates an environment-bound certificate ID and queues its first order.
func (j *Jobs) Request(ctx context.Context, domains []string, env cert.Environment, auto bool) (string, string, error) {
	n, e := names(domains)
	if e != nil {
		return "", "", e
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stopped.Load() {
		return "", "", ErrSchedulerStopped
	}
	if _, e = loadCredentials(j.root); e != nil {
		return "", "", e
	}
	q, e := j.read()
	if e != nil {
		return "", "", e
	}
	if q.Limited[env].After(j.now()) {
		return "", "", errors.New("CA rate limit in effect")
	}
	if len(q.Policies) >= maxManagedPolicies {
		return "", "", errors.New("ACME certificate capacity reached (128); remove a certificate before requesting another")
	}
	var id, job string
	e = j.engine.WithUnusedCertificateID(ctx, env, func(proposed string, reserve func() error) error {
		id = proposed
		q.Policies[id] = Policy{Domains: n, Environment: env, AutoRenew: auto}
		var err error
		job, err = q.add(id, Issue, 0)
		if err != nil {
			return err
		}
		return j.admit(func() error {
			if err = reserve(); err != nil {
				return err
			}
			return j.persist(q)
		})
	})
	if e != nil {
		return "", "", e
	}
	j.signal()
	return id, job, nil
}
func (j *Jobs) Enqueue(id string, a Action) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stopped.Load() {
		return "", ErrSchedulerStopped
	}
	q, e := j.read()
	if e != nil {
		return "", e
	}
	p, ok := q.Policies[id]
	if !ok {
		return "", errors.New("not a managed ACME certificate")
	}
	last := q.Jobs[p.LastJob]
	if a == Deploy && !last.Release && (last.Phase == Pending || last.Phase == Failed && last.Received != "") {
		if last.Received != "" {
			last.Phase = Issuing
		}
		last.NextAttempt = time.Time{}
		q.retryDeployment = true
		q.Jobs[last.JobID] = last
		q.changedJob = last.JobID
		if e = j.persistAdmission(q); e != nil {
			return "", e
		}
		j.signal()
		return last.JobID, nil
	}
	if last.Phase != Deployed && last.Phase != Failed || last.Release {
		return "", ErrBusy
	}
	if a != Renew && a != Issue {
		return "", errors.New("invalid certificate action")
	}
	// Explicitly superseding locally rejected bytes is allowed; preserve
	// the not-before time rather than bypassing the failed order's backoff.
	if last.NextAttempt.After(j.now()) && last.Received == "" || q.Limited[p.Environment].After(j.now()) {
		return "", errors.New("certificate retry backoff in effect")
	}
	if _, e = loadCredentials(j.root); e != nil {
		return "", e
	}
	info, e := j.engine.LatestCertificate(context.Background(), id)
	if (a == Renew && (e != nil || info.Source != cert.ACME)) || (a == Issue && !os.IsNotExist(e)) {
		return "", errors.New("action incompatible with certificate material")
	}
	job, e := q.add(id, a, last.Attempts)
	if e != nil {
		return "", e
	}
	if last.Received != "" {
		next := q.Jobs[job]
		next.NextAttempt = last.NextAttempt
		q.Jobs[job] = next
	}
	if e = j.persistAdmission(q); e != nil {
		return "", e
	}
	j.signal()
	return job, nil
}
func (j *Jobs) Lookup(job string) (JobStatus, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	q, e := j.read()
	if e != nil {
		return JobStatus{}, e
	}
	s, ok := q.Jobs[job]
	if !ok {
		if jobIDPattern.MatchString(job) {
			var archived JobStatus
			if e := load(filepath.Join(j.root, "acme", "cleanup-history", job+".json"), &archived); e == nil {
				return archived, nil
			} else if !os.IsNotExist(e) {
				return JobStatus{}, e
			}
		}
		return JobStatus{}, errors.New("unknown certificate job")
	}
	return s.JobStatus, nil
}
func (j *Jobs) Policies() (map[string]Policy, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	q, err := j.read()
	for id, p := range q.Policies {
		q.Policies[id] = j.snapshot(q, p, nil)
	}
	return q.Policies, err
}

// Catalogue visits only the requested page under Jobs -> deployment lock,
// so a published worker phase never outruns its material or site references.
func (j *Jobs) Catalogue(ctx context.Context, first string, requireFirst bool, visit func(deploy.CertificateRow, *Policy) bool) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	q, err := j.read()
	if err != nil {
		return "", err
	}
	ids := make([]string, 0, len(q.Policies))
	for id := range q.Policies {
		if id >= first {
			ids = append(ids, id)
		}
	}
	return j.engine.VisitCertificatePage(ctx, first, requireFirst, ids, func(row deploy.CertificateRow) bool {
		if policy, ok := q.Policies[row.ID]; ok {
			policy = j.snapshot(q, policy, row.Material)
			return visit(row, &policy)
		}
		return visit(row, nil)
	})
}

func (j *Jobs) snapshot(q queue, p Policy, material *cert.Info) Policy {
	last := q.Jobs[p.LastJob]
	p.CurrentJob = last.JobStatus
	held := last.Phase == Failed && last.Received != ""
	p.RetryDeployment = !last.Release && (last.Phase == Pending || held)
	if j.Stopped() {
		return p
	}
	var at time.Time
	if held {
		at = last.NextAttempt
	} else if last.Phase == Failed && last.Diagnostic != "interrupted-order" && p.AutoRenew && material != nil &&
		material.Source == cert.ACME && credentialsPresent(j.root) {
		at = renewalTime(*material)
		if last.NextAttempt.After(at) {
			at = last.NextAttempt
		}
		if limited := q.Limited[p.Environment]; limited.After(at) {
			at = limited
		}
	}
	if !at.IsZero() {
		p.AutomaticRetryAt = &at
	}
	return p
}
func (j *Jobs) SetRenewal(id string, on bool) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if on && j.stopped.Load() {
		return ErrSchedulerStopped
	}
	q, e := j.read()
	if e != nil {
		return e
	}
	p, ok := q.Policies[id]
	if !ok {
		return errors.New("not a managed ACME certificate")
	}
	info, e := j.engine.LatestCertificate(context.Background(), id)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if e == nil && info.Source != cert.ACME {
		return errors.New("imported certificates cannot renew")
	}
	p.AutoRenew = on
	q.Policies[id] = p
	if on {
		e = j.persistAdmission(q)
	} else {
		e = j.persist(q)
	}
	if e == nil {
		j.signal()
	}
	return e
}

// Replacing/removing a certificate must observe a queued job even before
// the worker acquires its deployment pin. RPC callers use these entrypoints.
func (j *Jobs) idle(id string) (queue, Policy, bool, error) {
	q, err := j.read()
	if err != nil {
		return q, Policy{}, false, err
	}
	p, managed := q.Policies[id]
	if managed {
		last := q.Jobs[p.LastJob]
		if last.Release || last.Phase != Failed && last.Phase != Deployed {
			return q, p, true, ErrBusy
		}
	}
	return q, p, managed, nil
}
func (j *Jobs) forget(q queue, id string, p Policy) error {
	if err := os.RemoveAll(filepath.Join(j.root, "acme", string(p.Environment), "certs", id)); err != nil {
		return errPrivate
	}
	delete(q.Policies, id)
	return j.persist(q)
}
func (j *Jobs) RemoveCertificate(ctx context.Context, id string) ([]string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	q, p, managed, err := j.idle(id)
	if err != nil {
		return nil, err
	}
	sites, err := j.engine.RemoveCertificate(ctx, id)
	if !managed || err != nil && !os.IsNotExist(err) {
		return sites, err
	}
	return nil, j.forget(q, id, p)
}
func (j *Jobs) ImportCertificate(ctx context.Context, id string, chain, key []byte) (cert.Material, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	q, p, managed, err := j.idle(id)
	if err != nil {
		return cert.Material{}, err
	}
	stage := j.engine.ImportCertificate
	if id != "" && !managed {
		stage = j.engine.ReplaceCertificate
	}
	m, err := stage(ctx, id, chain, key)
	if managed && m.Version != "" {
		if e := j.forget(q, id, p); e != nil {
			return m, e
		}
	}
	return m, err
}

func renewalTime(c cert.Info) time.Time {
	end := c.NotAfter
	if !c.ChainNotAfter.IsZero() && c.ChainNotAfter.Before(end) {
		end = c.ChainNotAfter
	}
	return end.Add(-end.Sub(c.NotBefore) / 3)
}

func due(c cert.Info, enabled bool, now time.Time) bool {
	return enabled && c.Source == cert.ACME && !now.Before(renewalTime(c))
}
func (j *Jobs) change(f func(*queue) error) (err error) {
	j.mu.Lock()
	defer func() { j.unlockWorker(err) }()
	q, e := j.read()
	if e != nil {
		return e
	}
	if e = f(&q); e != nil {
		return e
	}
	return j.persist(q)
}
func (j *Jobs) put(s entry) error {
	return j.change(func(q *queue) error { q.Jobs[s.JobID] = s; q.changedJob = s.JobID; return nil })
}
func backoff(n int) time.Duration { return time.Minute * 5 << min(n, 8) }
func (j *Jobs) release(ctx context.Context, s entry) error {
	if e := j.engine.UnpinCertificate(ctx, s.ID, s.JobID); e != nil {
		return e
	}
	if len(s.Cleanup) == 0 && s.Received == "" {
		if e := j.retireManifest(s.JobID); e != nil {
			return e
		}
	}
	s.Release = false
	return j.change(func(q *queue) error { q.Jobs[s.JobID] = s; return nil }) // Pin bookkeeping is not a new outcome.
}
func (j *Jobs) fail(ctx context.Context, s entry, f failure) error {
	s.Phase = Failed
	s.Diagnostic = f.code
	s.Release = true
	s.NextAttempt = j.now().Add(backoff(s.Attempts))
	s.Attempts++
	if f.after.After(s.NextAttempt) {
		s.NextAttempt = f.after
	}
	if err := j.putFailure(ctx, s, f.code == "ca-rate-limit" || f.httpLimited); err != nil {
		return err
	}
	return j.release(ctx, s)
}
func (j *Jobs) putFailure(ctx context.Context, s entry, limited bool) error {
	return j.change(func(q *queue) error {
		q.Jobs[s.JobID] = s
		q.changedJob = s.JobID
		p := q.Policies[s.ID]
		env := p.Environment
		if limited && s.NextAttempt.After(q.Limited[env]) {
			q.Limited[env] = s.NextAttempt
		}
		if p.AutoRenew && s.Received == "" && s.Diagnostic != "interrupted-order" && !j.Stopped() {
			if info, err := j.engine.LatestCertificate(ctx, s.ID); err == nil {
				s.automaticRetry = j.snapshot(*q, p, &info).AutomaticRetryAt
				q.Jobs[s.JobID] = s
			}
		}
		return nil
	})
}
func (j *Jobs) selectJob(ctx context.Context) (s entry, p Policy, found bool, err error) {
	j.mu.Lock()
	defer func() { j.unlockWorker(err) }()
	q, e := j.read()
	if e != nil {
		return s, p, false, e
	}
	now := j.now()
	for id, policy := range q.Policies {
		last := q.Jobs[policy.LastJob]
		if last.Release || last.Phase == Issuing || last.Phase == Pending && !last.NextAttempt.After(now) || last.Phase == Queued && !last.NextAttempt.After(now) && !q.Limited[policy.Environment].After(now) {
			return last, policy, true, nil
		}
		if last.Phase == Failed && last.Received != "" {
			if last.NextAttempt.After(now) {
				continue
			}
			// Mark active under the queue mutex before allowing delete/import.
			last.Phase = Issuing
			q.retryDeployment = true
			q.Jobs[last.JobID] = last
			q.changedJob = last.JobID
			if e = j.persist(q); e != nil {
				return s, p, false, e
			}
			return last, policy, true, nil
		}
		if !policy.AutoRenew || last.Phase != Deployed && last.Phase != Failed || last.NextAttempt.After(now) || q.Limited[policy.Environment].After(now) {
			continue
		}
		if last.Phase == Failed && last.Diagnostic == "interrupted-order" {
			continue
		}
		info, e := j.engine.LatestCertificate(ctx, id)
		if e != nil && !os.IsNotExist(e) {
			return s, p, false, e
		}
		if e != nil || !due(info, true, now) {
			continue
		}
		if _, e = loadCredentials(j.root); e != nil {
			continue
		}
		job, e := q.add(id, Renew, last.Attempts)
		if e != nil {
			return s, p, false, e
		}
		if e = j.persist(q); e != nil {
			return s, p, false, e
		}
		return q.Jobs[job], policy, true, nil
	}
	return s, p, false, nil
}

// Lock order: queue -> optional deployment flock -> commitMu. Worker exit
// needs ONLY commitMu; it never waits behind validation or a deployment
// flock. Once admission wins, finish all durable writes before reporting a
// stopped worker. If exit wins, no admission side effect may start.
func (j *Jobs) admit(commit func() error) error {
	j.commitMu.Lock()
	defer j.commitMu.Unlock()
	if j.stopped.Load() {
		return ErrSchedulerStopped
	}
	return commit()
}

func (j *Jobs) persistAdmission(q queue) error { return j.admit(func() error { return j.persist(q) }) }

func (j *Jobs) stopAdmission() {
	j.commitMu.Lock()
	j.stopped.Store(true)
	j.commitMu.Unlock()
}

// Fatal selection and journal-write errors close admission BEFORE waking
// contenders for this same mutex. ErrBusy leaves a live consumer retrying.
func (j *Jobs) unlockWorker(err error) {
	if j.started && err != nil && !errors.Is(err, ErrBusy) {
		j.stopAdmission()
	}
	j.mu.Unlock()
}

// Ready closes after the single worker acquires its lease or fails startup.
func (j *Jobs) Ready() <-chan struct{} { return j.ready }
func (j *Jobs) Stopped() bool          { return j.stopped.Load() }

// Run is the manager's single boot-time and periodic worker. No deploy lock is
// held across a child process, propagation delay, or HTTP request.
func (j *Jobs) Run(ctx context.Context) error {
	j.mu.Lock()
	if j.started {
		j.mu.Unlock()
		return ErrBusy
	}
	j.started = true
	dir, e := directory(j.root, "acme", "worker")
	var l *os.File
	if e == nil {
		l, e = lease(dir)
	}
	if e != nil {
		j.stopAdmission()
		close(j.ready)
		j.mu.Unlock()
		return e
	}
	close(j.ready)
	j.mu.Unlock()
	defer l.Close()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	defer j.stopAdmission()
	for {
		if e = j.step(ctx); e != nil && !errors.Is(e, ErrBusy) {
			return e
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-j.wake:
		case <-tick.C:
		}
	}
}
func (j *Jobs) step(ctx context.Context) error {
	s, p, ok, e := j.selectJob(ctx)
	if e != nil || !ok {
		return e
	}
	if s.Release {
		return j.release(ctx, s)
	}
	if s.Phase != Pending {
		l, e := lease(filepath.Join(j.root, "acme"))
		if e != nil {
			return e
		}
		e = j.issue(ctx, &s, p, l)
		l.Close()
		if e != nil || s.Phase != Pending {
			j.signal()
			return e
		}
	}
	m, e := j.engine.GetCertificate(ctx, s.ID, s.Version)
	if e == nil {
		s.liveDeployment, e = j.deploy(ctx, m)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e != nil {
		info, lookupErr := j.engine.LookupCertificate(ctx, s.ID, s.Version)
		if lookupErr == nil && !j.now().Before(info.ChainNotAfter) {
			s.Phase = Failed
			s.Diagnostic = "certificate-expired"
			s.Release = true
			s.NextAttempt = time.Time{}
			if e = j.putFailure(ctx, s, false); e != nil {
				return e
			}
			j.signal()
			return j.release(ctx, s)
		}
		s.Diagnostic = "deployment"
		s.NextAttempt = j.now().Add(backoff(s.Attempts))
		if lookupErr == nil && info.ChainNotAfter.Before(s.NextAttempt) {
			s.NextAttempt = info.ChainNotAfter
		}
		s.Attempts++
		return j.put(s)
	}
	s.Phase = Deployed
	s.Diagnostic = ""
	s.Attempts = 0
	s.NextAttempt = time.Time{}
	s.Release = true
	if e = j.put(s); e != nil {
		return e
	}
	j.signal()
	return j.release(ctx, s)
}
func (j *Jobs) issue(ctx context.Context, s *entry, p Policy, lock *os.File) error {
	r := orderRequest{root: j.root, job: s.JobID, id: s.ID, config: p, action: s.Action, lock: lock}
	path := manifestPath(j.root, s.JobID)
	recovery := s.Phase == Issuing
	var orderErr error
	if e := j.engine.PinCertificate(ctx, s.ID, s.JobID); e != nil {
		return e
	}
	if !recovery {
		c, e := loadCredentials(j.root)
		if e != nil {
			return j.fail(ctx, *s, failure{code: "dns-authentication"})
		}
		r.email = c.Email
		r.retryIssue = r.action == Issue && s.Attempts != 0
		old, _, e := j.output(r)
		if e != nil && !errors.Is(e, errNoOutput) && !os.IsNotExist(e) {
			return j.fail(ctx, *s, failure{code: "certificate-output"})
		}
		s.Before = fingerprint(old)
		if s.Before == "" && r.action == Renew {
			info, err := j.engine.LatestCertificate(ctx, s.ID)
			if err != nil {
				return err
			}
			s.Before = info.Fingerprint
		}
		if e = save(path, manifest{Provider: c.Provider, Names: p.Domains}); e != nil {
			return e
		}
		s.Phase = Issuing
		if e = j.put(*s); e != nil {
			return e
		}
		bounded, cancel := context.WithTimeout(ctx, 20*time.Minute)
		orderErr = j.order(bounded, r)
		cancel()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var m manifest
	if s.Received == "" {
		if e := load(path, &m); e != nil {
			return e
		}
		s.Cleanup = m.pending()
		s.CleanupConfirmed = m.Removed && len(s.Cleanup) == 0
	}
	if recovery && s.Received != "" {
		info, e := j.engine.LatestCertificate(ctx, s.ID)
		if e == nil && info.Source == cert.ACME && info.Fingerprint == s.Received {
			return j.pending(s, info.Version)
		}
		if e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	chain, key, e := j.output(r)
	fp := fingerprint(chain)
	if e != nil || fp == "" || fp == s.Before || (s.Received != "" && s.Received != fp) || !issued(chain, p.Domains) || errors.Is(orderErr, failure{code: "acme-skipped"}) {
		f := failure{code: "certificate-validation"}
		if recovery {
			f.code = "interrupted-order"
		} else if orderErr != nil {
			if !errors.As(orderErr, &f) {
				f = failure{code: "acme-client"}
			}
			if m.Diagnostic != "" {
				f.code = m.Diagnostic
				if !f.httpLimited {
					f.after = time.Time{}
				}
			}
		}
		return j.fail(ctx, *s, f)
	}
	// Write the expected leaf durably before staging: a restart can now
	// identify the committed immutable version without the working PEMs.
	if s.Received == "" {
		s.Received = fp
		if e = j.put(*s); e != nil {
			return e
		}
	}
	material, e := j.engine.StageIssued(ctx, s.ID, p.Environment, chain, key, p.Domains, j.now())
	if e != nil {
		return j.fail(ctx, *s, failure{code: "certificate-validation"})
	}
	return j.pending(s, material.Version)
}
func (j *Jobs) pending(s *entry, version string) error {
	s.Version = version
	s.Received = ""
	s.Phase = Pending
	s.Diagnostic = ""
	s.Attempts = 0
	s.NextAttempt = time.Time{}
	return j.put(*s)
}
