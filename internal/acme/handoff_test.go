package acme

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
)

func TestFailedWorkerClosesWaitingAdmission(t *testing.T) {
	j, e, root := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	id, job, err := j.Request(ctx, testNames, cert.Staging, true)
	if err != nil {
		t.Fatal(err)
	}
	chain, key := leaf(t)
	m, err := e.StageIssued(ctx, id, cert.Staging, chain, key, testNames, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = j.change(func(q *queue) error {
		s := q.Jobs[job]
		s.Phase = Deployed
		s.Version = m.Version
		q.Jobs[job] = s
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(m.ChainPath, []byte("invalid leaf"), 0600); err != nil {
		t.Fatal(err)
	}
	prior, err := os.ReadFile(filepath.Join(root, "deployment.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Stop selection immediately before it inspects the bad leaf, with mu held.
	// Queue all three kinds of admission behind precisely this failing scan.
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	j.now = func() time.Time { once.Do(func() { close(entered); <-release }); return time.Now() }
	exit := make(chan error, 1)
	go func() { exit <- j.Run(ctx) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("worker never selected")
	}
	out := make(chan error, 3)
	for _, f := range []func() error{
		func() error { _, _, e := j.Request(ctx, []string{"other.fixture.test"}, cert.Staging, false); return e },
		func() error { _, e := j.Enqueue(id, Renew); return e },
		func() error { return j.SetRenewal(id, true) },
	} {
		go func(f func() error) { out <- f() }(f)
	}
	// Observe real lock waiters, not a "ready" send before each method that
	// would permit the entire call to run after worker exit.
	stacks := make([]byte, 64<<10)
	for {
		n := runtime.Stack(stacks, true)
		if n == len(stacks) {
			stacks = make([]byte, 2*n)
			continue
		}
		waiting := 0
		for _, stack := range bytes.Split(stacks[:n], []byte("\n\n")) {
			if !bytes.Contains(stack, []byte("(*Mutex).lockSlow")) && !bytes.Contains(stack, []byte("(*Mutex).Lock")) {
				continue
			}
			for _, name := range []string{"Request", "Enqueue", "SetRenewal"} {
				if bytes.Contains(stack, []byte("(*Jobs)."+name+"(")) {
					waiting++
					break
				}
			}
		}
		if waiting == 3 {
			break
		}
		select {
		case <-ctx.Done():
			close(release)
			t.Fatal("admissions did not all block on the job mutex")
		default:
			runtime.Gosched()
		}
	}
	close(release)
	if err = <-exit; err == nil {
		t.Fatal("corrupt material did not stop worker")
	}
	for i := 0; i < 3; i++ {
		if e := <-out; !errors.Is(e, ErrSchedulerStopped) {
			t.Errorf("waiting admission got %v", e)
		}
	}
	after, err := os.ReadFile(filepath.Join(root, "deployment.json"))
	if err != nil || string(after) != string(prior) {
		t.Fatal("waiting request reserved an unconsumed ID")
	}
}

// Engine's context-aware flock wait observes Done only after it actually
// contends. The request has already passed the initial scheduler check.
type observingContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *observingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestRetirementFailurePreemptsUncommittedRequest(t *testing.T) {
	j, _, root := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	_, _, err := j.Request(ctx, testNames, cert.Staging, false)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("manifest retirement sync failed")
	retiring, fail := make(chan struct{}), make(chan struct{})
	j.order = func(context.Context, orderRequest) error { return failure{code: "dns-authentication"} }
	j.syncManifestDir = func(string) error {
		close(retiring)
		select {
		case <-fail:
			return injected
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	exited := make(chan error, 1)
	wg.Add(1)
	go func() { defer wg.Done(); exited <- j.Run(ctx) }()
	select {
	case <-retiring:
	case <-ctx.Done():
		t.Fatal("worker never reached retirement")
	}
	read := func(name string) []byte {
		b, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	statePath := filepath.Join(root, "deployment.json")
	state, journal := read(statePath), read(j.journal())
	lock, e := os.Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	admission := &observingContext{Context: ctx, waiting: make(chan struct{})}
	type result struct {
		id, job string
		err     error
	}
	out := make(chan result, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		id, job, e := j.Request(admission, []string{"other.fixture.test"}, cert.Production, false)
		out <- result{id, job, e}
	}()
	select {
	case <-admission.waiting:
	case <-ctx.Done():
		t.Fatal("request never reached deployment lock")
	}
	close(fail)
	select {
	case e := <-exited:
		if !errors.Is(e, injected) {
			t.Fatal("unexpected worker exit", e)
		}
	case <-ctx.Done():
		t.Fatal("worker exit blocked behind waiting admission")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); e != nil {
		t.Fatal(e)
	}
	select {
	case r := <-out:
		if !errors.Is(r.err, ErrSchedulerStopped) || r.id != "" || r.job != "" {
			t.Errorf("admission after retirement failure: id=%q job=%q err=%v", r.id, r.job, r.err)
		}
	case <-ctx.Done():
		t.Fatal("request did not finish")
	}
	if !bytes.Equal(read(statePath), state) || !bytes.Equal(read(j.journal()), journal) {
		t.Fatal("failed admission changed the durable reservations or jobs")
	}
}
