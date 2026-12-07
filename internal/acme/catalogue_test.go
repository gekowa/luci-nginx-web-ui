package acme

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/deploy"
	"luci-nginx-web-ui/internal/nginx"
)

func TestCatalogueDuringFirstPublication(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	engine, e := deploy.NewOnBus(root, nginx.NewLayout(filepath.Join(t.TempDir(), "run")), func(context.Context, string, any) ([]byte, error) { return nil, errors.New("no procd in this fixture") })
	if e != nil {
		t.Fatal(e)
	}
	j, e := NewJobs(root, engine)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.SetCredentials(Credentials{Provider: Legacy, Email: "ops@fixture.test", Terms: true, TokenID: "123", TokenKey: "test-only"}); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	chain, key := leaf(t)
	downloaded := false
	j.order = func(context.Context, orderRequest) error { downloaded = true; return nil }
	j.output = func(orderRequest) ([]byte, []byte, error) {
		if !downloaded {
			return nil, nil, errNoOutput
		}
		return chain, key, nil
	}
	id, _, e := j.Request(ctx, []string{"fixture.test", "*.fixture.test"}, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	// Stall the repository read, not the result. While it is stalled, a real
	// first publication cannot advance the queue past that snapshot.
	lock, e := os.Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		t.Fatal(e)
	}
	type snapshot struct {
		infos []cert.Info
		p     map[string]Policy
		err   error
	}
	read := func() snapshot {
		s := snapshot{p: map[string]Policy{}}
		_, s.err = j.Catalogue(ctx, "", false, func(row deploy.CertificateRow, p *Policy) bool {
			if row.Material != nil {
				s.infos = append(s.infos, *row.Material)
			}
			if p != nil {
				s.p[row.ID] = *p
			}
			return true
		})
		return s
	}
	out := make(chan snapshot, 1)
	go func() { out <- read() }()
	for j.mu.TryLock() {
		j.mu.Unlock()
		select {
		case <-ctx.Done():
			t.Fatal("snapshot did not serialize material and policy reads")
		case <-time.After(time.Millisecond):
		}
	}
	worker := make(chan error, 1)
	go func() { worker <- j.step(ctx) }()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); e != nil {
		t.Fatal(e)
	}
	before := <-out
	if before.err != nil || len(before.infos) != 0 || before.p[id].CurrentJob.Phase != Queued {
		t.Fatal("inconsistent first-issuance snapshot", before.err)
	}
	if e = <-worker; e != nil {
		t.Fatal(e)
	}
	after := read()
	if after.err != nil || len(after.infos) != 1 || after.p[id].CurrentJob.Phase != Deployed || after.infos[0].Version != after.p[id].CurrentJob.Version {
		t.Fatal("published job and material disagree", after.err)
	}
}
