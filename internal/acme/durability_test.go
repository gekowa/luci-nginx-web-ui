package acme

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"luci-nginx-web-ui/internal/cert"
)

// Fail only the directory-sync barrier. The unlink, journal, restart, and
// replacement are real; in particular, a retry after ENOENT still must sync.
func TestSupersessionWaitsForDurableUnlink(t *testing.T) {
	j, eng, root := setup(t)
	ctx := context.Background()
	id, old, err := j.Request(ctx, testNames, cert.Staging, false)
	if err != nil {
		t.Fatal(err)
	}
	path := manifestPath(root, old)
	if err = save(path, manifest{Provider: Legacy, Names: testNames}); err != nil {
		t.Fatal(err)
	}
	receipt := "a9031e0a4e2284d623d8b015ad4f34d02d502d21467bd832f9977f4f6172f275"
	if err = j.change(func(q *queue) error {
		s := q.Jobs[old]
		s.Phase = Failed
		s.Received = receipt
		s.Diagnostic = "certificate-validation"
		q.Jobs[old] = s
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("simulated directory I/O failure")
	barrier := func(dir string) error {
		if dir != filepath.Dir(path) {
			t.Fatal("wrong directory synchronized")
		}
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Fatal("sync happened before removal", e)
		}
		q, e := j.read()
		if e != nil || q.Policies[id].LastJob != old || q.Jobs[old].Received != receipt {
			t.Fatal("journal advanced before the directory barrier", e)
		}
		return injected
	}
	j.syncManifestDir = barrier
	if next, e := j.Enqueue(id, Issue); !errors.Is(e, injected) || next != "" {
		t.Fatalf("replacement reported before durable unlink: %s %v", next, e)
	}
	r, e := NewJobs(root, eng)
	if e != nil {
		t.Fatal(e)
	}
	r.syncManifestDir = barrier
	if _, e = r.Enqueue(id, Issue); !errors.Is(e, injected) {
		t.Fatal("restart skipped sync for an already unlinked manifest", e)
	}
	r.syncManifestDir = syncDir
	next, e := r.Enqueue(id, Issue)
	if e != nil || next == old {
		t.Fatal("lost replacement", e)
	}
	q, e := r.read()
	if e != nil || q.Policies[id].LastJob != next || q.Jobs[old].Received != "" {
		t.Fatal("replacement not committed after sync", e)
	}
}

func TestTerminalReleaseRetriesUnlinkBarrier(t *testing.T) {
	j, eng, root := setup(t)
	ctx := context.Background()
	_, job, e := j.Request(ctx, testNames, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	j.order = func(context.Context, orderRequest) error { return failure{code: "dns-authentication"} }
	injected := errors.New("terminal directory sync failed")
	j.syncManifestDir = func(string) error { return injected }
	if e = j.step(ctx); !errors.Is(e, injected) {
		t.Fatal("sync failure was not surfaced", e)
	}
	r, e := NewJobs(root, eng)
	if e != nil {
		t.Fatal(e)
	}
	q, e := r.read()
	if e != nil || !q.Jobs[job].Release {
		t.Fatal("lost release marker across restart", e)
	}
	r.order = func(context.Context, orderRequest) error { t.Fatal("reissued while retiring manifest"); return nil }
	if e = r.step(ctx); e != nil {
		t.Fatal(e)
	}
	q, e = r.read()
	if e != nil || q.Jobs[job].Release || q.Jobs[job].Phase != Failed {
		t.Fatal("did not finish original release", e)
	}
}
