package acme

import (
	"context"
	"errors"
	"luci-nginx-web-ui/internal/cert"
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveManagedWorkingKey(t *testing.T) {
	j, _, root := setup(t)
	ctx := context.Background()
	id, job, e := j.Request(ctx, []string{"fixture.test", "*.fixture.test"}, cert.Staging, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = j.RemoveCertificate(ctx, id); !errors.Is(e, ErrBusy) {
		t.Fatal("removed queued certificate")
	}
	chain, key := leaf(t)
	done := false
	j.order = func(context.Context, orderRequest) error { done = true; return nil }
	j.output = func(orderRequest) ([]byte, []byte, error) {
		if !done {
			return nil, nil, errNoOutput
		}
		return chain, key, nil
	}
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, _ := j.Lookup(job)
	if s.Phase != Deployed {
		t.Fatal("not deployed", s)
	}
	dir, e := directory(root, "acme", "staging", "certs", id)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "cached.key")
	if e = os.WriteFile(p, key, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = j.RemoveCertificate(ctx, id); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("working private key retained")
	}
	if _, e = j.Enqueue(id, Issue); e == nil {
		t.Fatal("deleted policy allowed a new order")
	}
}
