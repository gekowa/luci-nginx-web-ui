package acme

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
)

func TestInterruptedOrderConsumesCompletedOutput(t *testing.T) {
	j, eng, root := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, job, e := j.Request(ctx, []string{"fixture.test", "*.fixture.test"}, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	chain, key := leaf(t)
	orders := 0
	j.output = func(orderRequest) ([]byte, []byte, error) {
		if orders == 0 {
			return nil, nil, errNoOutput
		}
		return chain, key, nil
	}
	j.order = func(context.Context, orderRequest) error { orders++; cancel(); return context.Canceled }
	if !errors.Is(j.step(ctx), context.Canceled) {
		t.Fatal("did not interrupt before staging")
	}
	r, e := NewJobs(root, eng)
	if e != nil {
		t.Fatal(e)
	}
	r.order = func(context.Context, orderRequest) error { t.Fatal("placed duplicate order"); return nil }
	r.output = j.output
	if e = r.step(context.Background()); e != nil {
		t.Fatal(e)
	}
	s, e := r.Lookup(job)
	if e != nil || s.ID != id || s.Phase != Deployed || orders != 1 {
		t.Fatal("lost completed order", s, e)
	}
}
func TestRateLimitSurvivesRestart(t *testing.T) {
	j, eng, root := setup(t)
	now := time.Now().UTC().Truncate(time.Second)
	j.now = func() time.Time { return now }
	ctx := context.Background()
	_, job, e := j.Request(ctx, []string{"fixture.test"}, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	_, second, e := j.Request(ctx, []string{"other.test"}, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	orders := 0
	j.order = func(context.Context, orderRequest) error {
		orders++
		return classify([]byte(`{"type":"urn:ietf:params:acme:error:rateLimited","detail":"not for logs"}`), []byte("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 172800\r\n"), now)
	}
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	a, _ := j.Lookup(job)
	b, _ := j.Lookup(second)
	if a.Phase != Failed {
		a, b = b, a
	}
	if a.Diagnostic != "ca-rate-limit" || !a.NextAttempt.Equal(now.Add(48*time.Hour)) || b.Phase != Queued {
		t.Fatalf("wrong cooldown: %+v %+v", a, b)
	}
	r, e := NewJobs(root, eng)
	if e != nil {
		t.Fatal(e)
	}
	r.order = j.order
	r.now = func() time.Time { return now.Add(47 * time.Hour) }
	if e = r.step(ctx); e != nil {
		t.Fatal(e)
	}
	if _, _, e = r.Request(ctx, []string{"third.test"}, cert.Staging, false); e == nil {
		t.Fatal("manually bypassed CA cooldown")
	}
	if orders != 1 {
		t.Fatal("ran another queued order before Retry-After")
	}
	r.now = func() time.Time { return now.Add(48 * time.Hour) }
	if e = r.step(ctx); e != nil || orders != 2 {
		t.Fatal("did not unblock after Retry-After", e)
	}
}
func TestSkipDoesNotRedeployCachedLeaf(t *testing.T) {
	j, eng, _ := setup(t)
	ctx := context.Background()
	id, job, e := j.Request(ctx, []string{"fixture.test", "*.fixture.test"}, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	chain, key := leaf(t)
	j.order = func(context.Context, orderRequest) error { return failure{code: "acme-skipped"} }
	j.output = func(orderRequest) ([]byte, []byte, error) { return chain, key, nil }
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, _ := j.Lookup(job)
	if s.Phase != Failed || s.Diagnostic != "acme-skipped" {
		t.Fatal("accepted skipped order", s)
	}
	if _, e = eng.LatestCertificate(ctx, id); !os.IsNotExist(e) {
		t.Fatal("deployed stale output")
	}
}

func TestResumeValidationAfterClockCorrection(t *testing.T) {
	j, eng, root := setup(t)
	ctx := context.Background()
	_, job, e := j.Request(ctx, []string{"fixture.test", "*.fixture.test"}, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	chain, key := leaf(t)
	orders := 0
	j.now = func() time.Time { return time.Now().Add(-24 * time.Hour) }
	j.order = func(context.Context, orderRequest) error { orders++; return nil }
	j.output = func(orderRequest) ([]byte, []byte, error) {
		if orders == 0 {
			return nil, nil, errNoOutput
		}
		return chain, key, nil
	}
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, _ := j.Lookup(job)
	if s.Diagnostic != "certificate-validation" {
		t.Fatal("accepted not-yet-valid cert")
	}
	r, e := NewJobs(root, eng)
	if e != nil {
		t.Fatal(e)
	}
	r.order = j.order
	r.output = j.output
	if e = r.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, _ = r.Lookup(job)
	if s.Phase != Deployed || orders != 1 {
		t.Fatal("completed order missing after local clock correction", s)
	}
}
