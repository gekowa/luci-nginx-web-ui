package acme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/deploy"
)

func TestCleanupPageEvidence(t *testing.T) {
	for _, tc := range []struct {
		label  string
		p      Provider
		body   string
		absent bool
	}{{"truncated", Legacy, `{"status":{"code":"1"},"info":{"record_total":"4","records_num":"1"},"records":[{"id":"2","name":"a","type":"TXT","value":"keep"}]}`, false}, {"missing-total", Legacy, `{"status":{"code":"1"},"info":{"records_num":"0"},"records":[]}`, false}, {"complete", Legacy, `{"status":{"code":"1"},"info":{"record_total":"1","records_num":"1"},"records":[{"id":"2","name":"a","type":"TXT","value":"keep"}]}`, true}, {"empty-filter", Tencent, `{"Response":{"RequestId":"fixture","Error":{"Code":"ResourceNotFound.NoDataOfRecord"}}}`, true}} {
		t.Run(tc.label, func(t *testing.T) {
			api := dnsAPI{Credentials{Provider: tc.p}, &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/Record.Remove" || r.Header.Get("X-TC-Action") == "DeleteRecord" {
					t.Fatal("removed without positive ownership")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}}
			rec := record{ID: "7", Name: "a", Zone: "fixture.test", Value: "new"}
			own, absent, e := api.inspect(context.Background(), rec)
			if e != nil || own || absent != tc.absent {
				t.Fatalf("ownership=%t absence=%t error=%v", own, absent, e)
			}
			if e = api.remove(context.Background(), rec); e == nil {
				t.Fatal("accepted unowned record for deletion")
			}
		})
	}
}

var testNames = []string{"fixture.test", "*.fixture.test"}

func TestExpiredPendingRenewal(t *testing.T) {
	t.Run("manual", func(t *testing.T) { expiredPendingRenewal(t, false) })
	t.Run("automatic", func(t *testing.T) { expiredPendingRenewal(t, true) })
}

func expiredPendingRenewal(t *testing.T, auto bool) {
	t.Helper()
	j, _, _ := setup(t)
	var issuerExpires time.Time
	id, job, e := j.Request(context.Background(), testNames, cert.Staging, auto)
	if e != nil {
		t.Fatal(e)
	}
	chain, key := leaf(t)
	chain, issuerExpires = shorterIntermediate(t, chain)
	placed := false
	j.output = func(orderRequest) ([]byte, []byte, error) {
		if !placed {
			return nil, nil, errNoOutput
		}
		return chain, key, nil
	}
	j.order = func(context.Context, orderRequest) error {
		if placed {
			t.Fatal("reordered pending cert")
		}
		placed = true
		return nil
	}
	j.deploy = func(context.Context, cert.Material) (bool, error) { return false, errors.New("unavailable") }
	if e = j.step(context.Background()); e != nil {
		t.Fatal(e)
	}
	info, err := j.engine.LatestCertificate(context.Background(), id)
	if err != nil || !info.ChainNotAfter.Equal(issuerExpires) || !info.NotAfter.After(issuerExpires) || !due(info, true, issuerExpires) {
		t.Fatal("missing chain validity or incorrect public leaf expiry", err)
	}
	public, err := json.Marshal(info)
	if err != nil || strings.Contains(string(public), issuerExpires.Format(time.RFC3339)) {
		t.Fatal("internal issuer expiry leaked into public certificate metadata", err)
	}
	if _, e = j.Enqueue(id, Renew); !errors.Is(e, ErrBusy) {
		t.Fatal("lost usable pending cert")
	}
	// The renewal window is already open, but an unexpired held version
	// still gets a local deployment retry, not a second DNS order.
	j.now = func() time.Time { return issuerExpires.Add(-time.Second) }
	if e = j.step(context.Background()); e != nil {
		t.Fatal(e)
	}
	if held, err := j.Lookup(job); err != nil || held.Phase != Pending || held.Version != info.Version || !held.NextAttempt.Equal(issuerExpires) {
		t.Fatal("lost the usable pending version before its issuer expired", held, err)
	}
	if auto {
		if err := j.RemoveCredentials(); err != nil {
			t.Fatal(err)
		}
	}
	j.now = func() time.Time { return issuerExpires.Add(time.Minute) }
	if e = j.step(context.Background()); e != nil {
		t.Fatal(e)
	}
	s, _ := j.Lookup(job)
	if s.Phase != Failed {
		t.Fatal("expired cert still pending")
	}
	if auto {
		var at *time.Time
		observe := func() {
			t.Helper()
			_, e = j.Catalogue(context.Background(), "", false, func(_ deploy.CertificateRow, p *Policy) bool {
				at = p.AutomaticRetryAt
				return true
			})
			if e != nil {
				t.Fatal(e)
			}
		}
		observe()
		if _, _, found, err := j.selectJob(context.Background()); err != nil || found || at != nil {
			t.Fatal("expiry after credential removal advertised or scheduled a new order", at, err)
		}
		if err := j.SetCredentials(Credentials{Provider: Legacy, Email: "operator@fixture.test", Terms: true, TokenID: "1", TokenKey: filepath.Base(t.TempDir())}); err != nil {
			t.Fatal(err)
		}
		observe()
		if !s.NextAttempt.IsZero() || at == nil || !at.After(info.NotBefore) || !at.Before(issuerExpires) || !due(info, true, *at) || due(info, true, at.Add(-time.Nanosecond)) {
			t.Fatal("catalogue did not advertise the worker's pre-expiry threshold", at)
		}
		newJob, _, found, err := j.selectJob(context.Background())
		if err != nil || !found || newJob.JobID == job || newJob.Action != Renew {
			t.Fatal("worker did not schedule a new renewal after staged chain expiry", err)
		}
		// An existing certificate's failed automatic order is scheduled even without a download.
		if err := j.fail(context.Background(), newJob, failure{code: "ca-rate-limit", after: j.now().Add(2 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		observe()
		events := j.RecentEvents(id, 1)
		if at == nil || len(events) != 1 || events[0].NextAttempt == nil || !events[0].NextAttempt.Equal(*at) {
			t.Fatal("failed renewal history disagrees with scheduler", at, events)
		}
		if err := j.SetRenewal(id, false); err != nil {
			t.Fatal(err)
		}
		if err := j.fail(context.Background(), newJob, failure{code: "dns-propagation"}); err != nil {
			t.Fatal(err)
		}
		if j.RecentEvents(id, 1)[0].NextAttempt != nil {
			t.Fatal("manual-only renewal advertised automatic retry")
		}
	} else if _, e = j.Enqueue(id, Renew); e != nil {
		t.Fatal("cannot renew expired pending cert", e)
	}
}
func TestReplaceInvalidDownload(t *testing.T) {
	j, _, _ := setup(t)
	ctx := context.Background()
	id, _, e := j.Request(ctx, testNames, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	a, ak := leaf(t)
	b, _ := leaf(t)
	c, ck := leaf(t)
	n := 0
	j.order = func(context.Context, orderRequest) error { n++; return nil }
	j.output = func(orderRequest) ([]byte, []byte, error) {
		switch n {
		case 0:
			return nil, nil, errNoOutput
		case 1:
			return a, ak, nil
		case 2:
			return b, ak, nil
		default:
			return c, ck, nil
		}
	}
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	bad, e := j.Enqueue(id, Renew)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, _ := j.Lookup(bad)
	if s.Diagnostic != "certificate-validation" {
		t.Fatal(s)
	}
	job, e := j.Enqueue(id, Renew)
	if e != nil {
		t.Fatal("explicit renewal blocked on permanently mismatched key", e)
	}
	if _, err := os.Stat(manifestPath(j.root, bad)); !os.IsNotExist(err) {
		t.Fatal("retained an empty manifest for a superseded order", err)
	}
	if e = j.step(ctx); e != nil || n != 2 {
		t.Fatal("bypassed backoff", e)
	}
	j.now = func() time.Time { return time.Now().Add(time.Hour) }
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, _ = j.Lookup(job)
	if n != 3 || s.Phase != Deployed {
		t.Fatal("replacement not deployed", s)
	}
}
func TestRecoverStagedWithoutWorkingCopy(t *testing.T) {
	j, eng, root := setup(t)
	ctx := context.Background()
	id, job, e := j.Request(ctx, testNames, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	chain, key := leaf(t)
	if e = eng.PinCertificate(ctx, id, job); e != nil {
		t.Fatal(e)
	}
	if e = save(manifestPath(root, job), manifest{Names: testNames, Provider: Legacy}); e != nil {
		t.Fatal(e)
	}
	if e = j.change(func(q *queue) error {
		s := q.Jobs[job]
		s.Phase = Issuing
		s.Received = fingerprint(chain)
		q.Jobs[job] = s
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	m, e := eng.StageIssued(ctx, id, cert.Staging, chain, key, testNames, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	r, e := NewJobs(root, eng)
	if e != nil {
		t.Fatal(e)
	}
	r.order = func(context.Context, orderRequest) error { t.Fatal("reordered staged cert"); return nil }
	if e = r.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, _ := r.Lookup(job)
	if s.Version != m.Version || s.Phase != Deployed {
		t.Fatal("lost staged version", s)
	}
}
func TestCleanupDoesNotHideValidationFailure(t *testing.T) {
	j, _, root := setup(t)
	ctx := context.Background()
	_, job, e := j.Request(ctx, testNames, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	j.order = func(context.Context, orderRequest) error {
		m := manifest{Names: testNames, Provider: Legacy, Records: []record{{Zone: "fixture.test", Name: "_acme-challenge", Value: strings.Repeat("a", 43)}}}
		if e := save(manifestPath(root, job), m); e != nil {
			t.Fatal(e)
		}
		if e := DNSHook(ctx, root, job, "remove", strings.NewReader("_acme-challenge.fixture.test\n"+strings.Repeat("a", 43)+"\n")); e == nil {
			t.Fatal("unexpected cleanup")
		}
		return failure{code: "dns-propagation"}
	}
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, _ := j.Lookup(job)
	if s.Diagnostic != "dns-propagation" || len(s.Cleanup) != 1 {
		t.Fatal("lost independent diagnostic or cleanup warning", s)
	}
}
func TestJobHistoryCannotDisableQueue(t *testing.T) {
	j, _, root := setup(t)
	ctx := context.Background()
	id, cur, e := j.Request(ctx, testNames, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	old := fmt.Sprintf("j%032x", 1)
	if e = j.change(func(q *queue) error {
		for i := 1; i < 130; i++ {
			k := fmt.Sprintf("j%032x", i)
			s := entry{JobStatus: JobStatus{ID: id, JobID: k, Phase: Failed}}
			if k == old {
				s.Cleanup = []string{"_acme-challenge.fixture.test"}
			}
			q.Jobs[k] = s
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = j.Lookup(cur); e != nil {
		t.Fatal("dropped active job", e)
	}
	s, e := j.Lookup(old)
	if e != nil || len(s.Cleanup) != 1 {
		t.Fatal("lost unresolved cleanup", s, e)
	}
	q, e := j.read()
	if e != nil || len(q.Jobs) >= 130 {
		t.Fatal("obsolete jobs still accumulate in the live queue")
	}
	p := filepath.Join(root, "acme", "capacity-test.json")
	if e = save(p, "previous"); e != nil {
		t.Fatal(e)
	}
	if save(p, strings.Repeat("x", 8<<20)) == nil {
		t.Fatal("published unreadable journal")
	}
	var before string
	if e = load(p, &before); e != nil || before != "previous" {
		t.Fatal("destroyed previous state", e)
	}
	os.Remove(p)
}
