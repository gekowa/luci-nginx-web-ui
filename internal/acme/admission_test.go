package acme

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
)

func shorterIntermediate(t *testing.T, leafPEM []byte) ([]byte, time.Time) {
	t.Helper()
	b, _ := pem.Decode(leafPEM)
	leaf, e := x509.ParseCertificate(b.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	var chain []byte
	var parent *x509.Certificate
	var signer ed25519.PrivateKey
	expiry := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	for i, n := range []string{"root", "intermediate"} {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		c := &x509.Certificate{Subject: pkix.Name{CommonName: n}, SerialNumber: big.NewInt(int64(i + 1)), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: leaf.NotBefore, NotAfter: expiry}
		if i == 0 {
			c.NotAfter = leaf.NotAfter.Add(time.Hour)
			parent = c
			signer = key
		}
		der, e := x509.CreateCertificate(rand.Reader, c, parent, pub, signer)
		if e != nil {
			t.Fatal(e)
		}
		chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), chain...)
		parent = c
		signer = key
	}
	leaf.SignatureAlgorithm = 0
	der, e := x509.CreateCertificate(rand.Reader, leaf, parent, leaf.PublicKey, signer)
	if e != nil {
		t.Fatal(e)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), chain...), expiry
}

func TestJournalAdmissionPreservesJobHeadroom(t *testing.T) {
	j, eng, root := setup(t)
	ctx := context.Background()
	domains := make([]string, 100)
	pending := make([]string, 100)
	for i := range domains {
		domains[i] = fmt.Sprintf("%03d%s.%s.%s.%s", i, strings.Repeat("a", 60), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 61))
		pending[i] = "_acme-challenge." + domains[i]
	}
	if e := j.change(func(q *queue) error {
		for i := 0; i < 127; i++ {
			id := fmt.Sprintf("stg-%032x", i)
			job := fmt.Sprintf("j%032x", i)
			q.Policies[id] = Policy{Domains: domains, Environment: cert.Staging, LastJob: job}
			q.Jobs[job] = entry{JobStatus: JobStatus{ID: id, JobID: job, Action: Issue, Phase: Queued}}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	_, job, e := j.Request(ctx, domains, cert.Staging, false)
	if e != nil {
		t.Fatal("rejected final admissible policy", e)
	}
	if id, jid, e := j.Request(ctx, domains, cert.Staging, false); e == nil || id != "" || jid != "" {
		t.Fatal("silently accepted work without a reserved slot")
	}
	lastAttempt := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("offset", 19800))
	if e = j.change(func(q *queue) error {
		for k, s := range q.Jobs {
			s.Before = strings.Repeat("a", 64)
			s.Received = strings.Repeat("b", 64)
			s.Version = "production-ffffffffffffffff-acme-" + strings.Repeat("b", 64)
			s.Phase = Pending
			s.Cleanup = pending
			s.NextAttempt = lastAttempt
			s.Diagnostic = "certificate-validation"
			s.Attempts = math.MaxInt
			s.Release = true
			q.Jobs[k] = s
		}
		// Include the entire settled-history allowance and both CA clocks.
		for i := 0; i < 32; i++ {
			k := fmt.Sprintf("j%032x", 1024+i)
			s := q.Jobs[job]
			s.JobID = k
			s.Cleanup = nil
			s.Received = ""
			s.Release = false
			s.Phase = Failed
			q.Jobs[k] = s
		}
		q.Limited[cert.Production] = lastAttempt
		q.Limited[cert.Staging] = lastAttempt
		return nil
	}); e != nil {
		t.Fatal("cannot persist accepted orders' fingerprints and pending names", e)
	}
	boot, e := NewJobs(root, eng)
	if e != nil {
		t.Fatal(e)
	}
	s, e := boot.Lookup(job)
	if e != nil || len(s.Cleanup) != 100 || s.Phase != Pending {
		t.Fatal("cannot recover saturated journal", e)
	}
	st, e := os.Stat(boot.journal())
	if e != nil {
		t.Fatal(e)
	}
	// ASCII DNS names need only quotes and a separator. 2 KiB covers all
	// other fields per slot or summary, and one additional global envelope.
	const bound = 128*(100*(253+3+269+3)+2048) + (32+1)*2048
	if st.Size() > bound || bound > maxStateBytes {
		t.Fatalf("journal %d exceeds its reservation %d / %d", st.Size(), bound, maxStateBytes)
	}
	t.Logf("saturated journal: %d bytes; conservative upper bound: %d / %d", st.Size(), bound, maxStateBytes)
}

func TestConfirmedAddErrorBeatsHostname(t *testing.T) {
	j, _, root := setup(t)
	ctx := context.Background()
	_, job, e := j.Request(ctx, []string{"nxdomain.fixture.test"}, cert.Staging, false)
	if e != nil {
		t.Fatal(e)
	}
	j.order = func(context.Context, orderRequest) error {
		if e := save(manifestPath(root, job), manifest{Provider: Legacy, Names: []string{"nxdomain.fixture.test"}, Diagnostic: "dns-authentication"}); e != nil {
			t.Fatal(e)
		}
		return classify([]byte("Error add txt for domain: _acme-challenge.nxdomain.fixture.test"), nil, time.Now())
	}
	if e = j.step(ctx); e != nil {
		t.Fatal(e)
	}
	s, e := j.Lookup(job)
	if e != nil || s.Diagnostic != "dns-authentication" {
		t.Fatal("misclassified confirmed provider refusal", s, e)
	}
}
