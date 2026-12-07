package acme

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/deploy"
	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/nginx"
	"luci-nginx-web-ui/internal/store"
)

func setup(t *testing.T) (*Jobs, *deploy.Engine, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "private")
	engine, err := deploy.New(root, nginx.NewLayout(filepath.Join(t.TempDir(), "run")))
	if err != nil {
		t.Fatal(err)
	}
	j, err := NewJobs(root, engine)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.SetCredentials(Credentials{Provider: Legacy, Email: "ops@fixture.test", Terms: true, TokenID: "123", TokenKey: "synthetic-key"}); err != nil {
		t.Fatal(err)
	}
	return j, engine, root
}
func leaf(t *testing.T) ([]byte, []byte) {
	t.Helper()
	k, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "fixture.test"}, DNSNames: []string{"fixture.test", "*.fixture.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 48), KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}
func TestResumeDeployment(t *testing.T) {
	j, e, root := setup(t)
	ctx := context.Background()
	chain, key := leaf(t)
	orders := 0
	j.order = func(context.Context, orderRequest) error { orders++; return nil }
	j.output = func(orderRequest) ([]byte, []byte, error) {
		if orders == 0 {
			return nil, nil, errNoOutput
		}
		return chain, key, nil
	}
	j.deploy = func(context.Context, cert.Material) (bool, error) {
		return false, errors.New("sensitive subprocess detail")
	}
	id, job, err := j.Request(ctx, []string{"fixture.test", "*.fixture.test"}, cert.Staging, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.step(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := j.Lookup(job)
	if err != nil || s.Phase != Pending || s.Diagnostic != "deployment" || s.Version == "" {
		t.Fatalf("not pending: %+v %v", s, err)
	}
	if rows := j.RecentEvents(id, 1); len(rows) != 1 || rows[0].Issuance != "succeeded" || rows[0].Deployment != "failed" || rows[0].Cleanup != "unknown" || rows[0].NextAttempt == nil {
		t.Fatal("missing deployment failure evidence", rows)
	}
	version := s.Version
	drafts := store.NewDrafts(root)
	cfg := model.DefaultConfig()
	cfg.Basic.WorkerConnections = 777
	if _, err = drafts.Save(0, cfg); err != nil {
		t.Fatal(err)
	}
	r, err := NewJobs(root, e)
	if err != nil {
		t.Fatal(err)
	}
	r.now = func() time.Time { return time.Now().Add(time.Hour) }
	r.order = j.order
	if err = r.step(ctx); err != nil {
		t.Fatal(err)
	}
	s, err = r.Lookup(job)
	if err != nil || s.Phase != Deployed || s.Version != version || orders != 1 {
		t.Fatalf("not recovered: %+v orders=%d err=%v", s, orders, err)
	}
	if rows := r.RecentEvents(id, 1); len(rows) != 1 || rows[0].Deployment != "unknown" || rows[0].Diagnostic != "no-live-binding" || rows[0].JobID != job {
		t.Fatal("missing recovery event", rows)
	}
	info, err := e.LookupCertificate(ctx, id, version)
	if err != nil || info.Fingerprint != fingerprint(chain) {
		t.Fatal("different certificate", err)
	}
	prod, _ := cert.NewRepository(root, cert.Production)
	if _, err = prod.Latest(id); err == nil {
		t.Fatal("staging result installed in production")
	}
	ds, err := drafts.Load()
	if err != nil || ds.Config.Basic.WorkerConnections != 777 {
		t.Fatal("lost draft")
	}
	var boot struct {
		Enabled bool
		Active  string
	}
	if err = load(filepath.Join(root, "deployment.json"), &boot); err != nil || boot.Enabled || boot.Active != "" {
		t.Fatal("recovery selected a draft generation", err)
	}
	if _, err = r.Enqueue(id, Deploy); err == nil {
		t.Fatal("replayed completed deployment")
	}
}
func TestRenewWindow(t *testing.T) {
	start := time.Unix(1600000000, 0)
	c := cert.Info{Source: cert.ACME, NotBefore: start, NotAfter: start.Add(45 * time.Hour)}
	if due(c, true, start.Add(30*time.Hour-time.Second)) || !due(c, true, start.Add(30*time.Hour)) || due(c, false, c.NotAfter) {
		t.Fatal("incorrect lifetime window")
	}
	for _, tc := range []struct{ issuer, want time.Duration }{
		{3 * time.Minute, 2 * time.Minute}, // even a very short chain has a renewal margin
		{36 * time.Hour, 24 * time.Hour},   // issuer expires after the leaf-only threshold
		{60 * time.Hour, 30 * time.Hour},   // the leaf still expires first
	} {
		c.ChainNotAfter = start.Add(tc.issuer)
		boundary := start.Add(tc.want)
		if due(c, true, boundary.Add(-time.Nanosecond)) || !due(c, true, boundary) || due(c, false, c.ChainNotAfter) {
			t.Errorf("wrong renewal boundary for issuer expiring after %v", tc.issuer)
		}
	}
	c.Source = cert.Imported
	if due(c, true, c.NotAfter) {
		t.Fatal("scheduled import")
	}
}
