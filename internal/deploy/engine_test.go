package deploy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"luci-nginx-web-ui/internal/directive"
	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/nginx"
	"luci-nginx-web-ui/internal/store"
)

// An edited, not-yet-applied (even disabled) site holds a reference. No
// proxy, procd or nginx installation is required to protect its certificate.
func TestRemoveHonorsDisabledDraft(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	e, err := New(root, nginx.NewLayout(filepath.Join(t.TempDir(), "run")))
	if err != nil {
		t.Fatal(err)
	}
	drafts := store.NewDrafts(root)
	cfg := model.DefaultConfig()
	cfg.Sites = []model.Site{{ID: "saved-site", Domains: []string{"draft.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8444}, TLS: true, CertificateID: "leaf"}}
	s, err := drafts.Save(0, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sites, err := e.RemoveCertificate(context.Background(), "leaf"); err == nil || len(sites) != 1 || sites[0] != "saved-site" {
		t.Fatalf("missing disabled draft reference: %v %v", sites, err)
	}
	cfg.Sites = nil
	if _, err = drafts.Save(s.Revision, cfg); err != nil {
		t.Fatal(err)
	}
	if sites, err := e.RemoveCertificate(context.Background(), "leaf"); !errors.Is(err, os.ErrNotExist) || len(sites) != 0 {
		t.Fatalf("stale reference after removal: %v %v", sites, err)
	}
}

func TestShutdownWithUnreadableSelection(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(root, "deployment.json")
	if e := os.WriteFile(state, []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	registered := true
	e, err := NewOnBus(root, nginx.NewLayout(filepath.Join(t.TempDir(), "run")), func(_ context.Context, method string, _ any) ([]byte, error) {
		switch method {
		case "list":
			if registered {
				return []byte(`{"nginx-webui-proxy":{"instances":{"proxy":{"running":false}}}}`), nil
			}
			return []byte("{}"), nil
		case "delete":
			registered = false
			return []byte("{}"), nil
		}
		return nil, errors.New("unexpected service method")
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Control(context.Background(), "proxy-shutdown"); err != nil || registered {
		t.Fatalf("shutdown left registration: %v", err)
	}
	if b, e := os.ReadFile(state); e != nil || string(b) != "broken" {
		t.Fatal("shutdown rewrote durable intent")
	}
}

func TestDiagnosticRedaction(t *testing.T) {
	l := nginx.NewLayout(filepath.Join(t.TempDir(), "run"))
	e := &Engine{layout: l}
	if err := l.Prepare(); err != nil { t.Fatal(err) }
	for _, s := range []string{
		`{"siteIndex":0,"pathIndex":0,"rowPath":[1],"code":"fixture-field"}`,
		`{"siteIndex":0,"pathIndex":0,"rowPath":[1],"code":"managed-conflict","text":"fixture-detail"}`,
		`{"rowPath":[1],"code":"managed-conflict"}`,
		`{"siteIndex":0,"pathIndex":0,"rowPath":[-1],"code":"managed-conflict"}`,
		`{"siteIndex":0,"pathIndex":0,"rowPath":[0],"code":"managed-conflict","code":"candidate-rejected"}`,
		"fixture filesystem or process detail",
	} {
		if os.WriteFile(e.diagnosticPath(), []byte(s), 0600) != nil { t.Fatal("cannot seed diagnostic") }
		if msg, at := e.lastError(); at != nil || msg != "private operation failed" {
			t.Fatal("untrusted record acquired a public location or message")
		}
	}
	e.record(errors.New("fixture filesystem or process detail"))
	if b, err := os.ReadFile(e.diagnosticPath()); err != nil || string(b) != "private operation failed" {
		t.Fatal("persisted unsanitized operation error")
	}
	p := "/fixture/check.conf"
	for _, stderr := range []string{
		"nginx: [warn] fixture warning in "+p+":1\n",
		"nginx: [emerg] fixture detail in /fixture/other.conf:1\n",
		"nginx: [emerg] fixture detail in "+p+":1",
		"nginx: [emerg] fixture detail without a location\n",
		"nginx: [emerg] fixture detail in "+p+":1\n",
	} {
		if err := syntaxFailure([]byte(stderr), p, model.Config{}, l, nginx.CheckLines{}); err != directive.CandidateRejected {
			t.Fatal("unattributed process error fabricated a cause")
		}
	}
}

func TestDiagnosticCompoundRecovery(t *testing.T) {
	l := nginx.NewLayout(filepath.Join(t.TempDir(), "run"))
	e := &Engine{layout: l}
	// Publication and selection restore can both fail; cold recovery can
	// then reject pinned material, followed by a failed containment stop.
	restore := "certificate " + strings.Repeat("a", 64) + ": invalid or uncovered TLS domain name"
	publication := errors.Join(errStore, errors.New("cannot durably restore confirmed selection"))
	e.record(fmt.Errorf("%w; confirmed runtime recovery failed: %s; could not stop unconfirmed instance", publication, restore))
	want := "cannot access private deployment state; cannot durably restore confirmed selection; confirmed runtime recovery failed: " + restore + "; could not stop unconfirmed instance"
	if msg, at := e.lastError(); msg != want || at != nil {
		t.Fatal("a legitimate compound failure lost its recovery or containment status")
	}
}
