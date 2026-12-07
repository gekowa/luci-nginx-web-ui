package deploy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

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
