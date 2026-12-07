package api

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/model"
)

func TestFragmentCursorInvalidated(t *testing.T) {
	for _, change := range []string{"replace", "bindings", "remove"} {
		t.Run(change, func(t *testing.T) {
			p := testPaths(t)
			stop := startManager(t, p)
			defer stop()
			names := make([]string, 530)
			for i := range names {
				names[i] = fmt.Sprintf("d%03d.fixture.test", i)
			}
			c, k := fixturePEM(t, names...)
			r := testCall(t, p, "importCert", map[string]string{"chainPEM": c, "keyPEM": k})
			if r["ok"] != true {
				t.Fatal(r)
			}
			id := r["id"].(string)
			cursor := rawCall(t, p, "listCerts", `{}`)["nextCursor"].(string)
			var repair func()
			switch change {
			case "replace":
				c, k = fixturePEM(t, names...)
				r = testCall(t, p, "importCert", map[string]string{"id": id, "chainPEM": c, "keyPEM": k})
			case "bindings":
				cfg := model.DefaultConfig()
				cfg.Sites = []model.Site{{ID: "new-ref", Domains: []string{names[0]}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 19990}, TLS: true, CertificateID: id, Paths: []model.PathRule{}}}
				r = testCall(t, p, "saveDraft", map[string]any{"revision": 0, "config": cfg})
			case "remove":
				r = testCall(t, p, "removeCert", map[string]any{"id": id})
				// The missing row must be reported stale without consulting
				// unrelated material after it, even if that material is broken.
				m, e := newManager(p)
				if e != nil {
					t.Fatal(e)
				}
				later, e := m.engine.ImportCertificate(context.Background(), "zzz", []byte(c), []byte(k))
				if e != nil {
					t.Fatal(e)
				}
				setChain := func(data string) {
					if err := os.WriteFile(later.ChainPath, []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
				setChain("bad")
				repair = func() { setChain(c) }
			}
			if r["ok"] != true {
				t.Fatal(r)
			}
			if r = testCall(t, p, "listCerts", map[string]string{"cursor": cursor}); r["code"] != "stale-cursor" || r["certificates"] != nil {
				t.Fatalf("mixed row accepted after %s (ok=%v, code=%v)", change, r["ok"], r["code"])
			}
			if repair != nil {
				repair()
			}
			if r = rawCall(t, p, "listCerts", `{}`); r["ok"] != true {
				t.Fatal("cannot refresh stale list")
			}
		})
	}
}
func TestCatalogueDoesNotReadOffPagePEM(t *testing.T) {
	p := testPaths(t)
	m, e := newManager(p)
	if e != nil {
		t.Fatal(e)
	}
	chain, key := fixturePEM(t, "fixture.test")
	ctx := context.Background()
	var last cert.Material
	for i := 0; i < 6; i++ {
		last, e = m.engine.ImportCertificate(ctx, fmt.Sprintf("cert-%d", i), []byte(chain), []byte(key))
		if e != nil {
			t.Fatal(e)
		}
	}
	if e = os.WriteFile(last.ChainPath, []byte("invalid certificate"), 0600); e != nil {
		t.Fatal(e)
	}
	r := m.call(ctx, "listCerts", []byte(`{}`))
	if r["ok"] != true || r["nextCursor"] == nil {
		t.Fatalf("off-page PEM broke first page: %v", r["message"])
	}
	r = m.call(ctx, "listCerts", []byte(fmt.Sprintf(`{"cursor":%q}`, r["nextCursor"])))
	if r["ok"] != true {
		t.Fatal("damaged certificate hid healthy material on its page", r)
	}
	rows := r["certificates"].([]certRow)
	if len(rows) != 2 || rows[0].ID != "cert-4" || rows[0].Material == nil || rows[1].ID != last.ID || rows[1].Material != nil {
		t.Fatal("lost healthy neighbour or presented broken material as usable")
	}
}

func TestCursorRejectsReboundSiteWithReusedDraftMetadata(t *testing.T) {
	p := testPaths(t)
	stop := startManager(t, p)
	defer stop()
	names := make([]string, 530)
	for i := range names {
		names[i] = fmt.Sprintf("d%03d.fixture.test", i)
	}
	c, k := fixturePEM(t, names...)
	r := testCall(t, p, "importCert", map[string]string{"chainPEM": c, "keyPEM": k})
	if r["ok"] != true {
		t.Fatal(r)
	}
	id := r["id"].(string)
	cfg := model.DefaultConfig()
	cfg.Sites = []model.Site{{ID: "site-A", Domains: []string{names[0]}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 19990}, TLS: true, CertificateID: id, Paths: []model.PathRule{}}}
	save := func(rev int, site string) {
		cfg.Sites[0].ID = site
		r := testCall(t, p, "saveDraft", map[string]any{"revision": rev, "config": cfg})
		if r["ok"] != true {
			t.Fatal(r)
		}
	}
	save(0, "site-A")
	path := filepath.Join(p.Root, "draft.json")
	old := filepath.Join(p.Root, "reused-inode")
	if e := os.Link(path, old); e != nil {
		t.Fatal(e)
	}
	stamp := time.Unix(1000000000, 0)
	setTime := func(path string) {
		if e := os.Chtimes(path, stamp, stamp); e != nil {
			t.Fatal(e)
		}
	}
	setTime(path)
	page := rawCall(t, p, "listCerts", `{}`)
	cursor := page["nextCursor"].(string)
	save(1, "site-B")
	save(2, "site-C")
	// Deterministically present the revision-3 bytes using revision 1's
	// inode, size, permissions and mtime. Don't depend on a particular
	// filesystem allocator or timestamp resolution to reproduce an ABA.
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(old, b, 0600); e != nil {
		t.Fatal(e)
	}
	setTime(old)
	if e = os.Rename(old, path); e != nil {
		t.Fatal(e)
	}
	if r = testCall(t, p, "listCerts", map[string]string{"cursor": cursor}); r["code"] != "stale-cursor" {
		t.Fatalf("reused stat accepted old bindings: ok=%v code=%v", r["ok"], r["code"])
	}
	page = rawCall(t, p, "listCerts", `{}`)
	row := page["certificates"].([]any)[0].(map[string]any)
	if sites := row["sites"].([]any); len(sites) != 1 || sites[0] != "site-C" {
		t.Fatalf("fresh list exposed old bindings: %v", sites)
	}
	t.Run("truncated-at-same-revision", func(t *testing.T) {
		if err := os.Truncate(path, int64(len(`{"revision":3,`))); err != nil {
			t.Fatal(err)
		}
		setTime(path) // Only size changes, not inode, revision or mtime.
		for _, args := range []map[string]string{{}, {"cursor": page["nextCursor"].(string)}} {
			r := testCall(t, p, "listCerts", args)
			if r["ok"] != false || r["certificates"] != nil || r["nextCursor"] != nil {
				t.Errorf("served cached bindings for truncated draft (continuation=%v, ok=%v)", args["cursor"] != "", r["ok"])
			}
		}
	})
}
