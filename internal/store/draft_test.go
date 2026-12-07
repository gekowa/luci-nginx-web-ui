package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"luci-nginx-web-ui/internal/directive"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"luci-nginx-web-ui/internal/model"
)

func TestStaleDraft(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	a, b := NewDrafts(dir), NewDrafts(dir)
	first, err := a.Load()
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.Load()
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != 0 || second.Revision != 0 || len(first.Config.Sites)+len(first.Config.Streams) != 0 {
		t.Fatal("unexpected initial snapshot")
	}
	first.Config.Basic.WorkerConnections = 128
	second.Config.Basic.WorkerConnections = 256
	saved, err := a.Save(first.Revision, first.Config)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Revision != 1 {
		t.Fatal(saved.Revision)
	}
	if _, err := b.Save(second.Revision, second.Config); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale Save: %v", err)
	}
	reopened, err := NewDrafts(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Revision != saved.Revision || !reflect.DeepEqual(reopened.Config, first.Config) {
		t.Fatalf("lost first edit: %+v", reopened)
	}
}

func TestConcurrentSave(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; _, err := NewDrafts(dir).Save(0, model.DefaultConfig()); errs <- err }()
	}
	close(start)
	wg.Wait()
	close(errs)
	conflicts := 0
	for err := range errs {
		if errors.Is(err, ErrConflict) {
			conflicts++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if conflicts != 1 {
		t.Fatalf("got %d conflicts", conflicts)
	}
}

func TestDraftDirectoryPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	d := NewDrafts(dir)
	if _, err := d.Save(0, model.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0755, 0777, 0700 | os.ModeSetgid, 0700 | os.ModeSetuid, 0700 | os.ModeSticky} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Load(); err == nil {
			t.Errorf("read permitted with mode %o", mode)
		}
		if _, err := d.Save(1, model.DefaultConfig()); err == nil {
			t.Errorf("write permitted with mode %o", mode)
		}
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	snap, err := d.Load()
	if err != nil || snap.Revision != 1 {
		t.Fatalf("insecure write changed draft: %+v %v", snap, err)
	}
}

func TestFirstSaveUnderSetgidParent(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "private")
	d := NewDrafts(dir)
	if _, err := d.Save(0, model.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{parent: os.ModeDir | 0750 | os.ModeSetgid, dir: os.ModeDir | 0700} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != mode {
			t.Errorf("%s: got %v; want %v", path, info.Mode(), mode)
		}
	}
	snap, err := d.Load()
	if err != nil || snap.Revision != 1 {
		t.Fatalf("reopen: revision=%d err=%v", snap.Revision, err)
	}
}

func TestDraftDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "private")
	real := NewDrafts(target)
	if _, err := real.Save(0, model.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, link + "/"} {
		d := NewDrafts(path)
		if _, err := d.Load(); err == nil {
			t.Errorf("read through symlink %q", path)
		}
		if _, err := d.Save(1, model.DefaultConfig()); err == nil {
			t.Errorf("wrote through symlink %q", path)
		}
	}
	snap, err := real.Load()
	if err != nil || snap.Revision != 1 {
		t.Fatalf("target draft changed: revision=%d err=%v", snap.Revision, err)
	}
}

func TestInvalidNoteDoesNotReplaceDraft(t *testing.T) {
	d := NewDrafts(filepath.Join(t.TempDir(), "private"))
	c := model.DefaultConfig()
	if _, err := d.Save(0, c); err != nil {
		t.Fatal(err)
	}
	c.Streams = []model.Stream{{ID: "one", Note: string([]byte{0xff}), Protocol: "tcp", Listen: model.Endpoint{Host: "::1", Port: 8080}, Backend: model.Endpoint{Host: "app.test", Port: 8081}, TimeoutSeconds: 5}}
	if _, err := d.Save(1, c); err == nil {
		t.Fatal("saved note that cannot round-trip through JSON")
	}
	snap, err := d.Load()
	if err != nil || snap.Revision != 1 {
		t.Fatalf("lost valid draft: %+v %v", snap, err)
	}
}

func TestExactSnapshotKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	d := NewDrafts(dir)
	if _, err := d.Save(0, model.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(filepath.Join(dir, "draft.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"Revision", "revision"} {
		b := append([]byte(fmt.Sprintf(`{"%s":7,`, key)), cfg[1:]...)
		if err := os.WriteFile(filepath.Join(dir, "draft.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Load(); err == nil {
			t.Errorf("accepted competing revision key %q", key)
		}
	}
}

func TestDirectiveRoundTrip(t *testing.T) {
	d := NewDrafts(filepath.Join(t.TempDir(), "private"))
	c := model.DefaultConfig()
	const rows = `[{"name":"proxy_set_header","value":"X-Scheme https"},{"name":"proxy_set_header","value":"X-Quoted 'two words'"},{"name":"proxy_set_header","value":"X-Empty \"\""},{"name":"proxy_set_header","value":"X-Var $scheme"},{"name":"if","value":"($scheme = https)","children":[{"name":"break","value":""}]},{"name":"types","value":""}]`
	c.Sites = []model.Site{{ID: "one", Domains: []string{"app.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 8080}}}
	if err := json.Unmarshal([]byte(rows), &c.Sites[0].ExtraParams); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Save(0, c); err != nil {
		t.Fatal(err)
	}
	got, err := d.Load()
	if err != nil {
		t.Fatal(err)
	}
	saved := got.Config.Sites[0].ExtraParams
	if !reflect.DeepEqual(saved, c.Sites[0].ExtraParams) {
		t.Fatal("draft changed statement boundaries")
	}
	for i, want := range []string{"https", "two words", "", "$scheme"} {
		s, err := directive.Check(directive.Location, saved[i].Name, saved[i].Value)
		if err != nil || len(s.Args) != 2 || s.Args[1].Text != want {
			t.Fatalf("header %d: %+v %v", i, s, err)
		}
	}
	clone := got.Config.Canonical()
	clone.Sites[0].ExtraParams[4].Children[0].Name = "return"
	if saved[4].Children[0].Name != "break" {
		t.Fatal("canonical copy shares children")
	}
	c.Sites[0].ExtraParams = append(c.Sites[0].ExtraParams, model.HTTPParam{Name: "proxy_set_header", Value: "x-scheme private-sample"})
	_, err = d.Save(1, c)
	var row *model.DirectiveError
	if !errors.As(err, &row) || row.Code != directive.ManagedConflict || row.SiteIndex != 0 || row.PathIndex != -1 || !reflect.DeepEqual(row.RowPath, []int{6}) || strings.Contains(err.Error(), "private-sample") {
		t.Fatalf("missing redacted coordinate: %v", err)
	}
}
