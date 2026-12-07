package acme

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"luci-nginx-web-ui/internal/cert"
)

func TestCredentialRotation(t *testing.T) {
	j, _, root := setup(t)
	c := Credentials{Provider: Tencent, Email: "ops@fixture.test", Terms: true, SecretID: "AKIDSYNTHETIC", SecretKey: "synthetic-key"}
	if err := j.SetCredentials(c); err != nil {
		t.Fatal(err)
	}
	c.TokenID = "123"
	if j.SetCredentials(c) == nil {
		t.Fatal("mixed credential fields accepted")
	}
	c.TokenID = ""
	ctx := context.Background()
	running := make(chan struct{})
	done := make(chan struct{})
	j.order = func(context.Context, orderRequest) error { close(running); <-done; return errors.New("unsafe reason") }
	_, id, err := j.Request(ctx, []string{"fixture.test"}, cert.Staging, false)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- j.step(ctx) }()
	<-running
	if !errors.Is(j.RemoveCredentials(), ErrBusy) || !errors.Is(j.SetCredentials(c), ErrBusy) {
		t.Fatal("rotated credentials during challenge")
	}
	close(done)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	s, err := j.Lookup(id)
	if err != nil || s.Diagnostic == "unsafe reason" {
		t.Fatal("unsafe error escaped")
	}
	dir := filepath.Join(root, "acme", "staging", "account")
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"account.conf", "account.conf.bak"} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte("SAVED_Tencent_SecretKey='synthetic-key'\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(dir, "account.key")
	if err = os.WriteFile(key, []byte("account private key fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = j.RemoveCredentials(); err != nil {
		t.Fatal(err)
	}
	if _, err = loadCredentials(root); err == nil {
		t.Fatal("old credentials available")
	}
	for _, name := range []string{"account.conf", "account.conf.bak"} {
		if _, err = os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("old account cache available")
		}
	}
	if _, err = os.Stat(key); err != nil {
		t.Fatal("deleted account key")
	}
}
