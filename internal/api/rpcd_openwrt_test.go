//go:build linux && openwrtrpcd

package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/deploy"
	"luci-nginx-web-ui/internal/model"
)

// Run only on the explicitly disposable 23.05 guest with a separate test
// rpcd/ubusd and a fresh installation of the product manager + both init files.
// Only generated test keys; no DNS credentials, ACME order or 443 socket.
func TestOpenWrtRPCD(t *testing.T) {
	bus := os.Getenv("NW_DISPOSABLE_RPCD_BUS")
	if !strings.HasPrefix(bus, "/tmp/nwabi-") {
		t.Fatal("requires disposable OpenWrt guest and private test bus")
	}
	run := func(args ...string) []byte {
		t.Helper()
		out, e := exec.Command(args[0], args[1:]...).CombinedOutput()
		if e != nil {
			t.Fatalf("%s: %v", args[0], e)
		}
		return out
	}
	sig := string(run("/bin/ubus", "-s", bus, "-v", "list", "nginx-webui"))
	for _, s := range []string{`"config":"Table"`, `"domains":"Array"`, `"autoRenew":"Boolean"`, `"id":"String"`, `"revision":"Integer"`} {
		if !strings.Contains(strings.ReplaceAll(sig, " ", ""), s) {
			t.Fatalf("missing %s in %s", s, sig)
		}
	}
	call := func(method string, args any) map[string]any {
		t.Helper()
		b, e := json.Marshal(args)
		if e != nil {
			t.Fatal(e)
		}
		out := run("/bin/ubus", "-s", bus, "call", "nginx-webui", method, string(b))
		var r map[string]any
		if e = json.Unmarshal(out, &r); e != nil {
			t.Fatal(e)
		}
		return r
	}
	empty := map[string]any{}
	status := func() map[string]any { return call("status", empty) }
	check := func(r map[string]any, k string, v any) {
		t.Helper()
		if r[k] != v {
			t.Fatalf("%s: got %v, want %v", k, r[k], v)
		}
	}
	st := status()
	check(st, "ok", true)
	check(st, "running", false)
	check(st, "enabled", false)
	check(st, "instance", "proxy")
	check(st, "draftRevision", float64(0))
	for _, k := range []string{"nginx", "tls", "stream"} {
		check(st["components"].(map[string]any), k, true)
	}
	check(call("setRenewal", map[string]any{"id": "absent"}), "code", "invalid-arguments")
	check(call("requestCert", map[string]any{"action": "issue", "environment": "staging", "domains": []string{"fixture.test", "*.fixture.test"}, "autoRenew": false}), "message", "invalid or unavailable DNS credentials")
	check(call("importCert", map[string]any{"chainPEM": "invalid", "keyPEM": "invalid"}), "message", "invalid TLS certificate chain")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "confirmed-origin") }))
	defer origin.Close()
	back := origin.Listener.Addr().(*net.TCPAddr)
	sock, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := sock.Addr().(*net.TCPAddr)
	sock.Close()
	cfg := model.DefaultConfig()
	cfg.Basic.WorkerProcesses = "1"
	cfg.Sites = []model.Site{{ID: "s", Enabled: true, Domains: []string{"fixture.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: addr.Port}, Paths: []model.PathRule{{Prefix: "/", Scheme: "http", Backend: model.Endpoint{Host: "127.0.0.1", Port: back.Port}}}}}
	args := map[string]any{"revision": 0, "config": cfg}
	check(call("saveDraft", args), "revision", float64(1))
	check(call("saveDraft", args), "code", "conflict")
	check(call("apply", map[string]any{"revision": 1}), "ok", true)
	defer call("stop", empty)
	traffic := func() {
		t.Helper()
		req, e := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/test", addr.Port), nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Host = "fixture.test"
		req.Close = true
		client := http.Client{Timeout: 2 * time.Second}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, e := io.ReadAll(res.Body)
		if e != nil || !bytes.Equal(b, []byte("confirmed-origin")) {
			t.Fatalf("unconfirmed origin: %d", res.StatusCode)
		}
	}
	traffic()
	st = status()
	pid := st["masterPID"]
	check(st, "enabled", true)
	check(st, "running", true)
	active := st["activeGeneration"]
	cfg.Sites[0].Enabled = false
	check(call("saveDraft", map[string]any{"revision": 1, "config": cfg}), "revision", float64(2))
	run("/etc/init.d/nginx-webui-proxy", "restart")
	after := status()
	if after["masterPID"] == pid {
		t.Fatal("proxy restart did not replace master")
	}
	traffic()
	restartManager := func() {
		run("/etc/init.d/nginx-webui", "restart")
		until := time.Now().Add(15 * time.Second)
		for time.Now().Before(until) {
			if status()["ok"] == true {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("manager did not recover")
	}
	run("/etc/init.d/nginx-webui-proxy", "shutdown")
	st = status()
	check(st, "enabled", true)
	check(st, "running", false)
	restartManager()
	traffic()
	st = status()
	check(st, "activeGeneration", active)
	check(st, "pending", true)
	check(call("stop", empty), "ok", true)
	restartManager()
	st = status()
	check(st, "running", false)
	check(st, "enabled", false)
	check(st, "schedulerRunning", true)
	t.Run("staging-and-production", func(t *testing.T) {
		p := Target()
		ctx := context.Background()
		engine, e := deploy.New(p.Root, p.Layout)
		if e != nil {
			t.Fatal(e)
		}
		staged, e := engine.NewCertificateID(ctx, cert.Staging)
		if e != nil {
			t.Fatal(e)
		}
		a, ka := fixturePEM(t, "stage.fixture.test")
		b, kb := fixturePEM(t, "prod.fixture.test")
		// Seed the exact output boundary of the ACME worker, not a public CA claim.
		if _, e = engine.StageIssued(ctx, staged, cert.Staging, []byte(a), []byte(ka), []string{"stage.fixture.test"}, time.Now()); e != nil {
			t.Fatal(e)
		}
		upload := map[string]string{"chainPEM": b, "keyPEM": kb}
		prod := testCall(t, p, "importCert", upload)
		check(prod, "ok", true)
		upload["id"] = staged
		check(testCall(t, p, "importCert", upload), "message", "cannot import production material into a staging ID")
		cfg.Sites = nil
		for name, id := range map[string]string{"prod.fixture.test": prod["id"].(string), "stage.fixture.test": staged} {
			cfg.Sites = append(cfg.Sites, model.Site{ID: id, Enabled: true, Domains: []string{name}, TLS: true, CertificateID: id, Listen: model.Endpoint{Host: "127.0.0.1", Port: addr.Port}, Paths: []model.PathRule{}})
		}
		check(call("saveDraft", map[string]any{"config": cfg, "revision": 2}), "revision", float64(3))
		check(call("apply", map[string]any{"revision": 3}), "ok", true)
		for name, chain := range map[string]string{"prod.fixture.test": b, "stage.fixture.test": a} {
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM([]byte(chain)) {
				t.Fatal("invalid test anchor")
			}
			client, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr.String(), &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12})
			if e != nil {
				t.Fatal(e)
			}
			_ = client.Close()
		}
	})
	t.Run("shutdown-corrupt-selection", func(t *testing.T) {
		if r := call("enableLast", empty); r["ok"] != true {
			t.Fatal("cannot start confirmed generation", r["code"])
		}
		if s := status(); s["ok"] != true || s["running"] != true || s["masterPID"].(float64) <= 1 {
			t.Fatal("shutdown test requires a running named master")
		}
		state := Target().Root + "/deployment.json"
		original, e := os.ReadFile(state)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(state, []byte("corrupt"), 0600); e != nil {
			t.Fatal(e)
		}
		defer func() {
			if e := os.WriteFile(state, original, 0600); e != nil {
				t.Error(e)
			}
		}()
		run("/etc/init.d/nginx-webui-proxy", "shutdown")
		instances := run("/bin/ubus", "call", "service", "list", `{"name":"nginx-webui-proxy"}`)
		if bytes.Contains(instances, []byte(`"proxy":`)) {
			t.Fatal("named proxy registration survived shutdown")
		}
		if b, e := os.ReadFile(state); e != nil || string(b) != "corrupt" {
			t.Fatal("shutdown overwrote unreadable selection")
		}
	})
	t.Run("bounded-ubus-catalogue", func(t *testing.T) {
		check(call("stop", empty), "ok", true)
		run("/etc/init.d/nginx-webui", "stop")
		root := Target().Root
		if _, e := os.Lstat(root + "/acme/jobs.json"); !os.IsNotExist(e) {
			t.Fatal("refusing to replace an existing journal")
		}
		seedCatalogue(t, root)
		restartManager()
		checkCataloguePages(t, func(m string, a map[string]any) map[string]any { return call(m, a) })
	})
}
