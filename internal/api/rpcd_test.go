package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/nginx"
)

func testPaths(t *testing.T) Paths {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "nwapi-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	l := nginx.NewLayout(filepath.Join(d, "run"))
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Fatal(err)
	}
	l.WorkerGroup = g.Name
	return Paths{Root: filepath.Join(d, "etc"), Layout: l, bus: func(_ context.Context, method string, _ any) ([]byte, error) {
		if method != "list" {
			t.Errorf("unexpected operation on isolated empty supervisor: %s", method)
		}
		return []byte("{}"), nil
	}}
}

func testCall(t *testing.T, p Paths, method string, arg any) map[string]any {
	t.Helper()
	b, err := json.Marshal(arg)
	if err != nil {
		t.Fatal(err)
	}
	return rawCall(t, p, method, string(b))
}
func rawCall(t *testing.T, p Paths, method, input string) map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := RPC(context.Background(), p, []string{"call", method}, strings.NewReader(input), &out); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	var v map[string]any
	if err := json.Unmarshal(out.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}
func startManager(t *testing.T, p Paths) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, p) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case err := <-done:
			cancel()
			t.Fatalf("manager startup: %v", err)
		default:
		}
		st, e := os.Stat(p.socket())
		if e == nil && st.Mode().Perm() == 0600 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("management socket unavailable")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop := func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("manager did not stop")
		}
	}
	return stop
}
func TestRPCContract(t *testing.T) {
	p := testPaths(t)
	stop := startManager(t, p)
	defer stop()
	c := model.DefaultConfig()
	c.Sites = []model.Site{{ID: "saved-site", TLS: true, CertificateID: "bound", Domains: []string{"fixture.test"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 12443}, Paths: []model.PathRule{}}}
	saved := testCall(t, p, "saveDraft", map[string]any{"revision": 0, "config": c, "ubus_rpc_session": strings.Repeat("a", 32)})
	if saved["revision"] != float64(1) {
		t.Fatal(saved)
	}
	body, err := json.Marshal(map[string]any{"revision": 1, "config": c})
	if err != nil {
		t.Fatal(err)
	}
	if v := rawCall(t, p, "saveDraft", strings.Replace(string(body), `"enabled":false`, `"enabled":null`, 1)); v["code"] != "invalid-arguments" {
		t.Fatalf("null site flag was not rejected: %v", v)
	}
	if v := testCall(t, p, "saveDraft", map[string]any{"revision": 0, "config": c}); v["code"] != "conflict" {
		t.Fatal(v)
	}
	if v := testCall(t, p, "removeCert", map[string]any{"id": "bound"}); v["code"] != "referenced" || v["sites"].([]any)[0] != "saved-site" {
		t.Fatal(v)
	}
	for _, x := range []struct{ m, s string }{{"saveDraft", `{"config":{}}`}, {"apply", `{"revision":null}`}, {"apply", `{"revision":0,"revision":0}`}, {"apply", `{"revision":"0"}`}, {"status", `{"path":"/tmp"}`}, {"setRenewal", `{"id":"test"}`}, {"requestCert", `{"action":"renew","id":"bound","domains":[]}`}, {"requestCert", `{"action":"issue","id":"../x"}`}, {"setCredentials", `{"remove":true,"secretKey":"s"}`}, {"importCert", `{"chainPEM":"test","keyPEM":"test","id":null}`}} {
		if v := rawCall(t, p, x.m, x.s); v["code"] != "invalid-arguments" {
			t.Fatalf("%s: %v", x.m, v)
		}
	}
	if v := rawCall(t, p, "enableLast", `{}`); v["message"] != "no confirmed generation" {
		t.Fatal(v)
	}
	if v := rawCall(t, p, "stop", `{}`); v["ok"] != true {
		t.Fatal(v)
	}
}

func TestRPCLargeHistoricalDraft(t *testing.T) {
	p := testPaths(t)
	c := model.DefaultConfig()
	ep := model.Endpoint{Host: "127.0.0.1", Port: 8080}
	s := model.Site{ID: "legacy", Domains: []string{"legacy.test"}, Listen: ep}
	for i := 0; i < 205; i++ {
		s.Paths = append(s.Paths, model.PathRule{Prefix: "/" + strconv.Itoa(i), Scheme: "http", Backend: ep,
			ExtraParams: []model.HTTPParam{{Name: "proxy_read_timeout", Value: "2s"}, {Name: "proxy_send_timeout", Value: "3s"},
				{Name: "proxy_connect_timeout", Value: "4s"}, {Name: "client_max_body_size", Value: "1m"}, {Name: "proxy_buffering", Value: "off"}}})
	}
	c.Sites = []model.Site{s}
	b, err := json.Marshal(map[string]any{"revision": 17, "config": c})
	if err != nil || os.MkdirAll(p.Root, 0700) != nil || os.WriteFile(filepath.Join(p.Root, "draft.json"), b, 0600) != nil {
		t.Fatal("could not seed historical draft")
	}
	defer startManager(t, p)()
	get := func(rev float64, want string) {
		t.Helper()
		got := rawCall(t, p, "getDraft", `{}`)
		if got["revision"] != rev {
			t.Fatalf("getDraft did not return historical revision: %v", got["code"])
		}
		config := got["config"].(map[string]any)
		paths := config["sites"].([]any)[0].(map[string]any)["paths"].([]any)
		if len(paths) != 205 {
			t.Fatalf("getDraft returned %d historical paths", len(paths))
		}
		params := paths[204].(map[string]any)["extraParams"].([]any)
		if len(params) != 5 || params[4].(map[string]any)["value"] != want {
			t.Fatal("lost historical path or row")
		}
	}
	get(17, "off")
	c.Sites[0].Paths[204].ExtraParams[4].Value = "on"
	if got := testCall(t, p, "saveDraft", map[string]any{"revision": 17, "config": c}); got["revision"] != float64(18) {
		t.Fatalf("could not edit historical draft: %v", got["code"])
	}
	get(18, "on")
}

func TestRPCDDirectiveDiagnostic(t *testing.T) {
	p := testPaths(t)
	defer startManager(t, p)()
	c := model.DefaultConfig()
	c.Sites = []model.Site{{ID: "fixture", Enabled: true, Domains: []string{"fixture.invalid"}, Listen: model.Endpoint{Host: "127.0.0.1", Port: 12443}, Paths: []model.PathRule{{Prefix: "/", Scheme: "http", Backend: model.Endpoint{Host: "127.0.0.1", Port: 12444}}}}}
	save := func() map[string]any { return testCall(t, p, "saveDraft", map[string]any{"revision": 0, "config": c}) }
	assertDiagnostic := func(got map[string]any, code string, path int, rows string) {
		t.Helper()
		if len(got) != 4 || got["ok"] != false || got["code"] != code || got["message"] != "Location directive rejected." {
			t.Fatal("wrong public failure envelope")
		}
		d, ok := got["diagnostic"].(map[string]any)
		b, _ := json.Marshal(d["rowPath"])
		if !ok || len(d) != 4 || d["siteIndex"] != float64(0) || d["pathIndex"] != float64(path) || string(b) != rows || d["code"] != code {
			t.Fatal("wrong public diagnostic fields")
		}
	}
	c.Sites[0].ExtraParams = []model.HTTPParam{{Name: "add_header", Value: "X-Fixture sample"}, {Name: "fixture-unknown", Value: "fixture-value"}}
	assertDiagnostic(save(), "wrong-context", -1, "[1]")
	c.Sites[0].ExtraParams = nil
	rows := &c.Sites[0].Paths[0].ExtraParams
	*rows = []model.HTTPParam{{Name: "location", Value: "/child", Children: []model.HTTPParam{{Name: "gzip", Value: "fixture-value"}}}}
	assertDiagnostic(save(), "invalid-arguments", 0, "[0,0]")
	body, _ := json.Marshal(map[string]any{"config": c, "revision": 0})
	assertDiagnostic(rawCall(t, p, "saveDraft", strings.Replace(string(body), `"name":"gzip"`, `"fixture-field":"sample"`, 1)), "invalid-arguments", 0, "[0,0]")
	for _, zero := range []string{"0", "0k", "0M"} {
		*rows = []model.HTTPParam{{Name: "http2_chunk_size", Value: zero}}
		assertDiagnostic(save(), "invalid-arguments", 0, "[0]")
	}
	*rows = []model.HTTPParam{{Name: "return", Value: "403"}, {Name: "deny", Value: "all"}}
	if save()["revision"] != float64(1) {
		t.Fatal("saving the draft performed deployment checks")
	}
	if _, err := os.Stat("/usr/sbin/nginx"); err != nil {
		t.Skip("apply requires the trusted nginx executable")
	}
	got := rawCall(t, p, "apply", `{"revision":1}`)
	assertDiagnostic(got, "managed-conflict", 0, "[0]")
	status := rawCall(t, p, "status", `{}`)
	d, _ := json.Marshal(status["lastDiagnostic"])
	want, _ := json.Marshal(got["diagnostic"])
	if string(d) != string(want) || status["lastError"] != "managed-conflict" || status["activeGeneration"] != "" {
		t.Fatal("status lost or disclosed the rejection")
	}
	// This aggregate buffer relationship fails during nginx's config merge,
	// without an authored source line. Do not blame the previous form row.
	*rows = []model.HTTPParam{{Name: "proxy_buffers", Value: "4 4k"}, {Name: "proxy_busy_buffers_size", Value: "32k"}}
	if testCall(t, p, "saveDraft", map[string]any{"revision": 1, "config": c})["revision"] != float64(2) {
		t.Fatal("unexpected save rejection")
	}
	got = rawCall(t, p, "apply", `{"revision":2}`)
	if len(got) != 3 || got["ok"] != false || got["code"] != "candidate-rejected" || got["message"] != "Nginx rejected the candidate configuration." {
		t.Fatal("unlocated rejection invented a diagnostic")
	}
	status = rawCall(t, p, "status", `{}`)
	if _, located := status["lastDiagnostic"]; located || status["lastError"] != "candidate-rejected" || status["activeGeneration"] != "" {
		t.Fatal("unlocated rejection retained stale coordinates or selection")
	}
}
func fixturePEM(t *testing.T, names ...string) (string, string) {
	t.Helper()
	return fixturePEMAt(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), names...)
}
func fixturePEMAt(t *testing.T, start, end time.Time, names ...string) (string, string) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: end, DNSNames: names}
	der, e := x509.CreateCertificate(rand.Reader, &leaf, &leaf, pub, priv)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
}
func TestPublicResponses(t *testing.T) {
	p := testPaths(t)
	m, e := newManager(p)
	if e != nil {
		t.Fatal(e)
	}
	secret := "fake-test-secret-921"
	key := "-----BEGIN PRIVATE KEY-----"
	ctx := context.Background()
	v := m.call(ctx, "setCredentials", json.RawMessage(`{"provider":"dnspod","tokenId":"1234","tokenKey":"`+secret+`","terms":true,"email":"private@fixture.test"}`))
	if v["ok"] != true {
		t.Fatal(v)
	}
	v = m.call(ctx, "requestCert", json.RawMessage(`{"action":"issue","domains":["fixture.test","*.fixture.test"],"environment":"staging","autoRenew":false}`))
	id, _ := v["id"].(string)
	job, _ := v["jobID"].(string)
	if id == "" || job == "" {
		t.Fatal(v)
	}
	if v = m.call(ctx, "removeCert", json.RawMessage(`{"id":"`+id+`"}`)); v["code"] != "busy" {
		t.Fatal(v)
	}
	if v = m.call(ctx, "importCert", json.RawMessage(`{"id":"`+id+`","chainPEM":"test","keyPEM":"`+key+`"}`)); v["code"] != "busy" {
		t.Fatal(v)
	}
	if v = m.call(ctx, "setCredentials", json.RawMessage(`{"remove":true}`)); v["ok"] != true {
		t.Fatal(v)
	}
	// Boot resumes the queued order without any network: no credential remains.
	stop := startManager(t, p)
	defer stop()
	var state map[string]any
	deadline := time.Now().Add(5 * time.Second)
	for {
		state = testCall(t, p, "getJob", map[string]string{"jobID": job})
		if state["phase"] == "failed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(state)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if state["diagnostic"] != "dns-authentication" {
		t.Fatal(state)
	}
	v = rawCall(t, p, "listCerts", `{}`)
	rows, ok := v["certificates"].([]any)
	if !ok || len(rows) != 1 {
		t.Fatal(v)
	}
	r := rows[0].(map[string]any)
	if r["id"] != id || r["policy"].(map[string]any)["environment"] != "staging" || r["job"].(map[string]any)["jobID"] != job || r["material"] != nil {
		t.Fatal(r)
	}
	actions, ok := r["actions"].([]any)
	if !ok || len(actions) != 1 || actions[0] != "issue" {
		t.Fatalf("failed first order missing same-ID retry: %v", actions)
	}
	if x := testCall(t, p, "requestCert", map[string]string{"action": "issue", "id": id}); x["message"] != "certificate retry backoff in effect" {
		t.Fatal(x)
	}
	// Keep an actual private key and a synthetic Tencent credential installed
	// while enumerating the full set of public reads (including the failed job).
	chain, privateKey := fixturePEM(t, "fixture.test")
	uploaded := testCall(t, p, "importCert", map[string]string{"chainPEM": chain, "keyPEM": privateKey})
	if uploaded["ok"] != true || uploaded["id"] == nil {
		t.Fatal(uploaded)
	}
	cred := testCall(t, p, "setCredentials", map[string]any{"provider": "tencent", "secretId": "fixture-id", "secretKey": secret, "email": "private@fixture.test", "terms": true})
	if cred["ok"] != true {
		t.Fatal(cred)
	}
	v = rawCall(t, p, "listCerts", `{}`)
	if len(v["certificates"].([]any)) != 2 {
		t.Fatal(v)
	}
	for _, out := range []map[string]any{v, state, rawCall(t, p, "status", `{}`), rawCall(t, p, "getDraft", `{}`), rawCall(t, p, "importCert", `{"chainPEM":"invalid","keyPEM":"`+key+`"}`)} {
		b, _ := json.Marshal(out)
		for _, s := range []string{secret, key, strings.Split(privateKey, "\n")[1], "fixture-id", "private@fixture.test", p.Root, p.Layout.Prefix} {
			if bytes.Contains(b, []byte(s)) {
				t.Fatal("public response exposed private input or path")
			}
		}
	}
}
func TestExecSignatures(t *testing.T) {
	var out bytes.Buffer
	if e := RPC(context.Background(), Paths{}, []string{"list"}, nil, &out); e != nil {
		t.Fatal(e)
	}
	var methods map[string]map[string]any
	if json.Unmarshal(out.Bytes(), &methods) != nil {
		t.Fatal("invalid list")
	}
	if _, ok := methods["saveDraft"]["config"].(map[string]any); !ok {
		t.Fatal("config is not a table")
	}
	if _, ok := methods["requestCert"]["domains"].([]any); !ok {
		t.Fatal("domains is not an array")
	}
	if _, ok := methods["requestCert"]["autoRenew"].(bool); !ok {
		t.Fatal("autoRenew is not boolean")
	}
	if _, ok := methods["proxy-shutdown"]; ok {
		t.Fatal("private control exported")
	}
}
