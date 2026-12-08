//go:build linux && openwrttarget

package openwrt_test

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/model"
)

type reply struct {
	OK                                  bool
	Code, ID, ActiveGeneration, Message string
	Revision                            int
	MasterPID                           int
	Enabled, Running                    bool
	Config                              model.Config
}

// rpcd's installed executable ABI takes private fields on stdin, not argv.
func rpc(t *testing.T, method string, args any, success bool) reply {
	t.Helper()
	b, e := json.Marshal(args)
	if e != nil {
		t.Fatal(e)
	}
	p := exec.Command("/usr/libexec/rpcd/nginx-webui", "call", method)
	p.Stdin = bytes.NewReader(b)
	out, e := p.Output()
	if e != nil {
		t.Fatal(method, e)
	}
	var r reply
	if json.Unmarshal(out, &r) != nil || r.OK != success {
		t.Fatalf("%s: ok=%v code=%s", method, r.OK, r.Code)
	}
	return r
}
func endpoint(a net.Addr) model.Endpoint {
	h, p, _ := net.SplitHostPort(a.String())
	n, _ := strconv.Atoi(p)
	return model.Endpoint{Host: h, Port: n}
}
func TestPackagedTraffic(t *testing.T) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || os.Getenv("TEST_BOOT_ID") == "" || strings.TrimSpace(string(boot)) != os.Getenv("TEST_BOOT_ID") {
		t.Fatal("Explicit disposable VM identity required")
	}
	empty := map[string]any{}
	orig := rpc(t, "getDraft", empty, true)
	s := rpc(t, "status", empty, true)
	if s.Running || s.Enabled || s.ActiveGeneration != "" || len(orig.Config.Sites)+len(orig.Config.Streams) != 0 {
		t.Fatal("Refusing occupied plugin configuration")
	}
	names := []string{"alpha.test", "beta.test"}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(chain)
	dir := os.Getenv("TEST_TRAFFIC_DIR")
	if !strings.HasPrefix(dir, "/tmp/nginx-webui-traffic.") || filepath.Dir(dir) != "/tmp" {
		t.Fatal("Private fixture directory required")
	}
	server := func(label string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ws" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				c, rw, e := w.(http.Hijacker).Hijack()
				if e != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
				rw.Flush()
				var frame [8]byte
				if _, e = io.ReadFull(rw, frame[:]); e == nil && frame == [8]byte{0x81, 0x82, 1, 2, 3, 4, 'o' ^ 1, 'k' ^ 2} {
					c.Write([]byte{0x81, 2, 'o', 'k'})
				}
				return
			}
			if strings.HasSuffix(r.URL.Path, "/headers") || r.URL.Path == "/long" {
				// Only these two synthetic fixture headers may be observed.
				fmt.Fprintf(w, "%s:%s:%s", label, strings.Join(r.Header.Values("X-Scheme"), "|"), strings.Join(r.Header.Values("X-Fixture"), "|"))
				return
			}
			fmt.Fprint(w, label+":"+r.URL.RequestURI())
		}))
	}
	a, b := server("A"), server("B")
	defer a.Close()
	defer b.Close()
	tcp, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	go func() {
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()
	udp, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	go func() {
		var buf [1024]byte
		for {
			n, addr, e := udp.ReadFrom(buf[:])
			if e != nil {
				return
			}
			udp.WriteTo(buf[:n], addr)
		}
	}()
	// Supply only ephemeral inputs to Chromium. All normal writes (including
	// certificate import, site/route and Stream edits) happen through LuCI.
	inputs := map[string]any{"chain": string(chain), "key": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})),
		"a": endpoint(a.Listener.Addr()).Port, "b": endpoint(b.Listener.Addr()).Port, "tcp": endpoint(tcp.Addr()).Port, "udp": endpoint(udp.LocalAddr()).Port}
	data, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "inputs.tmp"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(dir, "inputs.tmp"), filepath.Join(dir, "inputs")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Minute)
	for {
		if _, err := os.Stat(filepath.Join(dir, "applied")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Browser did not confirm Apply")
		}
		time.Sleep(100 * time.Millisecond)
	}
	cfg := rpc(t, "getDraft", empty, true).Config
	if len(cfg.Sites) != 2 || len(cfg.Streams) != 2 {
		t.Fatal("missing browser configuration")
	}
	save := func(c model.Config) int {
		r := rpc(t, "getDraft", empty, true)
		return rpc(t, "saveDraft", map[string]any{"revision": r.Revision, "config": c}, true).Revision
	}
	live := rpc(t, "status", empty, true)
	if !live.Running || live.MasterPID <= 0 {
		t.Fatal("no confirmed proxy")
	}
	dial := func(name string) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp4", "127.0.0.1:443", &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12})
	}
	get := func(name, host, path string) (int, string) {
		c, e := dial(name)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host)
		res, e := http.ReadResponse(bufio.NewReader(c), nil)
		if e != nil {
			return 0, ""
		}
		defer res.Body.Close()
		p, e := io.ReadAll(res.Body)
		if e != nil {
			t.Fatal(e)
		}
		return res.StatusCode, string(p)
	}
	for _, v := range []struct{ name, path, want string }{{names[0], "/", "A:/"}, {names[1], "/", "B:/"}, {names[0], "/long/x?q=2", "B:/long/x?q=2"}} {
		code, body := get(v.name, v.name, v.path)
		if code != 200 || body != v.want {
			t.Fatalf("TLS %s%s: %d %q", v.name, v.path, code, body)
		}
	}
	for _, probe := range []struct{ host, path, want string }{
		{names[0], "/headers", "A:https:second header"},
		{names[0], "/long", "A:https:second header"}, // generated exact sibling for /long/
		{names[0], "/long/headers", "B:path:second header"},
		{names[1], "/headers", "B::"},
	} {
		if code, body := get(probe.host, probe.host, probe.path); code != 200 || body != probe.want {
			t.Fatal("unexpected origin header projection for", probe.host, probe.path)
		}
	}
	t.Log("origin observed X-Scheme https at root, path override, second header inherited, neither header on beta")
	// Use an intentionally unknown SNI but verify only whether the peer rejects the
	// handshake; local hostname verification must not generate a false positive.
	c, e := tls.Dial("tcp4", "127.0.0.1:443", &tls.Config{ServerName: "unknown.test", InsecureSkipVerify: true})
	if e == nil {
		c.Close()
		t.Fatal("unknown SNI accepted")
	}
	if code, _ := get(names[0], names[1], "/"); code == 200 {
		t.Fatal("mismatched Host forwarded")
	}
	c, e = dial(names[0])
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: alpha.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	r := bufio.NewReader(c)
	res, e := http.ReadResponse(r, nil)
	if e != nil || res.StatusCode != 101 || res.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal("WebSocket handshake failed")
	}
	c.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'o' ^ 1, 'k' ^ 2})
	var frame [4]byte
	if _, e = io.ReadFull(r, frame[:]); e != nil || frame != [4]byte{0x81, 2, 'o', 'k'} {
		t.Fatal("WebSocket frame not forwarded")
	}
	c.Close()
	for _, p := range []string{"tcp", "udp"} {
		c, e := net.DialTimeout(p, "127.0.0.1:28188", 5*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		payload := []byte(p + "\x00ok")
		c.Write(payload)
		got := make([]byte, len(payload))
		_, e = io.ReadFull(c, got)
		c.Close()
		if e != nil || !bytes.Equal(got, payload) {
			t.Fatal(p, " echo failed")
		}
	}
	// Request the already occupied origin port as an additional listener. Do not
	// disturb that process: both its original site and old proxy must still answer.
	collision := cfg.Sites[0]
	collision.ID = "collision"
	collision.Listen = endpoint(a.Listener.Addr())
	cfg.Sites = append(cfg.Sites, collision)
	failure := rpc(t, "apply", map[string]int{"revision": save(cfg)}, false)
	if failure.Code != "operation-failed" || failure.Message != "nginx could not bind candidate listener" {
		t.Fatalf("expected candidate bind failure, got %s: %s", failure.Code, failure.Message)
	}
	after := rpc(t, "status", empty, true)
	if !after.Running || after.ActiveGeneration != live.ActiveGeneration {
		t.Fatal("lost active generation")
	}
	if code, body := get(names[0], names[0], "/after"); code != 200 || body != "A:/after" {
		t.Fatal("previous site lost")
	}
	origin, e := http.Get(a.URL + "/kept")
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(origin.Body)
	origin.Body.Close()
	if e != nil || string(body) != "A:/kept" {
		t.Fatal("conflicting listener changed")
	}
	t.Log("verified 443 SNI / Host separation, two sites, exact path + query, WebSocket frames, TCP/UDP echo, conflict rollback and original service")
}
