package nginx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/model"
)

func endpoint(a net.Addr) model.Endpoint {
	h, p, _ := net.SplitHostPort(a.String())
	n, _ := strconv.Atoi(p)
	return model.Endpoint{Host: h, Port: n}
}
func address(e model.Endpoint) string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }
func (f *fixture) reserve(t *testing.T, udp bool) model.Endpoint {
	t.Helper()
	for {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		f.reserved = append(f.reserved, l)
		if udp {
			p, err := net.ListenPacket("udp4", l.Addr().String())
			if errors.Is(err, syscall.EADDRINUSE) {
				continue
			} // Hold this TCP port so the next allocation differs.
			if err != nil {
				t.Fatal(err)
			}
			f.reserved = append(f.reserved, p)
		}
		return endpoint(l.Addr())
	}
}

func (f *fixture) release() {
	for _, socket := range f.reserved {
		socket.Close()
	}
	f.reserved = nil
}

type fixture struct {
	layout   Layout
	cfg      model.Config
	material cert.Material
	roots    *x509.CertPool
	pair     tls.Certificate
	reserved []io.Closer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir, err := os.MkdirTemp("", "nw-traffic-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l := NewLayout(dir)
	if err := l.InspectHTTPModules(exec.CommandContext(context.Background(), "nginx", "-V")); err != nil {
		t.Fatal(err)
	}
	if path := os.Getenv("NGINX_STREAM_MODULE"); path != "" {
		l.StreamModule = path
	} else if _, err := os.Stat(l.StreamModule); os.IsNotExist(err) {
		l.StreamBuiltin = true // If not compiled in, the real traffic test fails.
	}
	u, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	g, err := user.LookupGroupId(u.Gid)
	if err != nil {
		t.Fatal(err)
	}
	l.WorkerGroup = g.Name
	if err = l.Prepare(); err != nil {
		t.Fatal(err)
	}
	makeKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	makeCert := func(x, parent *x509.Certificate, k, sign *ecdsa.PrivateKey) []byte {
		b, err := x509.CreateCertificate(rand.Reader, x, parent, &k.PublicKey, sign)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "traffic test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cak := makeKey()
	capem := makeCert(ca, ca, cak, cak)
	l.TrustedCA = filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(l.TrustedCA, capem, 0600); err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"one.test", "alias.test", "two.test", "origin.test"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	key := makeKey()
	chain := makeCert(leaf, ca, key, cak)
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	kp := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	pair, err := tls.X509KeyPair(chain, kp)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := cert.NewRepository(filepath.Join(dir, "persistent"), cert.Production)
	if err != nil {
		t.Fatal(err)
	}
	m, err := repo.Stage("leaf", append(chain, capem...), kp, leaf.DNSNames, now)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(capem)
	cfg := model.DefaultConfig()
	cfg.Basic.WorkerProcesses = "1"
	f := &fixture{layout: l, cfg: cfg, material: m, roots: roots, pair: pair}
	t.Cleanup(f.release)
	return f
}
func (f *fixture) start(t *testing.T) {
	t.Helper()
	log, err := OpenLogs(f.layout, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- log.Serve() }()
	t.Cleanup(func() {
		log.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	b, err := Render(f.cfg, map[string]cert.Material{"leaf": f.material}, f.layout, "test-v1")
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(f.layout.Prefix, "test.conf")
	if err = os.WriteFile(conf, b, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("nginx", "-p", f.layout.Prefix, "-c", conf, "-e", "/dev/null", "-g", "daemon off;")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	f.release()
	if err = cmd.Start(); err != nil {
		t.Fatalf("real nginx required: %v", err)
	}
	exited := make(chan struct{})
	var status error
	go func() { status = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-exited
			t.Error("master did not stop")
		}
		if strings.Contains(stderr.String(), "LOGSECRET") {
			t.Error("request leaked to nginx stderr")
		}
	})
	d := net.Dialer{Timeout: time.Second}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return d.DialContext(ctx, "unix", f.layout.ProbeSocket)
	}, DisableKeepAlives: true}
	client := &http.Client{Transport: tr, Timeout: time.Second}
	defer tr.CloseIdleConnections()
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		select {
		case <-exited:
			t.Fatalf("nginx exited: %v, %s", status, stderr.String())
		default:
		}
		resp, err := client.Get("http://probe/generation")
		if err == nil {
			data, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 && string(data) == "test-v1" {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("private generation not observed")
}
func (f *fixture) client(e model.Endpoint, sni string) *http.Client {
	d := net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "tcp", address(e)) }, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: f.roots, ServerName: sni}}
	return &http.Client{Timeout: 4 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func request(t *testing.T, cl *http.Client, url, host string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Forwarded", "for=spoof")
	req.Header.Set("X-Real-IP", "spoof")
	req.Header.Set("X-Forwarded-For", "spoof")
	req.Header.Set("CF-Connecting-IP", "spoof")
	req.Header.Set("True-Client-IP", "spoof")
	for _, key := range forwardedIdentities {
		req.Header.Set(key, "spoof")
	}
	req.Header.Set("Authorization", "Bearer LOGSECRET_AUTH")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(data), resp.Header
}
func site(id string, e model.Endpoint, paths ...model.PathRule) model.Site {
	return model.Site{ID: id, Enabled: true, Domains: []string{id + ".test"}, Listen: e, TLS: true, CertificateID: "leaf", Paths: paths}
}

var forwardedIdentities = []string{"X-Forwarded-User", "X-Forwarded-Groups", "X-Forwarded-Email", "X-Forwarded-Preferred-Username"}

func TestHostBoundary(t *testing.T) {
	f := newFixture(t)
	backend := func(marker string) model.Endpoint {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, k := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-For", "True-Client-IP", "CF-Connecting-IP"} {
				if strings.Contains(r.Header.Get(k), "spoof") {
					http.Error(w, "spoofed forwarding identity", 500)
					return
				}
			}
			for _, key := range forwardedIdentities {
				if _, exists := r.Header[key]; exists {
					http.Error(w, "origin received "+key, 500)
					return
				}
			}
			fmt.Fprint(w, marker+":"+r.RequestURI)
		}))
		t.Cleanup(s.Close)
		return endpoint(s.Listener.Addr())
	}
	a, b := backend("one"), backend("two")
	front := f.reserve(t, false)
	one := site("one", front, model.PathRule{Prefix: "/", Scheme: "http", Backend: a}, model.PathRule{Prefix: "/app/", Scheme: "http", Backend: b})
	one.Domains = append(one.Domains, "alias.test")
	two := site("two", front, model.PathRule{Prefix: "/only", Scheme: "http", Backend: b}, model.PathRule{Prefix: "/absent/", Scheme: "http", Backend: a}, model.PathRule{Prefix: "/only/", Scheme: "http", Backend: a})
	f.cfg.Sites = []model.Site{one, two}
	f.start(t)
	for _, tc := range []struct {
		sni, host, path, body string
		code                  int
	}{
		{"one.test", "ONE.TEST", "/a", "one:/a", 200},
		{"one.test", "one.test", "/app?keep=%2F", "one:/app?keep=%2F", 200},
		{"one.test", "one.test", "/app/%61?x=%2F", "two:/app/%61?x=%2F", 200},
		{"two.test", "two.test", "/only", "two:/only", 200},
		{"two.test", "two.test", "/only/x", "one:/only/x", 200},
		{"two.test", "two.test", "/absent", "", 404},
		{"two.test", "two.test", "/missing", "", 404},
		{"one.test", "unknown.test", "/", "", 421},
		{"one.test", "two.test", "/only", "", 421},
		{"one.test", "alias.test", "/", "", 421},
	} {
		code, body, _ := request(t, f.client(front, tc.sni), "https://"+tc.sni+tc.path, tc.host)
		if code != tc.code || (tc.body != "" && body != tc.body) || (tc.body == "" && (strings.Contains(body, "one:") || strings.Contains(body, "two:"))) {
			t.Errorf("%s/%s%s: %d %q", tc.sni, tc.host, tc.path, code, body)
		}
	}
	// Disable client verification here only: the server itself must reject the handshake.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", address(front), &tls.Config{ServerName: "unknown.test", InsecureSkipVerify: true})
	if err == nil {
		conn.Close()
		t.Fatal("unknown SNI completed TLS")
	}
}
func TestProxyFeatures(t *testing.T) {
	f := newFixture(t)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.TLS.ServerName) }))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{f.pair}}
	origin.StartTLS()
	defer origin.Close()
	target := endpoint(origin.Listener.Addr())
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Connection"), "upgrade") || r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Sec-WebSocket-Key") != "dGhlIHNhbXBsZSBub25jZQ==" || r.Header.Get("Sec-WebSocket-Version") != "13" {
			http.Error(w, "not upgraded", 400)
			return
		}
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		b.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		b.Flush()
		// RFC 6455 section 5.7's masked client text frame and server reply.
		frame := make([]byte, 11)
		if _, err := io.ReadFull(b, frame); err == nil && string(frame) == "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58" {
			b.WriteString("\x81\x05Hello")
			b.Flush()
		}
	}))
	defer ws.Close()
	front, redir := f.reserve(t, false), f.reserve(t, false)
	s := site("one", front, model.PathRule{Prefix: "/good", Scheme: "https", Backend: target, VerifyName: "origin.test"}, model.PathRule{Prefix: "/bad", Scheme: "https", Backend: target, VerifyName: "wrong.test"}, model.PathRule{Prefix: "/ws", Scheme: "http", Backend: endpoint(ws.Listener.Addr()), WebSocket: true})
	s.Redirect = &redir
	f.cfg.Sites = []model.Site{s}
	f.cfg.HTTP.AccessLog = true
	f.start(t)
	cl := f.client(front, "one.test")
	if code, body, _ := request(t, cl, "https://one.test/good?token=LOGSECRET_GOOD", "one.test"); code != 200 || body != "origin.test" {
		t.Fatalf("upstream SNI/verification: %d %q", code, body)
	}
	if code, _, _ := request(t, cl, "https://one.test/bad?token=LOGSECRET_BAD", "one.test"); code != 502 {
		t.Errorf("unverified cert accepted: %d", code)
	}
	code, _, h := request(t, f.client(redir, ""), "http://one.test/a?b=c", "one.test")
	if code != 308 || h.Get("Location") != "https://one.test:"+strconv.Itoa(front.Port)+"/a?b=c" {
		t.Errorf("redirect: %d %q", code, h.Get("Location"))
	}
	if code, _, _ := request(t, f.client(redir, ""), "http://unknown.test/a", "unknown.test"); code != 421 {
		t.Errorf("redirect unknown host: %d", code)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", address(front), &tls.Config{RootCAs: f.roots, ServerName: "one.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	fmt.Fprint(conn, "GET /ws HTTP/1.1\r\nHost: one.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	fmt.Fprint(conn, "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58")
	frame := make([]byte, 7)
	if _, err := io.ReadFull(r, frame); err != nil || string(frame) != "\x81\x05Hello" {
		t.Fatalf("websocket text frame: %x %v", frame, err)
	}
	until := time.Now().Add(3 * time.Second)
	for {
		a, _ := os.ReadFile(f.layout.AccessLog())
		e, _ := os.ReadFile(f.layout.ErrorLog())
		if bytes.Contains(a, []byte("LOGSECRET")) || bytes.Contains(e, []byte("LOGSECRET")) {
			t.Fatal("log disclosed query or header")
		}
		if bytes.Contains(a, []byte("access 200")) && bytes.Contains(a, []byte("access 502")) && bytes.Contains(e, []byte("upstream TLS")) {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("missing success/failure diagnostics: %q %q", a, e)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func TestStream(t *testing.T) {
	f := newFixture(t)
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		c, err := tcp.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err == nil {
			c.Write(append([]byte("TCP:"), b...))
		}
	}()
	go func() {
		b := make([]byte, 128)
		n, a, err := udp.ReadFrom(b)
		if err == nil {
			udp.WriteTo(append([]byte("UDP:"), b[:n]...), a)
		}
	}()
	front := f.reserve(t, true)
	f.cfg.Streams = []model.Stream{{ID: "tcp", Enabled: true, Protocol: "tcp", Listen: front, Backend: endpoint(tcp.Addr()), TimeoutSeconds: 10}, {ID: "udp", Enabled: true, Protocol: "udp", Listen: front, Backend: endpoint(udp.LocalAddr()), TimeoutSeconds: 10}}
	f.start(t)
	for _, proto := range []string{"tcp", "udp"} {
		c, err := net.DialTimeout(proto, address(front), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		msg := "\x00" + proto
		if _, err = c.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 8)
		if _, err := io.ReadFull(c, b); err != nil || string(b) != strings.ToUpper(proto)+":"+msg {
			t.Fatalf("%s transport: %q %v", proto, b, err)
		}
	}
}

// Force nginx to spool a body larger than its memory buffer as a non-root
// worker, then prove that the configured MiB limit is enforced before origin.
func TestHTTPUploadBoundary(t *testing.T) {
	f := newFixture(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, "body read failed", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, n)
	}))
	defer origin.Close()
	front := f.reserve(t, false)
	f.cfg.HTTP.UploadLimitMiB = 1
	f.cfg.Sites = []model.Site{{ID: "upload", Enabled: true, Domains: []string{"upload.test"}, Listen: front,
		Paths: []model.PathRule{{Prefix: "/upload", Scheme: "http", Backend: endpoint(origin.Listener.Addr())}}}}
	f.layout.StreamBuiltin, f.layout.StreamModule = false, ""
	f.start(t)
	cl := f.client(front, "")
	data := make([]byte, (1<<20)+1)
	for _, tc := range []struct{ size, status int }{{128 << 10, 200}, {len(data), 413}} {
		req, err := http.NewRequest("POST", "http://upload.test/upload", bytes.NewReader(data[:tc.size]))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != tc.status || (tc.status == 200 && string(body) != "131072") {
			t.Fatalf("upload %d: %d %q %v", tc.size, resp.StatusCode, body, err)
		}
	}
	if code, _, _ := request(t, cl, "http://upload.test/generation", "upload.test"); code != 404 {
		t.Errorf("generation reachable on business endpoint: %d", code)
	}
}
