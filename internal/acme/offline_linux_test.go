//go:build offlineacme && linux

package acme

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/deploy"
	"luci-nginx-web-ui/internal/nginx"
)

type dnsState struct {
	Counts  map[string]int
	Records map[string]struct {
		ID                int
		Zone, Name, Value string
	}
}

func fixtureState(t *testing.T) dnsState {
	t.Helper()
	res, e := providerHTTP.Get("https://fixture.test/state")
	if e != nil {
		t.Fatal("private fixture is unavailable")
	}
	defer res.Body.Close()
	var state dnsState
	if e = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&state); e != nil || len(state.Records) == 0 {
		t.Fatal("invalid private fixture")
	}
	return state
}

// Exercise 3.0.7's function dispatcher, before any CA or DNS operation.
func TestOfflineHookDiscovery(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, hookName+".sh")
	if err := atomicFile(path, []byte(bridge)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(ClientBinary, "_findHook", "fixture.test", "dnsapi", hookName)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "_SCRIPT_HOME=" + filepath.Dir(ClientBinary), "LE_WORKING_DIR=" + home}
	got, err := cmd.Output()
	if err != nil || string(got) != path {
		t.Fatal("packaged client did not select its private hook")
	}
}

// Sampling is additional runtime evidence; the adapter itself starts no DNS
// subprocesses, and its provider credentials never enter the ACME environment.
func watchArgs(t *testing.T, key string) func() {
	t.Helper()
	stop, done := make(chan struct{}), make(chan bool, 1)
	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		seen := false
		for {
			select {
			case <-stop:
				done <- seen
				return
			case <-tick.C:
			}
			ps, _ := filepath.Glob("/proc/[0-9]*/cmdline")
			for _, p := range ps {
				b, _ := os.ReadFile(p)
				if bytes.Contains(b, []byte(key)) {
					seen = true
				}
			}
		}
	}()
	return func() {
		close(stop)
		if <-done {
			t.Error("DNS secret observed in a process argument")
		}
	}
}

// This opt-in binary refuses to place orders unless the pinned clone's route,
// endpoint mappings, private trust root and fake credential fixture are present.
func TestOfflinePebble(t *testing.T) {
	ctx := context.Background()
	route, e := os.ReadFile("/proc/net/route")
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range strings.Split(string(route), "\n") {
		f := strings.Fields(line)
		if len(f) > 1 && f[1] == "00000000" {
			t.Fatal("default route present; refusing")
		}
	}
	for _, h := range []string{"fixture.test", "pebble.test", "dnsapi.cn", tcHost, "acme-staging-v02.api.letsencrypt.org"} {
		ips, e := net.LookupHost(h)
		if e != nil || len(ips) != 1 || ips[0] != "192.168.1.10" {
			t.Fatal("refusing non-fixture endpoint")
		}
	}
	b, e := os.ReadFile("/root/offline-ca/issued-root.pem")
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(b) {
		t.Fatal("missing fixture issuer")
	}
	secrets, e := os.ReadFile("/root/offline-ca/provider.env")
	if e != nil {
		t.Fatal("missing fixture credentials")
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(secrets), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			kv[k] = strings.Trim(v, "'\"")
		}
	}
	base, e := directory("/etc/nginx-webui")
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.MkdirTemp(base, "offline-acme-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	eng, e := deploy.New(root, nginx.NewLayout("/var/run/nginx-webui"))
	if e != nil {
		t.Fatal(e)
	}
	j, e := NewJobs(root, eng)
	if e != nil {
		t.Fatal(e)
	}
	j.order = func(ctx context.Context, r orderRequest) error { return clientOrder(ctx, r, 1) }
	for _, pr := range []Provider{Legacy, Tencent} {
		t.Run(string(pr), func(t *testing.T) {
			c := Credentials{Provider: pr, Email: "ops@fixture.test", Terms: true}
			switch pr {
			case Legacy:
				c.TokenID = kv["DP_Id"]
				c.TokenKey = kv["DP_Key"]
			case Tencent:
				c.SecretID = kv["Tencent_SecretId"]
				c.SecretKey = kv["Tencent_SecretKey"]
			}
			if e := j.SetCredentials(c); e != nil {
				t.Fatal(e)
			}
			before := fixtureState(t)
			bad := c
			key := c.SecretKey
			if pr == Legacy {
				key = c.TokenKey
				bad.TokenKey = "synthetic-invalid"
			} else {
				bad.SecretKey = "synthetic-invalid"
			}
			defer watchArgs(t, key)()
			if _, err := (dnsAPI{bad, providerHTTP}).zone(ctx, "_acme-challenge.fixture.test", strings.Repeat("a", 43)); !errors.Is(err, errAuth) {
				t.Fatal("fixture did not reject invalid provider authentication")
			}
			id, job, e := j.Request(ctx, []string{"fixture.test", "*.fixture.test"}, cert.Staging, false)
			if e != nil {
				t.Fatal(e)
			}
			last := ""
			actions := []Action{Issue, Renew}
			if pr == Legacy {
				actions = append(actions, Renew)
			}
			for i, act := range actions {
				if i == 2 {
					// Simulate loss of only acme.sh's private working copy. The
					// persisted policy and selected repository version survive.
					r := orderRequest{root: root, id: id, config: Policy{Environment: cert.Staging}}
					if e = os.RemoveAll(r.certHome()); e != nil {
						t.Fatal(e)
					}
				}
				if act == Renew {
					job, e = j.Enqueue(id, Renew)
					if e != nil {
						t.Fatal(e)
					}
				}
				if e = j.step(ctx); e != nil {
					t.Fatal(e)
				}
				s, e := j.Lookup(job)
				if e != nil || s.Phase != Deployed || len(s.Cleanup) != 0 {
					t.Fatalf("private order incomplete: phase=%s diagnostic=%s pendingTXT=%v", s.Phase, s.Diagnostic, s.Cleanup)
				}
				m, e := eng.GetCertificate(ctx, id, s.Version)
				if e != nil {
					t.Fatal(e)
				}
				data, e := os.ReadFile(m.ChainPath)
				if e != nil {
					t.Fatal(e)
				}
				block, rest := pem.Decode(data)
				leaf, e := x509.ParseCertificate(block.Bytes)
				if e != nil {
					t.Fatal(e)
				}
				inter := x509.NewCertPool()
				if !inter.AppendCertsFromPEM(rest) {
					t.Fatal("missing intermediate")
				}
				for _, n := range []string{"fixture.test", "child.fixture.test"} {
					if _, e = leaf.Verify(x509.VerifyOptions{DNSName: n, Roots: roots, Intermediates: inter}); e != nil {
						t.Fatal(e)
					}
				}
				serial := fmt.Sprintf("%X", leaf.SerialNumber)
				if !issued(data, []string{"fixture.test", "*.fixture.test"}) || serial == last {
					t.Fatal("wrong RSA/SAN or reused serial")
				}
				last = serial
				prod, _ := cert.NewRepository(root, cert.Production)
				if _, e = prod.Latest(id); !os.IsNotExist(e) {
					t.Fatal("leaked into production")
				}
				t.Logf("%s %s RSA-2048 serial %s fingerprint %s (verified apex and wildcard)", pr, act, serial, fingerprint(data))
			}
			after := fixtureState(t)
			create, del := "legacy.Record.Create", "legacy.Record.Remove"
			if pr == Tencent {
				create, del = "modern.CreateRecord", "modern.DeleteRecord"
			}
			if !reflect.DeepEqual(before.Records, after.Records) || after.Counts["acme.newOrder"]-before.Counts["acme.newOrder"] != len(actions) || after.Counts[create]-before.Counts[create] != 2*len(actions) || after.Counts[del]-before.Counts[del] != 2*len(actions) || after.Counts["dns.TXT.fixture.test"] <= before.Counts["dns.TXT.fixture.test"] {
				t.Fatal("incorrect DNS/order evidence")
			}
			if e = j.RemoveCredentials(); e != nil {
				t.Fatal(e)
			}
			e = filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
				if e != nil {
					return e
				}
				if d.Name() == "http.header" {
					return errors.New("ACME HTTP headers persisted in private account storage")
				}
				if d.IsDir() {
					return nil
				}
				info, e := d.Info()
				if e != nil {
					return e
				}
				if info.Mode().Perm()&0077 != 0 {
					return fmt.Errorf("non-private persisted file")
				}
				b, e := os.ReadFile(p)
				if e == nil && bytes.Contains(b, []byte(key)) {
					return fmt.Errorf("DNS secret retained after removal")
				}
				return e
			})
			if e != nil {
				t.Fatal(e)
			}
			t.Logf("%d orders; %d certificate-validation TXT queries; %d exact creates/removes; unaffected records retained", len(actions), after.Counts["dns.TXT.fixture.test"]-before.Counts["dns.TXT.fixture.test"], 2*len(actions))
		})
	}
}
