package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var instant = time.Date(2031, 6, 1, 12, 0, 0, 0, time.UTC)

type issued struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pem  []byte
}

func issue(t *testing.T, subject string, ca bool, parent *issued, names ...string) issued {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: subject}, DNSNames: names, BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: instant.Add(-time.Hour), NotAfter: instant.Add(24 * time.Hour)}
	if ca {
		tpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signer, issuer := key, tpl
	if parent != nil {
		signer, issuer = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, issuer, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return issued{c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (i issued) keyPEM(t *testing.T) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func repoAt(t *testing.T, dir string, env Environment) *Repository {
	t.Helper()
	r, err := NewRepository(dir, env)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func privateRoot(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "plugin")
}

func TestRejectedMaterialPreservesPrevious(t *testing.T) {
	r := repoAt(t, privateRoot(t), Production)
	root := issue(t, "root", true, nil)
	inter := issue(t, "inter", true, &root)
	leaf := issue(t, "nas", false, &inter, "nas.example.test")
	decoy := issue(t, "inter", true, &root)
	chain := bytes.Join([][]byte{leaf.pem, inter.pem, root.pem}, nil)
	key := leaf.keyPEM(t)
	original, err := r.Stage("home", chain, key, leaf.cert.DNSNames, instant)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label      string
		chain, key []byte
		names      []string
		now        time.Time
	}{
		{"wrong-key", chain, root.keyPEM(t), nil, instant},
		{"expired", chain, key, nil, instant.Add(25 * time.Hour)},
		{"future", chain, key, nil, instant.Add(-2 * time.Hour)},
		{"hostname", chain, key, []string{"other.example.test"}, instant},
		{"missing-intermediate", bytes.Join([][]byte{leaf.pem, root.pem}, nil), key, nil, instant},
		{"wrong-signature", bytes.Join([][]byte{leaf.pem, decoy.pem}, nil), key, nil, instant},
		{"duplicate-anchor", bytes.Join([][]byte{chain, root.pem}, nil), key, nil, instant},
		{"ca-as-server", inter.pem, inter.keyPEM(t), nil, instant},
		{"extra-secret-in-chain", bytes.Join([][]byte{chain, key}, nil), key, nil, instant},
		{"extra-key", chain, bytes.Join([][]byte{key, key}, nil), nil, instant},
		{"malformed-prefix", bytes.Join([][]byte{[]byte("-----BEGIN CERTIFICATE-----\nnot PEM\n"), chain}, nil), key, nil, instant},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if _, err := r.Stage("home", tc.chain, tc.key, tc.names, tc.now); err == nil || strings.Contains(err.Error(), "-----BEGIN") {
				t.Fatalf("rejection missing or leaked material")
			}
			got, err := r.Get("home", original.Version)
			if err != nil || got != original {
				t.Fatalf("lost original: %v", err)
			}
			latest, err := r.Latest("home")
			if err != nil || latest.Version != original.Version {
				t.Fatalf("replacement became latest: %+v %v", latest, err)
			}
			for path, want := range map[string][]byte{got.ChainPath: chain, got.KeyPath: key} {
				data, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(data, want) {
					t.Fatal("original bytes changed")
				}
			}
		})
	}
}

func TestImportWildcard(t *testing.T) {
	r := repoAt(t, privateRoot(t), Production)
	root := issue(t, "root", true, nil)
	inter := issue(t, "inter", true, &root)
	leaf := issue(t, "unused", false, &inter, "*.example.test")
	chain := bytes.Join([][]byte{leaf.pem, inter.pem}, nil) // root omitted
	m, err := r.Stage("wild", chain, leaf.keyPEM(t), []string{"nas.example.test", "*.example.test"}, instant)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(m.KeyPath)
	if err != nil || fi.Mode() != 0600 {
		t.Fatalf("key permissions: %v, %v", fi, err)
	}
	for _, name := range []string{"example.test", "a.b.example.test", "*.nas.example.test"} {
		if _, err := r.Resolve("wild", m.Version, []string{name}, instant); err == nil {
			t.Fatalf("matched %q", name)
		}
	}
	if _, err := r.Resolve("wild", m.Version, []string{"nas.example.test"}, instant.Add(25*time.Hour)); err == nil {
		t.Fatal("allowed deployment after expiry")
	}
}

func TestDurableIsolatedPools(t *testing.T) {
	dir := privateRoot(t)
	prod, staging := repoAt(t, dir, Production), repoAt(t, dir, Staging)
	leaf := issue(t, "private", false, nil, "example.test")
	old, err := prod.Stage("home", leaf.pem, leaf.keyPEM(t), nil, instant)
	if err != nil {
		t.Fatal(err)
	}
	newLeaf := issue(t, "new", false, nil, "nas.example.test")
	current, err := prod.Stage("home", newLeaf.pem, newLeaf.keyPEM(t), newLeaf.cert.DNSNames, instant)
	if err != nil {
		t.Fatal(err)
	}
	sandbox, err := staging.StageIssued("home", leaf.pem, leaf.keyPEM(t), leaf.cert.DNSNames, instant)
	if err != nil {
		t.Fatal(err)
	}
	r := repoAt(t, dir, Production)
	if _, err := r.Get("home", sandbox.Version); err == nil {
		t.Fatal("staging material resolved in production")
	}
	if _, err := staging.Get("home", old.Version); err == nil {
		t.Fatal("production material resolved in staging")
	}
	info, err := r.Lookup("home", old.Version)
	if err != nil || info.Source != Imported || info.Environment != Production || !info.NotAfter.Equal(leaf.cert.NotAfter) || !info.NotBefore.Equal(leaf.cert.NotBefore) || !reflect.DeepEqual(info.Names, leaf.cert.DNSNames) {
		t.Fatalf("incorrect public metadata: %+v, %v", info, err)
	}
	list, err := r.List()
	if err != nil || len(list) != 1 || list[0].ID != "home" || list[0].Version != current.Version || list[0].Source != Imported || !reflect.DeepEqual(list[0].Names, newLeaf.cert.DNSNames) {
		t.Fatalf("incorrect current inventory: %+v, %v", list, err)
	}
	data, err := json.Marshal(list)
	if err != nil || bytes.Contains(data, []byte(dir)) || bytes.Contains(data, []byte("-----BEGIN")) {
		t.Fatal("unsafe inventory")
	}
	got, err := r.Resolve("home", old.Version, []string{"example.test"}, instant)
	if err != nil || got != old {
		t.Fatalf("older usable version was lost: %v", err)
	}
	for _, id := range []string{"../home", ".", "", "bad/name"} {
		if _, err := r.Stage(id, leaf.pem, leaf.keyPEM(t), nil, instant); err == nil {
			t.Fatalf("staged id %q", id)
		}
		if _, err := r.Get(id, old.Version); err == nil {
			t.Fatalf("read id %q", id)
		}
	}
	for _, bad := range []string{"../home/" + old.Version, "", ".", old.Version + "/.."} {
		if _, err := r.Get("home", bad); err == nil {
			t.Fatalf("read version %q", bad)
		}
	}
	if _, err := NewRepository(dir, "../production"); err == nil {
		t.Fatal("accepted unknown environment")
	}
}

func TestUnsafeRepositoryPaths(t *testing.T) {
	base := privateRoot(t)
	leaf := issue(t, "leaf", false, nil, "site.test")
	key := leaf.keyPEM(t)
	r := repoAt(t, base, Production)
	m, err := r.Stage("site", leaf.pem, key, nil, instant)
	if err != nil {
		t.Fatal(err)
	}
	for path := filepath.Dir(m.KeyPath); ; path = filepath.Dir(path) {
		if rel, err := filepath.Rel(base, path); err != nil || strings.HasPrefix(rel, "..") {
			t.Fatal("material outside plugin root")
		}
		check := func() {
			t.Helper()
			if _, err := r.Get("site", m.Version); err == nil {
				t.Fatalf("read through unsafe directory %s", path)
			}
			if path != filepath.Dir(m.KeyPath) {
				if _, err := r.Stage("site", leaf.pem, key, nil, instant); err == nil {
					t.Fatalf("wrote through unsafe directory %s", path)
				}
			}
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
		check()
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
		real := path + ".elsewhere"
		if err := os.Rename(path, real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, path); err != nil {
			t.Fatal(err)
		}
		check()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(real, path); err != nil {
			t.Fatal(err)
		}
		if path == base {
			break
		}
	}
	for _, path := range []string{m.ChainPath, m.KeyPath} {
		real := path + ".elsewhere"
		if err := os.Rename(path, real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, path); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Get("site", m.Version); err == nil {
			t.Fatal("followed material symlink")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(real, path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConcurrentStagesRetainBoth(t *testing.T) {
	dir := privateRoot(t)
	r := repoAt(t, dir, Production)
	leaves := []issued{issue(t, "a", false, nil, "a.test"), issue(t, "b", false, nil, "b.test")}
	keys := [][]byte{leaves[0].keyPEM(t), leaves[1].keyPEM(t)}
	other := repoAt(t, dir, Production)
	var wg sync.WaitGroup
	var versions [2]Material
	var errs [2]error
	for i, repo := range []*Repository{r, other} {
		wg.Add(1)
		go func(i int, repo *Repository) {
			defer wg.Done()
			versions[i], errs[i] = repo.Stage("home", leaves[i].pem, keys[i], nil, instant)
		}(i, repo)
	}
	wg.Wait()
	for i, m := range versions {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		got, err := r.Lookup("home", m.Version)
		if err != nil || !reflect.DeepEqual(got.Names, leaves[i].cert.DNSNames) {
			t.Fatalf("concurrent import lost: %v", err)
		}
	}
}

func TestRejectedTrustPaths(t *testing.T) {
	r := repoAt(t, privateRoot(t), Production)
	root := issue(t, "trust", true, nil)
	middle := issue(t, "issuing", true, &root)
	end := issue(t, "server", false, &middle, "nas.example.test")
	sign := func(template, parent *issued) []byte {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template.cert, parent.cert, template.key.Public(), parent.key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	chain := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	reject := func(name string, pem []byte) {
		t.Run(name, func(t *testing.T) {
			if _, err := r.Stage("home", pem, end.keyPEM(t), nil, instant); err == nil {
				t.Fatal("accepted an unusable certification path")
			}
		})
	}
	reject("circular-issuers", chain(end.pem, middle.pem, sign(&root, &middle)))
	impostor := issue(t, "trust", true, nil)
	reject("invalid-final-self-signature", chain(end.pem, middle.pem, sign(&root, &impostor)))
	root.cert.MaxPathLen, root.cert.MaxPathLenZero = 0, true
	reject("path-length", chain(end.pem, middle.pem, sign(&root, &root)))
	end.cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	reject("client-only", chain(sign(&end, &middle), middle.pem, root.pem))
	reject("bare-leaf-without-issuer", end.pem)
}

func TestPrivateModesUnderSetgidParent(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, os.ModeSetgid|0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(parent, "plugin")
	r := repoAt(t, base, Production)
	leaf := issue(t, "site", false, nil, "site.test")
	m, err := r.Stage("site", leaf.pem, leaf.keyPEM(t), nil, instant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get("site", m.Version); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{m.KeyPath, m.ChainPath} {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Get("site", m.Version); err == nil {
			t.Fatal("accepted world-readable material")
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUnreadablePEMRejected(t *testing.T) {
	r := repoAt(t, privateRoot(t), Production)
	root := issue(t, "root", true, nil)
	ca := issue(t, "intermediate", true, &root)
	end := issue(t, "site", false, &ca, "nas.example.test")
	key := end.keyPEM(t)
	chain := bytes.Join([][]byte{end.pem, ca.pem}, nil)
	t.Run("indented-intermediate", func(t *testing.T) {
		indented := bytes.Join([][]byte{end.pem, ca.pem}, []byte(" "))
		if _, err := r.Stage("site", indented, key, nil, instant); err == nil {
			t.Fatal("accepted intermediate with unrecognizable PEM start line")
		}
	})
	t.Run("mislabelled-key", func(t *testing.T) {
		mislabelled := bytes.ReplaceAll(key, []byte("PRIVATE KEY-----"), []byte("RSA PRIVATE KEY-----"))
		if _, err := r.Stage("site", chain, mislabelled, nil, instant); err == nil {
			t.Fatal("accepted PKCS#8 with a PKCS#1 label")
		}
	})
}

// System trust and umask are process-wide. Isolate these tests from all others.
func isolated(t *testing.T) bool {
	t.Helper()
	if os.Getenv("CERT_TEST_CHILD") == t.Name() {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "CERT_TEST_CHILD="+t.Name())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	return false
}

func TestIssuanceTrust(t *testing.T) {
	if !isolated(t) {
		return
	}
	root := issue(t, "production root", true, nil)
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	x509.SetFallbackRoots(roots)
	r := repoAt(t, privateRoot(t), Production)
	t.Run("untrusted-result", func(t *testing.T) {
		foreign := issue(t, "staging root", true, nil)
		inter := issue(t, "staging issuer", true, &foreign)
		end := issue(t, "site", false, &inter, "nas.example.test")
		chain := bytes.Join([][]byte{end.pem, inter.pem}, nil)
		if _, err := r.StageIssued("site", chain, end.keyPEM(t), end.cert.DNSNames, instant); err == nil {
			t.Fatal("published untrusted ACME chain as production")
		}
	})
	t.Run("missing-upper-intermediate", func(t *testing.T) {
		upper := issue(t, "upper", true, &root)
		issuer := issue(t, "issuer", true, &upper)
		end := issue(t, "site", false, &issuer, "nas.example.test")
		if _, err := r.StageIssued("site", bytes.Join([][]byte{end.pem, issuer.pem}, nil), end.keyPEM(t), end.cert.DNSNames, instant); err == nil {
			t.Fatal("published production chain missing an intermediate")
		}
	})
	t.Run("omitted-trusted-root", func(t *testing.T) {
		inter := issue(t, "production issuer", true, &root)
		end := issue(t, "site", false, &inter, "nas.example.test")
		chain := bytes.Join([][]byte{end.pem, inter.pem}, nil)
		m, err := r.StageIssued("trusted", chain, end.keyPEM(t), end.cert.DNSNames, instant)
		if err != nil {
			t.Fatal(err)
		}
		info, err := r.Latest("trusted")
		if err != nil || info.Source != ACME || info.Version != m.Version {
			t.Fatalf("lost issuance provenance: %+v, %v", info, err)
		}
		if _, err := r.Resolve("trusted", m.Version, end.cert.DNSNames, instant); err != nil {
			t.Fatal(err)
		}
		// A restored version validated under an older policy must not bypass
		// current production trust checks when the proxy is re-enabled.
		foreign := issue(t, "other CA", true, nil)
		der, err := x509.CreateCertificate(rand.Reader, end.cert, foreign.cert, end.key.Public(), foreign.key)
		if err != nil {
			t.Fatal(err)
		}
		untrusted := bytes.Join([][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), foreign.pem}, nil)
		if err := os.WriteFile(m.ChainPath, untrusted, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Resolve("trusted", m.Version, end.cert.DNSNames, instant); err == nil {
			t.Fatal("resolved untrusted production ACME material")
		}
	})
	t.Run("reissued-trusted-anchor", func(t *testing.T) {
		inter := issue(t, "issuing CA", true, &root)
		end := issue(t, "site", false, &inter, "nas.example.test")
		key := end.keyPEM(t)
		original := *root.cert
		original.SerialNumber = big.NewInt(2)
		resign := func(c x509.Certificate) []byte {
			t.Helper()
			der, err := x509.CreateCertificate(rand.Reader, &c, &c, root.key.Public(), root.key)
			if err != nil {
				t.Fatal(err)
			}
			return der
		}
		reissued := resign(original)
		expired := original
		expired.NotAfter = instant.Add(-time.Minute)
		constrained := original
		constrained.MaxPathLen, constrained.MaxPathLenZero = 0, true
		damaged := bytes.Clone(reissued)
		damaged[len(damaged)-1] ^= 1
		other := issue(t, "production root", true, nil)
		for _, tc := range []struct {
			name   string
			anchor []byte
			accept bool
		}{
			{"root-omitted", nil, true},
			{"root-reissued", reissued, true},
			{"same-name-wrong-key", other.cert.Raw, false},
			{"expired-copy", resign(expired), false},
			{"path-length-zero", resign(constrained), false},
			{"bad-self-signature", damaged, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				chain := bytes.Join([][]byte{end.pem, inter.pem}, nil)
				if tc.anchor != nil {
					chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tc.anchor})...)
				}
				m, err := r.StageIssued("reissued", chain, key, end.cert.DNSNames, instant)
				if !tc.accept {
					if err == nil {
						t.Fatal("published invalid terminal CA")
					}
					return
				}
				if err != nil {
					t.Fatalf("rejected valid chain: %v", err)
				}
				if _, err := r.Resolve("reissued", m.Version, end.cert.DNSNames, instant); err != nil {
					t.Fatalf("cannot resolve validated chain: %v", err)
				}
			})
		}
	})
	t.Run("self-issued-rollover", func(t *testing.T) {
		rollover := issue(t, "production root", true, &root)
		end := issue(t, "site", false, &rollover, "nas.example.test")
		chain := bytes.Join([][]byte{end.pem, rollover.pem}, nil)
		if _, err := r.Stage("rollover", chain, end.keyPEM(t), nil, instant); err != nil {
			t.Fatalf("trusted rollover import: %v", err)
		}
		if _, err := r.StageIssued("rollover", chain, end.keyPEM(t), end.cert.DNSNames, instant); err != nil {
			t.Fatalf("trusted rollover issuance: %v", err)
		}
	})
}

func TestRestrictiveUmask(t *testing.T) {
	if !isolated(t) {
		return
	}
	r := repoAt(t, privateRoot(t), Production)
	leaf := issue(t, "site", false, nil, "site.test")
	old := syscall.Umask(0277)
	defer syscall.Umask(old)
	m, err := r.Stage("site", leaf.pem, leaf.keyPEM(t), nil, instant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve("site", m.Version, leaf.cert.DNSNames, instant); err != nil {
		t.Fatalf("cannot use published material: %v", err)
	}
}

func TestTraditionalKeyFormats(t *testing.T) {
	r := repoAt(t, privateRoot(t), Production)
	ca := issue(t, "private CA", true, nil)
	template := issue(t, "site", false, nil, "site.test")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label string
		pub   any
		der   []byte
	}{
		{"RSA PRIVATE KEY", &rsaKey.PublicKey, x509.MarshalPKCS1PrivateKey(rsaKey)},
		{"EC PRIVATE KEY", &ecKey.PublicKey, ecDER},
	} {
		t.Run(tc.label, func(t *testing.T) {
			der, err := x509.CreateCertificate(rand.Reader, template.cert, ca.cert, tc.pub, ca.key)
			if err != nil {
				t.Fatal(err)
			}
			chain := bytes.Join([][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca.pem}, nil)
			key := pem.EncodeToMemory(&pem.Block{Type: tc.label, Bytes: tc.der})
			if _, err := r.Stage("site", chain, key, nil, instant); err != nil {
				t.Fatalf("valid traditional key format: %v", err)
			}
			key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: tc.der})
			if _, err := r.Stage("site", chain, key, nil, instant); err == nil {
				t.Fatal("accepted traditional encoding with generic PKCS#8 label")
			}
		})
	}
}

func TestRSAExponentMismatch(t *testing.T) {
	r := repoAt(t, privateRoot(t), Production)
	ca := issue(t, "private CA", true, nil)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := issue(t, "site", false, nil, "site.test")
	pub := key.PublicKey
	pub.E = 3
	der, err := x509.CreateCertificate(rand.Reader, leaf.cert, ca.cert, &pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	chain := bytes.Join([][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca.pem}, nil)
	rsaKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if _, err := r.Stage("site", chain, rsaKey, nil, instant); err == nil {
		t.Fatal("published an RSA key with the wrong public exponent")
	}
}
