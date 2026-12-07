package nginx

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"

	"luci-nginx-web-ui/internal/model"
)

func TestSharedUpstreamTrust(t *testing.T) {
	f := newFixture(t)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.TLS.ServerName) }))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{f.pair}}
	origin.StartTLS()
	defer origin.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "plain") }))
	defer plain.Close()
	front := f.reserve(t, false)
	f.cfg.Sites = []model.Site{site("one", front,
		model.PathRule{Prefix: "/", Scheme: "https", Backend: endpoint(origin.Listener.Addr()), VerifyName: "origin.test"},
		model.PathRule{Prefix: "/app/", Scheme: "http", Backend: endpoint(plain.Listener.Addr())},
		model.PathRule{Prefix: "/api/", Scheme: "http", Backend: endpoint(plain.Listener.Addr())})}

	// Count actual opens of this unique upstream trust bundle. Including close
	// events keeps Linux from coalescing successive opens into a single event.
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if _, err = syscall.InotifyAddWatch(fd, f.layout.TrustedCA, syscall.IN_OPEN|syscall.IN_CLOSE_NOWRITE); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	cl := f.client(front, "one.test")
	for _, tc := range []struct{ path, want string }{{"/app", "origin.test"}, {"/app/x", "plain"}, {"/api", "origin.test"}} {
		if status, got, _ := request(t, cl, "https://one.test"+tc.path, "one.test"); status != 200 || got != tc.want {
			t.Fatalf("%s: %d %q", tc.path, status, got)
		}
	}
	opens := 0
	var events [4096]byte
	for {
		n, err := syscall.Read(fd, events[:])
		if errors.Is(err, syscall.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		// A watch on a file, rather than a directory, emits no name field.
		for off := 0; off < n; off += syscall.SizeofInotifyEvent {
			if binary.NativeEndian.Uint32(events[off+4:])&syscall.IN_OPEN != 0 {
				opens++
			}
		}
	}
	if opens != 1 {
		t.Errorf("nginx opened the upstream CA bundle %d times, want once", opens)
	}
}
