package deploy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// Hold exactly one preflight generation request without responding. Restore
// the real socket pathname as soon as the request arrives, so any subsequent
// rollback or HTTP request still reaches the actual running Nginx workers.
func holdWitness(t *testing.T, e *Engine, onRequest func()) <-chan error {
	t.Helper()
	path := e.layout.ProbeSocket
	real := path + ".serving"
	if err := os.Rename(path, real); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		_ = os.Rename(real, path)
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		l.SetDeadline(time.Now().Add(4 * time.Second))
		c, err := l.AcceptUnix()
		l.Close()
		restore := os.Rename(real, path)
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		if restore != nil {
			done <- restore
			return
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			done <- err
			return
		}
		req.Body.Close()
		onRequest()
		_, err = io.Copy(io.Discard, c)
		done <- err
	}()
	return done
}
func TestUncertainWitnessDoesNotSwitch(t *testing.T) {
	for _, mode := range []string{"cancel", "probe-timeout", "restore-timeout", "rotation-timeout"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			r := newRig(t)
			now := time.Now()
			issueAt(t, r.repo, "leaf", 1, now, []string{"a.test"})
			secondSite(t, r, "leaf")
			r.cfg.Sites[1].TLS = true
			a := r.save(t, 0)
			if err := r.e.Apply(ctx, a); err != nil {
				t.Fatal(err)
			}
			before, err := r.e.Status()
			if err != nil {
				t.Fatal(err)
			}
			r.e.now = func() time.Time { return now.Add(3 * time.Hour) }
			r.cfg.Sites = nil
			b := r.save(t, a)
			// Hold the original symlink inode, so a switch followed by a relink to
			// the old contents cannot masquerade as an untouched entry.
			held := r.e.runEntry() + ".original"
			if err := os.Link(r.e.runEntry(), held); err != nil {
				t.Fatal(err)
			}
			old, err := os.Lstat(held)
			if err != nil {
				t.Fatal(err)
			}
			call, cancel := context.WithCancel(ctx)
			defer cancel()
			done := holdWitness(t, r.e, func() {
				if mode == "cancel" {
					cancel()
				}
			})
			switch mode {
			case "restore-timeout":
				err = r.e.Restore(call)
			case "rotation-timeout":
				replacement := issueAt(t, r.repo, "leaf", 2, r.e.now(), []string{"a.test"})
				_, err = r.e.DeployCertificate(call, replacement)
			default:
				err = r.e.Apply(call, b)
			}
			if observeErr := <-done; observeErr != nil {
				t.Fatal(observeErr)
			}
			if mode == "cancel" && !errors.Is(err, context.Canceled) || mode != "cancel" && !errors.Is(err, errProbe) {
				t.Errorf("ambiguous/canceled preflight reported %v", err)
			}
			entry, err := os.Lstat(r.e.runEntry())
			if err != nil || !os.SameFile(old, entry) {
				t.Errorf("changed run entry before verifying A: %v", err)
			}
			s, err := r.e.Status()
			if err != nil || !s.Running || s.MasterPID != before.MasterPID || s.ActiveGeneration != before.ActiveGeneration || !s.Pending {
				t.Fatalf("lost A after incomplete witness: %#v %v", s, err)
			}
			r.response(t)
		})
	}
}

type cancelAfterProof struct {
	supervisor
	cancel     context.CancelFunc
	entry, old string
}

func (s *cancelAfterProof) state(ctx context.Context) (int, error) {
	pid, err := s.supervisor.state(ctx)
	target, _ := os.Readlink(s.entry)
	if s.cancel != nil && target != "" && target != s.old && err == nil {
		s.cancel()
		s.cancel = nil
	}
	return pid, err
}
func TestCanceledConfirmationDoesNotPublish(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	a := r.save(t, 0)
	if err := r.e.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	before, err := r.e.Status()
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.Readlink(r.e.runEntry())
	if err != nil {
		t.Fatal(err)
	}
	call, cancel := context.WithCancel(ctx)
	defer cancel()
	orig := r.e.service
	r.e.service = &cancelAfterProof{orig, cancel, r.e.runEntry(), old}
	r.cfg.Sites = nil
	b := r.save(t, a)
	err = r.e.Apply(call, b)
	r.e.service = orig
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled publication returned %v", err)
	}
	s, err := r.e.Status()
	if err != nil || s.ActiveGeneration != before.ActiveGeneration || !s.Running || !s.Pending {
		t.Fatalf("published canceled generation: %#v %v", s, err)
	}
	r.response(t)
}
