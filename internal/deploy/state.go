package deploy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/store"
)

var errStore = errors.New("cannot access private deployment state")
var generationID = regexp.MustCompile(`^g-[a-f0-9]{32}$`)
var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

type selection struct {
	Enabled  bool                        `json:"enabled"`
	Active   string                      `json:"active"`
	Previous string                      `json:"previous"`
	Pins     map[string]map[string]bool  `json:"pins,omitempty"`
	Pools    map[string]cert.Environment `json:"certificateEnvironments,omitempty"`
}
type generation struct {
	store.Snapshot
	Versions map[string]string `json:"versions"`
}

func nonce() (string, error) {
	var b [16]byte
	_, err := rand.Read(b[:])
	return "g-" + hex.EncodeToString(b[:]), err
}
func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return errStore
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return errStore
	}
	return nil
}
func privateDir(path string) error {
	err := os.Mkdir(path, 0700)
	created := err == nil
	if !created && !errors.Is(err, os.ErrExist) {
		return errStore
	}
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errStore
	}
	defer d.Close()
	if created {
		if d.Chmod(0700) != nil || syncDir(filepath.Dir(path)) != nil {
			return errStore
		}
	}
	s, err := d.Stat()
	if err != nil || s.Mode() != os.ModeDir|0700 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errStore
	}
	return nil
}
func atomicFile(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tx-")
	if err != nil {
		return errStore
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil || ce != nil || os.Rename(f.Name(), path) != nil {
		return errStore
	}
	return syncDir(dir)
}
func saveJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return errStore
	}
	return atomicFile(path, b)
}
func loadJSON(path string, v any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	if err != nil {
		return errStore
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errStore
	}
	b, err := io.ReadAll(f)
	if err != nil || json.Unmarshal(b, v) != nil {
		return errStore
	}
	return nil
}
func (e *Engine) withLock(ctx context.Context, f func() error) error {
	if !filepath.IsAbs(e.root) || filepath.Clean(e.root) != e.root || e.root == "/" {
		return errStore
	}
	if err := privateDir(e.root); err != nil {
		return err
	}
	d, err := os.OpenFile(e.root, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errStore
	}
	defer d.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err == syscall.EINTR {
			continue
		}
		if err != syscall.EWOULDBLOCK {
			return errStore
		}
		if !pause(ctx) {
			return ctx.Err()
		}
	}
	return f()
}

func (e *Engine) locked(ctx context.Context, f func(*selection) error) error {
	return e.withLock(ctx, func() error {
		var s selection
		if err := loadJSON(e.statePath(), &s); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if (s.Active != "" && !generationID.MatchString(s.Active)) || (s.Previous != "" && !generationID.MatchString(s.Previous)) || (s.Enabled && s.Active == "") {
			return errStore
		}
		for id, env := range s.Pools {
			if !identifier.MatchString(id) || (env != cert.Production && env != cert.Staging) {
				return errStore
			}
		}
		return f(&s)
	})
}
func (e *Engine) statePath() string       { return filepath.Join(e.root, "deployment.json") }
func (e *Engine) genDir(id string) string { return filepath.Join(e.root, "generations", id) }
func (e *Engine) readGen(id string) (generation, error) {
	var g generation
	if !generationID.MatchString(id) {
		return g, errStore
	}
	err := loadJSON(filepath.Join(e.genDir(id), "snapshot.json"), &g)
	if err == nil && g.Versions == nil {
		return g, errStore
	}
	return g, err
}
func (e *Engine) runEntry() string { return filepath.Join(e.layout.Prefix, "control", "run.conf") }
func (e *Engine) entry(config string) error {
	path := e.runEntry()
	if config == "" {
		err := os.Remove(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errStore
		}
		return nil
	}
	id, err := nonce()
	if err != nil {
		return errStore
	}
	tmp := filepath.Join(filepath.Dir(path), "."+id)
	if os.Symlink(config, tmp) != nil {
		return errStore
	}
	defer os.Remove(tmp)
	if os.Rename(tmp, path) != nil {
		return errStore
	}
	return nil
}
func pause(ctx context.Context) bool {
	t := time.NewTimer(30 * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
