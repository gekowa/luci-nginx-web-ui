package store

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"luci-nginx-web-ui/internal/model"
)

var ErrConflict = errors.New("draft revision conflict")

type Snapshot struct {
	Revision uint64       `json:"revision"`
	Config   model.Config `json:"config"`
}

type Drafts struct{ dir string }

// NewDrafts uses the plugin's private persistent directory. Only Save creates it.
func NewDrafts(dir string) *Drafts {
	if dir != "" {
		dir = filepath.Clean(dir)
	}
	return &Drafts{dir: dir}
}

func (d *Drafts) openPrivateDir(created bool) (*os.File, error) {
	f, err := os.OpenFile(d.dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	// Only the creator may clear a mode bit inherited from the parent.
	if created {
		if err := f.Chmod(0700); err != nil {
			f.Close()
			return nil, err
		}
	}
	info, err := f.Stat()
	if err == nil && (info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid())) {
		err = errors.New("draft directory must be owned by this user with mode 0700")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (d *Drafts) Load() (Snapshot, error) {
	return d.snapshot(nil)
}

// DraftIdentity identifies the file and revision backing cached site bindings.
// The revision distinguishes successive saves even if the inode is reused.
type DraftIdentity struct {
	device, inode, revision uint64
	size                    int64
	mode                    os.FileMode
	mtime                   time.Time
}

func (d *Drafts) Identity() (DraftIdentity, error) {
	var id DraftIdentity
	s, err := d.snapshot(&id)
	id.revision = s.Revision
	return id, err
}

func (d *Drafts) snapshot(id *DraftIdentity) (Snapshot, error) {
	dir, err := d.openPrivateDir(false)
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{Config: model.DefaultConfig()}, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	defer dir.Close()
	return d.readSnapshot(id)
}

func (d *Drafts) readSnapshot(id *DraftIdentity) (Snapshot, error) {
	f, err := os.Open(filepath.Join(d.dir, "draft.json"))
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{Config: model.DefaultConfig()}, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	defer f.Close()
	if id != nil {
		info, err := f.Stat()
		if err != nil {
			return Snapshot{}, err
		}
		st := info.Sys().(*syscall.Stat_t)
		*id = DraftIdentity{device: uint64(st.Dev), inode: uint64(st.Ino), size: info.Size(), mode: info.Mode(), mtime: info.ModTime()}
		// Save encodes Snapshot.Revision first. Reordered objects accepted
		// by Load still work through the regular validated decode below.
		dec := json.NewDecoder(f)
		if start, _ := dec.Token(); start == json.Delim('{') {
			if key, _ := dec.Token(); key == "revision" {
				var rev uint64
				if err := dec.Decode(&rev); err == nil && rev != 0 {
					return Snapshot{Revision: rev}, nil
				}
			}
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return Snapshot{}, err
		}
	}
	var snap Snapshot
	dec := json.NewDecoder(f)
	if err := model.DecodeObject(dec, &snap); err != nil {
		return Snapshot{}, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return Snapshot{}, errors.New("trailing content in draft")
	}
	if snap.Revision == 0 {
		return Snapshot{}, errors.New("invalid persisted draft revision")
	}
	if err := model.Validate(snap.Config); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

func (d *Drafts) Save(expected uint64, c model.Config) (Snapshot, error) {
	if err := os.MkdirAll(filepath.Dir(d.dir), 0700); err != nil {
		return Snapshot{}, err
	}
	mkdirErr := os.Mkdir(d.dir, 0700)
	if mkdirErr != nil && !errors.Is(mkdirErr, os.ErrExist) {
		return Snapshot{}, mkdirErr
	}
	// The directory inode remains stable when the draft is replaced. Locking it
	// serializes compare-and-swap across handles and processes; close unlocks.
	dir, err := d.openPrivateDir(mkdirErr == nil)
	if err != nil {
		return Snapshot{}, err
	}
	defer dir.Close()
	for {
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return Snapshot{}, err
	}
	old, err := d.readSnapshot(nil)
	if err != nil {
		return Snapshot{}, err
	}
	if old.Revision != expected {
		return Snapshot{}, ErrConflict
	}
	if expected == math.MaxUint64 {
		return Snapshot{}, errors.New("draft revision exhausted")
	}
	if err := model.Validate(c); err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{Revision: expected + 1, Config: c.Canonical()}
	tmp, err := os.CreateTemp(d.dir, ".draft-*")
	if err != nil {
		return Snapshot{}, err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(snap)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return Snapshot{}, err
	}
	if closeErr != nil {
		return Snapshot{}, closeErr
	}
	if err := os.Rename(tmp.Name(), filepath.Join(d.dir, "draft.json")); err != nil {
		return Snapshot{}, err
	}
	if err := dir.Sync(); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}
