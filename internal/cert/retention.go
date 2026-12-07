package cert

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Retain is called under the deployment lock, after collecting all reference
// sets. Keep the per-ID directory inode even on deletion: competing stagers
// lock that same inode. A version disappears atomically before removing PEMs.
// keepLatest preserves the repository's newest (draft/import) version.
func (r *Repository) Retain(id string, versions map[string]bool, keepLatest bool) error {
	if !idPattern.MatchString(id) {
		return errID
	}
	d, err := r.dir(false, id)
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return errStorage
	}
	latest, _, err := r.newest(d)
	if err != nil {
		return err
	}
	if latest == "" && !keepLatest {
		return os.ErrNotExist
	}
	entries, err := os.ReadDir(d.Name())
	if err != nil {
		return errStorage
	}
	changed := false
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".stage-") {
			changed = true
			if err := os.RemoveAll(filepath.Join(d.Name(), name)); err != nil {
				return errStorage
			}
			continue
		}
		if versions[name] || keepLatest && name == latest {
			continue
		}
		changed = true
		path := filepath.Join(d.Name(), name)
		trash := filepath.Join(d.Name(), ".stage-gc-"+name)
		if err = os.Rename(path, trash); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errStorage
		}
		if err = os.RemoveAll(trash); err != nil {
			return errStorage
		}
	}
	if changed && d.Sync() != nil {
		return errStorage
	}
	return nil
}

// Collect preserves the newest version, the deployment's immutable versions
// and every version of IDs pinned by unfinished certificate jobs.
func (r *Repository) Collect(keep, pins map[string]map[string]bool) error {
	d, err := r.dir(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return errStorage
	}
	for _, entry := range entries {
		id := entry.Name()
		if len(pins[id]) == 0 {
			if err := r.Retain(id, keep[id], true); err != nil {
				return err
			}
		}
	}
	return nil
}
