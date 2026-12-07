// Package cert stores validated, immutable server certificates. A repository
// is bound to one CA environment; nothing staged here is implicitly deployed.
package cert

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Environment string

const (
	Production Environment = "production"
	Staging    Environment = "staging"
)

type Source string

const (
	Imported Source = "import"
	ACME     Source = "acme"
)

// Material is only for trusted internal consumers (renderer and deployment).
// In particular, serializing it must never disclose filesystem paths.
type Material struct {
	ID, Version, ChainPath, KeyPath string `json:"-"`
}

// Info is the public description of one validated version, not a deployment
// status. Times, fingerprint and DNS names describe the actual leaf certificate.
type Info struct {
	ID            string      `json:"id"`
	Version       string      `json:"version"`
	Environment   Environment `json:"environment"`
	Source        Source      `json:"source"`
	Names         []string    `json:"names"`
	NotBefore     time.Time   `json:"notBefore"`
	NotAfter      time.Time   `json:"notAfter"`
	ChainNotAfter time.Time   `json:"-"` // earliest expiry in this immutable chain, not the public leaf expiry
	Fingerprint   string      `json:"fingerprint"`
}

type Repository struct {
	root string
	env  Environment
}

var (
	idPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	versionPattern = regexp.MustCompile(`^(production|staging)-([0-9a-f]{16})-(import|acme)-[0-9a-f]{64}$`)
	errID          = errors.New("invalid certificate ID")
	errVersion     = errors.New("invalid certificate version")
	errStorage     = errors.New("cannot access private certificate repository")
)

// NewRepository takes the same plugin-private persistent root as store.NewDrafts.
// Its parent is trusted; the root and every component below it are checked.
// Merely opening or querying a repository creates no files.
func NewRepository(root string, env Environment) (*Repository, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) == "/" || (env != Production && env != Staging) {
		return nil, errors.New("invalid certificate repository configuration")
	}
	return &Repository{root: filepath.Clean(root), env: env}, nil
}

// Never put OS paths or data from an uploaded key/chain in returned errors.
func storageError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	return errStorage
}

func openPrivate(path string, dir, created bool) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	mode := os.FileMode(0600)
	if dir {
		flags |= syscall.O_DIRECTORY
		mode = os.ModeDir | 0700
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, storageError(err)
	}
	// Only the creator may strip inherited bits, e.g. setgid on Linux.
	if created {
		if err := f.Chmod(mode.Perm()); err != nil {
			f.Close()
			return nil, errStorage
		}
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode() != mode || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || (!dir && fi.Sys().(*syscall.Stat_t).Nlink != 1) {
		f.Close()
		return nil, errStorage
	}
	return f, nil
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return errStorage
	}
	defer d.Close()
	if d.Sync() != nil {
		return errStorage
	}
	return nil
}

// dir opens one directory at a time. Each subsequent pathname lookup is
// beneath a previously checked owner-only directory. The caller owns the
// final handle; flock on this stable inode also works across processes.
func (r *Repository) dir(create bool, tail ...string) (*os.File, error) {
	path := r.root
	parts := append([]string{"", "certificates", string(r.env)}, tail...)
	for i, part := range parts {
		path = filepath.Join(path, part)
		created := false
		if create {
			err := os.Mkdir(path, 0700)
			if err != nil && !errors.Is(err, os.ErrExist) {
				return nil, storageError(err)
			}
			created = err == nil
		}
		d, err := openPrivate(path, true, created)
		if err != nil {
			return nil, err
		}
		if created {
			if err := syncDirectory(filepath.Dir(path)); err != nil {
				d.Close()
				return nil, err
			}
		}
		if i == len(parts)-1 {
			return d, nil
		}
		d.Close()
	}
	panic("empty private root")
}

func (r *Repository) version(v string) (uint64, Source, error) {
	p := versionPattern.FindStringSubmatch(v)
	if p == nil || p[1] != string(r.env) {
		return 0, "", errVersion
	}
	n, _ := strconv.ParseUint(p[2], 16, 64)
	if n == 0 {
		return 0, "", errVersion
	}
	return n, Source(p[3]), nil
}

func (r *Repository) newest(d *os.File) (string, uint64, error) {
	entries, err := d.ReadDir(-1)
	if err != nil {
		return "", 0, errStorage
	}
	var version string
	var highest uint64
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".stage-") {
			continue // incomplete directory from an interrupted stage, never published
		}
		n, _, err := r.version(entry.Name())
		if err != nil || !entry.IsDir() || n == highest {
			return "", 0, errStorage
		}
		if n > highest {
			version, highest = entry.Name(), n
		}
	}
	return version, highest, nil
}

func writePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errStorage
	}
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errStorage
	}
	return nil
}

func paths(id, version, dir string) Material {
	return Material{ID: id, Version: version, ChainPath: filepath.Join(dir, "chain.pem"), KeyPath: filepath.Join(dir, "key.pem")}
}

// Stage imports administrator-supplied material. Names are all requested
// certificate/assigned site names; an unbound import may have no assigned names.
func (r *Repository) Stage(id string, chain, key []byte, names []string, now time.Time) (Material, error) {
	return r.stage(id, Imported, chain, key, names, now)
}

// StageIssued stores an ACME result in this repository's environment. The ACME
// client, not the certificate subject or issuer text, determines provenance.
func (r *Repository) StageIssued(id string, chain, key []byte, names []string, now time.Time) (Material, error) {
	if len(names) == 0 {
		return Material{}, errNames
	}
	return r.stage(id, ACME, chain, key, names, now)
}

func (r *Repository) stage(id string, source Source, chain, key []byte, names []string, now time.Time) (Material, error) {
	if !idPattern.MatchString(id) {
		return Material{}, errID
	}
	if err := r.validateMaterial(source, chain, key, names, now); err != nil {
		return Material{}, err
	}
	d, err := r.dir(true, id)
	if err != nil {
		return Material{}, err
	}
	defer d.Close()
	for {
		err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return Material{}, errStorage
	}
	_, last, err := r.newest(d)
	if err != nil || last == math.MaxUint64 {
		return Material{}, errStorage
	}
	v := fmt.Sprintf("%s-%016x-%s-%x", r.env, last+1, source, sha256.Sum256(chain))
	tmp, err := os.MkdirTemp(d.Name(), ".stage-")
	if err != nil {
		return Material{}, errStorage
	}
	defer os.RemoveAll(tmp)
	staged, err := openPrivate(tmp, true, true)
	if err != nil {
		return Material{}, err
	}
	defer staged.Close()
	m := paths(id, v, tmp)
	if err := writePrivate(m.ChainPath, chain); err != nil {
		return Material{}, err
	}
	if err := writePrivate(m.KeyPath, key); err != nil {
		return Material{}, err
	}
	if err := staged.Sync(); err != nil {
		return Material{}, errStorage
	}
	dest := filepath.Join(d.Name(), v)
	if err := os.Rename(tmp, dest); err != nil {
		return Material{}, errStorage
	}
	if err := d.Sync(); err != nil {
		return Material{}, errStorage
	}
	return paths(id, v, dest), nil
}

// Get locates an exact immutable version. Reading an old version for inspection
// does not require that it be within its validity period; use Resolve to deploy.
func (r *Repository) Get(id, version string) (Material, error) {
	if !idPattern.MatchString(id) {
		return Material{}, errID
	}
	if _, _, err := r.version(version); err != nil {
		return Material{}, err
	}
	d, err := r.dir(false, id, version)
	if err != nil {
		return Material{}, err
	}
	defer d.Close()
	m := paths(id, version, d.Name())
	for _, path := range []string{m.ChainPath, m.KeyPath} {
		f, err := openPrivate(path, false, false)
		if err != nil {
			return Material{}, err
		}
		f.Close()
	}
	return m, nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
	f, err := openPrivate(path, false, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errStorage
	}
	return data, nil
}

// Resolve checks an existing version against all current sites and time, e.g.
// on re-enable after a replacement or expiry. Does not publish anything.
func (r *Repository) Resolve(id, version string, names []string, now time.Time) (Material, error) {
	m, err := r.Get(id, version)
	if err != nil {
		return Material{}, err
	}
	chain, err := readPrivate(m.ChainPath, maxChainBytes)
	if err != nil {
		return Material{}, err
	}
	key, err := readPrivate(m.KeyPath, maxKeyBytes)
	if err != nil {
		return Material{}, err
	}
	_, source, _ := r.version(version) // Get already checked this version.
	if err := r.validateMaterial(source, chain, key, names, now); err != nil {
		return Material{}, err
	}
	return m, nil
}

// Lookup describes the specified version, including an older or expired one.
func (r *Repository) Lookup(id, version string) (Info, error) {
	m, err := r.Get(id, version)
	if err != nil {
		return Info{}, err
	}
	data, err := readPrivate(m.ChainPath, maxChainBytes)
	if err != nil {
		return Info{}, err
	}
	certs, err := parseChain(data)
	if err != nil {
		return Info{}, err
	}
	leaf := certs[0]
	_, source, _ := r.version(version)
	fingerprint := sha256.Sum256(leaf.Raw)
	expires := leaf.NotAfter
	for _, issuer := range certs[1:] {
		if issuer.NotAfter.Before(expires) {
			expires = issuer.NotAfter
		}
	}
	return Info{ID: id, Version: version, Source: source, Environment: r.env, Names: leaf.DNSNames, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, ChainNotAfter: expires, Fingerprint: hex.EncodeToString(fingerprint[:])}, nil
}

// PublishedVersion returns the newest immutable directory name without
// opening its PEMs. An existing ID directory may have no published version.
func (r *Repository) PublishedVersion(id string) (string, error) {
	if !idPattern.MatchString(id) {
		return "", errID
	}
	d, err := r.dir(false, id)
	if err != nil {
		return "", err
	}
	defer d.Close()
	v, _, err := r.newest(d)
	return v, err
}

// Latest selects by publication order, not certificate expiry, mtime or clock.
func (r *Repository) Latest(id string) (Info, error) {
	info, err := r.Published(id)
	if err != nil {
		return Info{}, err
	}
	if info == nil {
		return Info{}, os.ErrNotExist
	}
	return *info, nil
}

// Published distinguishes an empty/interrupted first staging directory from
// an unreadable published version (which is an error, never an absent leaf).
func (r *Repository) Published(id string) (*Info, error) {
	v, err := r.PublishedVersion(id)
	if err != nil || v == "" {
		return nil, err
	}
	i, err := r.Lookup(id, v)
	if err != nil {
		return nil, err
	}
	return &i, nil
}

// List returns public metadata for the latest published version of each ID in
// this environment, sorted by ID. No deployment state or key paths are exposed.
func (r *Repository) List() ([]Info, error) {
	ids, err := r.Candidates("")
	if err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(ids))
	for _, id := range ids {
		i, err := r.Published(id)
		if err != nil {
			return nil, err
		}
		if i != nil {
			out = append(out, *i)
		}
	}
	return out, nil
}

// Candidates lists only directory names. It never opens a key, version or PEM.
func (r *Repository) Candidates(first string) ([]string, error) {
	d, err := r.dir(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer d.Close()
	entries, err := os.ReadDir(d.Name())
	if err != nil {
		return nil, errStorage
	}
	var ids []string
	for _, entry := range entries {
		id := entry.Name()
		if id < first {
			continue
		}
		if !idPattern.MatchString(id) {
			return nil, errID
		}
		ids = append(ids, id)
	}
	return ids, nil
}
