// Package acme coordinates private DNS-01 orders for the plugin only.
package acme

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

type Provider string

const (
	Tencent Provider = "tencent"
	Legacy  Provider = "dnspod"
)

type Credentials struct {
	Provider  Provider `json:"provider"`
	Email     string   `json:"email"`
	Terms     bool     `json:"terms"`
	SecretID  string   `json:"secretId,omitempty"`
	SecretKey string   `json:"secretKey,omitempty"`
	TokenID   string   `json:"tokenId,omitempty"`
	TokenKey  string   `json:"tokenKey,omitempty"`
}

var ErrBusy = errors.New("certificate operation in progress")
var errPrivate = errors.New("private ACME storage unavailable")
var errCredentials = errors.New("invalid or unavailable DNS credentials")
var tokenPart = regexp.MustCompile(`^[A-Za-z0-9_+=/.-]{1,256}$`)
var digits = regexp.MustCompile(`^[0-9]{1,20}$`)
var address = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$`)

func (c Credentials) valid() bool {
	a, e := mail.ParseAddress(c.Email)
	if !c.Terms || len(c.Email) > 254 || !address.MatchString(c.Email) || e != nil || a.Address != c.Email {
		return false
	}
	switch c.Provider {
	case Tencent:
		return tokenPart.MatchString(c.SecretID) && tokenPart.MatchString(c.SecretKey) && c.TokenID == "" && c.TokenKey == ""
	case Legacy:
		return digits.MatchString(c.TokenID) && tokenPart.MatchString(c.TokenKey) && c.SecretID == "" && c.SecretKey == ""
	}
	return false
}

// root is an installation path. Check each private component before using it.
func directory(root string, parts ...string) (string, error) {
	p := root
	for i := 0; i <= len(parts); i++ {
		if i > 0 {
			p = filepath.Join(p, parts[i-1])
		}
		e := os.Mkdir(p, 0700)
		if e != nil && !os.IsExist(e) {
			return "", errPrivate
		}
		s, e := os.Lstat(p)
		if e != nil || s.Mode() != os.ModeDir|0700 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return "", errPrivate
		}
	}
	return p, nil
}
func syncDir(dir string) error {
	f, e := os.Open(dir)
	if e != nil {
		return errPrivate
	}
	defer f.Close()
	if f.Sync() != nil {
		return errPrivate
	}
	return nil
}
func atomicFile(p string, b []byte) error {
	dir := filepath.Dir(p)
	f, e := os.CreateTemp(dir, ".private-")
	if e != nil {
		return errPrivate
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil || ce != nil || os.Rename(f.Name(), p) != nil {
		return errPrivate
	}
	return syncDir(dir)
}

const maxStateBytes = 8 << 20

func save(p string, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > maxStateBytes {
		return errPrivate
	}
	return atomicFile(p, b)
}
func privateRegular(s fs.FileInfo, maxSize int64) bool {
	return s.Mode().IsRegular() && s.Mode().Perm()&0077 == 0 &&
		s.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid()) && s.Size() <= maxSize
}

func privateFile(p string, n int64) ([]byte, error) {
	f, e := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(e, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	if e != nil {
		return nil, errPrivate
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !privateRegular(s, n) {
		return nil, errPrivate
	}
	b, e := io.ReadAll(io.LimitReader(f, n+1))
	if e != nil || int64(len(b)) > n {
		return nil, errPrivate
	}
	return b, nil
}
func load(p string, v any) error {
	b, e := privateFile(p, maxStateBytes)
	if e != nil {
		return e
	}
	if json.Unmarshal(b, v) != nil {
		return errPrivate
	}
	return nil
}
func lease(dir string) (*os.File, error) {
	f, e := os.Open(dir)
	if e != nil {
		return nil, errPrivate
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		if errors.Is(e, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, errPrivate
	}
	return f, nil
}
func credentialPath(root string) string {
	return filepath.Join(root, "acme", "credentials", "current.json")
}

// Presence is enough to rule out an automatic DNS order after removal.
// Catalogue reads must never open the secret; only the worker validates it.
func credentialsPresent(root string) bool {
	s, err := os.Lstat(credentialPath(root))
	return err == nil && privateRegular(s, maxStateBytes) && s.Size() > 0
}

func loadCredentials(root string) (Credentials, error) {
	var c Credentials
	if load(credentialPath(root), &c) != nil || !c.valid() {
		return Credentials{}, errCredentials
	}
	return c, nil
}
func (j *Jobs) SetCredentials(c Credentials) error {
	if !c.valid() {
		return errCredentials
	}
	return j.rotate(&c)
}
func (j *Jobs) RemoveCredentials() error { return j.rotate(nil) }
func (j *Jobs) rotate(c *Credentials) error {
	dir, e := directory(j.root, "acme")
	if e != nil {
		return e
	}
	f, e := lease(dir)
	if e != nil {
		return e
	}
	defer f.Close() // Do not leave an old acme.sh mutable account setting or its backup usable.
	for _, env := range []string{"production", "staging"} {
		p := filepath.Join(dir, env)
		e = filepath.WalkDir(p, func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			n := d.Name()
			if !d.IsDir() && (n == "account.conf" || strings.HasPrefix(n, "account.conf.") || n == "account.conf~") {
				if e = os.Remove(path); e != nil {
					return e
				}
				return syncDir(filepath.Dir(path))
			}
			return nil
		})
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			return errPrivate
		}
	}
	// A power loss before atomic rename can leave a private temporary copy.
	// Credentials have their own directory so rotation cannot race unrelated
	// journal writers when removing those abandoned copies.
	private, e := directory(j.root, "acme", "credentials")
	if e != nil {
		return e
	}
	copies, e := os.ReadDir(private)
	if e != nil {
		return errPrivate
	}
	for _, copy := range copies {
		if strings.HasPrefix(copy.Name(), ".private-") && os.Remove(filepath.Join(private, copy.Name())) != nil {
			return errPrivate
		}
	}
	p := filepath.Join(private, "current.json")
	if c != nil {
		return save(p, c)
	}
	if e = os.Remove(p); e != nil && !os.IsNotExist(e) {
		return errPrivate
	}
	return syncDir(private)
}
