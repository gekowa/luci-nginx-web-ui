package deploy

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"luci-nginx-web-ui/internal/cert"
)

// An unregistered ID is always production (including legacy IDs that happen
// to start with stg-). An immutable reservation, not a prefix or which pool
// most recently issued material, is the authority for a staging ID.
func (s *selection) environment(id string) cert.Environment {
	if env, ok := s.Pools[id]; ok {
		return env
	}
	return cert.Production
}
func (e *Engine) pool(s *selection, id string) *cert.Repository {
	if s.environment(id) == cert.Staging {
		return e.staging
	}
	return e.repo
}
func (e *Engine) NewCertificateID(ctx context.Context, env cert.Environment) (id string, err error) {
	err = e.WithUnusedCertificateID(ctx, env, func(proposed string, reserve func() error) error {
		if err := reserve(); err != nil {
			return err
		}
		id = proposed
		return nil
	})
	return
}

// WithUnusedCertificateID takes the deployment lock and performs the
// collision/reference checks before commit. The synchronous callback may
// reject the proposed ID without writing anything. Its reserve operation
// persists the environment under the SAME lock; it must not escape or take
// another deployment/queue lock.
func (e *Engine) WithUnusedCertificateID(ctx context.Context, env cert.Environment, commit func(id string, reserve func() error) error) error {
	if env != cert.Staging && env != cert.Production {
		return errors.New("invalid certificate environment")
	}
	return e.locked(ctx, func(s *selection) error {
		id, err := e.unusedCertificateID(s, env)
		if err != nil {
			return err
		}
		return commit(id, func() error { return e.reserveID(s, id, env) })
	})
}

func (e *Engine) unusedCertificateID(s *selection, env cert.Environment) (string, error) {
	n, err := nonce()
	if err != nil {
		return "", errStore
	}
	id := "prd-" + strings.TrimPrefix(n, "g-")
	if env == cert.Staging {
		id = "stg-" + strings.TrimPrefix(n, "g-")
	}
	if _, ok := s.Pools[id]; ok || len(s.Pins[id]) != 0 {
		return "", errors.New("certificate ID already reserved")
	}
	for _, p := range []*cert.Repository{e.repo, e.staging} {
		if _, err := p.Latest(id); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("cannot reserve unused certificate ID")
		}
	}
	refs, _, err := e.references(s, id)
	if err != nil {
		return "", err
	}
	if len(refs) > 0 {
		return "", errors.New("certificate ID is already referenced")
	}
	return id, nil
}

func (e *Engine) reserveID(s *selection, id string, env cert.Environment) error {
	if s.Pools == nil {
		s.Pools = map[string]cert.Environment{}
	}
	s.Pools[id] = env
	return e.persist(e.statePath(), s)
}
func (e *Engine) CertificateEnvironment(ctx context.Context, id string) (env cert.Environment, err error) {
	if !identifier.MatchString(id) {
		return "", errors.New("invalid certificate ID")
	}
	err = e.locked(ctx, func(s *selection) error { env = s.environment(id); return nil })
	return
}

// StageIssued is for the scheduler, after a durable PinCertificate, not RPC.
// The trusted account/order environment must match the ID's reservation.
func (e *Engine) StageIssued(ctx context.Context, id string, env cert.Environment, chain, key []byte, names []string, now time.Time) (m cert.Material, err error) {
	err = e.locked(ctx, func(s *selection) error {
		if env != s.environment(id) {
			return errors.New("certificate environment does not match this ID")
		}
		m, err = e.pool(s, id).StageIssued(id, chain, key, names, now)
		return err
	})
	return
}
func (e *Engine) GetCertificate(ctx context.Context, id, version string) (m cert.Material, err error) {
	err = e.locked(ctx, func(s *selection) error { m, err = e.pool(s, id).Get(id, version); return err })
	return
}
func (e *Engine) LookupCertificate(ctx context.Context, id, version string) (info cert.Info, err error) {
	err = e.locked(ctx, func(s *selection) error { info, err = e.pool(s, id).Lookup(id, version); return err })
	return
}
func (e *Engine) LatestCertificate(ctx context.Context, id string) (info cert.Info, err error) {
	err = e.locked(ctx, func(s *selection) error { info, err = e.pool(s, id).Latest(id); return err })
	return
}
func (e *Engine) ListCertificates(ctx context.Context) (out []cert.Info, err error) {
	err = e.locked(ctx, func(s *selection) error {
		var err error
		out, err = e.repo.List()
		if err != nil {
			return err
		}
		for _, i := range out {
			if s.environment(i.ID) != cert.Production {
				return errStore
			}
		}
		staged, err := e.staging.List()
		if err != nil {
			return err
		}
		for _, i := range staged {
			if s.environment(i.ID) == cert.Staging {
				out = append(out, i)
			}
		}
		slices.SortFunc(out, func(a, b cert.Info) int { return strings.Compare(a.ID, b.ID) })
		return nil
	})
	return
}
