package deploy

import (
	"context"
	"errors"
	"os"
	"slices"

	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/store"
)

// PinCertificate protects every version of an ID during an issuance/import
// job, including the gap between repository.StageIssued and job persistence.
// Use a durable job ID and call before staging; repeated pin/unpin is safe.
// Neither the lock nor a file descriptor is held while waiting for DNS.
func (e *Engine) PinCertificate(ctx context.Context, id, job string) error {
	return e.pin(ctx, id, job, true)
}
func (e *Engine) UnpinCertificate(ctx context.Context, id, job string) error {
	return e.pin(ctx, id, job, false)
}
func (e *Engine) pin(ctx context.Context, id, job string, pin bool) error {
	if !identifier.MatchString(id) || !identifier.MatchString(job) {
		return errors.New("invalid certificate or job ID")
	}
	return e.locked(ctx, func(s *selection) error {
		if pin {
			if s.Pins == nil {
				s.Pins = map[string]map[string]bool{}
			}
			if s.Pins[id] == nil {
				s.Pins[id] = map[string]bool{}
			}
			s.Pins[id][job] = true
		} else {
			delete(s.Pins[id], job)
			if len(s.Pins[id]) == 0 {
				delete(s.Pins, id)
			}
		}
		if err := e.persist(e.statePath(), s); err != nil {
			return err
		}
		if !pin {
			return e.pruneCertificate(s, id)
		}
		return nil
	})
}
func (e *Engine) eachGen(f func(string, generation) error) error {
	entries, err := os.ReadDir(e.genDir(""))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errStore
	}
	for _, entry := range entries {
		g, err := e.readGen(entry.Name())
		if err != nil {
			return errStore
		}
		if err = f(entry.Name(), g); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) pruneCertificate(s *selection, id string) error {
	if len(s.Pins[id]) != 0 {
		return nil
	}
	versions := map[string]bool{}
	err := e.eachGen(func(_ string, g generation) error {
		if v := g.Versions[id]; v != "" {
			versions[v] = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	err = e.pool(s, id).Retain(id, versions, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Inspect also interrupted, potentially live candidates until reconciliation.
func (e *Engine) references(sel *selection, id string) (sites, names []string, err error) {
	if !identifier.MatchString(id) {
		return nil, nil, errors.New("invalid certificate ID")
	}
	err = e.visitReferences(sel, func(site model.Site, includeNames bool) {
		if site.TLS && site.CertificateID == id {
			sites = append(sites, site.ID)
			if includeNames {
				names = append(names, site.Domains...)
			}
		}
	})
	slices.Sort(sites)
	slices.Sort(names)
	return slices.Compact(sites), slices.Compact(names), err
}

func (e *Engine) visitReferences(sel *selection, add func(model.Site, bool)) error {
	d, err := store.NewDrafts(e.root).Load()
	if err != nil {
		return errors.New("cannot establish draft certificate references")
	}
	for _, site := range d.Config.Sites {
		add(site, true)
	}
	return e.eachGen(func(gen string, g generation) error {
		for _, site := range g.Config.Sites {
			add(site, gen == sel.Active && site.Enabled)
		}
		return nil
	})
}

// CertificateReferences supplies public site IDs and names for import checks.
func (e *Engine) CertificateReferences(ctx context.Context, id string) (sites, names []string, err error) {
	err = e.locked(ctx, func(s *selection) error { var er error; sites, names, er = e.references(s, id); return er })
	return
}
func (e *Engine) RemoveCertificate(ctx context.Context, id string) (sites []string, err error) {
	err = e.locked(ctx, func(s *selection) error {
		var er error
		sites, _, er = e.references(s, id)
		if er != nil {
			return er
		}
		if len(sites) > 0 {
			return errors.New("certificate is referenced by sites")
		}
		if len(s.Pins[id]) > 0 {
			return errors.New("certificate is referenced by a pending job")
		}
		return e.pool(s, id).Retain(id, nil, false)
	})
	return
}
func (e *Engine) collect(s *selection) error {
	keep := map[string]map[string]bool{}
	// Establish both pin sets before removing anything. A missing rollback
	// manifest is not permission to delete its key material.
	for _, id := range []string{s.Active, s.Previous} {
		if id == "" {
			continue
		}
		g, err := e.readGen(id)
		if err != nil {
			return errCleanup
		}
		for cert, v := range g.Versions {
			if keep[cert] == nil {
				keep[cert] = map[string]bool{}
			}
			keep[cert][v] = true
		}
	}
	entries, err := os.ReadDir(e.genDir(""))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errCleanup
	}
	for _, entry := range entries {
		id := entry.Name()
		if !generationID.MatchString(id) {
			return errCleanup
		}
		if id != s.Active && id != s.Previous {
			if err := os.RemoveAll(e.genDir(id)); err != nil {
				return errCleanup
			}
		}
	}
	if err := syncDir(e.genDir("")); err != nil {
		return errCleanup
	}
	if err := e.repo.Collect(keep, s.Pins); err != nil {
		return errCleanup
	}
	if err := e.staging.Collect(keep, s.Pins); err != nil {
		return errCleanup
	}
	return nil
}
