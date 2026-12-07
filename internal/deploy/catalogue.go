package deploy

import (
	"context"
	"errors"
	"os"
	"slices"

	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/model"
	"luci-nginx-web-ui/internal/store"
)

// Only immutable public binding IDs are cached. The draft file identity,
// revision and immutable generation names identify the inputs. Never use this cache
// for a deletion, import, publication, or any authority over a private key.
type siteIndex struct {
	draft       store.DraftIdentity
	generations []string
	sites       map[string][]string
}

func (e *Engine) catalogueSites(s *selection) (map[string][]string, error) {
	draft, err := store.NewDrafts(e.root).Identity()
	if err != nil {
		return nil, errStore
	}
	entries, err := os.ReadDir(e.genDir(""))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errStore
	}
	gens := make([]string, len(entries))
	for i, f := range entries {
		gens[i] = f.Name()
	}
	if cached := e.catalogueIndex.Load(); cached != nil && cached.draft == draft && slices.Equal(cached.generations, gens) {
		return cached.sites, nil
	}
	sites := map[string][]string{}
	n := 0
	err = e.visitReferences(s, func(site model.Site, _ bool) {
		if site.TLS {
			sites[site.CertificateID] = append(sites[site.CertificateID], site.ID)
			n++
		}
	})
	if err != nil {
		return nil, err
	}
	for id, ids := range sites {
		slices.Sort(ids)
		sites[id] = slices.Compact(ids)
	}
	if n <= 8192 && len(gens) <= 32 {
		e.catalogueIndex.Store(&siteIndex{draft, gens, sites})
	} else {
		e.catalogueIndex.Store(nil)
	}
	return sites, nil
}

// CertificateRow describes catalogue state without inventing leaf metadata.
// Unavailable identifies the immutable pool of a published but unreadable ID.
type CertificateRow struct {
	ID          string           `json:"id"`
	Material    *cert.Info       `json:"material,omitempty"`
	Unavailable cert.Environment `json:"unavailable,omitempty"`
	Sites       []string         `json:"sites"`
}

// VisitCertificatePage merges opaque policy and repository IDs first. Only
// decode a certificate when the caller has room for a fragment of that row.
// All metadata, including references, comes from the same deployment lock.
// visit must not acquire another lock or perform I/O. Its false return ends
// this page; next is the first candidate of the following distinct row.
// A continuation inside a row requires that first ID: don't touch a
// successor if the requested row disappeared.
func (e *Engine) VisitCertificatePage(ctx context.Context, first string, requireFirst bool, policyIDs []string, visit func(CertificateRow) bool) (next string, err error) {
	err = e.locked(ctx, func(s *selection) error {
		type candidate struct {
			pool    *cert.Repository
			managed bool
		}
		rows := map[string]candidate{}
		for _, id := range policyIDs {
			if id >= first {
				rows[id] = candidate{managed: true}
			}
		}
		for _, pool := range []*cert.Repository{e.repo, e.staging} {
			ids, err := pool.Candidates(first)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if e.pool(s, id) != pool {
					if pool == e.repo {
						return errStore
					}
					continue
				}
				row := rows[id]
				row.pool = pool
				rows[id] = row
			}
		}
		if _, found := rows[first]; len(rows) == 0 || requireFirst && !found {
			return nil
		}
		ids := make([]string, 0, len(rows))
		for id := range rows {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		sites, err := e.catalogueSites(s)
		if err != nil {
			return err
		}
		for i, id := range ids {
			c := rows[id]
			row := CertificateRow{ID: id, Sites: sites[id]}
			if c.pool != nil {
				version, err := c.pool.PublishedVersion(id)
				if err != nil {
					return err
				}
				if version != "" {
					info, err := c.pool.Lookup(id, version)
					if err != nil {
						row.Unavailable = s.environment(id)
					} else {
						row.Material = &info
					}
				} else if !c.managed {
					if requireFirst && id == first {
						return nil
					}
					continue
				}
			}
			if !visit(row) {
				if i+1 < len(ids) {
					next = ids[i+1]
				}
				break
			}
		}
		return nil
	})
	return
}
