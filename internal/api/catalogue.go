package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"luci-nginx-web-ui/internal/acme"
	"luci-nginx-web-ui/internal/deploy"
)

// A row carries at most 100 policy names (253 bytes), 100 cleanup names
// (269 bytes), 128 certificate SANs (253 bytes) and 128 site IDs (64 bytes).
// Four such rows, including blobmsg headers/padding, fit well below 1 MiB.
// Unlike policy names, imported SANs and site references have no count bound:
// page those fields within an ID rather than truncating or dropping the row.
const rowsPerPage = 4
const detailChunk = 128

type certRow struct {
	deploy.CertificateRow
	Policy           *acme.Policy  `json:"policy,omitempty"`
	Job              response      `json:"job,omitempty"`
	Actions          []acme.Action `json:"actions,omitempty"`
	AutomaticRetryAt *time.Time    `json:"automaticRetryAt,omitempty"`
	DetailOffset     int           `json:"detailOffset,omitempty"`
}

func portion(xs []string, offset int) []string {
	start := min(offset, len(xs))
	return xs[start:min(start+detailChunk, len(xs))]
}

// Version identifies immutable material, fingerprint covers reimport after
// removal, and the sorted references and public policy/job complete the row.
func rowRevision(row deploy.CertificateRow, p *acme.Policy) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	if v := row.Material; v != nil {
		_ = enc.Encode([2]string{v.Version, v.Fingerprint})
	} else if row.Unavailable != "" {
		_ = enc.Encode(row.Unavailable)
	}
	for _, site := range row.Sites {
		_ = enc.Encode(site)
	}
	if p != nil {
		_ = enc.Encode(p)
		_ = enc.Encode(p.CurrentJob)
		_ = enc.Encode(p.RetryDeployment)
		_ = enc.Encode(p.AutomaticRetryAt)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (m *manager) certificates(ctx context.Context, cursor string) response {
	var id, history, revision string
	var offset int
	switch {
	case cursor == "":
	case strings.HasPrefix(cursor, "h:"):
		history = strings.TrimPrefix(cursor, "h:")
		if !jobPattern.MatchString(history) {
			return invalid()
		}
	case strings.HasPrefix(cursor, "c:"):
		var number string
		var ok bool
		id, number, ok = strings.Cut(cursor[2:], ":")
		number, rev, tagged := strings.Cut(number, ":")
		n, err := strconv.ParseUint(number, 10, 31)
		if !ok || !idPattern.MatchString(id) || err != nil || n%detailChunk != 0 || (n > 0) != tagged {
			return invalid()
		}
		offset = int(n)
		if tagged {
			if len(rev) != 2*sha256.Size {
				return invalid()
			}
			if _, err := hex.DecodeString(rev); err != nil {
				return invalid()
			}
			revision = rev
		}
	default:
		return invalid()
	}
	out := make([]certRow, 0, rowsPerPage)
	r := response{"ok": true, "certificates": out}
	if history == "" {
		next, err := m.jobs.Catalogue(ctx, id, revision != "", func(entry deploy.CertificateRow, p *acme.Policy) bool {
			if revision != "" {
				if revision != rowRevision(entry, p) {
					return false
				}
				revision = ""
			}
			if entry.Sites == nil {
				entry.Sites = []string{}
			}
			for {
				row := certRow{CertificateRow: entry, DetailOffset: offset}
				row.Sites = portion(entry.Sites, offset)
				more := len(entry.Sites) > offset+detailChunk
				if v := entry.Material; v != nil {
					i := *v
					i.Names = portion(v.Names, offset)
					row.Material = &i
					more = more || len(v.Names) > offset+detailChunk
				}
				if p != nil {
					row.Policy = p
					row.Job = jobResponse(p.CurrentJob)
					row.AutomaticRetryAt = p.AutomaticRetryAt
					if p.RetryDeployment {
						row.Actions = append(row.Actions, acme.Deploy)
					}
					if entry.Unavailable == "" && (p.CurrentJob.Phase == acme.Deployed || p.CurrentJob.Phase == acme.Failed) {
						if entry.Material == nil {
							row.Actions = append(row.Actions, acme.Issue)
						} else {
							row.Actions = append(row.Actions, acme.Renew)
						}
					}
				}
				out = append(out, row)
				if !more {
					offset = 0
					return len(out) < rowsPerPage
				}
				offset += detailChunk
				if len(out) == rowsPerPage {
					r["nextCursor"] = "c:" + entry.ID + ":" + strconv.Itoa(offset) + ":" + rowRevision(entry, p)
					return false
				}
			}
		})
		if err != nil {
			return done(err)
		}
		if revision != "" {
			return failure("stale-cursor", "certificate row changed; refresh the certificate list")
		}
		if _, within := r["nextCursor"]; within || next != "" {
			if !within {
				r["nextCursor"] = "c:" + next + ":0"
			}
			r["certificates"] = out
			return r
		}
	}
	r["certificates"] = out
	warnings, next, err := m.jobs.CleanupHistory(history, rowsPerPage-len(out))
	if err != nil {
		return done(err)
	}
	if len(warnings) > 0 {
		r["cleanupJobs"] = warnings
	}
	if next != "" {
		r["nextCursor"] = "h:" + next
	}
	return r
}
