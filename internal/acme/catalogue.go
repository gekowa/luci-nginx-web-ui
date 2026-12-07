package acme

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// CleanupHistory returns references to superseded jobs with unconfirmed TXT
// cleanup. These outlive policy removal. The cursor is inclusive and only
// indexes validated archive names; never derive a directory from it.
type CleanupRef struct {
	ID    string `json:"id"`
	JobID string `json:"jobID"`
}

func (j *Jobs) CleanupHistory(first string, limit int) ([]CleanupRef, string, error) {
	dir := filepath.Join(j.root, "acme", "cleanup-history")
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", errPrivate
	}
	i := sort.Search(len(entries), func(i int) bool { return entries[i].Name() >= first })
	var out []CleanupRef
	for _, f := range entries[i:] {
		job, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok || !jobIDPattern.MatchString(job) {
			continue
		}
		if len(out) >= limit {
			return out, job, nil
		}
		var s JobStatus
		if err := load(filepath.Join(dir, f.Name()), &s); err != nil || s.JobID != job || len(s.Cleanup) == 0 {
			return nil, "", errPrivate
		}
		out = append(out, CleanupRef{s.ID, s.JobID})
	}
	return out, "", nil
}
