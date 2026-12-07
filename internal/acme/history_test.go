package acme

import (
	"fmt"
	"testing"
	"time"
)

func TestRenewalEventHistory(t *testing.T) {
	j := &Jobs{now: time.Now}
	event := entry{JobStatus: JobStatus{ID: "cert", JobID: "j00000000000000000000000000000001", Action: Renew, Phase: Pending, Version: "v1", Diagnostic: "deployment", Cleanup: []string{"challenge"}}}
	j.recordEvent(event)
	j.recordEvent(event)
	for i := 0; i < 200; i++ {
		other := event
		other.ID = "other"
		other.JobID = fmt.Sprintf("j%032x", i+2)
		j.recordEvent(other)
	}
	rows := j.RecentEvents("cert", 100)
	if len(rows) != 1 || rows[0].Issuance != "succeeded" || rows[0].Deployment != "failed" || rows[0].Cleanup == "succeeded" {
		t.Fatal(rows)
	}
	if len(j.RecentEvents("", 100)) != 100 {
		t.Fatal("unbounded history")
	}
	broken := &Jobs{root: t.TempDir(), now: time.Now}
	q := queue{Jobs: map[string]entry{event.JobID: event}, changedJob: event.JobID}
	if err := broken.persist(q); err == nil || len(broken.RecentEvents("", 100)) != 0 {
		t.Fatal("journal failure produced an event")
	}
	for i := 0; i < eventCapacity; i++ {
		other := event
		other.ID = "other"
		other.JobID = fmt.Sprintf("j%032x", i+500)
		j.recordEvent(other)
	}
	if len(j.RecentEvents("cert", 1)) != 0 {
		t.Fatal("expired event retained")
	}
	newest := j.RecentEvents("", 1)
	if newest[0].JobID != fmt.Sprintf("j%032x", eventCapacity-1+500) {
		t.Fatal("ring newest incorrect", newest)
	}
}
