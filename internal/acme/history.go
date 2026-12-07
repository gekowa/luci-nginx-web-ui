package acme

import (
	"time"
)

type JobEvent struct {
	Time        time.Time  `json:"time"`
	ID          string     `json:"id"`
	JobID       string     `json:"jobID"`
	Action      Action     `json:"action"`
	Phase       Phase      `json:"phase"`
	Issuance    string     `json:"issuance"`
	Deployment  string     `json:"deployment"`
	Cleanup     string     `json:"cleanup"`
	Diagnostic  string     `json:"diagnostic,omitempty"`
	NextAttempt *time.Time `json:"nextAttempt,omitempty"`
}

const eventCapacity = 512

// Called under Jobs.mu, only after a successful durable transition. Never retain raw diagnostics or challenge data.
func (j *Jobs) recordEvent(s entry) {
	e := JobEvent{ID: s.ID, JobID: s.JobID, Action: s.Action, Phase: s.Phase, Issuance: "unknown", Deployment: "unknown", Cleanup: "unknown"}
	switch s.Action {
	case Issue, Renew, Deploy:
	default:
		return
	}
	switch s.Phase {
	case Queued, Issuing, Pending, Deployed, Failed:
	default:
		return
	}
	switch s.Diagnostic {
	case "deployment", "certificate-expired", "certificate-validation", "interrupted-order", "acme-client", "acme-skipped", "dns-authentication", "dns-propagation", "dns-provider", "ca-rate-limit", "certificate-output":
		e.Diagnostic = s.Diagnostic
	case "":
	default:
		e.Diagnostic = "operation-failed"
	}
	if s.Version != "" {
		e.Issuance = "succeeded"
		e.Deployment = "pending"
	} else if s.Received != "" {
		e.Deployment = "pending" // Downloaded, but local validation has not confirmed the material.
	} else if s.Phase == Queued || s.Phase == Issuing {
		e.Issuance = "pending"
	} else if s.Phase == Failed && s.Diagnostic != "interrupted-order" {
		e.Issuance = "failed"
	}
	if s.Phase == Deployed {
		e.Action = Deploy
		if s.liveDeployment {
			e.Deployment = "succeeded"
		} else {
			e.Deployment = "unknown"
			e.Diagnostic = "no-live-binding"
		}
	} else if s.Diagnostic == "deployment" || s.Version != "" && s.Phase == Failed {
		e.Action = Deploy
		e.Deployment = "failed"
	}
	if s.retryDeployment {
		e.Action = Deploy
		e.Deployment = "pending"
		e.Diagnostic = ""
	}
	if len(s.Cleanup) > 0 {
		e.Cleanup = "pending"
	} else if s.CleanupConfirmed {
		e.Cleanup = "succeeded"
	}
	// Failed orders also carry admission backoff; that alone promises no automatic retry.
	if !s.NextAttempt.IsZero() && (s.Phase == Pending || s.Phase == Queued || s.Phase == Failed && s.Received != "") {
		t := s.NextAttempt
		e.NextAttempt = &t
	} else {
		e.NextAttempt = s.automaticRetry
	}
	if !identifierForHistory(s.ID) || !jobIDPattern.MatchString(s.JobID) {
		return
	}
	for i := 1; i <= len(j.events); i++ {
		prev := j.events[(j.nextEvent-i+len(j.events))%len(j.events)]
		if prev.JobID != s.JobID {
			continue
		}
		a, b := prev, e
		a.Time, b.Time = time.Time{}, time.Time{}
		a.NextAttempt, b.NextAttempt = nil, nil
		if a == b && (prev.NextAttempt == nil && e.NextAttempt == nil || prev.NextAttempt != nil && e.NextAttempt != nil && prev.NextAttempt.Equal(*e.NextAttempt)) {
			return
		}
		break
	}
	e.Time = j.now().UTC()
	if len(j.events) < eventCapacity {
		j.events = append(j.events, e)
	} else {
		j.events[j.nextEvent] = e
	}
	j.nextEvent = (j.nextEvent + 1) % eventCapacity
}
func identifierForHistory(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '-' || c == '_')) {
			return false
		}
	}
	return true
}
func (j *Jobs) RecentEvents(id string, limit int) []JobEvent {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := []JobEvent{}
	for i := 1; i <= len(j.events) && len(out) < min(limit, 100); i++ {
		e := j.events[(j.nextEvent-i+len(j.events))%len(j.events)]
		if id == "" || e.ID == id {
			out = append(out, e)
		}
	}
	return out
}
