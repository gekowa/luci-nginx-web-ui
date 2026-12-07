package api

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"luci-nginx-web-ui/internal/acme"
	"luci-nginx-web-ui/internal/cert"
	"luci-nginx-web-ui/internal/model"
)

func TestRejectedImportLeavesNoReservation(t *testing.T) {
	p := testPaths(t)
	m, e := newManager(p)
	if e != nil {
		t.Fatal(e)
	}
	chain, _ := fixturePEM(t, "fixture.test")
	_, other := fixturePEM(t, "fixture.test")
	for _, c := range []string{"invalid", chain} {
		b, _ := json.Marshal(map[string]string{"chainPEM": c, "keyPEM": other})
		if r := m.call(context.Background(), "importCert", b); r["ok"] != false {
			t.Fatal(r)
		}
	}
	if _, e = os.Stat(filepath.Join(p.Root, "deployment.json")); !os.IsNotExist(e) {
		t.Fatalf("rejected uploads created durable reservations: %v", e)
	}
}

func TestDeletedImportTargetIsNotRecreated(t *testing.T) {
	p := testPaths(t)
	stop := startManager(t, p)
	defer stop()
	chain, key := fixturePEM(t, "fixture.test")
	upload := map[string]string{"chainPEM": chain, "keyPEM": key}
	first := testCall(t, p, "importCert", upload)
	if first["ok"] != true {
		t.Fatal(first)
	}
	id := first["id"].(string)
	upload["id"] = id
	if v := testCall(t, p, "importCert", upload); v["ok"] != true || v["version"] == first["version"] {
		t.Fatal("existing production material was not replaced", v)
	}
	if v := testCall(t, p, "removeCert", map[string]string{"id": id}); v["ok"] != true {
		t.Fatal(v)
	}
	if v := testCall(t, p, "importCert", upload); v["code"] != "not-found" || v["version"] != nil {
		t.Fatal("replacement recreated a deleted certificate", v)
	}
	if v := rawCall(t, p, "listCerts", `{}`); v["ok"] != true || len(v["certificates"].([]any)) != 0 {
		t.Fatal("deleted certificate reappeared", v)
	}
}

func TestReplaceDamagedPublishedPEM(t *testing.T) {
	chain, key := fixturePEM(t, "fixture.test")
	for _, damage := range []string{"missing key", "truncated chain"} {
		t.Run(damage, func(t *testing.T) {
			p := testPaths(t)
			stop := startManager(t, p)
			defer stop()
			args := map[string]string{"chainPEM": chain, "keyPEM": key}
			r := testCall(t, p, "importCert", args)
			if r["ok"] != true {
				t.Fatal(r)
			}
			id, version := r["id"].(string), r["version"].(string)
			cfg := model.DefaultConfig()
			cfg.Sites = []model.Site{{ID: "kept-site", Domains: []string{"fixture.test"}, TLS: true, CertificateID: id,
				Listen: model.Endpoint{Host: "127.0.0.1", Port: 24433}, Paths: []model.PathRule{}}}
			if saved := testCall(t, p, "saveDraft", map[string]any{"revision": 0, "config": cfg}); saved["ok"] != true {
				t.Fatal(saved)
			}
			dir := filepath.Join(p.Root, "certificates", "production", id, version)
			var err error
			if damage == "missing key" {
				err = os.Remove(filepath.Join(dir, "key.pem"))
			} else {
				err = os.Truncate(filepath.Join(dir, "chain.pem"), 8)
			}
			if err != nil {
				t.Fatal(err)
			}
			page := rawCall(t, p, "listCerts", `{}`)
			if page["ok"] != true {
				t.Fatal("fresh catalogue cannot discover damaged ID", page)
			}
			broken := page["certificates"].([]any)[0].(map[string]any)
			if broken["id"] != id || broken["unavailable"] != "production" || broken["material"] != nil || broken["sites"].([]any)[0] != "kept-site" {
				t.Fatal("damaged published material not identified for same-ID repair", broken)
			}
			wire, _ := json.Marshal(page)
			for _, secret := range []string{p.Root, "key.pem", "chain.pem", "-----BEGIN"} {
				if strings.Contains(string(wire), secret) {
					t.Fatal("damaged certificate exposed private information")
				}
			}
			args["id"] = id
			otherChain, otherKey := fixturePEM(t, "another.test")
			if wrong := testCall(t, p, "importCert", map[string]string{"id": id, "chainPEM": otherChain, "keyPEM": otherKey}); wrong["ok"] != false {
				t.Fatal("repair accepted wrong SAN for existing binding", wrong)
			}
			if repaired := testCall(t, p, "importCert", args); repaired["ok"] != true || repaired["id"] != id || repaired["version"] == version {
				t.Fatal("cannot repair the existing published ID", repaired)
			}
			if r = rawCall(t, p, "listCerts", `{}`); r["ok"] != true {
				t.Fatal("repaired version not readable", r)
			}
			row := r["certificates"].([]any)[0].(map[string]any)
			if row["id"] != id || row["sites"].([]any)[0] != "kept-site" {
				t.Fatal("repair lost the binding", row["id"], row["sites"])
			}
		})
	}
}

func TestDamagedStagingIDIsNotProductionRepairTarget(t *testing.T) {
	p := testPaths(t)
	m, err := newManager(p)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := m.engine.NewCertificateID(ctx, cert.Staging)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"fixture.test"}
	chain, key := fixturePEM(t, names...)
	material, err := m.engine.StageIssued(ctx, id, cert.Staging, []byte(chain), []byte(key), names, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(material.KeyPath); err != nil {
		t.Fatal(err)
	}
	page := m.call(ctx, "listCerts", []byte(`{}`))
	rows, ok := page["certificates"].([]certRow)
	if page["ok"] != true || !ok || len(rows) != 1 || rows[0].ID != id || rows[0].Unavailable != cert.Staging || rows[0].Material != nil {
		t.Fatal("lost environment of damaged staging material", page)
	}
	args, _ := json.Marshal(map[string]string{"id": id, "chainPEM": chain, "keyPEM": key})
	if r := m.call(ctx, "importCert", args); r["ok"] != false || r["message"] != "cannot import production material into a staging ID" {
		t.Fatal("offered production repair for staging material", r)
	}
}

func TestAutomaticRetryCatalogue(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	backoff, window, later := start.Add(time.Hour), start.Add(60*day), start.Add(70*day)
	for _, tc := range []struct {
		name                      string
		held, release, leaf, auto bool
		diagnostic                string
		retry, limited, want      time.Time
	}{
		{"first download releasing pin", true, true, false, false, "certificate-validation", backoff, later, backoff},
		{"ordinary manual-only failure", false, false, false, false, "dns-authentication", backoff, time.Time{}, time.Time{}},
		{"manual renewal failed before its window", false, false, true, true, "dns-authentication", backoff, time.Time{}, window},
		{"order cooldown after its window", false, false, true, true, "dns-authentication", later, time.Time{}, later},
		{"environment backoff after its window", false, false, true, true, "dns-authentication", backoff, later, later},
		{"expired staged leaf without backoff", false, true, true, true, "certificate-expired", time.Time{}, time.Time{}, window},
		{"uncertain order requires an operator", false, false, true, true, "interrupted-order", backoff, time.Time{}, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testPaths(t)
			m, err := newManager(p)
			if err != nil {
				t.Fatal(err)
			}
			id, err := m.engine.NewCertificateID(context.Background(), cert.Staging)
			if err != nil {
				t.Fatal(err)
			}
			job := "j" + strings.Repeat("2", 32)
			names := []string{"fixture.test"}
			if tc.leaf {
				chain, key := fixturePEMAt(t, start, start.Add(90*day), names...)
				if _, err = m.engine.StageIssued(context.Background(), id, cert.Staging, []byte(chain), []byte(key), names, start); err != nil {
					t.Fatal(err)
				}
			}
			policy := acme.Policy{Environment: cert.Staging, Domains: names, LastJob: job, AutoRenew: tc.auto}
			entry := map[string]any{"id": id, "jobID": job, "phase": "failed", "diagnostic": tc.diagnostic, "Release": tc.release, "nextAttempt": tc.retry}
			if tc.held {
				entry["Received"] = strings.Repeat("a", 64)
			}
			data, err := json.Marshal(map[string]any{"Policies": map[string]any{id: policy}, "Jobs": map[string]any{job: entry}, "Limited": map[string]any{"staging": tc.limited}})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(p.Root, "acme", "jobs.json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			creds := acme.Credentials{Provider: acme.Legacy, Email: "operator@fixture.test", Terms: true, TokenID: "1", TokenKey: filepath.Base(t.TempDir())}
			if err = m.jobs.SetCredentials(creds); err != nil {
				t.Fatal(err)
			}
			type observedRow struct {
				AutomaticRetryAt *time.Time    `json:"automaticRetryAt"`
				Actions          []acme.Action `json:"actions"`
			}
			read := func() observedRow {
				t.Helper()
				data, err := json.Marshal(m.call(context.Background(), "listCerts", []byte(`{}`)))
				var page struct {
					Certificates []observedRow `json:"certificates"`
				}
				if err != nil || json.Unmarshal(data, &page) != nil || len(page.Certificates) != 1 {
					t.Fatal("catalogue unavailable", string(data), err)
				}
				return page.Certificates[0]
			}
			row := read()
			if got := row.AutomaticRetryAt; got == nil && !tc.want.IsZero() || got != nil && !got.Equal(tc.want) {
				t.Fatalf("automatic observation at %v; want %v", got, tc.want)
			}
			for _, a := range row.Actions {
				if a == acme.Deploy && tc.release {
					t.Fatal("offered manual deployment during pin release")
				}
			}
			if !tc.held && tc.diagnostic != "certificate-expired" {
				return
			}
			if err = m.jobs.RemoveCredentials(); err != nil {
				t.Fatal(err)
			}
			if at := read().AutomaticRetryAt; (at != nil) != tc.held {
				t.Errorf("after credential removal: retry at %v, held local material: %v", at, tc.held)
			}
			if err = m.jobs.SetCredentials(creds); err != nil {
				t.Fatal(err)
			}
			if at := read().AutomaticRetryAt; at == nil || !at.Equal(tc.want) {
				t.Fatal("retry eligibility did not return on credential restoration", at)
			}
			// A worker lease failure leaves the manager and journal readable.
			if err = os.WriteFile(filepath.Join(p.Root, "acme", "worker"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err = m.jobs.Run(ctx); err == nil || !m.jobs.Stopped() {
				t.Fatal("expected a stopped worker")
			}
			if at := read().AutomaticRetryAt; at != nil {
				t.Error("scheduled automatic observation after worker exit", at)
			}
		})
	}
}

func TestACMEStorageFailureLeavesProxyOperable(t *testing.T) {
	p := testPaths(t)
	bad := filepath.Join(p.Root, "acme", "challenges")
	if e := os.MkdirAll(bad, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(bad, 0755); e != nil {
		t.Fatal(e)
	}
	stop := startManager(t, p)
	defer stop()
	for _, method := range []string{"status", "stop", "getDraft"} {
		r := rawCall(t, p, method, `{}`)
		if r["ok"] != true || method == "status" && r["schedulerRunning"] != false {
			t.Fatal(method, r)
		}
	}
	if r := rawCall(t, p, "listCerts", `{}`); r["code"] != "unavailable" {
		t.Fatal(r)
	}
	st, e := os.Stat(bad)
	if e != nil || st.Mode().Perm() != 0755 {
		t.Fatal("unsafe ACME state silently repaired")
	}
}
func TestExitedSchedulerRejectsAdmission(t *testing.T) {
	p := testPaths(t)
	m, e := newManager(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.jobs.SetCredentials(acme.Credentials{Provider: acme.Legacy, Email: "test@fixture.test", Terms: true, TokenID: "1234", TokenKey: "fake-test-key"}); e != nil {
		t.Fatal(e)
	}
	journal := filepath.Join(p.Root, "acme", "jobs.json")
	if e = os.WriteFile(journal, []byte("broken"), 0600); e != nil {
		t.Fatal(e)
	}
	stop := startManager(t, p)
	defer stop()
	deadline := time.Now().Add(3 * time.Second)
	for rawCall(t, p, "status", `{}`)["schedulerRunning"] != false {
		if time.Now().After(deadline) {
			t.Fatal("worker did not report exit")
		}
	}
	if e = os.Remove(journal); e != nil {
		t.Fatal(e)
	}
	if r := rawCall(t, p, "requestCert", `{"action":"issue","environment":"staging","autoRenew":false,"domains":["fixture.test"]}`); r["code"] != "unavailable" {
		t.Fatal(r)
	}
	if r := rawCall(t, p, "stop", `{}`); r["ok"] != true {
		t.Fatal(r)
	}
	if _, e = os.Stat(journal); !os.IsNotExist(e) {
		t.Fatal("accepted orphaned work")
	}
}

// A reachable journal: 64 of the 128 policy slots, each with 100 allowed
// long DNS names; a completed older job still has an unresolved TXT receipt.
func seedCatalogue(t *testing.T, root string) {
	t.Helper()
	policies := map[string]acme.Policy{}
	jobs := map[string]acme.JobStatus{}
	var names []string
	for i := 0; i < 100; i++ {
		names = append(names, fmt.Sprintf("%02d.%s.%s.%s.test", i, strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63)))
	}
	for i := 0; i < 64; i++ {
		id := fmt.Sprintf("stg-%032x", i)
		job := fmt.Sprintf("j%032x", i)
		policies[id] = acme.Policy{Domains: names, Environment: cert.Staging, LastJob: job}
		jobs[job] = acme.JobStatus{JobID: job, ID: id, Action: acme.Issue, Phase: acme.Failed, Diagnostic: "dns-authentication"}
	}
	put := func(path string, v any) {
		t.Helper()
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	put(filepath.Join(root, "acme", "jobs.json"), map[string]any{"Policies": policies, "Jobs": jobs})
	hist := filepath.Join(root, "acme", "cleanup-history")
	if e := os.Mkdir(hist, 0700); e != nil {
		t.Fatal(e)
	}
	old := acme.JobStatus{ID: "stg-00000000000000000000000000000000", JobID: "j" + strings.Repeat("f", 32), Phase: acme.Deployed, Action: acme.Issue, Cleanup: []string{"_acme-challenge.fixture.test"}}
	put(filepath.Join(hist, old.JobID+".json"), old)
}
func checkCataloguePages(t *testing.T, call func(string, map[string]any) map[string]any) {
	t.Helper()
	seen := map[string]bool{}
	q := map[string]any{}
	warning := false
	for page := 0; ; page++ {
		if page > 100 {
			t.Fatal("cursor did not progress")
		}
		r := call("listCerts", q)
		if r["ok"] != true {
			t.Fatalf("catalogue unavailable: %v", r["code"])
		}
		b, _ := json.Marshal(r)
		if len(b) >= 512<<10 {
			t.Fatalf("single response %d bytes before blob overhead", len(b))
		}
		for _, v := range r["certificates"].([]any) {
			row := v.(map[string]any)
			id := row["id"].(string)
			if seen[id] {
				t.Fatalf("duplicate ID %s", id)
			}
			seen[id] = true
			if policy := row["policy"]; policy != nil && len(policy.(map[string]any)["domains"].([]any)) != 100 {
				t.Fatal("lost policy domains")
			}
		}
		if a, _ := r["cleanupJobs"].([]any); len(a) > 0 {
			for _, item := range a {
				w := item.(map[string]any)
				s := call("getJob", map[string]any{"jobID": w["jobID"]})
				if s["id"] == w["id"] && s["pendingTXT"].([]any)[0] == "_acme-challenge.fixture.test" {
					warning = true
				}
			}
		}
		next, _ := r["nextCursor"].(string)
		if next == "" {
			break
		}
		q = map[string]any{"cursor": next}
	}
	if len(seen) < 64 || !warning {
		t.Fatalf("rows=%d cleanup visible=%v", len(seen), warning)
	}
}
func TestCataloguePagesAndArchivedCleanup(t *testing.T) {
	p := testPaths(t)
	if _, e := newManager(p); e != nil {
		t.Fatal(e)
	}
	seedCatalogue(t, p.Root)
	stop := startManager(t, p)
	defer stop()
	checkCataloguePages(t, func(m string, a map[string]any) map[string]any { return testCall(t, p, m, a) })
}

func TestImportedDetailContinuesWithinID(t *testing.T) {
	p := testPaths(t)
	stop := startManager(t, p)
	defer stop()
	names := make([]string, 530)
	for i := range names {
		names[i] = fmt.Sprintf("d%03d.fixture.test", i)
	}
	chain, key := fixturePEM(t, names...)
	r := testCall(t, p, "importCert", map[string]string{"chainPEM": chain, "keyPEM": key})
	if r["ok"] != true {
		t.Fatal(r)
	}
	var got []string
	args := map[string]any{}
	for {
		page := testCall(t, p, "listCerts", args)
		for _, v := range page["certificates"].([]any) {
			row := v.(map[string]any)
			if off, _ := row["detailOffset"].(float64); int(off) != len(got) || row["id"] != r["id"] {
				t.Fatal("continuation lost its offset or ID")
			}
			for _, n := range row["material"].(map[string]any)["names"].([]any) {
				got = append(got, n.(string))
			}
		}
		next, _ := page["nextCursor"].(string)
		if next == "" {
			break
		}
		args["cursor"] = next
	}
	if strings.Join(got, " ") != strings.Join(names, " ") {
		t.Fatal("paginated leaf SANs changed")
	}
}
