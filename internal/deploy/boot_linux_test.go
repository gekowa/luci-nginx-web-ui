package deploy

import (
	"context"
	"os"
	"reflect"
	"testing"
)

// A queued boot retry must not cross an administrator's stop or cutover,
// even if the selected generation is running again when the timer fires.
func TestObsoleteBootRetryLeavesSelectionAlone(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if err := r.e.Apply(ctx, r.save(t, 0)); err != nil {
		t.Fatal(err)
	}
	old, err := r.e.Status()
	if err != nil {
		t.Fatal(err)
	}
	retry := func() {
		t.Helper()
		if next, err := r.e.reconcile(ctx, false, old.ActiveGeneration); err != nil || next != "" {
			t.Fatal("obsolete retry did not finish", next, err)
		}
	}
	before, err := workers(old.MasterPID)
	if err != nil || len(before) == 0 {
		t.Fatal("cannot identify serving workers", err)
	}
	retry()
	after, err := workers(old.MasterPID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("retry reloaded the serving generation", after, err)
	}
	if err := r.e.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	retry()
	if st, err := r.e.Status(); err != nil || st.Enabled || st.Running {
		t.Fatal("retry undid explicit stop", st, err)
	}
	if err := r.e.EnableLast(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.e.Control(ctx, "proxy-shutdown"); err != nil {
		t.Fatal(err)
	}
	retry()
	if st, err := r.e.Status(); err != nil || st.ActiveGeneration == old.ActiveGeneration || !st.Enabled || st.Running {
		t.Fatal("retry acted on a different confirmed generation", st, err)
	}
}

func TestBootDoesNotRetryDamagedMaterial(t *testing.T) {
	r := newRig(t)
	material := issue(t, r, 923)
	r.cfg.Sites[0].TLS = true
	r.cfg.Sites[0].CertificateID = material.ID
	ctx := context.Background()
	if err := r.e.Apply(ctx, r.save(t, 0)); err != nil {
		t.Fatal(err)
	}
	if err := r.e.Control(ctx, "proxy-shutdown"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(material.KeyPath); err != nil {
		t.Fatal(err)
	}
	if retry := r.e.RestoreOnBoot(ctx); retry != nil {
		t.Fatal("scheduled network retries for missing private key")
	}
	if st, err := r.e.Status(); err != nil || st.Running || !st.Enabled || st.LastError == "" {
		t.Fatal("did not preserve disabled runtime and repair diagnostic", st, err)
	}
}
