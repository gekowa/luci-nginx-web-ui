package main

import (
	"luci-nginx-web-ui/internal/directive"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeneratorRequiresReviewedCommand(t *testing.T) {
	specs := []directive.Spec{{Name: "new_command", DocURL: "https://example.test/new", Contexts: []string{"location"}}}
	if _, err := renderPolicy(specs, []byte(`[]`)); err == nil {
		t.Fatal("generated without a reviewed policy")
	}
}

func TestArchiveGuard(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nginx-docs.tar.gz")
	if err := os.WriteFile(p, []byte("unexpected archive"), 0600); err != nil {
		t.Fatal(err)
	}
	err := readArchive(p, docsHash, nil)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("want checksum rejection before parsing: %v", err)
	}
}

func TestCheckNeverOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "catalog.js")
	if err := os.WriteFile(p, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := emit(p, []byte("fresh"), true); err == nil {
		t.Fatal("accepted stale output")
	}
	data, err := os.ReadFile(p)
	if err != nil || string(data) != "stale" {
		t.Fatalf("-check modified output: %q %v", data, err)
	}
}

func TestTargetSampleEvidence(t *testing.T) {
	s, _ := directive.Lookup("keepalive_disable")
	for _, r := range []string{`{"names":["keepalive_disable"]}`, `{"grammar":"@none","sample":"","names":["keepalive_disable"]}`, `{"grammar":"string+","sample":"one two three","names":["keepalive_disable"]}`} {
		if _, err := renderPolicy([]directive.Spec{s}, []byte("["+r+"]")); err == nil {
			t.Errorf("invalid evidence was accepted: %s", r)
		}
	}
	s, _ = directive.Lookup("internal")
	if _, err := renderPolicy([]directive.Spec{s}, []byte(`[{"grammar":"@none","sample":"","names":["internal"]}]`)); err != nil {
		t.Fatal(err)
	}
}

func TestReviewRejectsInapplicableRegistration(t *testing.T) {
	s := directive.Spec{Name: "example", DocURL: "https://example.test/", Contexts: []string{"location"}, TargetLocation: true, Registrations: []directive.Registration{{Flags: "NGX_HTTP_UPS_CONF|NGX_CONF_TAKE2"}, {Flags: "NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1"}}}
	if _, err := renderPolicy([]directive.Spec{s}, []byte(`[{"grammar":"string+","sample":"one two","names":["example"]}]`)); err == nil {
		t.Fatal("upstream-only registration widened location policy")
	}
	s, _ = directive.Lookup("proxy_limit_rate")
	for _, alt := range []string{`{"grammar":"rateVariable","minVersion":"future","sample":"$server_port"}`, `{"grammar":"rateVariable","minVersion":"1.27.0","sample":"$request_body"}`} {
		if _, err := renderPolicy([]directive.Spec{s}, []byte(`[{"grammar":"size","sample":"4k","names":["proxy_limit_rate"],"alternatives":[`+alt+`]}]`)); err == nil {
			t.Fatal("unchecked versioned production")
		}
	}
}
