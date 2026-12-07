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
