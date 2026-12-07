package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
