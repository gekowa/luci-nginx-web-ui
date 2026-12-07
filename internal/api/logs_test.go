package api

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogRPC(t *testing.T) {
	p := testPaths(t)
	m, e := newManager(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{`{"source":"access","limit":101}`, `{"source":"access","id":"abc"}`, `{"source":"../other"}`, `{"source":"renewal","id":"bad/id"}`} {
		if r := m.call(context.Background(), "getLogs", json.RawMessage(raw)); r["ok"] != false {
			t.Fatal(r)
		}
	}
	name := p.Layout.AccessLog()
	os.MkdirAll(filepath.Dir(name), 0700)
	os.WriteFile(name, []byte("2026-01-01T00:00:00Z access 204\n"), 0600)
	r := m.call(context.Background(), "getLogs", json.RawMessage(`{"source":"access"}`))
	if r["ok"] != true || r["collection"] != "off" {
		t.Fatal(r)
	}
	if rows, _ := json.Marshal(r["entries"]); !strings.Contains(string(rows), "204") {
		t.Fatal("lost retained entry", r)
	}
	p.bus = func(context.Context, string, any) ([]byte, error) { return nil, errors.New("supervisor unavailable") }
	unavailable, e := newManager(p)
	if e != nil {
		t.Fatal(e)
	}
	down := unavailable.call(context.Background(), "getLogs", json.RawMessage(`{"source":"access"}`))
	if rows, _ := json.Marshal(down["entries"]); down["collection"] != "unknown" || !strings.Contains(string(rows), "204") {
		t.Fatal(down)
	}
	r = m.call(context.Background(), "getLogs", json.RawMessage(`{"source":"renewal","id":"unknown"}`))
	b, _ := json.Marshal(r["entries"])
	if string(b) != "[]" {
		t.Fatal(r)
	}
}
