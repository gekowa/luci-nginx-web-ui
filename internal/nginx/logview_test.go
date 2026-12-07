package nginx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoundedLogView(t *testing.T) {
	l := NewLayout(t.TempDir())
	name := l.ErrorLog()
	os.MkdirAll(filepath.Dir(name), 0700)
	stamp := "2026-01-01T00:00:00Z "
	os.WriteFile(name, []byte(stamp+"error warn upstream timeout\n"+stamp+"error info private-data\n"+stamp+"error warn worker start\n"+stamp+"error warn listener bind"), 0600)
	rows, e := ReadLog(l, "error", 100)
	if e != nil || len(rows) != 2 || rows[0].Category != "worker start" {
		t.Fatal(e, rows)
	}
	b, _ := json.Marshal(rows)
	if strings.Contains(string(b), "private-data") {
		t.Fatal("raw text leaked")
	}
	if _, e := ReadLog(l, "../other", 1); e == nil {
		t.Fatal("unknown source accepted")
	}
}
