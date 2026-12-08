package directive

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestContextSelection(t *testing.T) {
	for _, name := range []string{"proxy_set_header", "if", "location", "include"} {
		s, ok := Lookup(name)
		if !ok || !s.TargetLocation || !strings.HasSuffix(s.DocURL, "#"+name) {
			t.Errorf("missing documented source match for %s: %+v", name, s)
		}
	}
	for _, name := range []string{"listen", "map", "upstream", "ssl_preread", "open_file_cache_events"} {
		if _, ok := Lookup(name); ok {
			t.Errorf("unexpected direct candidate: %s", name)
		}
	}
	loc, _ := Lookup("location")
	if len(loc.Syntax) != 3 || !loc.Syntax[2].Block || loc.Syntax[2].Args != "@name" {
		t.Errorf("location variants: %+v", loc.Syntax)
	}
	inc, _ := Lookup("include")
	if !reflect.DeepEqual(inc.Contexts, []string{"any"}) {
		t.Errorf("include contexts: %v", inc.Contexts)
	}
	defs := Definitions("server")
	if len(defs) != 2 || !defs[0].Syntax[0].Block || defs[1].Syntax[0].Block || !reflect.DeepEqual(defs[1].Contexts, []string{"upstream"}) {
		t.Errorf("overloaded child definitions: %+v", defs)
	}
	if d, ok := Lookup("js_content"); !ok || d.TargetLocation {
		t.Errorf("external module match: %+v", d)
	}
}

func TestCatalogParity(t *testing.T) {
	const module = "../../openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/nginx-webui/directive-catalog.js"
	const load = `
const source = require('fs').readFileSync(0, 'utf8');
const api = new Function('baseclass', source)({ extend: obj => obj });
process.stdout.write(JSON.stringify({
  docsCommit: api.docsCommit, targetVersion: api.targetVersion, fingerprint: api.fingerprint,
  definitions: api.definitions, candidates: api.candidates.map(spec => spec.name), formHints: api.formHints
}));`
	// Read in the Go test process so Go's result cache tracks the JS input.
	source, err := os.ReadFile(module)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", "-e", load)
	cmd.Stdin = bytes.NewReader(source)
	payload, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("loading LuCI catalog: %v\n%s", err, payload)
	}
	var js struct {
		DocsCommit, TargetVersion string
		Candidates                []string
		Fingerprint               string
		Definitions               []Spec
		FormHints                 map[string]struct {
			Empty   bool
			Choices []string
		}
	}
	if err = json.Unmarshal(payload, &js); err != nil {
		t.Fatal(err)
	}
	docsCommit, targetVersion := (Spec{}).SourceVersion()
	if js.DocsCommit != docsCommit || js.TargetVersion != targetVersion || js.Fingerprint != Fingerprint || !reflect.DeepEqual(js.Definitions, catalog) {
		t.Fatal("LuCI and backend catalog differ")
	}
	var candidates []string
	matches := 0
	modules := map[string]bool{}
	prev := ""
	for _, s := range catalog {
		if !s.Direct() {
			continue
		}
		if prev >= s.Name {
			t.Fatalf("not sorted and unique: %s", s.Name)
		}
		prev = s.Name
		candidates = append(candidates, s.Name)
		hint := js.FormHints[s.Name]
		if _, err := Check(Location, s.Name, ""); hint.Empty != (err == nil) {
			t.Fatalf("form empty-argument hint disagrees with policy for %s", s.Name)
		}
		for _, value := range hint.Choices {
			if _, err := Check(Location, s.Name, value); err != nil {
				t.Fatalf("form offers an invalid managed value for %s", s.Name)
			}
		}
		if st, err := Check(Location, s.Name, "@system-ca"); err == nil && len(st.Args) == 1 && st.Args[0].Kind == "public-ca" && !reflect.DeepEqual(hint.Choices, []string{"@system-ca"}) {
			t.Fatalf("form does not expose the managed CA reference for %s", s.Name)
		}
		modules[s.Module] = true
		if s.TargetLocation {
			matches++
		}
	}
	if !reflect.DeepEqual(js.Candidates, candidates) {
		t.Fatal("exported LuCI candidate names or order differ from Go")
	}
	if len(candidates) != 580 || len(modules) != 57 || matches != 434 {
		t.Fatalf("got %d candidates from %d pages, %d matches", len(candidates), len(modules), matches)
	}
}
