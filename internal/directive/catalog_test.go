package directive

import (
	"bytes"
	"encoding/json"
	"os"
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
	raw, err := os.ReadFile("../../openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/nginx-webui/directive-catalog.js")
	if err != nil {
		t.Fatal(err)
	}
	_, payload, ok := bytes.Cut(raw, []byte("const snapshot = "))
	if !ok {
		t.Fatal("missing LuCI snapshot")
	}
	var js struct {
		Fingerprint string
		Definitions []Spec
	}
	if err = json.NewDecoder(bytes.NewReader(payload)).Decode(&js); err != nil {
		t.Fatal(err)
	}
	if js.Fingerprint != Fingerprint || !reflect.DeepEqual(js.Definitions, catalog) {
		t.Fatal("LuCI and backend catalog differ")
	}
	candidates, matches := 0, 0
	modules := map[string]bool{}
	prev := ""
	for _, s := range js.Definitions {
		if !s.Direct() {
			continue
		}
		if prev >= s.Name {
			t.Fatalf("not sorted and unique: %s", s.Name)
		}
		prev = s.Name
		candidates++
		modules[s.Module] = true
		if s.TargetLocation {
			matches++
		}
	}
	if candidates != 580 || len(modules) != 57 || matches != 434 {
		t.Fatalf("got %d candidates from %d pages, %d matches", candidates, len(modules), matches)
	}
}
