// Command locationcatalog regenerates the catalog from pinned local tar.gz files.
// Run from the repository root. -check compares both outputs without writing.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"go/format"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"luci-nginx-web-ui/internal/directive"
)

const (
	// https://codeload.github.com/nginx/nginx.org/tar.gz/87b9765228f78ef8813bc84bb79abb476371ee6f
	docsCommit = "87b9765228f78ef8813bc84bb79abb476371ee6f"
	docsHash   = "87057c868586458536c98fc0083b74825cb338862df07a54dde2fc90793d5ac8"
	// https://github.com/openwrt/packages/blob/openwrt-23.05/net/nginx/Makefile
	// https://nginx.org/download/nginx-1.25.0.tar.gz
	targetVersion = "1.25.0"
	sourceHash    = "5ed44d45943272a4e8a5bcf4434237210f2de31b903fca5e381c1bbd7eee1e8c"
	goPath        = "internal/directive/catalog_gen.go"
	jsPath        = "openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/nginx-webui/directive-catalog.js"
)

func readArchive(filename, hash string, visit func(string, io.Reader) error) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != hash {
		return fmt.Errorf("%s: SHA-256 mismatch (expected %s)", filename, hash)
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg {
			if err := visit(hdr.Name, tr); err != nil {
				return fmt.Errorf("%s: %w", hdr.Name, err)
			}
		}
	}
}

// Module DTD: syntax is mixed content, and adjacent literal/value nodes
// may be parts of one token (e.g. @name), not separate words.
type notation struct {
	args  string
	block bool
}

func (n *notation) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for _, a := range start.Attr {
		if a.Name.Local == "block" {
			n.block = a.Value == "yes"
		}
	}
	var b strings.Builder
	for {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch v := t.(type) {
		case xml.CharData:
			b.Write(v)
		case xml.EndElement:
			if v.Name == start.Name {
				n.args = strings.Join(strings.Fields(b.String()), " ")
				return nil
			}
		}
	}
}

var modulePath = regexp.MustCompile(`^(http/)?ngx_\w+_module\.xml$`)

// Only compare the Nginx release for reviewed providers: HTTP core and its
// standard headers filter, plus OSS proxy commands whose module necessarily
// parsed the managed global proxy settings before reaching an authored line.
// A third-party module's appeared-in may refer to its own release series.
func reviewedFloor(s directive.Spec, appeared []string) string {
	if !s.Direct() || len(appeared) != 1 {
		return "" // Do not collapse separate stable/mainline introductions.
	}
	switch s.Module {
	case "ngx_http_core_module", "ngx_core_module", "ngx_http_headers_module":
	case "ngx_http_proxy_module":
		switch s.Name {
		case "proxy_pass_trailers", "proxy_socket_rcvbuf", "proxy_socket_sndbuf":
		default:
			return ""
		}
	default:
		return ""
	}
	if _, ok := release(appeared[0]); ok {
		return appeared[0]
	}
	return ""
}

func parseModule(r io.Reader) ([]directive.Spec, error) {
	var mod struct {
		XMLName    xml.Name `xml:"module"`
		Link       string   `xml:"link,attr"`
		Directives []struct {
			Name     string     `xml:"name,attr"`
			Contexts []string   `xml:"context"`
			Syntax   []notation `xml:"syntax"`
			Appeared []string   `xml:"appeared-in"`
		} `xml:"section>directive"`
	}
	d := xml.NewDecoder(r)
	d.Entity = map[string]string{"nbsp": "\u00a0", "mdash": "\u00a0- "}
	if err := d.Decode(&mod); err != nil {
		return nil, err
	}
	var specs []directive.Spec
	for _, row := range mod.Directives {
		for i, c := range row.Contexts {
			c = strings.TrimSpace(c)
			if c == "" {
				c = "any"
			}
			row.Contexts[i] = c
		}
		s := directive.Spec{Name: row.Name, Module: strings.TrimSuffix(path.Base(mod.Link), ".html"), DocURL: "https://nginx.org" + mod.Link + "#" + row.Name, Contexts: row.Contexts}
		s.CommandSince = reviewedFloor(s, row.Appeared)
		for _, n := range row.Syntax {
			s.Syntax = append(s.Syntax, directive.Syntax{Args: n.args, Block: n.block})
		}
		specs = append(specs, s)
	}
	return specs, nil
}

// Restrict matches to ngx_command_t initializers. Other nginx tables also
// begin with ngx_string(name), but are not directive registrations.
var tables = regexp.MustCompile(`(?s)\bngx_command_t\s+\w+\s*\[\s*\]\s*=\s*\{(.*?)\n\};`)
var command = regexp.MustCompile(`\{\s*ngx_string\("(\w+)"\),\s*([A-Z0-9_|\s]+),`)

func collect(docs, src string) ([]directive.Spec, error) {
	var specs []directive.Spec
	err := readArchive(docs, docsHash, func(name string, r io.Reader) error {
		rel, ok := strings.CutPrefix(name, "nginx.org-"+docsCommit+"/xml/en/docs/")
		if !ok || !modulePath.MatchString(rel) {
			return nil
		}
		s, err := parseModule(r)
		specs = append(specs, s...)
		return err
	})
	if err != nil {
		return nil, err
	}
	regs := map[string][]directive.Registration{}
	err = readArchive(src, sourceHash, func(name string, r io.Reader) error {
		rel, ok := strings.CutPrefix(name, "nginx-"+targetVersion+"/")
		if !ok || !strings.HasSuffix(rel, ".c") || !(strings.HasPrefix(rel, "src/http/") || strings.HasPrefix(rel, "src/core/")) {
			return nil
		}
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		for _, table := range tables.FindAllSubmatch(data, -1) {
			for _, m := range command.FindAllSubmatch(table[1], -1) {
				key := string(m[1])
				regs[key] = append(regs[key], directive.Registration{File: rel, Flags: strings.Join(strings.Fields(string(m[2])), "")})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].Name == specs[j].Name {
			return specs[i].Module < specs[j].Module
		}
		return specs[i].Name < specs[j].Name
	})
	names := map[string]bool{}
	modules := map[string]bool{}
	matched := 0
	for i := range specs {
		s := &specs[i]
		s.Registrations = regs[s.Name]
		if !s.Direct() {
			continue
		}
		if names[s.Name] {
			return nil, fmt.Errorf("ambiguous location definition %s", s.Name)
		}
		names[s.Name] = true
		modules[s.Module] = true
		for _, r := range s.Registrations {
			if strings.Contains(r.Flags, "NGX_HTTP_LOC_CONF") || strings.Contains(r.Flags, "NGX_ANY_CONF") {
				s.TargetLocation = true
				matched++
				break
			}
		}
	}
	if len(names) != 580 || len(modules) != 57 || matched != 434 {
		return nil, fmt.Errorf("snapshot mismatch: got %d direct candidates, %d modules, %d target registrations; expected 580/57/434", len(names), len(modules), matched)
	}
	return specs, nil
}

type snapshot struct {
	DocsCommit    string           `json:"docsCommit"`
	TargetVersion string           `json:"targetVersion"`
	Fingerprint   string           `json:"fingerprint"`
	Definitions   []directive.Spec `json:"definitions"`
}

func render(specs []directive.Spec, hints map[string]formHint) ([]byte, []byte, error) {
	snap := snapshot{DocsCommit: docsCommit, TargetVersion: targetVersion, Definitions: specs}
	data, err := json.Marshal(snap)
	if err != nil {
		return nil, nil, err
	}
	snap.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(data))
	var js bytes.Buffer
	js.WriteString("'use strict';\n'require baseclass';\n// Code generated by tools/locationcatalog; DO NOT EDIT.\nconst snapshot = ")
	// One definition per line keeps upgrades reviewable without bloating the
	// packaged LuCI asset with pretty-printed nested arrays.
	fmt.Fprintf(&js, "{\n\"docsCommit\":%q,\"targetVersion\":%q,\"fingerprint\":%q,\n\"definitions\":[\n", docsCommit, targetVersion, snap.Fingerprint)
	for i, spec := range specs {
		row, err := json.Marshal(spec)
		if err != nil {
			return nil, nil, err
		}
		if i > 0 {
			js.WriteString(",\n")
		}
		js.Write(row)
	}
	hintJSON, err := json.Marshal(hints)
	if err != nil {
		return nil, nil, err
	}
	js.WriteString(`
]};
const candidates = snapshot.definitions.filter(s => s.contexts.includes('location') || s.contexts.includes('any'));
const formHints = ` + string(hintJSON) + `;
return baseclass.extend({ docsCommit: snapshot.docsCommit, targetVersion: snapshot.targetVersion,
 fingerprint: snapshot.fingerprint, definitions: snapshot.definitions, candidates: candidates, formHints: formHints });
`)
	var g bytes.Buffer
	fmt.Fprintf(&g, "// Code generated by tools/locationcatalog; DO NOT EDIT.\npackage directive\nconst Fingerprint = %q\nfunc init() {revision.docs=%q;revision.target=%q;catalog=[]Spec{\n", snap.Fingerprint, docsCommit, targetVersion)
	for _, s := range specs {
		fmt.Fprintf(&g, "{Name:%q,Module:%q,DocURL:%q,Contexts:[]string{", s.Name, s.Module, s.DocURL)
		for _, c := range s.Contexts {
			fmt.Fprintf(&g, "%q,", c)
		}
		g.WriteString("},Syntax:[]Syntax{")
		for _, n := range s.Syntax {
			fmt.Fprintf(&g, "{Args:%q,Block:%t},", n.Args, n.Block)
		}
		g.WriteString("},")
		if s.CommandSince != "" {
			fmt.Fprintf(&g, "CommandSince:%q,", s.CommandSince)
		}
		if len(s.Registrations) > 0 {
			g.WriteString("Registrations:[]Registration{")
			for _, r := range s.Registrations {
				fmt.Fprintf(&g, "{File:%q,Flags:%q},", r.File, r.Flags)
			}
			g.WriteString("},")
		}
		fmt.Fprintf(&g, "TargetLocation:%t},\n", s.TargetLocation)
	}
	g.WriteString("}}\n")
	goData, err := format.Source(g.Bytes())
	return goData, js.Bytes(), err
}
func emit(filename string, data []byte, check bool) error {
	if !check {
		return os.WriteFile(filename, data, 0644)
	}
	old, err := os.ReadFile(filename)
	if err != nil {
		return err
	}
	if !bytes.Equal(old, data) {
		return fmt.Errorf("%s: stale generated catalog", filename)
	}
	return nil
}
func run(docs, src string, check bool) error {
	s, err := collect(docs, src)
	if err != nil {
		return err
	}
	data, err := os.ReadFile("tools/locationcatalog/policy.json")
	if err != nil {
		return err
	}
	policy, err := renderPolicy(s, data)
	if err != nil {
		return err
	}
	g, j, err := render(s, policy.hints)
	if err != nil {
		return err
	}
	if err = emit("internal/directive/policy_gen.go", policy.backend, check); err != nil {
		return err
	}
	if err = emit(goPath, g, check); err != nil {
		return err
	}
	return emit(jsPath, j, check)
}
func main() {
	docs := flag.String("docs", "", "pinned nginx.org documentation tar.gz")
	src := flag.String("src", "", "pinned nginx source tar.gz")
	check := flag.Bool("check", false, "compare generated outputs without writing")
	flag.Parse()
	if *docs == "" || *src == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*docs, *src, *check); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
