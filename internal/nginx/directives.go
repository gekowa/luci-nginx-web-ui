package nginx

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"luci-nginx-web-ui/internal/directive"
	"luci-nginx-web-ui/internal/model"
)

// Merge without sorting: relative order also matters *between* rule names
// (allow/deny, set/if/return). An explicit disabling mode replaces its family.
func effectiveLocationParams(site, path []model.HTTPParam) ([]model.HTTPParam, error) {
	if len(site) == 0 {
		return path, nil
	}
	if len(path) == 0 {
		return site, nil
	}
	keys := make(map[string]bool)
	families := make(map[string]bool) // true for an exclusive path rule
	for _, p := range path {
		s, err := directive.Check(directive.Location, p.Name, p.Value)
		if err != nil {
			return nil, err
		}
		if s.Merge != directive.Ordered {
			keys[s.Key] = true
		}
		families[s.Name] = s.Exclusive
	}
	if _, ok := families["types"]; ok {
		if err := checkMergedTypes(site, path); err != nil {
			return nil, err
		}
	}
	merged := make([]model.HTTPParam, 0, len(site)+len(path))
	for _, p := range site {
		s, err := directive.Check(directive.Location, p.Name, p.Value)
		if err != nil {
			return nil, err
		}
		exclusive, found := families[s.Name]
		if !keys[s.Key] && !(found && (exclusive || s.Exclusive)) {
			merged = append(merged, p)
		}
	}
	return append(merged, path...), nil
}

// Sibling types blocks append to a single extension table. The model has
// checked each scope separately; reject collisions introduced by the merge,
// at the original path row rather than nginx's synthetic line number.
func checkMergedTypes(site, path []model.HTTPParam) error {
	extensions := make(map[string]bool)
	for scope, rows := range [][]model.HTTPParam{site, path} {
		for i, row := range rows {
			if row.Name != "types" {
				continue
			}
			for j, entry := range row.Children {
				s, err := directive.Check(directive.Types, entry.Name, entry.Value)
				if err != nil {
					return err
				}
				for _, a := range s.Args {
					ext := strings.ToLower(a.Text)
					if scope == 0 {
						extensions[ext] = true
					} else if extensions[ext] {
						return &model.DirectiveError{SiteIndex: -1, PathIndex: -1, RowPath: []int{i, j}, Code: directive.ManagedConflict}
					}
				}
			}
		}
	}
	return nil
}

// Checked literal tokens that contain parser punctuation are emitted as one
// quoted nginx argument. Escape only what ngx_conf_read_token decodes.
func writeLiteral(b *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
}

func writeArgument(b *bytes.Buffer, a directive.Argument, layout Layout) {
	if a.Kind == "public-ca" {
		b.WriteString(layout.TrustedCA)
		return
	}
	if len(a.Parts) != 0 {
		if a.Kind == "variable" || a.Kind == "rateVariable" {
			b.WriteByte('$')
			b.WriteString(a.Parts[0].Text)
			return
		}
		b.WriteByte('"')
		for _, part := range a.Parts {
			if part.Variable {
				b.WriteString("${")
				b.WriteString(part.Text)
				b.WriteByte('}')
			} else {
				writeLiteral(b, part.Text)
			}
		}
		b.WriteByte('"')
		return
	}
	if a.Text != "" && !strings.ContainsAny(a.Text, ` ;#{}()"'\$`) {
		b.WriteString(a.Text)
		return
	}
	b.WriteByte('"')
	writeLiteral(b, a.Text)
	b.WriteByte('"')
}

type statementWriter struct {
	b      *bytes.Buffer
	layout Layout
	route  *model.PathRule
}

func writeLocationParams(b *bytes.Buffer, rows []model.HTTPParam, layout Layout) error {
	return (statementWriter{b: b, layout: layout}).rows(rows, directive.Location, "      ", nil, false)
}

// Every user-defined static sublocation is still a business proxy. Do not
// fall back to nginx's static-file handler or drop managed identity headers
// when a child declares its own proxy_set_header array.
func (w statementWriter) proxyBody(rows []model.HTTPParam, exact bool, indent string) error {
	fmt.Fprintf(w.b, "%sproxy_pass %s://%s;\n", indent, w.route.Scheme, backendAddress(w.route.Backend))
	var headers []model.HTTPParam
	if !exact && slices.ContainsFunc(rows, func(r model.HTTPParam) bool { return r.Name == "location" }) {
		for _, r := range rows {
			if r.Name == "proxy_set_header" {
				headers = append(headers, r)
			}
		}
	}
	if err := w.rows(rows, directive.Location, indent, headers, exact); err != nil {
		return err
	}
	writeManagedProxy(w.b, *w.route, indent)
	return nil
}

func (w statementWriter) rows(rows []model.HTTPParam, ctx directive.Context, indent string, headers []model.HTTPParam, exact bool) error {
	for _, p := range rows {
		s, err := directive.Check(ctx, p.Name, p.Value)
		if err != nil {
			return err
		}
		// A synthesized exact route projects its parent's behavior at the
		// bare URI; disjoint child locations cannot appear inside it.
		if exact && s.Name == "location" {
			continue
		}
		w.b.WriteString(indent)
		w.b.WriteString(s.Name)
		if s.Name == "if" {
			w.b.WriteString(" (")
		}
		for _, a := range s.Args {
			w.b.WriteByte(' ')
			writeArgument(w.b, a, w.layout)
		}
		if s.Name == "if" {
			w.b.WriteString(" )")
		}
		if s.Children == "" {
			if p.Children != nil {
				return directive.InvalidBlock
			}
			w.b.WriteString(";\n")
			continue
		}
		w.b.WriteString(" {\n")
		if s.Name == "location" && w.route != nil {
			child, err := effectiveLocationParams(headers, p.Children)
			if err != nil {
				return err
			}
			if err := w.proxyBody(child, false, indent+"  "); err != nil {
				return err
			}
		} else if err := w.rows(p.Children, s.Children, indent+"  ", nil, false); err != nil {
			return err
		}
		w.b.WriteString(indent)
		w.b.WriteString("}\n")
	}
	return nil
}
