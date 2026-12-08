package nginx

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"luci-nginx-web-ui/internal/directive"
	"luci-nginx-web-ui/internal/model"
)

// Located, checked rows are shared by their projections, not copied per path.
type rule struct {
	directive.Statement
	src  *model.HTTPParam
	at   model.DirectiveError
	line string
	kids []*rule
	source *rowSource
}

func (r *rule) fail(code directive.Code) error {
	e := r.at
	e.Code = code
	return &e
}

func compileRows(rows []model.HTTPParam, scope directive.Context, at model.DirectiveError, l Layout) ([]*rule, error) {
	out := make([]*rule, 0, len(rows))
	for i := range rows {
		p := &rows[i]
		r := &rule{src: p, at: at}
		r.at.RowPath = append(at.RowPath[:len(at.RowPath):len(at.RowPath)], i)
		s, err := directive.Check(scope, p.Name, p.Value)
		if err != nil {
			return nil, r.fail(err.(directive.Code))
		}
		r.Statement = s
		if len(s.Name) >= 4096 {
			return nil, r.fail(directive.InvalidArguments)
		}
		var b bytes.Buffer
		b.WriteString(s.Name)
		if s.Name == "if" {
			b.WriteString(" (")
		}
		for _, a := range s.Args {
			b.WriteByte(' ')
			start := b.Len()
			writeArgument(&b, a, l)
			// ngx_conf_read_token advances its start past an opening quote;
			// the closing quote (or the bare argument's following separator)
			// terminates the token in the 4096-byte lexer buffer.
			token := b.Bytes()[start:]
			if len(token) != 0 && (token[0] == '"' || token[0] == '\'') {
				token = token[1:]
			}
			if len(token) >= 4096 {
				return nil, r.fail(directive.InvalidArguments)
			}
		}
		if s.Name == "if" {
			b.WriteString(" )")
		}
		r.line = b.String()
		if s.Children != "" {
			r.kids, err = compileRows(p.Children, s.Children, r.at, l)
			if err != nil {
				return nil, err
			}
		} else if p.Children != nil {
			return nil, r.fail(directive.InvalidBlock)
		}
		out = append(out, r)
	}
	return out, nil
}

func mergeRules(parent, local []*rule) ([]*rule, error) {
	if len(parent) == 0 {
		return local, nil
	}
	if len(local) == 0 {
		return parent, nil
	}
	keys := make(map[string]bool)
	families := make(map[string]bool)
	for _, r := range local {
		if r.Merge != directive.Ordered {
			keys[r.Key] = true
		}
		families[r.Name] = r.Exclusive
	}
	result := make([]*rule, 0, len(parent)+len(local))
	var extensions map[string]bool
	for _, r := range parent {
		if r.Name == "types" {
			if _, ok := families["types"]; ok {
				if extensions == nil {
					extensions = map[string]bool{}
				}
				for _, entry := range r.kids {
					for _, a := range entry.Args {
						extensions[strings.ToLower(a.Text)] = true
					}
				}
			}
		}
		if keys[r.Key] {
			continue
		}
		if off, found := families[r.Name]; !found || !(off || r.Exclusive) {
			result = append(result, r)
		}
	}
	for _, r := range local {
		if r.Name == "types" && len(extensions) != 0 {
			for _, entry := range r.kids {
				for _, a := range entry.Args {
					if extensions[strings.ToLower(a.Text)] {
						return nil, entry.fail(directive.ManagedConflict)
					}
				}
			}
		}
		result = append(result, r)
	}
	return result, nil
}

func effectiveLocationParams(site, path []model.HTTPParam) ([]model.HTTPParam, error) {
	compile := func(rows []model.HTTPParam) ([]*rule, error) {
		return compileRows(rows, directive.Location, model.DirectiveError{SiteIndex: -1, PathIndex: -1}, Layout{})
	}
	parent, err := compile(site)
	if err != nil {
		return nil, err
	}
	local, err := compile(path)
	if err != nil {
		return nil, err
	}
	rules, err := mergeRules(parent, local)
	if err != nil {
		return nil, err
	}
	out := make([]model.HTTPParam, 0, len(rules))
	for _, r := range rules {
		out = append(out, *r.src)
	}
	return out, nil
}

// Checked literal tokens that contain parser punctuation are emitted as one
// quoted nginx argument. Escape only what ngx_conf_read_token decodes.
func writeLiteral(b *bytes.Buffer, s string, quote byte) {
	for i := 0; i < len(s); i++ {
		if s[i] == quote || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
}

func shortestQuote(text string) byte {
	if strings.Count(text, `"`) > strings.Count(text, `'`) {
		return '\''
	}
	return '"'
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
		var quote byte
		for _, p := range a.Parts {
			if !p.Variable && strings.ContainsAny(p.Text, ` ;#{}()"'\`) {
				quote = shortestQuote(a.Text)
				break
			}
		}
		if quote != 0 {
			b.WriteByte(quote)
		}
		for i, part := range a.Parts {
			if !part.Variable {
				writeLiteral(b, part.Text, quote)
				continue
			}
			b.WriteByte('$')
			braces := i+1 < len(a.Parts) && !a.Parts[i+1].Variable && variableByte(a.Parts[i+1].Text[0])
			if braces {
				b.WriteByte('{')
			}
			b.WriteString(part.Text)
			if braces {
				b.WriteByte('}')
			}
		}
		if quote != 0 {
			b.WriteByte(quote)
		}
		return
	}
	if a.Text != "" && !strings.ContainsAny(a.Text, ` ;#{}()"'\$`) {
		b.WriteString(a.Text)
		return
	}
	quote := shortestQuote(a.Text)
	b.WriteByte(quote)
	writeLiteral(b, a.Text, quote)
	b.WriteByte(quote)
}

func variableByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Bound the complete config, not just the submitted rows. Historical
// five-option generations are exempt so their recovery remains byte-exact.
const maxCandidateBytes = 2 << 20

type configBuffer struct {
	buf *bytes.Buffer
	at  *model.DirectiveError
	err error
	lines *CheckLines
	markedBytes, markedLine int
}

func (b *configBuffer) reserve(n int) error {
	if b.err == nil && b.at != nil && n > maxCandidateBytes-b.buf.Len() {
		pos := *b.at
		pos.Code = directive.InvalidBlock
		b.err = &pos
	}
	return b.err
}

func (b *configBuffer) Write(p []byte) (int, error) {
	if err := b.reserve(len(p)); err != nil {
		return 0, err
	}
	return b.buf.Write(p)
}

func (b *configBuffer) WriteString(s string) (int, error) {
	if err := b.reserve(len(s)); err != nil {
		return 0, err
	}
	return b.buf.WriteString(s)
}

func projectionOwner(c model.Config) *model.DirectiveError {
	for i, s := range c.Sites {
		if !s.Enabled {
			continue
		}
		for j := -1; j < len(s.Paths); j++ {
			rows := s.ExtraParams
			if j >= 0 {
				rows = s.Paths[j].ExtraParams
			}
			for k, r := range rows {
				if !directive.IsLegacy(r.Name) {
					return &model.DirectiveError{SiteIndex: i, PathIndex: j, RowPath: []int{k}}
				}
			}
		}
	}
	return nil
}

type statementWriter struct {
	b                       *configBuffer
	route                   *model.PathRule
	accessGate              bool
	headersOff, trailersOff bool
}

func writeLocationParams(b *bytes.Buffer, rows []model.HTTPParam, layout Layout) error {
	rules, err := compileRows(rows, directive.Location, model.DirectiveError{SiteIndex: -1, PathIndex: -1}, layout)
	if err != nil {
		return err
	}
	buf := configBuffer{buf: b}
	if len(rules) != 0 {
		buf.at = &rules[0].at
	}
	w := statementWriter{b: &buf}
	return w.rows(rules, "      ")
}

func (w statementWriter) rows(rows []*rule, indent string) error {
	for _, r := range rows {
		if w.b.at != nil && !directive.IsLegacy(r.Name) {
			w.b.at = &r.at
		}
		w.b.mark(r)
		w.b.WriteString(indent)
		w.b.WriteString(r.line)
		if r.Children == "" {
			w.b.WriteString(";\n")
		} else {
			w.b.WriteString(" {\n")
			if err := w.rows(r.kids, indent+"  "); err != nil {
				return err
			}
			w.b.WriteString(indent)
			w.b.mark(r)
			w.b.WriteString("}\n")
		}
		if w.b.err != nil {
			return w.b.err
		}
	}
	return nil
}

func splitRules(rows []*rule) (settings, children []*rule) {
	if !slices.ContainsFunc(rows, func(r *rule) bool { return r.Name == "location" }) {
		return rows, nil
	}
	for _, r := range rows {
		if r.Name == "location" {
			children = append(children, r)
		} else {
			settings = append(settings, r)
		}
	}
	return
}

func (r *rule) location() (string, bool) {
	return r.Args[len(r.Args)-1].Text, len(r.Args) == 2 && r.Args[0].Text == "="
}

// A physical child inherits most module configuration directly from nginx.
// Only the managed request header array, method mask and rewrite program
// need explicit projection. Keep their relative declaration order.
func projectedSettings(settings []*rule) []*rule {
	var rows []*rule
	for _, r := range settings {
		switch r.Name {
		case "proxy_set_header", "limit_except", "set", "return", "rewrite", "if", "break":
			rows = append(rows, r)
		}
	}
	return rows
}

func matchingLocation(locations []*rule, uri string) *rule {
	var best *rule
	longest := -1
	for _, r := range locations {
		path, exact := r.location()
		if exact {
			if path == uri {
				best = r
				break
			}
		} else if len(path) > longest && strings.HasPrefix(uri, path) {
			best, longest = r, len(path)
		}
	}
	return best
}

func (w statementWriter) bareScope(parent, projected, locations []*rule, uri string, slash *rule) ([]*rule, error) {
	best := matchingLocation(locations, uri)
	if best == nil {
		// A parent-mirroring shim is not an authored child. With explicit
		// off, native inheritance would drop the parent's own response
		// metadata at the bare URI. Off also ensures replaying only these
		// local rows cannot duplicate inherited values. On/merge need none.
		mirror := projected[:len(projected):len(projected)]
		if w.headersOff || w.trailersOff {
			for _, r := range parent {
				if w.headersOff && r.Name == "add_header" || w.trailersOff && r.Name == "add_trailer" {
					mirror = append(mirror, r)
				}
			}
		}
		return mirror, nil
	}
	// The shim and a direct sibling share a native parent. Copy only the
	// sibling's own settings; response/MIME/access inheritance is identical.
	// A deeper owner needs intermediate native module scopes that cannot be
	// nested in this exact shim. Do not guess at their merge functions.
	settings, nested := splitRules(best.kids)
	if matchingLocation(nested, uri) != nil {
		return nil, slash.fail(directive.ManagedConflict)
	}
	return mergeRules(projected, settings)
}

// In a method gate's anonymous location the enclosing rewrite program does
// not execute. Return the originating row, including actions inside an if.
func rewriteAction(rows []*rule, responsesOnly bool) *rule {
	for _, r := range rows {
		switch r.Name {
		case "return", "rewrite":
			return r
		case "set", "break":
			if !responsesOnly {
				return r
			}
		case "if":
			if child := rewriteAction(r.kids, responsesOnly); child != nil {
				return child
			}
			if !responsesOnly {
				return r
			}
		}
	}
	return nil
}

func (w statementWriter) proxyBody(rows []*rule, exact bool, indent string) error {
	fmt.Fprintf(w.b, "%sproxy_pass %s://%s;\n", indent, w.route.Scheme, backendAddress(w.route.Backend))
	settings, children := splitRules(rows)
	method := false
	for _, r := range settings {
		switch r.Name {
		case "allow", "deny", "auth_require":
			// These enable access checks by themselves. Other supported auth
			// settings only disable a module or configure an inactive one.
			w.accessGate = true
		case "limit_except":
			method = true
		case "add_header_inherit":
			w.headersOff = r.Args[0].Text == "off"
		case "add_trailer_inherit":
			w.trailersOff = r.Args[0].Text == "off"
		}
	}
	if method || w.accessGate {
		if r := rewriteAction(settings, !method); r != nil {
			return r.fail(directive.ManagedConflict)
		}
	}
	if err := w.rows(settings, indent); err != nil {
		return err
	}
	writeManagedProxy(w.b, *w.route, indent)
	if exact || len(children) == 0 {
		return nil
	}
	projected := projectedSettings(settings)
	claimed := map[string]bool{}
	for _, r := range children {
		path, _ := r.location()
		claimed[path] = true
	}
	for _, r := range children {
		path, exactChild := r.location()
		if bare, slash := strings.CutSuffix(path, "/"); slash && !claimed[bare] {
			claimed[bare] = true
			owner, err := w.bareScope(settings, projected, children, bare, r)
			if err != nil {
				return err
			}
			if err := w.child(r, "location = "+bare, owner, true, indent); err != nil {
				return err
			}
		}
		child, err := mergeRules(projected, r.kids)
		if err != nil {
			return err
		}
		if err := w.child(r, r.line, child, exactChild, indent); err != nil {
			return err
		}
	}
	return nil
}

func (w statementWriter) child(r *rule, head string, rows []*rule, exact bool, indent string) error {
	w.b.at = &r.at
	w.b.mark(r)
	fmt.Fprintf(w.b, "%s%s {\n", indent, head)
	if err := w.proxyBody(rows, exact, indent+"  "); err != nil {
		return err
	}
	w.b.mark(r)
	fmt.Fprintf(w.b, "%s}\n", indent)
	return w.b.err
}
