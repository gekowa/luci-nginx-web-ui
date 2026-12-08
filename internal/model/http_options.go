package model

import (
	"luci-nginx-web-ui/internal/directive"
	"slices"
	"strings"
)

type HTTPParam struct {
	Name     string      `json:"name"`
	Value    string      `json:"value"`
	Children []HTTPParam `json:"children,omitempty"`
}

const (
	maxDirectiveDepth = 8
	maxDirectiveNodes = 1024
)

// DirectiveError is safe for RPC diagnostics. Indices are zero-based; -1 means
// site defaults (or no owning site). Only coordinates and a fixed code escape.
type DirectiveError struct {
	SiteIndex int            `json:"siteIndex"`
	PathIndex int            `json:"pathIndex"`
	RowPath   []int          `json:"rowPath"`
	Code      directive.Code `json:"code"`
}

func (e *DirectiveError) Error() string { return e.Code.Error() }
func (e *DirectiveError) Unwrap() error { return e.Code }

// Public also validates data read back from a persisted diagnostic. A depth
// or node-budget error identifies the first row beyond the permitted limit.
func (e *DirectiveError) Public() bool {
	if e == nil || e.SiteIndex < 0 || e.SiteIndex > 1<<31-1 || e.PathIndex < -1 || e.PathIndex > 1<<31-1 || len(e.RowPath) == 0 || len(e.RowPath) > maxDirectiveDepth+1 {
		return false
	}
	for _, i := range e.RowPath {
		if i < 0 || i > maxDirectiveNodes {
			return false
		}
	}
	return e.Code.Public()
}

type position struct {
	site, path, depth int
	rows              [maxDirectiveDepth + 1]int
}

func (p position) row(i int) position { p.rows[p.depth] = i; p.depth++; return p }
func (p position) failure(c directive.Code) error {
	return &DirectiveError{p.site, p.path, slices.Clone(p.rows[:p.depth]), c}
}

// Count every row, including legacy rows, as soon as a site uses the new
// language. A wholly historical site instead has at most five unique,
// bounded tokens per business path (and five at site scope).
type directiveBudget struct {
	nodes  int
	native bool
}

func (b *directiveBudget) enter(at position) error {
	b.nodes++
	if at.depth > maxDirectiveDepth {
		return at.failure(directive.InvalidBlock)
	}
	if at.depth > 1 || at.rows[0] >= 5 {
		b.native = true
	}
	return b.limit(at)
}

func (b *directiveBudget) limit(at position) error {
	if b.native && b.nodes > maxDirectiveNodes {
		return at.failure(directive.InvalidBlock)
	}
	return nil
}

// The decoder hasn't run semantic validation yet. Only the original flat,
// unique, valid tokens may keep its streaming budget exemption.
func legacyWireRow(p HTTPParam, prior []HTTPParam) bool {
	if p.Children != nil || len(p.Value) > 12 || !directive.IsLegacy(p.Name) {
		return false
	}
	for _, prev := range prior {
		if prev.Name == p.Name {
			return false
		}
	}
	_, err := directive.Check(directive.Location, p.Name, p.Value)
	return err == nil
}

// NormalizeHTTPParam accepts one location statement, including a complete block.
func NormalizeHTTPParam(p HTTPParam) (HTTPParam, error) {
	var budget directiveBudget
	rows := []HTTPParam{p}
	if err := checkRows(rows, directive.Location, position{site: -1, path: -1}, &budget, treeScope{}); err != nil {
		return HTTPParam{}, err
	}
	return canonicalParams(rows)[0], nil
}

// An absolute nested location must remain within the same managed business
// path. It may not capture any part of a sibling route or its exact match.
// A site-wide absolute location cannot be a child of multiple business paths.
type treeScope struct {
	paths                      []PathRule
	owner, parent              string
	exact, defaults, accessLog bool
	extensions                 map[string]bool // shared only by MIME entries in sibling types blocks
}

func (t treeScope) child(next string, exact bool) (treeScope, bool) {
	if t.exact || t.defaults && len(t.paths) > 1 || next == t.parent || !strings.HasPrefix(next, t.parent) {
		return t, false
	}
	for _, p := range t.paths {
		if p.Prefix != t.owner && strings.HasPrefix(p.Prefix, t.owner) {
			bare := strings.TrimSuffix(p.Prefix, "/")
			if strings.HasPrefix(next, p.Prefix) || !exact && strings.HasPrefix(p.Prefix, next) || next == bare {
				return t, false
			}
		}
	}
	t.parent, t.exact = next, exact
	return t, true
}
func checkRows(rows []HTTPParam, scope directive.Context, pos position, budget *directiveBudget, tree treeScope) error {
	if len(rows) == 0 {
		return nil
	}
	keys := map[string]bool{}
	var extensions map[string]bool
	for i, p := range rows {
		at := pos.row(i)
		// Check below enforces legacy token bounds and unique keys here.
		if !budget.native && (p.Children != nil || !directive.IsLegacy(p.Name)) {
			budget.native = true
		}
		if err := budget.enter(at); err != nil {
			return err
		}
		s, err := directive.Check(scope, p.Name, p.Value)
		if err != nil {
			return at.failure(err.(directive.Code))
		}
		if tree.accessLog && s.Name == "access_log" {
			return at.failure(directive.ManagedConflict)
		}
		if s.Merge != directive.Single {
			if prior, found := keys[s.Name]; found && (prior || s.Exclusive) {
				return at.failure(directive.ManagedConflict)
			}
			keys[s.Name] = s.Exclusive
		}
		if s.Merge != directive.Ordered {
			if keys[s.Key] {
				return at.failure(directive.ManagedConflict)
			}
			keys[s.Key] = true
		}
		if scope == directive.Types {
			for _, a := range s.Args {
				k := strings.ToLower(a.Text)
				if tree.extensions[k] {
					return at.failure(directive.ManagedConflict)
				}
				tree.extensions[k] = true
			}
		}
		if s.Children == "" {
			if p.Children != nil {
				return at.failure(directive.InvalidBlock)
			}
			continue
		}
		child := tree
		if s.Children == directive.Types {
			if extensions == nil {
				extensions = map[string]bool{}
			}
			child.extensions = extensions
		}
		if s.Name == "location" {
			var ok bool
			child, ok = tree.child(s.Args[len(s.Args)-1].Text, len(s.Args) == 2 && s.Args[0].Text == "=")
			if !ok {
				return at.failure(directive.ManagedConflict)
			}
		}
		if err = checkRows(p.Children, s.Children, at, budget, child); err != nil {
			return err
		}
	}
	return nil
}
func canonicalParams(params []HTTPParam) []HTTPParam {
	params = slices.Clone(params)
	for i := range params {
		p := &params[i]
		if directive.IsLegacy(p.Name) {
			s, _ := directive.Check(directive.Location, p.Name, p.Value)
			p.Value = s.Args[0].Text
		}
		p.Children = canonicalParams(p.Children)
	}
	return params
}
