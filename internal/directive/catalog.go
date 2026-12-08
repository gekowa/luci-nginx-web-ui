// Package directive describes official Nginx HTTP and general configuration
// directives. Catalog membership is neither permission nor runtime availability.
package directive

import (
	"slices"
	"sort"
)

type Syntax struct {
	Args  string `json:"args"` // Documentation notation, not a parser or template.
	Block bool   `json:"block"`
}

// Registration is a same-name command in the target's src/http or src/core.
// Flags include the actual context, argument count and block flags. Overloads
// remain distinct. Build-time module options are deliberately not inferred.
type Registration struct {
	File  string `json:"file"`
	Flags string `json:"flags"`
}

type Spec struct {
	Name           string         `json:"name"`
	Module         string         `json:"module"`
	DocURL         string         `json:"docURL"`
	CommandSince   string         `json:"commandSince,omitempty"` // Reviewed Nginx command introduction, not an argument or module version.
	Contexts       []string       `json:"contexts"`
	Syntax         []Syntax       `json:"syntax"`
	Registrations  []Registration `json:"registrations,omitempty"`
	TargetLocation bool           `json:"targetLocation"` // Direct candidate with a matching target location registration.
}

func (s Spec) Direct() bool {
	return slices.Contains(s.Contexts, "location") || slices.Contains(s.Contexts, "any")
}

// SourceVersion identifies the shared provenance of every Spec in this build.
func (Spec) SourceVersion() (docsCommit, targetVersion string) { return revision.docs, revision.target }

var revision struct{ docs, target string }
var catalog []Spec // sorted by (name, module); initialized by generated data

// Definitions returns all official definitions of name, including those only
// legal outside location. Returned slices here and in Lookup are read-only.
func Definitions(name string) []Spec {
	i := sort.Search(len(catalog), func(i int) bool { return catalog[i].Name >= name })
	j := i
	for j < len(catalog) && catalog[j].Name == name {
		j++
	}
	return catalog[i:j:j]
}

// Lookup returns the direct HTTP location definition only.
func Lookup(name string) (Spec, bool) {
	for _, s := range Definitions(name) {
		if s.Direct() {
			return s, true
		}
	}
	return Spec{}, false
}
