package directive

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Code contains only stable public values. Never interpolate form input into errors.
type Code string

func (c Code) Error() string { return string(c) }

const (
	WrongContext       Code = "wrong-context"
	InvalidArguments   Code = "invalid-arguments"
	InvalidBlock       Code = "invalid-block"
	ManagedConflict    Code = "managed-conflict"
	RestrictedResource Code = "restricted-resource"
	ModuleUnavailable  Code = "module-unavailable"
	VersionUnavailable Code = "version-unavailable"
	CandidateRejected  Code = "candidate-rejected"
)

func (c Code) Public() bool {
	switch c {
	case WrongContext, InvalidArguments, InvalidBlock, ManagedConflict, RestrictedResource,
		ModuleUnavailable, VersionUnavailable, CandidateRejected:
		return true
	}
	return false
}

type Context string

const (
	Location    Context = "location"
	IfLocation  Context = "if in location"
	LimitExcept Context = "limit_except"
	Types       Context = "types"
)

type Merge string

const (
	Single  Merge = ""
	Keyed   Merge = "keyed"
	Ordered Merge = "ordered"
)

// Parts distinguish checked variables from literal text in a complex value.
// Text is the decoded argument, never a serialized configuration token.
type Part struct {
	Text     string
	Variable bool
}
type Argument struct {
	Kind  string
	Text  string
	Parts []Part
}

// Edition is an additional requirement of a matched argument form. Empty
// means no edition requirement is recorded, not proof the module is present.
type Edition string

const Commercial Edition = "commercial"

type Statement struct {
	Name         string
	Args         []Argument
	Merge        Merge
	Key          string
	Children     Context
	Exclusive    bool
	CommandSince string // Documented lower bound for the command itself, if known.
	MinVersion   string // Documented lower bound for the matched alternative, if known.
	Edition      Edition
}
type policy struct {
	grammar string
	merge   Merge
}

type versionedForm struct {
	grammar, since string
	afterTarget    bool
	edition        Edition
}

// The form is not a configuration parser. Each argument is either one bare word
// or one quoted string. Spaces and punctuation inside quotes are data. Quoted
// escapes are limited to quoting and backslash itself; no C/control escapes.
func words(s, pattern string) ([]Argument, error) {
	if len(s) > 4096 || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return nil, InvalidArguments
	}
	var a []Argument
	for i := 0; i < len(s); {
		if s[i] == ' ' {
			i++
			continue
		}
		if len(a) == 64 {
			return nil, InvalidArguments
		}
		var word string
		// A backslash in a regex belongs to its regex grammar, not to a
		// shell/config expression. Keep it intact only in that argument position.
		rx := pattern == "safeRegex+" || pattern == "splitRegex" || pattern == "@rewrite" && len(a) == 0 || pattern == "@if" && len(a) == 2 && member(a[1].Text, "~|~*|!~|!~*")
		if q := s[i]; q == '"' || q == '\'' {
			i++
			var b strings.Builder
			start := i
			for i < len(s) && s[i] != q {
				if s[i] == '\\' {
					if rx && i+1 < len(s) && s[i+1] != q && s[i+1] != '\\' {
						i += 2
						continue
					}
					b.WriteString(s[start:i])
					i++
					if i == len(s) || (s[i] != q && s[i] != '\\') {
						return nil, InvalidArguments
					}
					start = i
				}
				i++
			}
			if i == len(s) {
				return nil, InvalidArguments
			}
			if b.Cap() > 0 {
				b.WriteString(s[start:i])
				word = b.String()
			} else {
				word = s[start:i]
			}
			i++
			if i < len(s) && s[i] != ' ' {
				return nil, InvalidArguments
			}
		} else {
			start := i
			for i < len(s) && s[i] != ' ' {
				switch s[i] {
				case '\\', '}':
					if !rx {
						return nil, InvalidArguments
					}
				case '{':
					if rx {
						break
					}
					if i == start || s[i-1] != '$' {
						return nil, InvalidArguments
					}
					j := strings.IndexByte(s[i+1:], '}')
					if j < 1 {
						return nil, InvalidArguments
					}
					for _, c := range s[i+1 : i+1+j] {
						if !varChar(c) {
							return nil, InvalidArguments
						}
					}
					i += j + 1
				case ';', '#', '\'', '"':
					return nil, InvalidArguments
				}
				i++
			}
			word = s[start:i]
		}
		a = append(a, Argument{Text: word})
	}
	return a, nil
}
func varChar(c rune) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' }
func allowedVariable(v string) bool {
	switch v {
	case "scheme", "host", "http_host", "remote_addr", "server_port", "proxy_port", "request_method", "status", "request_id", "https":
		return true
	}
	return userVariable(v)
}
func userVariable(v string) bool {
	return strings.HasPrefix(v, "nw_user_") && len(v) > len("nw_user_") && len(v) <= 64 && strings.IndexFunc(v, func(c rune) bool { return !varChar(c) }) < 0
}
func complexArg(a *Argument) error {
	s := a.Text
	if !strings.Contains(s, "$") {
		return nil
	}
	var parts []Part
	for s != "" {
		before, tail, ok := strings.Cut(s, "$")
		if before != "" {
			parts = append(parts, Part{Text: before})
		}
		if !ok {
			break
		}
		var name string
		if strings.HasPrefix(tail, "{") {
			var closed bool
			name, s, closed = strings.Cut(tail[1:], "}")
			if !closed {
				return InvalidArguments
			}
		} else {
			i := 0
			for i < len(tail) && (varChar(rune(tail[i])) || tail[i] >= 'A' && tail[i] <= 'Z') {
				i++
			}
			name, s = tail[:i], tail[i:]
		}
		if name == "" {
			return InvalidArguments
		}
		if !allowedVariable(name) {
			return RestrictedResource
		}
		parts = append(parts, Part{Text: name, Variable: true})
	}
	a.Parts = parts
	return nil
}
