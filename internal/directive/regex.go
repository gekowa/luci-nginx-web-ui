package directive

import (
	"regexp/syntax"
	"strconv"
	"strings"
)

const maxRegexPaths = 128

// A frame is sum(completed alternatives) + sequence * current atom.
// Keep the atom separate so a trailing ? can add the skip path to a group.
// Values saturate one above the limit before any further multiplication.
type regexPaths struct{ sum, sequence, atom int }

func (p regexPaths) total() int { return min(maxRegexPaths+1, p.sum+p.sequence*p.atom) }
func (p *regexPaths) appendAtom(n int) {
	p.sequence = min(maxRegexPaths+1, p.sequence*p.atom)
	p.atom = n
}
func (p *regexPaths) nextAlternative() { *p = regexPaths{sum: p.total(), sequence: 1, atom: 1} }

const regexEscapes = `.()+*?[]{}^$|\-wWdDsS`

// Scan one bracket expression without interpreting its members as regexp
// operators. syntax.Parse subsequently validates its ranges and POSIX names.
func classEnd(s string, start int) int {
	i := start + 1
	if i < len(s) && s[i] == '^' {
		i++
	}
	if i < len(s) && s[i] == ']' {
		i++
	} // literal in the first member position
	for ; i < len(s); i++ {
		switch s[i] {
		case ']':
			return i
		case '\\':
			i++
			if i == len(s) || !strings.ContainsRune(regexEscapes, rune(s[i])) {
				return -1
			}
		case '[':
			if strings.HasPrefix(s[i:], "[:") {
				j := i + 2
				if j < len(s) && s[j] == '^' {
					j++
				}
				for j < len(s) && s[j] >= 'a' && s[j] <= 'z' {
					j++
				}
				if strings.HasPrefix(s[j:], ":]") {
					i = j + 1
				}
			}
		default:
			if s[i] < 32 || s[i] > 126 {
				return -1
			}
		}
	}
	return -1
}

// Go and PCRE share this small regular-language subset. Parse the expression
// structurally; also bound branching on its original spelling, before parser
// simplifications. No engine-specific instructions, backreferences, repeated
// groups, or unbounded chains that force a backtracking engine to retry splits.
func boundedRegex(s string, captures int) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	var frames [13]regexPaths // same depth bound as the parsed syntax tree
	depth := 0
	frames[0] = regexPaths{sequence: 1, atom: 1}
	unbounded, alternation := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 32 || c > 126 {
			return false
		}
		if c == '\\' {
			i++
			if i == len(s) || !strings.ContainsRune(regexEscapes, rune(s[i])) {
				return false
			}
			frames[depth].appendAtom(1)
			continue
		}
		switch c {
		case '(':
			if strings.HasPrefix(s[i:], "(?") {
				return false
			}
			depth++
			if depth == len(frames) {
				return false
			}
			frames[depth] = regexPaths{sequence: 1, atom: 1}
		case ')':
			if depth == 0 {
				return false
			}
			n := frames[depth].total()
			depth--
			frames[depth].appendAtom(n)
		case '[':
			frames[depth].appendAtom(1)
			i = classEnd(s, i)
			if i < 0 {
				return false
			}
		case '|':
			frames[depth].nextAlternative()
			alternation = true
		case '?':
			frames[depth].atom = min(maxRegexPaths+1, frames[depth].atom+1)
		case '*', '+':
			if i == 0 || s[i-1] == ')' || s[0] != '^' || unbounded {
				return false
			}
			unbounded = true
		case '{':
			if i == 0 || s[i-1] == ')' {
				return false
			}
			j := strings.IndexByte(s[i:], '}')
			if j < 2 {
				return false
			}
			lo, hi, ranged := strings.Cut(s[i+1:i+j], ",")
			if !ranged {
				hi = lo
			}
			lower, e := strconv.Atoi(lo)
			upper, f := strconv.Atoi(hi)
			if e != nil || f != nil || lower < 0 || upper < lower || upper > 32 {
				return false
			}
			frames[depth].atom = min(maxRegexPaths+1, frames[depth].atom*(upper-lower+1))
			i += j
		default:
			frames[depth].appendAtom(1)
		}
		// A lazy suffix changes preference, not the number of admissible paths.
		if (c == '?' || c == '*' || c == '+' || c == '{') && i+1 < len(s) && s[i+1] == '?' {
			i++
		}
	}
	if depth != 0 || frames[0].total() > maxRegexPaths || unbounded && alternation {
		return false
	}
	tree, err := syntax.Parse(s, syntax.Perl)
	return err == nil && (captures < 0 || tree.MaxCap() == captures) && boundedTree(tree, 0)
}
func boundedTree(rx *syntax.Regexp, depth int) bool {
	if depth > 12 {
		return false
	}
	switch rx.Op {
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		child := rx.Sub[0]
		if !(child.Op == syntax.OpLiteral && len(child.Rune) == 1 || child.Op == syntax.OpCharClass || child.Op == syntax.OpAnyCharNotNL) {
			return false
		}
	case syntax.OpLiteral, syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpBeginText, syntax.OpEndText, syntax.OpEmptyMatch, syntax.OpCapture, syntax.OpQuest, syntax.OpConcat, syntax.OpAlternate:
	default:
		return false
	}
	for _, sub := range rx.Sub {
		if !boundedTree(sub, depth+1) {
			return false
		}
	}
	return true
}
