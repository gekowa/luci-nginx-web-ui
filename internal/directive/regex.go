package directive

import (
	"regexp/syntax"
	"strconv"
	"strings"
)

// Go and PCRE share this small regular-language subset. Parse the expression
// structurally; also bound branching on its original spelling, before parser
// simplifications. No engine-specific instructions, backreferences, repeated
// groups, or unbounded chains that force a backtracking engine to retry splits.
func boundedRegex(s string, captures int) bool {
	if len(s) == 0 || len(s) > 256 || strings.Contains(s, "(?") {
		return false
	}
	branches := 1
	class, unbounded, alternation := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 32 || c > 126 {
			return false
		}
		if c == '\\' {
			i++
			if i == len(s) || !strings.ContainsRune(`.()+*?[]{}^$|\-wWdDsS`, rune(s[i])) {
				return false
			}
			continue
		}
		if class {
			if c == ']' {
				class = false
			}
			continue
		}
		switch c {
		case '[':
			class = true
		case '|':
			branches *= 2
			alternation = true
		case '?':
			branches *= 2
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
			min, e := strconv.Atoi(lo)
			max, f := strconv.Atoi(hi)
			if e != nil || f != nil || min < 0 || max < min || max > 32 {
				return false
			}
			branches *= max - min + 1
			i += j
		}
		if branches > 128 {
			return false
		}
	}
	if class || unbounded && alternation {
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
