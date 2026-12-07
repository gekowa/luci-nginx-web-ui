package directive

import "strings"

// Check the argument flags of the actual target command, not an overload in
// upstream/server, nor the number of words in the documentation notation.
func targetArguments(s Spec, scope Context, block bool, nargs int) error {
	if !s.TargetLocation {
		return nil
	}
	flag := "NGX_HTTP_LOC_CONF"
	switch scope {
	case IfLocation:
		flag = "NGX_HTTP_LIF_CONF"
	case LimitExcept:
		flag = "NGX_HTTP_LMT_CONF"
	}
	contextFound := false
	for _, r := range s.Registrations {
		if !member(flag, r.Flags) && !member("NGX_ANY_CONF", r.Flags) {
			continue
		}
		contextFound = true
		if member("NGX_CONF_BLOCK", r.Flags) != block {
			continue
		}
		flags := r.Flags
		for flags != "" {
			var f string
			f, flags, _ = strings.Cut(flags, "|")
			switch f {
			case "NGX_CONF_ANY":
				return nil
			case "NGX_CONF_NOARGS":
				if nargs == 0 {
					return nil
				}
			case "NGX_CONF_FLAG":
				if nargs == 1 {
					return nil
				}
			case "NGX_CONF_1MORE":
				if nargs >= 1 {
					return nil
				}
			case "NGX_CONF_2MORE":
				if nargs >= 2 {
					return nil
				}
			default:
				if choices, ok := strings.CutPrefix(f, "NGX_CONF_TAKE"); ok && nargs > 0 && nargs <= 7 && strings.IndexByte(choices, byte('0'+nargs)) >= 0 {
					return nil
				}
			}
		}
	}
	if !contextFound {
		return WrongContext
	}
	return InvalidArguments
}

// ValidatePolicySample verifies a freshly read annotation, independent of the
// previously generated policy. Used offline when regenerating/checking rules.
func ValidatePolicySample(s Spec, pattern, value string, targetArity bool) error {
	if pattern == "" {
		return InvalidArguments
	}
	// Check the argument language with zero words regardless of the sample,
	// including named handlers and nullable alternatives of ordinary productions.
	empty := Statement{Name: s.Name}
	if empty.match(pattern, "") == nil {
		genuine := false
		for _, v := range s.Syntax {
			if v.Args == "" && targetArguments(s, Location, v.Block, 0) == nil {
				genuine = true
				break
			}
		}
		if !genuine {
			return InvalidArguments
		}
	}
	_, err := checkForm(Location, s, policy{grammar: pattern}, value, targetArity)
	return err
}
