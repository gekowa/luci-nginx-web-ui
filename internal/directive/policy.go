package directive

import (
	"slices"
	"strconv"
	"strings"
)

// IsLegacy identifies rows whose normalized argument is one of the five
// original single tokens. Old generations depend on those exact bytes.
func IsLegacy(name string) bool {
	switch name {
	case "proxy_buffering", "proxy_read_timeout", "proxy_connect_timeout", "proxy_send_timeout", "client_max_body_size":
		return true
	}
	return false
}

func Check(scope Context, name, value string) (Statement, error) {
	if scope == Types && name == "include" {
		return Statement{}, RestrictedResource
	}
	if scope == Types {
		if !mimeRE.MatchString(name) {
			return Statement{}, InvalidArguments
		}
		a, err := words(value, "")
		if err == nil {
			err = production("basename+", a)
		}
		if err != nil {
			return Statement{}, err
		}
		return Statement{Name: name, Args: a, Merge: Ordered}, nil
	}
	spec, ok := Lookup(name)
	if !ok {
		return Statement{}, WrongContext
	}
	switch scope {
	case Location:
	case IfLocation, LimitExcept:
		if !slices.Contains(spec.Contexts, string(scope)) && !slices.Contains(spec.Contexts, "any") && !(scope == IfLocation && slices.Contains(spec.Contexts, "if")) {
			return Statement{}, WrongContext
		}
	default:
		return Statement{}, WrongContext
	}
	p, ok := policies[name]
	if !ok {
		return Statement{}, WrongContext
	}
	s, err := checkForm(scope, spec, p, value, true)
	if err != InvalidArguments {
		return s, err
	}
	for _, f := range reviewedForms[name] {
		s, err = checkForm(scope, spec, policy{grammar: f.grammar, merge: p.merge}, value, !f.afterTarget)
		if err == nil {
			s.MinVersion = f.since
			s.Edition = f.edition
			return s, nil
		}
		if err != InvalidArguments {
			break
		}
	}
	return Statement{}, err
}

// match is the argument-language boundary shared with offline policy validation.
func (s *Statement) match(pattern, raw string) error {
	if strings.HasPrefix(pattern, "@") {
		return s.special(pattern, raw)
	}
	return grammar(pattern, s.Args)
}
func checkForm(scope Context, spec Spec, p policy, value string, targetArity bool) (Statement, error) {
	name := spec.Name
	switch p.grammar {
	case "@managed":
		return Statement{}, ManagedConflict
	case "@resource":
		return Statement{}, RestrictedResource
	}
	if p.grammar == "@if" {
		if len(value) < 3 || value[0] != '(' || value[len(value)-1] != ')' {
			return Statement{}, InvalidArguments
		}
		value = value[1 : len(value)-1]
	}
	args, err := words(value, p.grammar)
	if err != nil {
		return Statement{}, err
	}
	s := Statement{Name: name, Args: args, Merge: p.merge, Key: name, CommandSince: spec.CommandSince}
	switch name {
	case "location":
		s.Children = Location
	case "types":
		s.Children = Types
	case "limit_except":
		s.Children = LimitExcept
	case "if":
		s.Children = IfLocation
	}
	err = s.match(p.grammar, value)
	if err != nil {
		return Statement{}, err
	}
	if targetArity {
		if err = targetArguments(spec, scope, s.Children != "", len(args)); err != nil {
			return Statement{}, err
		}
	}
	if name == "image_filter" {
		switch args[0].Text {
		case "rotate":
			s.Key = name + ":rotation"
		case "crop", "resize":
			s.Key = name + ":geometry"
		default:
			s.Exclusive = true
			s.Key = name + ":mode"
		}
	}
	if name == "http2_chunk_size" {
		if size, _ := quantity(args[0].Text, sizeUnits, 64<<20); size == 0 {
			return Statement{}, InvalidArguments
		}
	}
	if p.grammar == "count size" {
		n, _ := strconv.ParseUint(args[0].Text, 10, 32)
		size, _ := quantity(args[1].Text, sizeUnits, 64<<20)
		if n < 2 && member(name, "proxy_buffers|fastcgi_buffers|scgi_buffers|uwsgi_buffers") || size == 0 || n*size > 64<<20 {
			return Statement{}, InvalidArguments
		}
	}
	// Header framing and hop-by-hop fields are not appendable response metadata.
	if name == "add_header" || name == "add_trailer" {
		if member(strings.ToLower(args[0].Text), "content-length|transfer-encoding|connection|upgrade|trailer|te") {
			return Statement{}, ManagedConflict
		}
	}
	if name == "limit_except" {
		for _, a := range args {
			if member(a.Text, "CONNECT|TRACE") {
				return Statement{}, InvalidArguments
			}
		}
	}
	if name == "proxy_method" && args[0].Text == "CONNECT" {
		return Statement{}, ManagedConflict
	}
	// In these ordered families, an explicit off may not coexist with any
	// active rules. A path disabling an inherited family must replace it.
	switch name {
	case "proxy_cookie_domain", "proxy_cookie_path", "proxy_cookie_flags", "proxy_redirect":
		s.Exclusive = len(args) == 1 && args[0].Text == "off"
	}
	if p.merge == Ordered {
		s.Key = ""
	}
	return s, nil
}
func (s *Statement) special(rule, raw string) error {
	a := s.Args
	switch rule {
	case "@none":
		return production("", a)
	case "@legacyTime", "@legacySize", "@legacyBool":
		if len(a) != 1 || a[0].Text != raw {
			return InvalidArguments
		}
		if rule == "@legacyBool" {
			return production("=on|off", a)
		}
		if len(raw) < 2 || len(raw) > 12 {
			return InvalidArguments
		}
		digits := raw[:len(raw)-1]
		if !uintRange(digits, 1, 1<<32-1) {
			return InvalidArguments
		}
		n, _ := strconv.ParseUint(digits, 10, 64)
		unit := raw[len(raw)-1]
		if rule == "@legacySize" {
			if unit != 'M' && unit != 'm' || n > 65536 {
				return InvalidArguments
			}
			a[0] = Argument{Kind: "size", Text: strconv.FormatUint(n, 10) + "m"}
		} else {
			switch unit {
			case 'h':
				n *= 3600
			case 'm':
				n *= 60
			case 's':
			default:
				return InvalidArguments
			}
			if n > 86400 {
				return InvalidArguments
			}
			a[0] = Argument{Kind: "time", Text: strconv.FormatUint(n, 10) + "s"}
		}
		return nil
	case "@requestBody":
		// Body suppression would also require changing managed framing.
		if err := production("=on|off", a); err != nil {
			return err
		}
		if a[0].Text != "on" {
			return ManagedConflict
		}
		return nil
	case "@slice":
		// Nonzero slicing requires a managed upstream Range pairing.
		if len(a) != 1 {
			return InvalidArguments
		}
		size, ok := quantity(a[0].Text, sizeUnits, 64<<20)
		if !ok {
			return InvalidArguments
		}
		if size != 0 {
			return ManagedConflict
		}
		a[0].Kind = "size"
		return nil
	case "@offResource", "@onResource":
		expected := "off"
		if rule == "@onResource" {
			expected = "on"
		}
		if len(a) == 0 {
			return InvalidArguments
		}
		if len(a) != 1 || a[0].Text != expected {
			return RestrictedResource
		}
		a[0].Kind = "enum"
		return nil
	case "@ca":
		if len(a) != 1 {
			return InvalidArguments
		}
		if a[0].Text != "@system-ca" {
			return RestrictedResource
		}
		a[0].Kind = "public-ca"
		return nil
	case "@requestHeader":
		if err := production("header text", a); err != nil {
			return err
		}
		if protectedHeader(a[0].Text) {
			return ManagedConflict
		}
		s.Key = s.Name + ":" + strings.ToLower(a[0].Text)
		return nil
	case "@if":
		if len(a) > 0 && member(a[0].Text, "-f|!-f|-d|!-d|-e|!-e|-x|!-x") {
			return RestrictedResource
		}
		if len(a) == 3 && member(a[1].Text, "~|~*|!~|!~*") {
			if err := validateArg("variable", &a[0]); err != nil {
				return err
			}
			a[1].Kind = "operator"
			return validateArg("safeRegex", &a[2])
		}
		return grammar("variable / variable ==|!= text", a)
	case "@location":
		switch len(a) {
		case 1:
		case 2:
			if !member(a[0].Text, "=|^~") {
				return ManagedConflict
			}
			a[0].Kind = "modifier"
		default:
			return InvalidArguments
		}
		last := &a[len(a)-1]
		if !pathURI(last.Text) {
			return ManagedConflict
		}
		last.Kind = "uri"
		s.Key = s.Name + ":prefix:" + last.Text
		if len(a) == 2 && a[0].Text == "=" {
			s.Key = s.Name + ":exact:" + last.Text
		}
		return nil
	case "@set":
		if len(a) != 2 {
			return InvalidArguments
		}
		if !strings.HasPrefix(a[0].Text, "$") || !userVariable(a[0].Text[1:]) {
			return ManagedConflict
		}
		if err := production("variable text", a); err != nil {
			return err
		}
		// Derived variables may use built-ins, not other derived values: do not
		// create recursive or exponentially expanding request-time substitutions.
		for _, part := range a[1].Parts {
			if part.Variable && userVariable(part.Text) {
				return RestrictedResource
			}
		}
		s.Key = s.Name + ":" + a[0].Text
		return nil
	case "@return":
		if len(a) == 1 && validateArg("externalURL", &a[0]) == nil {
			return nil
		}
		if len(a) < 1 || len(a) > 2 {
			return InvalidArguments
		}
		status, err := strconv.ParseUint(a[0].Text, 10, 16)
		if err != nil || status < 200 || status > 599 {
			return InvalidArguments
		}
		a[0] = Argument{Kind: "status", Text: strconv.FormatUint(status, 10)}
		if len(a) == 2 {
			if status == 301 || status == 302 || status == 303 || status == 307 || status == 308 {
				if validateArg("externalURL", &a[1]) != nil {
					return RestrictedResource
				}
				return nil
			}
			return validateArg("text", &a[1])
		}
		return nil
	case "@rewrite":
		if len(a) < 2 || len(a) > 3 {
			return InvalidArguments
		}
		if validateArg("externalURL", &a[1]) != nil {
			return RestrictedResource
		}
		return production("safeRegex externalURL =redirect|permanent?", a)
	case "@errorPage":
		if len(a) < 2 {
			return InvalidArguments
		}
		if validateArg("externalURL", &a[len(a)-1]) != nil {
			return RestrictedResource
		}
		for i := range a[:len(a)-1] {
			if !uintRange(a[i].Text, 300, 599) {
				return InvalidArguments
			}
			a[i].Kind = "status"
		}
		return nil
	case "@require":
		if len(a) == 0 {
			return InvalidArguments
		}
		if last := &a[len(a)-1]; strings.HasPrefix(last.Text, "error=") {
			v := last.Text[6:]
			if !uintRange(v, 400, 599) || s.Name == "auth_jwt_require" && !member(v, "401|403") {
				return InvalidArguments
			}
			last.Kind = "option"
			a = a[:len(a)-1]
		}
		return production("variable+", a)
	case "@cacheValid":
		if len(a) == 0 {
			return InvalidArguments
		}
		for i := range a[:len(a)-1] {
			if a[i].Text != "any" && !uintRange(a[i].Text, 100, 599) {
				return InvalidArguments
			}
			a[i].Kind = "status"
		}
		return validateArg("seconds", &a[len(a)-1])
	case "@cacheOptions":
		if len(a) == 1 && a[0].Text == "off" {
			a[0].Kind = "enum"
			return nil
		}
		seen := map[string]bool{}
		for i := range a {
			k, v, ok := strings.Cut(a[i].Text, "=")
			if !ok || seen[k] {
				return InvalidArguments
			}
			seen[k] = true
			switch k {
			case "max":
				ok = uintRange(v, 1, 65535)
			case "min_uses":
				ok = s.Name == "open_log_file_cache" && uintRange(v, 1, 65535)
			case "valid", "inactive":
				ok = duration(v, 7*86400000, false) && (k != "valid" || s.Name != "open_file_cache")
			default:
				ok = false
			}
			if !ok {
				return InvalidArguments
			}
			a[i].Kind = "option"
		}
		if !seen["max"] {
			return InvalidArguments
		}
		return nil
	}
	return InvalidArguments
}
