package directive

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	identRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	headerRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,126}$`)
	mimeRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]*/[A-Za-z0-9][A-Za-z0-9.+_-]*$`)
	uriRE     = regexp.MustCompile(`^/[A-Za-z0-9/_.~-]*$`)
	hostRE    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	cipherRE  = regexp.MustCompile(`^[A-Za-z0-9:!+_-]{1,200}$`)
	versionRE = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){0,3}$`)
)

func hostName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if !hostRE.MatchString(p) {
			return false
		}
	}
	return true
}
func pathURI(s string) bool {
	return uriRE.MatchString(s) && !strings.Contains(s, "//") && !slices.Contains(strings.Split(s, "/"), "..") && !slices.Contains(strings.Split(s, "/"), ".")
}
func uintRange(s string, min, max uint64) bool {
	if len(s) == 0 || strings.Trim(s, "0123456789") != "" {
		return false
	}
	v, e := strconv.ParseUint(s, 10, 64)
	return e == nil && v >= min && v <= max
}
func quantity(s string, units map[string]uint64, max uint64) (uint64, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	factor, ok := units[s[i:]]
	if !ok || !uintRange(s[:i], 0, max/factor) {
		return 0, false
	}
	n, _ := strconv.ParseUint(s[:i], 10, 64)
	return n * factor, true
}

var sizeUnits = map[string]uint64{"": 1, "k": 1 << 10, "K": 1 << 10, "m": 1 << 20, "M": 1 << 20, "g": 1 << 30, "G": 1 << 30}
var timeUnits = map[string]uint64{"": 1000, "ms": 1, "s": 1000, "m": 60000, "h": 3600000, "d": 86400000, "w": 604800000}

// Nginx time components appear in descending units. Bound the aggregate,
// not each component independently; a bare final number denotes seconds.
func duration(s string, max uint64, msec bool) bool {
	if s == "" {
		return false
	}
	previous := ^uint64(0)
	for len(s) > 0 {
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		digits := s[:i]
		s = s[i:]
		unit := ""
		if strings.HasPrefix(s, "ms") {
			unit, s = "ms", s[2:]
		} else if s != "" && s[0] != ' ' {
			unit, s = s[:1], s[1:]
		}
		factor, ok := timeUnits[unit]
		if !ok || factor >= previous || unit == "ms" && !msec || !uintRange(digits, 0, max/factor) {
			return false
		}
		n, _ := strconv.ParseUint(digits, 10, 64)
		max -= n * factor
		previous = factor
		s = strings.TrimLeft(s, " ")
		if unit == "" && s != "" {
			return false
		}
	}
	return true
}

func member(s, options string) bool {
	for options != "" {
		var first string
		first, options, _ = strings.Cut(options, "|")
		if first == s {
			return true
		}
	}
	return false
}
func protectedHeader(name string) bool {
	n := strings.ToLower(name)
	if strings.HasPrefix(n, "x-forwarded-") {
		return true
	}
	return member(n, "host|forwarded|x-real-ip|true-client-ip|cf-connecting-ip|upgrade|connection|content-length|transfer-encoding|te|trailer|keep-alive|proxy-connection|proxy-authorization")
}
func validateArg(kind string, a *Argument) error {
	s := a.Text
	a.Kind = kind
	ok := false
	if strings.HasPrefix(kind, "=") {
		a.Kind = "enum"
		ok = member(s, kind[1:])
	} else {
		switch kind {
		case "text", "variable":
			if err := complexArg(a); err != nil {
				return err
			}
			ok = kind == "text" || len(a.Parts) == 1 && a.Parts[0].Variable
		case "string":
			ok = !strings.Contains(s, "$")
		case "header":
			ok = headerRE.MatchString(s)
		case "envkey":
			ok = strings.HasPrefix(s, "APP_") && identRE.MatchString(s)
			if !ok {
				return RestrictedResource
			}
		case "identifier", "basename":
			ok = identRE.MatchString(s)
		case "mime":
			ok = mimeRE.MatchString(s)
		case "mimeSelector":
			ok = s == "*" || mimeRE.MatchString(s)
		case "rateVariable":
			if err := validateArg("variable", a); err != nil {
				return err
			}
			if !member(a.Parts[0].Text, "server_port|proxy_port|status") {
				return RestrictedResource
			}
			a.Kind = "rateVariable"
			ok = true
		case "uri":
			ok = pathURI(s)
		case "hostname":
			ok = hostName(s)
		case "referer":
			ok = hostName(strings.TrimPrefix(s, "*.")) || member(s, "none|blocked|server_names")
		case "externalURL":
			u, e := url.Parse(s)
			ok = e == nil && (strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")) && u.User == nil && hostName(u.Hostname()) && u.Opaque == "" && !strings.ContainsAny(s, "$\\ \"'{};")
		case "level":
			ok = uintRange(s, 1, 9)
		case "quality":
			ok = uintRange(s, 1, 100)
		case "byte":
			ok = uintRange(s, 0, 255)
		case "count":
			ok = uintRange(s, 1, 65535)
		case "dimension":
			ok = s == "-" || uintRange(s, 1, 8192)
		case "uint":
			ok = uintRange(s, 0, 1<<30)
		case "responseError":
			ok = uintRange(s, 400, 599)
		case "time":
			ok = duration(s, 7*86400000, true)
		case "seconds":
			ok = duration(s, 7*86400000, false)
		case "daily":
			if strings.HasPrefix(s, "@") {
				ok = duration(s[1:], 86400000, false)
			}
		case "expiry":
			if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
				s = s[1:]
			}
			ok = duration(s, 7*86400000, false)
		case "size":
			_, ok = quantity(s, sizeUnits, 64<<20)
		case "cookieFlag":
			ok = member(s, "secure|httponly|samesite=strict|samesite=lax|samesite=none|nosecure|nohttponly|nosamesite")
		case "mark":
			ok = s == "off" || s == "=" || len(s) == 1 && identRE.MatchString(s)
		case "method":
			ok = member(s, "GET|HEAD|POST|PUT|DELETE|MKCOL|COPY|MOVE|OPTIONS|PROPFIND|PROPPATCH|LOCK|UNLOCK|PATCH|TRACE|CONNECT")
		case "ciphers":
			ok = cipherRE.MatchString(s)
		case "version":
			ok = versionRE.MatchString(s)
		case "address":
			ip, e := netip.ParseAddr(s)
			_, p := netip.ParsePrefix(s)
			ok = s == "all" || s == "unix:" || e == nil && ip.Zone() == "" || p == nil
		case "safeRegex", "splitRegex":
			captures := -1
			if kind == "splitRegex" {
				captures = 2
			}
			ok = boundedRegex(s, captures)
		}
	}
	if !ok {
		return InvalidArguments
	}
	return nil
}

// A reviewed production is a sequence of argument kinds with an optional
// trailing ?, * or +. Alternatives are tried independently. These are our own
// grammars, not the upstream display strings or raw nginx token-count flags.
func production(pattern string, args []Argument) error {
	i := 0
	for pattern != "" {
		var term string
		term, pattern, _ = strings.Cut(pattern, " ")
		min, max := 1, 1
		switch term[len(term)-1] {
		case '?':
			min = 0
			term = term[:len(term)-1]
		case '+', '*':
			if term[len(term)-1] == '*' {
				min = 0
			}
			max = len(args)
			term = term[:len(term)-1]
		}
		if len(args)-i < min {
			return InvalidArguments
		}
		for j := 0; j < max && i < len(args); j++ {
			if err := validateArg(term, &args[i]); err != nil {
				return err
			}
			i++
		}
	}
	if i != len(args) {
		return InvalidArguments
	}
	return nil
}
func grammar(pattern string, args []Argument) error {
	for {
		p, rest, more := strings.Cut(pattern, " / ")
		err := production(p, args)
		if err == nil || err == RestrictedResource || !more {
			return err
		}
		pattern = rest
	}
}
