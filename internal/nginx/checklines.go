package nginx

import (
	"bytes"
	"sort"
	"strconv"
	"strings"

	"luci-nginx-web-ui/internal/directive"
	"luci-nginx-web-ui/internal/model"
)

// A row may be emitted many times. Retain one small source descriptor, not
// the checked argument tree or candidate text, after rendering the twin.
type rowSource struct {
	at          model.DirectiveError
	name, since string
}
type mark struct {
	line   int
	source *rowSource
}

// CheckLines maps only authored lines in the private syntax-check twin.
type CheckLines struct{ marks []mark }

func (b *configBuffer) mark(r *rule) {
	if r == nil {
		b.at = nil
		return // Generated delimiter, not an authored form row.
	}
	b.at = &r.at
	if b.lines == nil || b.err != nil {
		return
	}
	if r.source == nil {
		r.source = &rowSource{r.at, r.Name, r.MinVersion}
	}
	data := b.buf.Bytes()
	b.markedLine += bytes.Count(data[b.markedBytes:], []byte{'\n'})
	b.markedBytes = len(data)
	b.lines.marks = append(b.lines.marks, mark{1 + b.markedLine, r.source})
}

type release [3]int

func parseRelease(text string) (v release) {
	for i := range v {
		part, tail, more := strings.Cut(text, ".")
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || strconv.Itoa(n) != part || more != (i < 2) {
			return release{}
		}
		v[i], text = n, tail
	}
	return v
}
func (v release) before(required release) bool {
	if v == (release{}) || required == (release{}) {
		return false
	}
	for i := range v {
		if v[i] != required[i] {
			return v[i] < required[i]
		}
	}
	return false
}

// Reviewed auto/options opt-in HTTP modules. The managed candidate does not
// load HTTP DSOs (it can load only the trusted Stream module). Account for
// statically compiled modules, not package files or the system nginx.conf.
var optIn = [...]string{
	"http_addition_module", "http_auth_request_module", "http_dav_module", "http_flv_module",
	"http_geoip_module", "http_gunzip_module", "http_gzip_static_module", "http_image_filter_module",
	"http_mp4_module", "http_random_index_module", "http_secure_link_module", "http_slice_module",
	"http_sub_module", "http_v2_module", "http_xslt_module",
}

type buildProfile struct {
	release  release
	absent   uint32
	excluded map[string]bool
}

func inspectProfile(output, opts string) (p buildProfile) {
	first, _, _ := strings.Cut(output, "\n")
	if v, ok := strings.CutPrefix(first, "nginx version: nginx/"); ok {
		v, _, _ = strings.Cut(v, " (") // optional distributor label
		p.release = parseRelease(v)
	}
	// Only a static --with switch can provide one of these modules here.
	// If a quoted build label contains an apparent static switch, err on
	// the side of uncertainty. Do not persist arbitrary compiler flags.
	p.absent = 1<<len(optIn) - 1
	for opts != "" {
		var flag string
		flag, opts, _ = strings.Cut(opts, " ")
		if name, ok := strings.CutPrefix(flag, "--with-"); ok {
			for i, mod := range optIn {
				if name == mod {
					p.absent &^= 1 << i
					break
				}
			}
		}
	}
	return p
}

// Only unambiguously standalone switches, never a flag-looking substring in
// a compiler value or build label, establish a default module's exclusion.
func (p *buildProfile) exclude(flags string) {
	for flags != "" {
		var flag string
		flag, flags, _ = strings.Cut(flags, " ")
		if mod, ok := strings.CutPrefix(flag, "--without-"); ok && strings.HasPrefix(mod, "http_") && strings.HasSuffix(mod, "_module") {
			if p.excluded == nil {
				p.excluded = make(map[string]bool)
			}
			p.excluded[mod] = true
		}
	}
}

func (l Layout) moduleAbsent(name string) bool {
	spec, ok := directive.Lookup(name)
	if !ok || !spec.TargetLocation {
		return false
	}
	modName := strings.TrimPrefix(spec.Module, "ngx_")
	if l.profile.excluded[modName] {
		return true
	}
	for i, mod := range optIn {
		if modName == mod {
			return l.profile.absent&(1<<i) != 0
		}
	}
	return false
}

// Rejection classifies only an actual failing check at an exact authored line.
// A successful check always wins (including vendor backports). Edition is a
// requirement, never evidence that the running binary has a particular SKU.
func (lines CheckLines) Rejection(l Layout, line int, reason string) *model.DirectiveError {
	i := sort.Search(len(lines.marks), func(i int) bool { return lines.marks[i].line >= line })
	if i == len(lines.marks) || lines.marks[i].line != line {
		return nil
	}
	s := lines.marks[i].source
	at := s.at
	at.Code = directive.CandidateRejected
	if reason == `unknown directive "`+s.name+`"` {
		// ngx_http_headers_module documents both commands as new in 1.29.3.
		if (s.name == "add_header_inherit" || s.name == "add_trailer_inherit") && l.profile.release.before(release{1, 29, 3}) {
			at.Code = directive.VersionUnavailable
		} else if l.moduleAbsent(s.name) {
			at.Code = directive.ModuleUnavailable
		}
	} else if s.since != "" && l.profile.release.before(parseRelease(s.since)) {
		// The command was recognized but its reviewed argument form was not.
		switch reason {
		case `"`+s.name+`" directive invalid value`, `invalid number of arguments in "`+s.name+`" directive`, `invalid value "denied"`, `invalid parameter "denied"`:
			at.Code = directive.VersionUnavailable
		}
	}
	return &at
}
