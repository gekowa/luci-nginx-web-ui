package deploy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"luci-nginx-web-ui/internal/model"
)

var errOwnership = errors.New("cannot establish UDP listener ownership")

func proc(pid int, file string) string { return filepath.Join("/proc", strconv.Itoa(pid), file) }

// Read only UDP tables, and only if there is an enabled UDP rule. The
// trusted procd master retains its listeners even with per-worker reuseport.
func udpOwnership(c model.Config, pid int, required bool) error {
	want := map[netip.AddrPort]bool{}
	for _, s := range c.Streams {
		if s.Enabled && s.Protocol == "udp" {
			ip, err := netip.ParseAddr(s.Listen.Host)
			if err != nil {
				return errOwnership
			}
			want[netip.AddrPortFrom(ip.Unmap(), uint16(s.Listen.Port))] = false
		}
	}
	if len(want) == 0 {
		return nil
	}
	ours := map[string]bool{}
	if pid > 1 {
		fds, err := os.ReadDir(proc(pid, "fd"))
		if err != nil {
			return errOwnership
		}
		for _, fd := range fds {
			v, err := os.Readlink(proc(pid, "fd/"+fd.Name()))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return errOwnership
			}
			if strings.HasPrefix(v, "socket:[") && strings.HasSuffix(v, "]") {
				ours[v[8:len(v)-1]] = true
			}
		}
	}
	for _, path := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		if err := udpTable(path, want, ours); err != nil {
			return err
		}
	}
	if required {
		for _, seen := range want {
			if !seen {
				return errOwnership
			}
		}
	}
	return nil
}
func udpTable(path string, want map[netip.AddrPort]bool, ours map[string]bool) error {
	f, err := os.Open(path)
	if err != nil {
		return errOwnership
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return errOwnership
	}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			return errOwnership
		}
		host, p, ok := strings.Cut(fields[1], ":")
		if !ok {
			return errOwnership
		}
		port, err := strconv.ParseUint(p, 16, 16)
		if err != nil {
			return errOwnership
		}
		if len(host) != 8 && len(host) != 32 {
			return errOwnership
		}
		var raw [16]byte
		for i := 0; i < len(host); i += 8 {
			w, err := strconv.ParseUint(host[i:i+8], 16, 32)
			if err != nil {
				return errOwnership
			}
			binary.NativeEndian.PutUint32(raw[i/2:], uint32(w))
		}
		ip, _ := netip.AddrFromSlice(raw[:len(host)/2])
		ip = ip.Unmap()
		for ep := range want {
			if ep.Port() != uint16(port) {
				continue
			}
			a := ep.Addr()
			overlap := ip == a || ((ip.IsUnspecified() || a.IsUnspecified()) && ip.Is4() == a.Is4()) // A foreign IPv6 wildcard might also accept IPv4; procfs doesn't expose V6ONLY.
			if a.Is4() && ip == netip.IPv6Unspecified() {
				overlap = true
			}
			if a == netip.IPv6Unspecified() && ip.Is4() { /* Render explicitly sets ipv6only=on. */
				overlap = false
			}
			if !overlap {
				continue
			}
			if !ours[fields[9]] {
				return errors.New("UDP endpoint already belongs to another socket")
			}
			if ip == a {
				want[ep] = true
			}
		}
	}
	if sc.Err() != nil {
		return errOwnership
	}
	return nil
}
