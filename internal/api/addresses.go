package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"time"
	"unicode"
)

type addressChoice struct {
	IP        string `json:"ip"`
	Interface string `json:"interface,omitempty"`
	Name      string `json:"name,omitempty"`
}
type ifAddress struct {
	Address string
	Mask    int
}
type ifNetwork struct {
	Name        string      `json:"interface"`
	V4          []ifAddress `json:"ipv4-address"`
	V6          []ifAddress `json:"ipv6-address"`
	Assignments []struct {
		Local ifAddress `json:"local-address"`
	} `json:"ipv6-prefix-assignment"`
}
type networkDump struct {
	Networks []ifNetwork `json:"interface"`
}
type zoneDump struct {
	Values map[string]struct {
		Name    string
		Network json.RawMessage
	}
}
type hostHint struct {
	Name string
	IP   []string `json:"ipaddrs"`
	IP6  []string `json:"ip6addrs"`
}
type networkBlock struct {
	prefix netip.Prefix
	lan    bool
}

func usableIP(ip netip.Addr) bool {
	return ip.IsValid() && !ip.Is4In6() && !ip.IsUnspecified() && !ip.IsMulticast() && ip.Zone() == "" && !(ip.Is6() && ip.IsLinkLocalUnicast())
}
func lanHints(n networkDump, z zoneDump, h map[string]hostHint) ([]addressChoice, bool) {
	rows := []addressChoice{}
	zones := map[string][]string{}
	main := ""
	for _, zone := range z.Values {
		var names []string
		if json.Unmarshal(zone.Network, &names) != nil {
			var s string
			if json.Unmarshal(zone.Network, &s) == nil {
				names = strings.Fields(s)
			}
		}
		zones[zone.Name] = append(zones[zone.Name], names...)
		for _, name := range names {
			if name == "lan" {
				if main != "" && main != zone.Name {
					return rows, false
				}
				main = zone.Name
			}
		}
	}
	if main == "" {
		main = "lan"
	}
	if main == "wan" {
		return rows, false
	}
	allowed := map[string]bool{}
	for _, s := range zones[main] {
		allowed[s] = true
	}
	if len(z.Values) == 0 {
		allowed["lan"] = true
	}
	for zone, names := range zones {
		if zone != main {
			for _, s := range names {
				delete(allowed, s)
			}
		}
	}
	delete(allowed, "wan")
	delete(allowed, "wan6")
	var blocks []networkBlock
	found := false
	local := map[netip.Addr]bool{}
	for _, iface := range n.Networks {
		isLAN := allowed[iface.Name]
		add := func(a ifAddress) {
			ip, e := netip.ParseAddr(a.Address)
			if e != nil || !usableIP(ip) {
				return
			}
			local[ip] = true
			p := netip.PrefixFrom(ip, a.Mask)
			if !p.IsValid() || isLAN && a.Mask == 0 {
				return
			}
			blocks = append(blocks, networkBlock{p, isLAN})
			found = found || isLAN
		}
		for _, a := range iface.V4 {
			add(a)
		}
		for _, a := range iface.V6 {
			add(a)
		}
		for _, a := range iface.Assignments {
			add(a.Local)
		}
	}
	if !found {
		return rows, false
	}
	seen := map[netip.Addr]string{}
	for _, host := range h {
		for _, list := range [][]string{host.IP, host.IP6} {
			for _, s := range list {
				ip, e := netip.ParseAddr(s)
				if e != nil || !usableIP(ip) || ip.IsLoopback() || local[ip] {
					continue
				}
				lan := false
				for _, block := range blocks {
					if block.prefix.Contains(ip) {
						if !block.lan {
							lan = false
							break
						}
						lan = true
					}
				}
				if !lan {
					continue
				}
				name := host.Name
				if len(name) > 253 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
					name = ""
				}
				old, ok := seen[ip]
				if !ok || old == "" || name != "" && name < old {
					seen[ip] = name
				}
			}
		}
	}
	for ip, name := range seen {
		rows = append(rows, addressChoice{IP: ip.String(), Name: name})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].IP < rows[j].IP })
	// Bound the blobmsg response even when a device has a very large neighbor cache.
	if len(rows) > 512 {
		return rows[:512], false
	}
	return rows, true
}

// Only operator-chosen fixed ubus calls reach this adapter, never client strings.
type boundedOutput struct{ buf bytes.Buffer }

func (w *boundedOutput) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > 1<<20 {
		return 0, errors.New("address data too large")
	}
	return w.buf.Write(p)
}
func discovery(ctx context.Context, object, method, args string, out any) bool {
	var b boundedOutput
	cmd := exec.CommandContext(ctx, "/bin/ubus", "call", object, method, args)
	cmd.Stdout = &b
	return cmd.Run() == nil && json.Unmarshal(b.buf.Bytes(), out) == nil
}
func addressChoices(parent context.Context) response {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	listeners := []addressChoice{}
	ifs, e := net.Interfaces()
	known := e == nil
	for _, iface := range ifs {
		addrs, e := iface.Addrs()
		if e != nil {
			known = false
			continue
		}
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e == nil && usableIP(p.Addr()) {
				if len(listeners) == 512 {
					known = false
					break
				}
				listeners = append(listeners, addressChoice{IP: p.Addr().String(), Interface: iface.Name})
			}
		}
	}
	var n networkDump
	var z zoneDump
	var h map[string]hostHint
	up := []addressChoice{}
	ok := discovery(ctx, "network.interface", "dump", "{}", &n) && discovery(ctx, "uci", "get", `{"config":"firewall","type":"zone"}`, &z) && discovery(ctx, "luci-rpc", "getHostHints", "{}", &h) && h != nil
	if ok {
		up, ok = lanHints(n, z, h)
	}
	return response{"ok": true, "listeners": listeners, "listenersKnown": known, "upstreams": up, "upstreamsKnown": ok}
}
