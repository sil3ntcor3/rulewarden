package web

import (
	"bufio"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"strings"
)

// ifaceFor guesses the interface the client's packets arrive on (web shares the host's network
// namespace): the interface that owns the local address the request arrived on, or "lo" for a
// local client. "" when unknown; the evaluator then treats the interface as unknown.
func ifaceFor(client, local netip.Addr) string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	owner := func(a netip.Addr) string {
		for _, i := range ifs {
			addrs, _ := i.Addrs()
			for _, ad := range addrs {
				if n, ok := ad.(*net.IPNet); ok {
					if x, ok := netip.AddrFromSlice(n.IP); ok && x.Unmap() == a {
						return i.Name
					}
				}
			}
		}
		return ""
	}
	if client.IsLoopback() || (client.IsValid() && owner(client) != "") {
		return "lo" // a local client reaches its own addresses through lo
	}
	if local.IsValid() && !local.IsLoopback() {
		if n := owner(local); n != "" {
			// Asymmetric routing is possible, but the route back to the client is the best hint.
			if rt := routeIface(client); rt != "" {
				return rt
			}
			return n
		}
	}
	return ""
}

// routeIface finds the interface of the most specific IPv4 route to a from /proc/net/route.
func routeIface(a netip.Addr) string {
	if !a.Is4() {
		return ""
	}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	best, bestBits := "", -1
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 8 {
			continue
		}
		dst, err1 := hex.DecodeString(fs[1])
		mask, err2 := hex.DecodeString(fs[7])
		if err1 != nil || err2 != nil || len(dst) != 4 || len(mask) != 4 {
			continue
		}
		// /proc/net/route stores addresses little-endian.
		d := netip.AddrFrom4([4]byte{dst[3], dst[2], dst[1], dst[0]})
		m := netip.AddrFrom4([4]byte{mask[3], mask[2], mask[1], mask[0]})
		bits := 0
		for _, b := range m.As4() {
			for ; b&0x80 != 0; b <<= 1 {
				bits++
			}
		}
		p := netip.PrefixFrom(d, bits)
		if p.Contains(a) && bits > bestBits {
			best, bestBits = fs[0], bits
		}
	}
	return best
}
