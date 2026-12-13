package rules

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
)

// This file holds the typed value parsers used by the schema. Each parser either accepts
// a value and can produce its canonical (iptables-save) spelling, or returns an error whose
// text is suitable for showing next to a form field.

// parseDec parses a plain decimal number without sign or leading zeros (iptables parses
// "022" as octal, so leading zeros are ambiguous and rejected).
func parseDec(s string, max uint64) (uint64, bool) {
	if s == "" || len(s) > 20 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > max {
		return 0, false
	}
	return n, true
}

// The typed wrappers repeat the bound check next to each narrowing conversion, so the
// conversion is visibly safe to readers and to static analysis.

func decU32(s string) (uint32, bool) {
	n, ok := parseDec(s, math.MaxUint32)
	if !ok || n > math.MaxUint32 {
		return 0, false
	}
	return uint32(n), true
}

func decU16(s string, max uint16) (uint16, bool) {
	n, ok := parseDec(s, uint64(max))
	if !ok || n > math.MaxUint16 {
		return 0, false
	}
	return uint16(n), true
}

func decU8(s string, max uint8) (uint8, bool) {
	n, ok := parseDec(s, uint64(max))
	if !ok || n > math.MaxUint8 {
		return 0, false
	}
	return uint8(n), true
}

// decSmall parses a small non-negative number (at most 255) into an int.
func decSmall(s string, max uint8) (int, bool) {
	n, ok := parseDec(s, uint64(max))
	if !ok || n > math.MaxUint8 {
		return 0, false
	}
	return int(n), true
}

// parseUint32 parses a decimal or 0x-prefixed hexadecimal 32-bit value.
func parseUint32(s string) (uint32, bool) {
	if len(s) > 2 && (s[:2] == "0x" || s[:2] == "0X") {
		h := s[2:]
		if len(h) > 8 {
			return 0, false
		}
		n, err := strconv.ParseUint(h, 16, 32)
		if err != nil || strings.ContainsAny(h, "+-_") {
			return 0, false
		}
		return uint32(n), true
	}
	return decU32(s)
}

// ---- ports ----

func parsePort(s string) (uint16, error) {
	n, ok := decU16(s, math.MaxUint16)
	if !ok {
		return 0, fmt.Errorf("%q is not a port number (0-65535)", s)
	}
	return n, nil
}

// parseColonRange parses the tcp/udp/conntrack port syntax: "p", "a:b", ":b" or "a:".
func parseColonRange(s string) (lo, hi uint16, err error) {
	a, b, isRange := strings.Cut(s, ":")
	if !isRange {
		p, err := parsePort(s)
		return p, p, err
	}
	lo, hi = 0, 65535
	if a == "" && b == "" {
		return 0, 0, fmt.Errorf("%q is not a port or port range", s)
	}
	if a != "" {
		if lo, err = parsePort(a); err != nil {
			return 0, 0, err
		}
	}
	if b != "" {
		if hi, err = parsePort(b); err != nil {
			return 0, 0, err
		}
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("port range %q is reversed", s)
	}
	return lo, hi, nil
}

func checkColonRange(s string) error {
	_, _, err := parseColonRange(s)
	return err
}

func canonColonRange(s string) string {
	lo, hi, err := parseColonRange(s)
	if err != nil {
		return s
	}
	if lo == hi {
		return strconv.Itoa(int(lo))
	}
	return fmt.Sprintf("%d:%d", lo, hi)
}

// maxMultiportPorts is the kernel's XT_MULTI_PORTS; a range uses two slots.
const maxMultiportPorts = 15

func checkMultiport(s string) error {
	if s == "" {
		return errors.New("port list is empty")
	}
	slots := 0
	for _, e := range strings.Split(s, ",") {
		a, b, isRange := strings.Cut(e, ":")
		if !isRange {
			if _, err := parsePort(e); err != nil {
				return err
			}
			slots++
			continue
		}
		lo, err := parsePort(a)
		if err != nil {
			return err
		}
		hi, err := parsePort(b)
		if err != nil {
			return err
		}
		if lo >= hi {
			return fmt.Errorf("port range %q must have its first port below its second", e)
		}
		slots += 2
	}
	if slots > maxMultiportPorts {
		return fmt.Errorf("too many ports: %d used, at most %d (a range counts as 2)", slots, maxMultiportPorts)
	}
	return nil
}

// parseDashRange parses the NAT port syntax "p" or "a-b".
func parseDashRange(s string) (lo, hi uint16, err error) {
	a, b, isRange := strings.Cut(s, "-")
	if lo, err = parsePort(a); err != nil {
		return 0, 0, err
	}
	if !isRange {
		return lo, lo, nil
	}
	if hi, err = parsePort(b); err != nil {
		return 0, 0, err
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("port range %q is reversed", s)
	}
	return lo, hi, nil
}

func checkDashRange(s string) error {
	_, _, err := parseDashRange(s)
	return err
}

func canonDashRange(s string) string {
	lo, hi, err := parseDashRange(s)
	if err != nil {
		return s
	}
	if lo == hi {
		return strconv.Itoa(int(lo))
	}
	return fmt.Sprintf("%d-%d", lo, hi)
}

// ---- addresses ----

func parseIPv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	}
	return a, nil
}

// parseMaskLen accepts "/24"-style lengths and contiguous dotted masks.
func parseMaskLen(s string) (int, error) {
	if n, ok := decSmall(s, 32); ok {
		return n, nil
	}
	m, err := parseIPv4(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a prefix length (0-32) or netmask", s)
	}
	b := m.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	ones := 0
	for v&0x80000000 != 0 {
		ones++
		v <<= 1
	}
	if v != 0 {
		return 0, fmt.Errorf("netmask %q is not contiguous", s)
	}
	return ones, nil
}

// parseCIDR parses "a.b.c.d", "a.b.c.d/len" or "a.b.c.d/mask". It does not mask host bits.
func parseCIDR(s string) (netip.Prefix, error) {
	addr, mask, hasMask := strings.Cut(s, "/")
	a, err := parseIPv4(addr)
	if err != nil {
		return netip.Prefix{}, err
	}
	bits := 32
	if hasMask {
		if bits, err = parseMaskLen(mask); err != nil {
			return netip.Prefix{}, err
		}
	}
	return netip.PrefixFrom(a, bits), nil
}

func checkCIDR(s string) error {
	_, err := parseCIDR(s)
	return err
}

// canonCIDR masks host bits and always prints the prefix length, as iptables-save does
// for -s and -d.
func canonCIDR(s string) string {
	p, err := parseCIDR(s)
	if err != nil {
		return s
	}
	return p.Masked().String()
}

// canonCtAddr is conntrack's spelling: host bits kept, "/32" omitted.
func canonCtAddr(s string) string {
	p, err := parseCIDR(s)
	if err != nil {
		return s
	}
	if p.Bits() == 32 {
		return p.Addr().String()
	}
	return p.String()
}

func parseAddrRange(s string) (lo, hi netip.Addr, err error) {
	a, b, isRange := strings.Cut(s, "-")
	if lo, err = parseIPv4(a); err != nil {
		return
	}
	hi = lo
	if isRange {
		if hi, err = parseIPv4(b); err != nil {
			return
		}
	}
	if hi.Less(lo) {
		err = fmt.Errorf("address range %q is reversed", s)
	}
	return
}

func checkAddrRange(s string) error {
	_, _, err := parseAddrRange(s)
	return err
}

// canonAddrRange is iprange's spelling: always "a-b".
func canonAddrRange(s string) string {
	lo, hi, err := parseAddrRange(s)
	if err != nil {
		return s
	}
	return lo.String() + "-" + hi.String()
}

// parseNATSpec parses DNAT/SNAT "[ip[-ip]][:port[-port]]".
func parseNATSpec(s string) (hasPort bool, err error) {
	addr, port, hasPort := strings.Cut(s, ":")
	if addr == "" && !hasPort {
		return false, errors.New("address or :port required")
	}
	if addr != "" {
		if _, _, err := parseAddrRange(addr); err != nil {
			return false, err
		}
	}
	if hasPort {
		if err := checkDashRange(port); err != nil {
			return false, err
		}
	}
	return hasPort, nil
}

func checkNATSpec(s string) error {
	_, err := parseNATSpec(s)
	return err
}

func canonNATSpec(s string) string {
	if _, err := parseNATSpec(s); err != nil {
		return s
	}
	addr, port, hasPort := strings.Cut(s, ":")
	if !hasPort {
		return addr
	}
	return addr + ":" + canonDashRange(port)
}

// ---- interfaces ----

// maxIfaceLen is IFNAMSIZ-1.
const maxIfaceLen = 15

func checkIface(s string) error {
	if s == "" || len(s) > maxIfaceLen {
		return fmt.Errorf("interface name must be 1-%d characters", maxIfaceLen)
	}
	if s == "+" {
		return errors.New(`"+" alone matches every interface; leave the field empty instead`)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case isAlnum(c), strings.IndexByte("_.:@-", c) >= 0:
		case c == '+' && i == len(s)-1:
		case c == '+':
			return errors.New(`"+" is only allowed as the last character (wildcard)`)
		default:
			return fmt.Errorf("interface name contains %q; allowed are letters, digits and _ . : @ - (and a trailing +)", c)
		}
	}
	return nil
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// ---- protocols ----

// protoSaveName mirrors xtables_chain_protos: numbers iptables-save prints by name.
var protoSaveName = map[int]string{
	1: "icmp", 6: "tcp", 17: "udp", 50: "esp", 51: "ah", 58: "icmpv6", 132: "sctp", 135: "ipv6-mh", 136: "udplite",
}

// Accept every name canonProto emits, plus aliases saved as a number or omitted.
var protoByName = func() map[string]int {
	names := map[string]int{"all": 0, "gre": 47}
	for number, name := range protoSaveName {
		names[name] = number
	}
	return names
}()

const (
	protoICMP    = 1
	protoTCP     = 6
	protoUDP     = 17
	protoDCCP    = 33
	protoSCTP    = 132
	protoUDPLite = 136
)

func parseProto(s string) (int, error) {
	if n, ok := protoByName[strings.ToLower(s)]; ok {
		return n, nil
	}
	if n, ok := decSmall(s, 255); ok {
		return n, nil
	}
	return 0, fmt.Errorf("unknown protocol %q; use tcp, udp, udplite, icmp, icmpv6, ipv6-mh, esp, ah, sctp, gre, all or a number 0-255", s)
}

func checkProto(s string) error {
	_, err := parseProto(s)
	return err
}

func canonProto(s string) string {
	n, err := parseProto(s)
	if err != nil {
		return s
	}
	if name, ok := protoSaveName[n]; ok {
		return name
	}
	if n == 0 {
		return "all"
	}
	return strconv.Itoa(n)
}

// ctproto is like -p but printed as a number, and "all" never matches.
func checkCtProto(s string) error {
	n, err := parseProto(s)
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("--ctproto all would never match; omit it")
	}
	return nil
}

func canonCtProto(s string) string {
	n, err := parseProto(s)
	if err != nil {
		return s
	}
	return strconv.Itoa(n)
}

// ---- ICMP ----

type icmpName struct {
	name       string
	typ        uint8
	cmin, cmax uint8
}

// icmpNames mirrors libxt_icmp's table (plus its aliases).
var icmpNames = []icmpName{
	{"any", 0xff, 0, 0xff},
	{"echo-reply", 0, 0, 0xff},
	{"pong", 0, 0, 0xff},
	{"destination-unreachable", 3, 0, 0xff},
	{"network-unreachable", 3, 0, 0},
	{"host-unreachable", 3, 1, 1},
	{"protocol-unreachable", 3, 2, 2},
	{"port-unreachable", 3, 3, 3},
	{"fragmentation-needed", 3, 4, 4},
	{"source-route-failed", 3, 5, 5},
	{"network-unknown", 3, 6, 6},
	{"host-unknown", 3, 7, 7},
	{"network-prohibited", 3, 9, 9},
	{"host-prohibited", 3, 10, 10},
	{"tos-network-unreachable", 3, 11, 11},
	{"tos-host-unreachable", 3, 12, 12},
	{"communication-prohibited", 3, 13, 13},
	{"host-precedence-violation", 3, 14, 14},
	{"precedence-cutoff", 3, 15, 15},
	{"source-quench", 4, 0, 0xff},
	{"redirect", 5, 0, 0xff},
	{"network-redirect", 5, 0, 0},
	{"host-redirect", 5, 1, 1},
	{"tos-network-redirect", 5, 2, 2},
	{"tos-host-redirect", 5, 3, 3},
	{"echo-request", 8, 0, 0xff},
	{"ping", 8, 0, 0xff},
	{"router-advertisement", 9, 0, 0xff},
	{"router-solicitation", 10, 0, 0xff},
	{"time-exceeded", 11, 0, 0xff},
	{"ttl-exceeded", 11, 0, 0xff},
	{"ttl-zero-during-transit", 11, 0, 0},
	{"ttl-zero-during-reassembly", 11, 1, 1},
	{"parameter-problem", 12, 0, 0xff},
	{"ip-header-bad", 12, 0, 0},
	{"required-option-missing", 12, 1, 1},
	{"timestamp-request", 13, 0, 0xff},
	{"timestamp-reply", 14, 0, 0xff},
	{"address-mask-request", 17, 0, 0xff},
	{"address-mask-reply", 18, 0, 0xff},
}

func parseICMPType(s string) (icmpName, error) {
	for _, n := range icmpNames {
		if strings.EqualFold(n.name, s) {
			return n, nil
		}
	}
	t, c, hasCode := strings.Cut(s, "/")
	tn, ok := decU8(t, math.MaxUint8)
	if !ok {
		return icmpName{}, fmt.Errorf("unknown ICMP type %q; use a name such as echo-request or a number, optionally type/code", s)
	}
	if !hasCode {
		return icmpName{typ: tn, cmin: 0, cmax: 0xff}, nil
	}
	cn, ok := decU8(c, math.MaxUint8)
	if !ok {
		return icmpName{}, fmt.Errorf("ICMP code %q is not a number 0-255", c)
	}
	return icmpName{typ: tn, cmin: cn, cmax: cn}, nil
}

func checkICMPType(s string) error {
	_, err := parseICMPType(s)
	return err
}

func canonICMPType(s string) string {
	n, err := parseICMPType(s)
	if err != nil {
		return s
	}
	if n.cmin == 0 && n.cmax == 0xff {
		if n.typ == 0xff {
			return "any"
		}
		return strconv.Itoa(int(n.typ))
	}
	return fmt.Sprintf("%d/%d", n.typ, n.cmin)
}

// ---- TCP flags ----

var tcpFlagNames = []struct {
	name string
	bit  uint8
}{
	{"FIN", 0x01}, {"SYN", 0x02}, {"RST", 0x04}, {"PSH", 0x08}, {"ACK", 0x10}, {"URG", 0x20},
	{"ALL", 0x3f}, {"NONE", 0},
}

func parseTCPFlags(s string) (uint8, error) {
	var v uint8
	for _, f := range strings.Split(s, ",") {
		found := false
		for _, n := range tcpFlagNames {
			if strings.EqualFold(n.name, f) {
				v |= n.bit
				found = true
				break
			}
		}
		if !found {
			return 0, fmt.Errorf("unknown TCP flag %q; use FIN, SYN, RST, PSH, ACK, URG, ALL or NONE", f)
		}
	}
	return v, nil
}

func checkTCPFlags(s string) error {
	_, err := parseTCPFlags(s)
	return err
}

func canonTCPFlags(s string) string {
	v, err := parseTCPFlags(s)
	if err != nil {
		return s
	}
	if v == 0 {
		return "NONE"
	}
	var out []string
	for _, n := range tcpFlagNames[:6] {
		if v&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	return strings.Join(out, ",")
}

func checkTCPOption(s string) error {
	if n, ok := parseDec(s, 255); !ok || n == 0 {
		return fmt.Errorf("TCP option %q must be a number 1-255", s)
	}
	return nil
}

// ---- marks ----

func parseMarkMask(s string) (v, m uint32, hasMask bool, err error) {
	a, b, hasMask := strings.Cut(s, "/")
	var ok bool
	if v, ok = parseUint32(a); !ok {
		return 0, 0, false, fmt.Errorf("mark %q must be a decimal or 0x-hex 32-bit value", a)
	}
	m = 0xffffffff
	if hasMask {
		if m, ok = parseUint32(b); !ok {
			return 0, 0, false, fmt.Errorf("mask %q must be a decimal or 0x-hex 32-bit value", b)
		}
	}
	return v, m, hasMask, nil
}

func checkMarkMask(s string) error {
	_, _, _, err := parseMarkMask(s)
	return err
}

// canonMatchMark is the mark match's spelling: hex, mask omitted when all ones.
func canonMatchMark(s string) string {
	v, m, _, err := parseMarkMask(s)
	if err != nil {
		return s
	}
	if m == 0xffffffff {
		return fmt.Sprintf("0x%x", v)
	}
	return fmt.Sprintf("0x%x/0x%x", v, m)
}

// canonXMark is the MARK target's spelling: always value/mask in hex.
func canonXMark(s string) string {
	v, m, _, err := parseMarkMask(s)
	if err != nil {
		return s
	}
	return fmt.Sprintf("0x%x/0x%x", v, m)
}

// ---- MAC ----

func parseMAC(s string) ([6]byte, error) {
	var out [6]byte
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return out, fmt.Errorf("%q is not a MAC address (xx:xx:xx:xx:xx:xx)", s)
	}
	for i, p := range parts {
		if len(p) < 1 || len(p) > 2 {
			return out, fmt.Errorf("%q is not a MAC address (xx:xx:xx:xx:xx:xx)", s)
		}
		n, err := strconv.ParseUint(p, 16, 8)
		if err != nil || strings.ContainsAny(p, "+-_") {
			return out, fmt.Errorf("%q is not a MAC address (xx:xx:xx:xx:xx:xx)", s)
		}
		out[i] = byte(n)
	}
	return out, nil
}

func checkMAC(s string) error {
	_, err := parseMAC(s)
	return err
}

func canonMAC(s string) string {
	b, err := parseMAC(s)
	if err != nil {
		return s
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

// ---- keyword sets ----

// keywordSet is a comma-separated set of keywords that iptables-save prints in a fixed
// order regardless of input order.
type keywordSet struct {
	what  string
	order []string
	// zero is a keyword that means "no bits" and is dropped when combined with others.
	zero string
}

func (k keywordSet) parse(s string) ([]bool, error) {
	seen := make([]bool, len(k.order))
	for _, w := range strings.Split(s, ",") {
		found := false
		for i, o := range k.order {
			if strings.EqualFold(o, w) {
				seen[i] = true
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown %s %q; use %s", k.what, w, strings.Join(k.order, ", "))
		}
	}
	return seen, nil
}

func (k keywordSet) check(s string) error {
	_, err := k.parse(s)
	return err
}

func (k keywordSet) canon(s string) string {
	seen, err := k.parse(s)
	if err != nil {
		return s
	}
	var out []string
	for i, o := range k.order {
		if seen[i] && o != k.zero {
			out = append(out, o)
		}
	}
	if len(out) == 0 && k.zero != "" {
		return k.zero
	}
	return strings.Join(out, ",")
}

var (
	ctStateSet = keywordSet{what: "conntrack state",
		order: []string{"INVALID", "NEW", "RELATED", "ESTABLISHED", "UNTRACKED", "SNAT", "DNAT"}}
	stateSet = keywordSet{what: "state",
		order: []string{"INVALID", "NEW", "RELATED", "ESTABLISHED", "UNTRACKED"}}
	ctStatusSet = keywordSet{what: "conntrack status",
		order: []string{"NONE", "EXPECTED", "SEEN_REPLY", "ASSURED", "CONFIRMED"}, zero: "NONE"}
	addrTypeSet = keywordSet{what: "address type",
		order: []string{"UNSPEC", "UNICAST", "LOCAL", "BROADCAST", "ANYCAST", "MULTICAST",
			"BLACKHOLE", "UNREACHABLE", "PROHIBIT", "THROW", "NAT", "XRESOLVE"}}
)

// keyword is a single keyword from a list with optional aliases (alias -> canonical).
type keyword struct {
	what    string
	words   []string
	aliases map[string]string
}

func (k keyword) lookup(s string) (string, error) {
	for _, w := range k.words {
		if strings.EqualFold(w, s) {
			return w, nil
		}
	}
	for a, w := range k.aliases {
		if strings.EqualFold(a, s) {
			return w, nil
		}
	}
	return "", fmt.Errorf("unknown %s %q; use %s", k.what, s, strings.Join(k.words, ", "))
}

func (k keyword) check(s string) error {
	_, err := k.lookup(s)
	return err
}

func (k keyword) canon(s string) string {
	w, err := k.lookup(s)
	if err != nil {
		return s
	}
	return w
}

var (
	ctDirKeyword   = keyword{what: "direction", words: []string{"ORIGINAL", "REPLY"}}
	pktTypeKeyword = keyword{what: "packet type", words: []string{"unicast", "broadcast", "multicast", "otherhost"},
		aliases: map[string]string{"host": "unicast"}}
	rejectKeyword = keyword{what: "reject type",
		words: []string{"icmp-net-unreachable", "icmp-host-unreachable", "icmp-proto-unreachable",
			"icmp-port-unreachable", "icmp-net-prohibited", "icmp-host-prohibited", "tcp-reset",
			"icmp-admin-prohibited"},
		aliases: map[string]string{"net-unreach": "icmp-net-unreachable", "host-unreach": "icmp-host-unreachable",
			"proto-unreach": "icmp-proto-unreachable", "port-unreach": "icmp-port-unreachable",
			"net-prohib": "icmp-net-prohibited", "host-prohib": "icmp-host-prohibited", "tcp-rst": "tcp-reset",
			"admin-prohib": "icmp-admin-prohibited"}}
)

// ---- LOG ----

var logLevels = map[string]int{
	"emerg": 0, "panic": 0, "alert": 1, "crit": 2, "error": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7,
}

func parseLogLevel(s string) (int, error) {
	if n, ok := logLevels[s]; ok {
		return n, nil
	}
	if n, ok := decSmall(s, 7); ok {
		return n, nil
	}
	return 0, fmt.Errorf("unknown log level %q; use 0-7 or emerg, alert, crit, error, warning, notice, info, debug", s)
}

func checkLogLevel(s string) error {
	_, err := parseLogLevel(s)
	return err
}

func canonLogLevel(s string) string {
	n, err := parseLogLevel(s)
	if err != nil {
		return s
	}
	return strconv.Itoa(n)
}

// maxLogPrefix is the longest prefix the kernel keeps (longer ones are silently truncated).
const maxLogPrefix = 29

func checkLogPrefix(s string) error {
	if len(s) > maxLogPrefix {
		return fmt.Errorf("log prefix is %d characters; at most %d", len(s), maxLogPrefix)
	}
	// Quotes and backslashes are what saveString (like iptables-save) has to escape; a
	// validated prefix therefore always renders without an escape.
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e || strings.IndexByte(`"'\`, s[i]) >= 0 {
			return errors.New("log prefix may only contain printable ASCII characters and no quotes or backslashes")
		}
	}
	return nil
}

// ---- comments ----

// maxComment is the longest comment iptables keeps (256 bytes including the NUL; a
// 256-character comment is silently truncated to 255).
const maxComment = 255

func checkComment(s string) error {
	if len(s) > maxComment {
		return fmt.Errorf("comment is %d characters; at most %d", len(s), maxComment)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && strings.IndexByte(" _.,:/@()+=-", c) < 0 {
			return fmt.Errorf("comment contains %q; allowed are letters, digits, space and _ . , : / @ ( ) + = -", c)
		}
	}
	return nil
}

// ---- limit ----

// xtLimitScale is XT_LIMIT_SCALE.
const xtLimitScale = 10000

// parseRate mirrors libxt_limit's parse_rate: "N[/unit]" where unit is any prefix of
// second, minute, hour or day (case-insensitive); the result is the period in
// 1/xtLimitScale seconds.
func parseRate(s string) (uint32, error) {
	num, unit, hasUnit := strings.Cut(s, "/")
	mult := uint64(1)
	if hasUnit {
		mult = 0
		for _, u := range []struct {
			name string
			mult uint64
		}{{"second", 1}, {"minute", 60}, {"hour", 3600}, {"day", 86400}} {
			if unit != "" && len(unit) <= len(u.name) && strings.EqualFold(u.name[:len(unit)], unit) {
				mult = u.mult
				break
			}
		}
		if mult == 0 {
			return 0, fmt.Errorf("rate %q: unit must be second, minute, hour or day (or sec, min)", s)
		}
	}
	r, ok := parseDec(num, 0xffffffff)
	if !ok || r == 0 {
		return 0, fmt.Errorf("rate %q must be a positive number, optionally /second, /minute, /hour or /day", s)
	}
	period := xtLimitScale * mult / r
	if period == 0 || period > math.MaxUint32 {
		return 0, fmt.Errorf("rate %q is too fast (at most %d/second)", s, xtLimitScale)
	}
	return uint32(period), nil
}

func checkRate(s string) error {
	_, err := parseRate(s)
	return err
}

// canonRate mirrors libxt_limit's print_rate.
func canonRate(s string) string {
	period, err := parseRate(s)
	if err != nil {
		return s
	}
	rates := []struct {
		name string
		mult uint32
	}{
		{"day", xtLimitScale * 24 * 60 * 60}, {"hour", xtLimitScale * 60 * 60},
		{"min", xtLimitScale * 60}, {"sec", xtLimitScale},
	}
	i := 1
	for ; i < len(rates); i++ {
		if period > rates[i].mult || rates[i].mult/period < rates[i].mult%period {
			break
		}
	}
	return fmt.Sprintf("%d/%s", rates[i-1].mult/period, rates[i-1].name)
}

func checkBurst(s string) error {
	if n, ok := parseDec(s, 10000); !ok || n == 0 {
		return fmt.Errorf("burst %q must be a number 1-10000", s)
	}
	return nil
}

func checkMSS(s string) error {
	if _, ok := parseDec(s, 65515); !ok {
		return fmt.Errorf("MSS %q must be a number 0-65515", s)
	}
	return nil
}
