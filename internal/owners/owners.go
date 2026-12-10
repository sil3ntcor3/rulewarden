// Package owners classifies every chain and rule of a snapshot by owner (ADR-0005):
// rulewarden (RW-* chains and their hooks), a recognised tool (Docker, ufw, ...), or
// unowned. The owner decides the protection level: tool-owned items are locked by default.
//
// The executor runs the same classifier on its own snapshot, so a compromised web service
// cannot relabel Docker's chains as unowned.
package owners

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Prefix maps a chain-name prefix to a tool owner.
type Prefix struct {
	Prefix string `json:"prefix"`
	Owner  string `json:"owner"`
}

// DefaultPrefixes are the chain-name prefixes of well-known tools. Order matters: the first
// match wins, so longer prefixes come first.
var DefaultPrefixes = []Prefix{
	{"DOCKER", "docker"},
	{"ufw6-", "ufw"},
	{"ufw-", "ufw"},
	{"f2b-", "fail2ban"},
	{"KUBE-", "kubernetes"},
	{"CILIUM_", "cilium"},
	{"LIBVIRT_", "libvirt"},
	{"CROWDSEC", "crowdsec"},
	{"crowdsec", "crowdsec"},
	{"ts-", "tailscale"},
	{"sshguard", "sshguard"},
}

// firewalld's iptables backend chain names.
var firewalldChain = regexp.MustCompile(`^(INPUT|FORWARD|OUTPUT|PREROUTING|POSTROUTING)_(direct|ZONES|ZONES_SOURCE)$|^(IN|FWD|FWDI|FWDO|PRE|POST)_[A-Za-z0-9_-]+$`)

// Docker bridge interfaces: docker0 and br-<12 hex>.
var dockerBridge = regexp.MustCompile(`^(docker0|br-[0-9a-f]{12})$`)

// Classifier assigns owners. The zero value uses DefaultPrefixes.
type Classifier struct {
	// Extra prefixes configured by an admin, checked before the defaults.
	Extra []Prefix
}

// Classify sets Owner on every chain and rule of rs in place, and returns the sorted list of
// tool owners present.
func (c Classifier) Classify(rs *rules.Ruleset) []string {
	tools := map[string]bool{}
	docker := dockerFacts(rs)

	for _, t := range rs.Tables {
		// Pass 1: chains.
		chainOwner := map[string]rules.Owner{}
		for _, ch := range t.Chains {
			ch.Owner = c.chainOwner(ch)
			chainOwner[ch.Name] = ch.Owner
			if ch.Owner.Kind == rules.OwnerTool {
				tools[ch.Owner.Name] = true
			}
		}
		// Pass 2: rules.
		for _, ch := range t.Chains {
			for _, r := range ch.Rules {
				r.Owner = ruleOwner(t.Name, ch, r, chainOwner, docker)
				if r.Owner.Kind == rules.OwnerTool {
					tools[r.Owner.Name] = true
				}
			}
		}
	}
	out := make([]string, 0, len(tools))
	for k := range tools {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (c Classifier) chainOwner(ch *rules.Chain) rules.Owner {
	if ch.Builtin {
		return rules.Owner{Kind: rules.OwnerUnowned}
	}
	if strings.HasPrefix(ch.Name, rules.ManagedPrefix) {
		return rules.Owner{Kind: rules.OwnerRulewarden}
	}
	if name, ok := c.toolForChain(ch.Name); ok {
		return rules.Owner{Kind: rules.OwnerTool, Name: name}
	}
	return rules.Owner{Kind: rules.OwnerUnowned}
}

func (c Classifier) toolForChain(name string) (string, bool) {
	for _, p := range c.Extra {
		if p.Prefix != "" && strings.HasPrefix(name, p.Prefix) {
			return p.Owner, true
		}
	}
	for _, p := range DefaultPrefixes {
		if strings.HasPrefix(name, p.Prefix) {
			return p.Owner, true
		}
	}
	if firewalldChain.MatchString(name) {
		return "firewalld", true
	}
	return "", false
}

func ruleOwner(table string, ch *rules.Chain, r *rules.Rule, chainOwner map[string]rules.Owner, d dockerInfo) rules.Owner {
	// A jump into a rulewarden chain is always a rulewarden hook, even inside a tool's chain
	// (our FORWARD hook lives in Docker's DOCKER-USER, which Docker documents for user rules).
	if r.Target != nil && strings.HasPrefix(r.Target.Name, rules.ManagedPrefix) {
		if o, ok := chainOwner[r.Target.Name]; ok && o.Kind == rules.OwnerRulewarden {
			return o
		}
	}
	// Rules inside a user chain belong to the chain's owner.
	if !ch.Builtin {
		return ch.Owner
	}
	// Built-in chain: jumps to RW-* are rulewarden hooks; jumps to tool chains belong to the tool.
	if r.Target != nil {
		if o, ok := chainOwner[r.Target.Name]; ok && o.Kind != rules.OwnerUnowned {
			return o
		}
	}
	if d.isDockerRule(table, ch.Name, r) {
		return rules.Owner{Kind: rules.OwnerTool, Name: "docker"}
	}
	return rules.Owner{Kind: rules.OwnerUnowned}
}

// dockerInfo holds facts derived from the snapshot itself: bridge interfaces, bridge subnets
// and loopback-published ports.
type dockerInfo struct {
	present       bool
	subnets       []netip.Prefix
	loopbackPorts map[string]bool // "tcp/9324" published on 127.0.0.1 (from nat DOCKER DNAT rules)
	containerIPs  []netip.Prefix  // DNAT destinations
}

func dockerFacts(rs *rules.Ruleset) dockerInfo {
	d := dockerInfo{loopbackPorts: map[string]bool{}}
	if nat := rs.Table("nat"); nat != nil {
		if dc := nat.Chain("DOCKER"); dc != nil {
			d.present = true
			for _, r := range dc.Rules {
				if r.Target == nil || r.Target.Name != "DNAT" {
					continue
				}
				if r.Dest != nil && !r.Dest.Negated && r.Dest.Value == "127.0.0.1/32" && r.Protocol != nil {
					if p := optArg(r, "--dport"); p != "" {
						d.loopbackPorts[r.Protocol.Value+"/"+p] = true
					}
				}
				for _, o := range r.Target.Options {
					if o.Name == "--to-destination" && len(o.Args) == 1 {
						host := o.Args[0]
						if i := strings.LastIndexByte(host, ':'); i > 0 {
							host = host[:i]
						}
						if a, err := netip.ParseAddr(host); err == nil {
							d.containerIPs = append(d.containerIPs, netip.PrefixFrom(a, 32))
						}
					}
				}
			}
		}
		if pr := nat.Chain("POSTROUTING"); pr != nil {
			for _, r := range pr.Rules {
				if isDockerMasquerade(r) {
					d.present = true
					if p, err := netip.ParsePrefix(r.Source.Value); err == nil {
						d.subnets = append(d.subnets, p.Masked())
					}
				}
			}
		}
	}
	if f := rs.Table("filter"); f != nil && f.Chain("DOCKER-USER") != nil {
		d.present = true
	}
	return d
}

func isDockerMasquerade(r *rules.Rule) bool {
	return r.Target != nil && r.Target.Name == "MASQUERADE" &&
		r.Source != nil && !r.Source.Negated &&
		r.OutIface != nil && r.OutIface.Negated && dockerBridge.MatchString(r.OutIface.Value)
}

func (d dockerInfo) isDockerRule(table, chain string, r *rules.Rule) bool {
	if !d.present {
		return false
	}
	switch {
	case table == "nat" && chain == "POSTROUTING":
		return isDockerMasquerade(r)
	case table == "raw" && chain == "PREROUTING":
		// Docker 29 direct-access protection: "-d <container ip> ! -i <bridge> -j DROP" and
		// "-d 127.0.0.1/32 ! -i lo -p tcp -m tcp --dport N -j DROP" for loopback-published ports.
		if r.Target == nil || r.Target.Name != "DROP" || r.Dest == nil || r.Dest.Negated ||
			r.InIface == nil || !r.InIface.Negated {
			return false
		}
		if r.InIface.Value == "lo" && r.Dest.Value == "127.0.0.1/32" && r.Protocol != nil {
			return d.loopbackPorts[r.Protocol.Value+"/"+optArg(r, "--dport")]
		}
		if !dockerBridge.MatchString(r.InIface.Value) {
			return false
		}
		p, err := netip.ParsePrefix(r.Dest.Value)
		if err != nil {
			return false
		}
		return d.inDockerSpace(p.Addr())
	}
	return false
}

func (d dockerInfo) inDockerSpace(a netip.Addr) bool {
	for _, s := range d.subnets {
		if s.Contains(a) {
			return true
		}
	}
	for _, c := range d.containerIPs {
		if c.Contains(a) {
			return true
		}
	}
	return false
}

func optArg(r *rules.Rule, name string) string {
	for _, m := range r.Matches {
		for _, o := range m.Options {
			if o.Name == name && !o.Negated && len(o.Args) == 1 {
				return o.Args[0]
			}
		}
	}
	return ""
}

// IsDockerBridge reports whether iface looks like a Docker bridge interface.
func IsDockerBridge(iface string) bool { return dockerBridge.MatchString(iface) }

// firewalldFixedChain is the narrow test for an active firewalld iptables backend. The
// classifier's broader firewalldChain pattern also matches user chains such as IN_SSH, which
// must not raise a conflict.
var firewalldFixedChain = regexp.MustCompile(`^(INPUT|FORWARD|OUTPUT|PREROUTING|POSTROUTING)_(direct|ZONES|ZONES_SOURCE)$`)

// Conflicts returns the sorted subset of {"firewalld", "ufw"} that is actively managing this
// host: ufw when any ufw-* or ufw6-* chain exists, firewalld when the native table
// "inet firewalld" exists or a firewalld fixed-name chain exists in any table.
func Conflicts(rs *rules.Ruleset, native []NativeTable) []string {
	var firewalld, ufw bool
	for _, n := range native {
		if n.Family == "inet" && n.Name == "firewalld" {
			firewalld = true
		}
	}
	if rs != nil {
		for _, t := range rs.Tables {
			for _, ch := range t.Chains {
				switch {
				case strings.HasPrefix(ch.Name, "ufw-") || strings.HasPrefix(ch.Name, "ufw6-"):
					ufw = true
				case firewalldFixedChain.MatchString(ch.Name):
					firewalld = true
				}
			}
		}
	}
	var out []string
	if firewalld {
		out = append(out, "firewalld")
	}
	if ufw {
		out = append(out, "ufw")
	}
	return out
}

// DockerBackend reports which backend Docker uses: "iptables" when any DOCKER* chain exists,
// "nftables" when a native table is owned by docker, else "" (no Docker seen).
func DockerBackend(rs *rules.Ruleset, native []NativeTable) string {
	if rs != nil {
		for _, t := range rs.Tables {
			for _, ch := range t.Chains {
				if strings.HasPrefix(ch.Name, "DOCKER") {
					return "iptables"
				}
			}
		}
	}
	for _, n := range native {
		if n.Owner == "docker" {
			return "nftables"
		}
	}
	return ""
}
