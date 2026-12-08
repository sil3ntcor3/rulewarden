package web

import (
	"context"
	"errors"
	"net"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// builtinTemplates are the templates shipped with this version (spec §4.5). uiPort is the
// port the UI listens on, the default of the UI template.
func builtinTemplates(uiPort string) []ruleTemplate {
	input := func(name, desc, policy string, params []tplParam, specs ...string) ruleTemplate {
		return ruleTemplate{Name: name, Description: desc, Builtin: true,
			Schema: tplSchema{Table: "filter", Chain: "RW-INPUT", Policy: policy, Params: params}, Rules: specs}
	}
	return []ruleTemplate{
		input("Baseline host",
			"Accept loopback, replies to this host's own connections, rate-limited ping and SSH from your admin subnet, and drop everything else by default.",
			"DROP",
			[]tplParam{{Name: "admin_subnet", Type: "cidr", Label: "Admin subnet"}, {Name: "ssh_port", Type: "port", Label: "SSH port", Default: "22"}},
			"-i lo -j ACCEPT",
			"-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
			"-p icmp -m icmp --icmp-type 8 -m limit --limit 5/sec --limit-burst 10 -j ACCEPT",
			"-s {{admin_subnet}} -p tcp -m tcp --dport {{ssh_port}} -j ACCEPT"),
		input("Restrict the rulewarden UI to a subnet",
			"Allow the rulewarden UI only from one subnet and drop everyone else's connections to its port.",
			"",
			[]tplParam{{Name: "subnet", Type: "cidr", Label: "Allowed subnet"}, {Name: "ui_port", Type: "port", Label: "UI port", Default: uiPort}},
			"-s {{subnet}} -p tcp -m tcp --dport {{ui_port}} -j ACCEPT",
			"-p tcp -m tcp --dport {{ui_port}} -j DROP"),
		input("Web server",
			"Allow HTTP (80/tcp) and HTTPS (443/tcp) from anyone.",
			"", nil,
			"-p tcp -m tcp --dport 80 -j ACCEPT",
			"-p tcp -m tcp --dport 443 -j ACCEPT"),
		input("WireGuard endpoint",
			"Allow WireGuard's UDP port from anyone.",
			"",
			[]tplParam{{Name: "port", Type: "port", Label: "WireGuard port", Default: "51820"}},
			"-p udp -m udp --dport {{port}} -j ACCEPT"),
		input("Log and drop",
			"Log (at most 5 per minute) and drop whatever reaches this point. Put it at the end of a chain: its DROP stops everything not accepted before it, and in RW-INPUT that is before INPUT's own later rules, such as Docker's and the loopback accept.",
			"",
			[]tplParam{{Name: "prefix", Type: "text", Label: "Log prefix", Default: "rw-drop: "}},
			"-m limit --limit 5/min --limit-burst 10 -j LOG --log-prefix {{prefix}}",
			"-j DROP"),
	}
}

// uiPort is the port of the configured listen address, or the default 9473.
func (s *Server) uiPort() string {
	if _, p, err := net.SplitHostPort(s.Cfg.Listen); err == nil && p != "" {
		return p
	}
	return "9473"
}

// seedTemplates stores this version's built-ins and removes built-ins it no longer ships. A
// built-in whose name a user template already has is skipped with a warning.
func (s *Server) seedTemplates(ctx context.Context) error {
	var keep []string
	for _, t := range builtinTemplates(s.uiPort()) {
		st, err := t.toStore()
		if err != nil {
			return err
		}
		switch err := s.Store.UpsertBuiltinTemplate(ctx, st); {
		case errors.Is(err, store.ErrNameTaken):
			s.Log.Warn("built-in template skipped: a user template has its name", "template", t.Name)
		case err != nil:
			return err
		}
		keep = append(keep, t.Name)
	}
	return s.Store.PruneBuiltinTemplates(ctx, keep)
}
