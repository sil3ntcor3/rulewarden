package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

var stageName = regexp.MustCompile(`^rwstage-[0-9a-f]{22}$`)

// The iptables set extension opens a raw socket even on the nft backend.
// Listing sets over netlink can succeed while every --match-set rule fails.
func (r ExecRunner) SetMatchReady() bool {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	const netRaw = 1 << 13 // CAP_NET_RAW in linux/capability.h
	for line := range strings.SplitSeq(string(status), "\n") {
		if value, ok := strings.CutPrefix(line, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
			return err == nil && caps&netRaw != 0
		}
	}
	return false
}

func (r ExecRunner) SetNames(ctx context.Context) (string, error) {
	return r.run(ctx, "", "ipset", "list", "-name")
}

func (r ExecRunner) SaveSet(ctx context.Context, name string) (string, error) {
	if !rules.ManagedSet(name) && !stageName.MatchString(name) {
		return "", errors.New("invalid managed set name")
	}
	return r.run(ctx, "", "ipset", "save", name)
}

func (r ExecRunner) RestoreSets(ctx context.Context, payload string) error {
	_, err := r.run(ctx, payload, "ipset", "restore")
	return err
}

// Read only managed sets. Reject unsupported features (timeouts, nomatch,
// counters, etc.) rather than silently dropping them on the next edit.
func parseSetSave(name, text string) (rules.IPSet, error) {
	var kind string
	var members []string
	invalid := fmt.Errorf("unsupported ipset data for %s", name)
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 3 || f[1] != name {
			return rules.IPSet{}, invalid
		}
		switch f[0] {
		case "create":
			if kind != "" || len(f)%2 != 1 {
				return rules.IPSet{}, invalid
			}
			kind = f[2]
			for i := 3; i < len(f); i += 2 {
				switch f[i] {
				case "family":
					if f[i+1] != "inet" {
						return rules.IPSet{}, invalid
					}
				case "hashsize", "maxelem", "bucketsize", "initval", "size":
				default:
					return rules.IPSet{}, invalid
				}
			}
		case "add":
			if kind == "" || len(f) != 3 {
				return rules.IPSet{}, invalid
			}
			members = append(members, f[2])
		default:
			return rules.IPSet{}, invalid
		}
	}
	return rules.NewIPSet(kind, members)
}

// A missing kernel module must not prevent ordinary iptables use. Once
// managed sets exist, a failed listing must never appear as an empty inventory.
func (e *Engine) withSets(ctx context.Context, s *Snapshot) error {
	names, err := e.run.SetNames(ctx)
	if err != nil {
		s.IPSetError = "Cannot list IP sets. Check the executor image and the host's ip_set kernel support."
		if strings.Contains(s.SaveText, rules.IPSetPrefix) {
			return err
		}
		if confirmed, _, readErr := e.readLastConfirmed(); readErr != nil || (confirmed != nil && len(confirmed.IPSets) > 0) {
			return err
		}
		return nil
	}
	sets := rules.IPSets{}
	for name := range strings.SplitSeq(names, "\n") {
		if name == "" || strings.HasPrefix(name, "rwstage-") {
			continue
		}
		if !rules.ManagedSet(name) {
			s.ForeignSets = append(s.ForeignSets, name)
			continue
		}
		if len(sets) >= rules.MaxIPSets {
			return errors.New("too many managed ipsets")
		}
		text, err := e.run.SaveSet(ctx, name)
		if err != nil {
			return err
		}
		set, err := parseSetSave(name, text)
		if err != nil {
			return fmt.Errorf("ipset %s: %w", name, err)
		}
		sets[name] = set
	}
	if err := sets.Validate(); err != nil {
		return err
	}
	s.SaveText = rules.RenderIPSets(sets) + s.SaveText
	return nil
}

// affectedRules accounts for indirect use through list:set, including a
// protected chain whose rule text does not itself change on a membership edit.
func affectedRules(base *rules.Ruleset, cs rules.ChangeSet) (map[string]bool, map[string]bool) {
	out, owners := map[string]bool{}, map[string]bool{}
	mark := func(name string, o rules.Owner) {
		out[name] = true
		if o.Kind == rules.OwnerTool {
			owners[o.Name] = true
		}
	}
	changed := map[string]bool{}
	for _, ch := range cs.IPSets {
		if ch.Desired != nil && ch.BaseHash != "" {
			changed[ch.Name] = true
		}
	}
	if len(changed) == 0 {
		return out, owners
	}
	for _, t := range base.Tables {
		for _, c := range t.Chains {
			for _, r := range c.Rules {
				owner := r.Owner
				if c.Owner.Kind == rules.OwnerTool {
					owner = c.Owner
				}
				for _, ref := range rules.SetReferences(r) {
					if changed[ref] {
						mark(ref, owner)
					}
					if s := base.IPSets[ref]; s.Type == rules.SetList {
						for _, v := range s.Members {
							if changed[v] {
								mark(v, owner)
							}
						}
					}
				}
			}
		}
	}
	return out, owners
}

// CheckIPSetApply enforces a single packet-visible transition: either one
// swap on a referenced set, or the ordinary iptables transaction.
func CheckIPSetApply(base *rules.Ruleset, cs rules.ChangeSet) error {
	used, _ := affectedRules(base, cs)
	if len(used) > 1 || (len(used) > 0 && len(cs.Changes) > 0) {
		return errors.New("apply membership changes to one in-use IP set at a time, separately from rule changes, so each switch is atomic")
	}
	return nil
}

func (e *Engine) setBootReady() bool {
	if !e.persistDetected() {
		return true
	}
	info, err := os.Stat(filepath.Join(filepath.Dir(e.cfg.PersistPlugin), "12-rulewarden-ipset"))
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

const needSetLoader = "install the 12-rulewarden-ipset boot plugin before using IP sets with netfilter-persistent"

func (e *Engine) setRequirements() string {
	var missing []string
	if !e.run.SetMatchReady() {
		missing = append(missing, "IP set matches need NET_RAW on the executor. Include docker-compose.ipset.yml in your Compose configuration and recreate the executor.")
	}
	if !e.setBootReady() {
		missing = append(missing, "Please "+needSetLoader+".")
	}
	return strings.Join(missing, " ")
}

// Stage names are random, executor-generated and durable in pending.json.
// Never flush a referenced set. A swap leaves its old contents available
// under the staging name until confirm or rollback.
func planSets(p *Pending, desired rules.IPSets) string {
	var b strings.Builder
	p.SetStages = map[string]string{}
	for _, name := range desired.Names() {
		for _, ch := range p.ChangeSet.IPSets {
			if name != ch.Name {
				continue
			}
			temp := "rwstage-" + newID()[:22]
			p.SetStages[name] = temp
			b.WriteString(desired[name].Restore(temp, ""))
			op := "swap"
			if ch.BaseHash == "" {
				op = "rename"
			}
			fmt.Fprintf(&b, "%s %s %s\n", op, temp, name)
		}
	}
	return b.String()
}

// finishSets is idempotent, including after a crash halfway through a restore.
// Undo a swap only if the visible set differs from its journalled base. Clean
// up lists before leaves, since a list holds references even without rules.
func (e *Engine) finishSets(ctx context.Context, p *Pending, confirm bool) error {
	if len(p.ChangeSet.IPSets) == 0 {
		return nil
	}
	base, err := rules.ParseLive(p.BaseText)
	if err != nil {
		return err
	}
	names, err := e.run.SetNames(ctx)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for n := range strings.SplitSeq(names, "\n") {
		if n != "" {
			present[n] = true
		}
	}
	var errs []error
	run := func(line string) bool {
		if err := e.run.RestoreSets(ctx, line+"\n"); err != nil {
			errs = append(errs, err)
			return false
		}
		return true
	}
	for _, kind := range []string{rules.SetList, rules.AddressSet} {
		for _, ch := range p.ChangeSet.IPSets {
			name := ch.Name
			if !rules.ManagedSet(name) {
				return errors.New("invalid managed name in journal")
			}
			k := base.IPSets[name].Type
			if ch.Desired != nil {
				k = ch.Desired.Type
			}
			if k != kind {
				continue
			}
			temp := p.SetStages[name]
			if (ch.Desired != nil || temp != "") && !stageName.MatchString(temp) {
				return errors.New("invalid staging name in journal")
			}
			if !confirm && ch.BaseHash != "" && ch.Desired != nil && (present[name] || present[temp]) {
				text, err := e.run.SaveSet(ctx, name)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				live, err := parseSetSave(name, text)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				if live.Type != k || !slices.Equal(live.Members, base.IPSets[name].Members) {
					if !present[temp] {
						errs = append(errs, fmt.Errorf("rollback copy for %s is missing", name))
						continue
					}
					text, err = e.run.SaveSet(ctx, temp)
					if err != nil {
						errs = append(errs, err)
						continue
					}
					original, err := parseSetSave(temp, text)
					if err != nil || original.Type != k || !slices.Equal(original.Members, base.IPSets[name].Members) {
						errs = append(errs, fmt.Errorf("rollback copy for %s does not match the journal", name))
						continue
					}
					if !run("swap " + temp + " " + name) {
						continue
					}
				}
			}
			if temp != "" && present[temp] {
				run("destroy " + temp)
			}
			if present[name] && ((confirm && ch.Desired == nil) || (!confirm && ch.BaseHash == "" && !present[temp])) {
				run("destroy " + name)
			}
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) restoreRules(ctx context.Context, text string, test bool) error {
	if text == "" {
		return nil
	}
	return e.run.Restore(ctx, text, test)
}

// A staging or syntax error happened before the iptables commit. Leave
// unrelated chains alone and undo even a partially completed ipset batch.
func (e *Engine) abortSets(ctx context.Context, p *Pending, cause error) error {
	if err := e.finishSets(context.WithoutCancel(ctx), p, false); err != nil {
		p.rollbackOnly = true
		e.armTimer(p)
		return errf(CodeInternal, "%v; ipset cleanup failed, rollback scheduled: %v", cause, err)
	}
	e.pending = nil
	if err := e.journal.Delete(); err != nil {
		e.cfg.Log.Error("cannot clear aborted apply", "err", err)
	}
	e.record(Outcome{ApplyID: p.ApplyID, Actor: p.Actor, Result: "failed", At: e.cfg.Now().UTC(), Reason: cause.Error()})
	return cause
}
