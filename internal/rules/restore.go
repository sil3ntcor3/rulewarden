package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// restoreTable accumulates one "*table ... COMMIT" section of an iptables-restore
// --noflush payload. Declarations come first, then -F lines, then -A lines, so jumps to
// chains declared in the same transaction resolve.
type restoreTable struct {
	name    string
	decls   []string
	flushes []string
	appends []string
	deletes []string // -X lines, emitted in a separate (phase 2) transaction
}

type restoreDoc struct {
	tables []*restoreTable
}

func (d *restoreDoc) table(name string) *restoreTable {
	for _, t := range d.tables {
		if t.name == name {
			return t
		}
	}
	t := &restoreTable{name: name}
	d.tables = append(d.tables, t)
	return t
}

// declare emits ":NAME POLICY [0:0]" (policy "-" for user chains). For an existing user
// chain this flushes it; for a built-in chain it only sets the policy.
func (t *restoreTable) declare(name, policy string) {
	t.decls = append(t.decls, fmt.Sprintf(":%s %s [0:0]", name, policy))
}

// fill emits the -A lines for c's rules.
func (t *restoreTable) fill(c *Chain) {
	for _, r := range c.Rules {
		t.appends = append(t.appends, ruleLine(c.Name, r))
	}
}

// replace emits the lines that make chain name hold exactly c.
func (t *restoreTable) replace(c *Chain, builtin bool) {
	if builtin {
		t.declare(c.Name, c.Policy)
		t.flushes = append(t.flushes, "-F "+c.Name)
	} else {
		t.declare(c.Name, "-")
	}
	t.fill(c)
}

func (d *restoreDoc) phase1() string {
	var b strings.Builder
	for _, t := range d.tables {
		if len(t.decls)+len(t.flushes)+len(t.appends) == 0 {
			continue
		}
		b.WriteString("*" + t.name + "\n")
		for _, group := range [][]string{t.decls, t.flushes, t.appends} {
			for _, l := range group {
				b.WriteString(l + "\n")
			}
		}
		b.WriteString("COMMIT\n")
	}
	return b.String()
}

func (d *restoreDoc) phase2() string {
	var b strings.Builder
	for _, t := range d.tables {
		if len(t.deletes) == 0 {
			continue
		}
		b.WriteString("*" + t.name + "\n")
		for _, l := range t.deletes {
			b.WriteString(l + "\n")
		}
		b.WriteString("COMMIT\n")
	}
	return b.String()
}

// checkPayload is the last line of defence: every line must be free of control
// characters and must be a table header, chain declaration, -F/-A/-X line or COMMIT.
func checkPayload(s string) error {
	if s == "" {
		return nil
	}
	return checkLines(s, "*", ":", "-A ", "-F ", "-X ")
}

// checkRepairPayload is checkPayload for a hook repair: only table headers, -D and -I
// lines and COMMIT, so no chain is declared, flushed, replaced or deleted.
func checkRepairPayload(s string) error {
	if s == "" {
		return errors.New("repair payload is empty")
	}
	return checkLines(s, "*", "-D ", "-I ")
}

// checkLines checks that every line of s is free of control characters and is COMMIT or
// starts with one of prefixes.
func checkLines(s string, prefixes ...string) error {
	for _, l := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		for i := 0; i < len(l); i++ {
			if isUnsafeByte(l[i]) {
				return errors.New("payload line contains a control character")
			}
		}
		ok := l == "COMMIT"
		for _, p := range prefixes {
			ok = ok || strings.HasPrefix(l, p)
		}
		if !ok {
			return fmt.Errorf("unexpected payload line %q", truncate(l, 40))
		}
	}
	return nil
}

// BuildRestore renders the iptables-restore --noflush payload that applies cs to base,
// touching only the chains cs names. It validates first (ApplyChangeSet) and returns an
// *IssuesError if anything is wrong.
//
// phase1 holds one "*table ... COMMIT" section per table with changes:
//   - create or replace of a user chain: ":NAME - [0:0]" then its -A lines;
//   - replace of a built-in chain: ":NAME POLICY [0:0]", "-F NAME", then its -A lines;
//   - set-policy: ":NAME POLICY [0:0]" only;
//   - delete: ":NAME - [0:0]", which flushes the chain.
//
// phase2 removes deleted chains with -X, once phase 1 has dropped every reference to
// them; it is empty when nothing is deleted.
func BuildRestore(base *Ruleset, cs ChangeSet) (phase1, phase2 string, err error) {
	result, issues := ApplyChangeSet(base, cs)
	if len(issues) > 0 {
		return "", "", &IssuesError{Issues: issues}
	}
	var d restoreDoc
	for _, ch := range cs.Changes {
		t := d.table(ch.Table)
		builtin := IsBuiltin(ch.Table, ch.Chain)
		switch ch.Op {
		case OpCreate, OpReplace:
			t.replace(result.Lookup(ch.Table, ch.Chain), builtin)
		case OpSetPolicy:
			t.declare(ch.Chain, ch.Policy)
		case OpDelete:
			t.declare(ch.Chain, "-")
			t.deletes = append(t.deletes, "-X "+ch.Chain)
		}
	}
	phase1, phase2 = d.phase1(), d.phase2()
	if err := checkPayload(phase1); err != nil {
		return "", "", err
	}
	if err := checkPayload(phase2); err != nil {
		return "", "", err
	}
	return phase1, phase2, nil
}

// BuildRollback renders the iptables-restore --noflush payload that puts every chain cs
// touches back exactly as it is in base: replaced chains and policies are restored,
// deleted chains are recreated with their base contents, and chains cs creates are
// flushed. Remove those created chains afterwards with BuildRollbackPhase2.
//
// The rollback is built from base alone, so it can be prepared (and tested with
// iptables-restore --test) before the apply.
func BuildRollback(base *Ruleset, cs ChangeSet) (string, error) {
	d, err := rollbackDoc(base, cs)
	if err != nil {
		return "", err
	}
	s := d.phase1()
	if err := checkPayload(s); err != nil {
		return "", err
	}
	return s, nil
}

// BuildRollbackPhase2 renders the second rollback transaction: -X for every chain cs
// creates. It is empty when cs creates nothing.
func BuildRollbackPhase2(base *Ruleset, cs ChangeSet) (string, error) {
	d, err := rollbackDoc(base, cs)
	if err != nil {
		return "", err
	}
	s := d.phase2()
	if err := checkPayload(s); err != nil {
		return "", err
	}
	return s, nil
}

func rollbackDoc(base *Ruleset, cs ChangeSet) (*restoreDoc, error) {
	if base == nil {
		return nil, errors.New("base ruleset is missing")
	}
	var d restoreDoc
	seen := map[string]bool{}
	for _, ch := range cs.Changes {
		key := ch.Table + "/" + ch.Chain
		if _, ok := BuiltinChains[ch.Table]; !ok {
			return nil, fmt.Errorf("%s: unknown table", key)
		}
		if chainNameProblem(ch.Chain) != "" && !IsBuiltin(ch.Table, ch.Chain) {
			return nil, fmt.Errorf("%s: invalid chain name", key)
		}
		if seen[key] {
			return nil, fmt.Errorf("%s: chain is changed more than once", key)
		}
		seen[key] = true
		bc := base.Lookup(ch.Table, ch.Chain)
		t := d.table(ch.Table)
		builtin := IsBuiltin(ch.Table, ch.Chain)
		switch ch.Op {
		case OpCreate:
			if bc != nil {
				return nil, fmt.Errorf("%s: created chain already exists in base", key)
			}
			t.declare(ch.Chain, "-")
			t.deletes = append(t.deletes, "-X "+ch.Chain)
		case OpReplace, OpDelete:
			if bc == nil {
				return nil, fmt.Errorf("%s: chain does not exist in base", key)
			}
			if err := checkRollbackChain(ch.Table, bc); err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			t.replace(bc, builtin)
		case OpSetPolicy:
			if bc == nil || !builtin {
				return nil, fmt.Errorf("%s: no such built-in chain in base", key)
			}
			if err := checkRollbackChain(ch.Table, bc); err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			t.declare(ch.Chain, bc.Policy)
		default:
			return nil, fmt.Errorf("%s: unknown operation %q", key, ch.Op)
		}
	}
	return &d, nil
}

// checkRollbackChain applies the line-safety and placement checks to a base chain. Its
// rules came from the live ruleset, so the strict schema is not applied.
func checkRollbackChain(table string, c *Chain) error {
	if IsBuiltin(table, c.Name) && c.Policy != "ACCEPT" && c.Policy != "DROP" {
		return fmt.Errorf("invalid policy %q", c.Policy)
	}
	for i, r := range c.Rules {
		if iss := validateRule(table, c.Name, r, false); len(iss) > 0 {
			return fmt.Errorf("rule %d: %s", i+1, iss[0])
		}
	}
	return nil
}

// HookMove puts one rulewarden hook back at the top of its parent: every listed live copy
// is deleted (one -D per entry of DeleteFrom, so a chain named twice loses two copies) and
// the hook is inserted at position 1 of InsertInto.
type HookMove struct {
	Table      string
	DeleteFrom []string
	InsertInto string
	Rule       *Rule
}

// BuildHookRepair renders the iptables-restore --noflush payload for moves: one
// "*table ... COMMIT" section per table (in LiveTables order) holding every -D line, then
// one "-I CHAIN 1 spec" line per move. No chain is declared, flushed or deleted, so rules
// another tool adds to the same chains meanwhile are left alone; if a copy to delete is
// gone, -D fails and the whole transaction with it.
//
// Every rule must be a hook (its target an RW-* chain) and pass the line-safety and
// placement checks for the chain it goes into; the chains must not be RW-* chains.
func BuildHookRepair(moves []HookMove) (string, error) {
	if len(moves) == 0 {
		return "", errors.New("no hooks to repair")
	}
	deletes, inserts := map[string][]string{}, map[string][]string{}
	for i, m := range moves {
		if err := checkHookMove(m); err != nil {
			return "", fmt.Errorf("hook move %d: %w", i+1, err)
		}
		spec := RenderRule(m.Rule)
		for _, c := range m.DeleteFrom {
			deletes[m.Table] = append(deletes[m.Table], "-D "+renderArg(c)+" "+spec)
		}
		inserts[m.Table] = append(inserts[m.Table], "-I "+renderArg(m.InsertInto)+" 1 "+spec)
	}
	var b strings.Builder
	for _, tn := range LiveTables {
		if len(inserts[tn]) == 0 {
			continue
		}
		b.WriteString("*" + tn + "\n")
		for _, l := range append(deletes[tn], inserts[tn]...) {
			b.WriteString(l + "\n")
		}
		b.WriteString("COMMIT\n")
	}
	s := b.String()
	if err := checkRepairPayload(s); err != nil {
		return "", err
	}
	return s, nil
}

func checkHookMove(m HookMove) error {
	if !slices.Contains(LiveTables, m.Table) {
		return fmt.Errorf("unknown table %q", truncate(m.Table, 40))
	}
	if m.Rule == nil || m.Rule.Target == nil || !strings.HasPrefix(m.Rule.Target.Name, ManagedPrefix) {
		return errors.New("rule is not a jump into a rulewarden chain")
	}
	for _, c := range append([]string{m.InsertInto}, m.DeleteFrom...) {
		if strings.HasPrefix(c, ManagedPrefix) {
			return fmt.Errorf("%s: a hook lives outside rulewarden chains", c)
		}
		if !IsBuiltin(m.Table, c) {
			if p := chainNameProblem(c); p != "" {
				return fmt.Errorf("%q: %s", truncate(c, 40), p)
			}
		}
		if iss := validateRule(m.Table, c, m.Rule, false); len(iss) > 0 {
			return fmt.Errorf("%s/%s: %s", m.Table, c, iss[0])
		}
	}
	return nil
}

// AfterPhase2 returns observed, the iptables-save text read right after phase 1 of applying
// cs, as it is once phase 2 has removed the chains cs deletes. Phase 1 only flushes a deleted
// chain, so it is still declared in observed; phase 2 runs -X on it at confirm.
//
// A declaration is dropped only when phase 2 can succeed: the chain is a user chain with no
// rules, and no rule of its table jumps to it. Otherwise the text is left as observed, so a
// chain that phase 2 could not remove stays visible. Every other line is kept byte for byte.
// observed is returned unchanged if it does not parse or cs deletes nothing.
func AfterPhase2(observed string, cs ChangeSet) string {
	gone := map[string]map[string]bool{} // table -> chains to drop
	var rs *Ruleset
	for _, ch := range cs.Changes {
		if ch.Op != OpDelete {
			continue
		}
		if rs == nil {
			var err error
			if rs, err = Parse(observed); err != nil {
				return observed
			}
		}
		c := rs.Lookup(ch.Table, ch.Chain)
		if c == nil || c.Builtin || len(c.Rules) > 0 || referenced(rs.Table(ch.Table), ch.Chain) {
			continue
		}
		if gone[ch.Table] == nil {
			gone[ch.Table] = map[string]bool{}
		}
		gone[ch.Table][ch.Chain] = true
	}
	if len(gone) == 0 {
		return observed
	}
	var b strings.Builder
	table := ""
	for _, line := range strings.SplitAfter(observed, "\n") {
		l := strings.Trim(line, " \t\n")
		switch {
		case strings.HasPrefix(l, "*"):
			table = l[1:]
		case strings.HasPrefix(l, ":"):
			if name, _ := cutWord(l[1:]); gone[table][name] {
				continue
			}
		}
		b.WriteString(line)
	}
	return b.String()
}

// referenced reports whether a rule of t jumps or goes to chain.
func referenced(t *Table, chain string) bool {
	for _, c := range t.Chains {
		for _, r := range c.Rules {
			if name, ok := jumpTarget(effective(r)); ok && name == chain {
				return true
			}
		}
	}
	return false
}
