# Templates Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Built-in and user rule templates with typed parameters that add rules to a chain of the user's draft.

**Architecture:** Templates live in the existing `templates` table (JSON schema + JSON rule specs). A web-side model (`internal/web/tpl.go`) validates parameter values by type, substitutes placeholders and runs every rule through `rules.ParseRule` + `rules.ValidateRule`. `applyTemplate` inserts the rules into the draft with the draft ops the wizards use. Built-ins are seeded by `web.New`.

**Tech Stack:** Go 1.27, `net/http`, `html/template`, SQLite via `internal/store`.

**Spec:** `docs/superpowers/specs/2026-12-08-templates-design.md` (and ui-ux-spec §4.5).

## Global Constraints

- Only RFC 5737 addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), `example.com`, users `alice`/`bob` in code, tests and docs.
- No shell, no string-built commands: template output is parsed by `internal/rules`, never executed.
- Templates only change the draft; nothing is applied.
- Roles: viewers see `/templates`; operators and admins use, create, edit and delete.
- Tool-owned chains are a valid target only while their owner is unlocked (`liveState.editable`).
- Parameter names `^[a-z][a-z0-9_]{0,31}$`; types exactly `cidr`, `port`, `iface`, `text`.
- Placeholder syntax `{{name}}`; `text` values are inserted wrapped in double quotes.
- Commits: Conventional Commits, identity `sil3ntcor3 <11862945+sil3ntcor3@users.noreply.github.com>`, trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Verify with `scripts/dev.sh go test ./...` and `scripts/dev.sh golangci-lint run` (lint must report 0 issues).

## Review Focus

1. A parameter value containing `"`, `\`, a newline or `{{` must be rejected before substitution (Task 2 test `TestParamValues`).
2. A placeholder used twice in one rule, or in several rules, is substituted everywhere (Task 2 test `TestRenderTemplate`).
3. A target chain that is tool-owned and locked, deleted in the draft, or in another table is refused with a message, not a 500 (Task 4 test `TestApplyTemplateRefuses`).
4. "Before rule N" beyond the chain's length is an error naming the chain's rule count, not a silent append (Task 4).
5. A future built-in whose name a user template already has must not overwrite that user template (Task 1 test).

---

### Task 1: Store — safe built-in seeding

**Files:**
- Modify: `internal/store/templates.go` (`UpsertBuiltinTemplate`, new `PruneBuiltinTemplates`)
- Test: `internal/store/repos_test.go` (`TestTemplates` or a new `TestBuiltinSeeding`)

**Interfaces:**
- Produces: `func (s *Store) UpsertBuiltinTemplate(ctx, t Template) error` now returns `ErrNameTaken` when a user template holds the name (the `ON CONFLICT ... DO UPDATE ... WHERE templates.builtin = 1` updates nothing; detect it via `RowsAffected() == 0`).
- Produces: `func (s *Store) PruneBuiltinTemplates(ctx context.Context, keep []string) error` deletes `builtin = 1` rows whose name is not in `keep`.

- [ ] **Step 1: Failing tests:** create user template "Web server"; `UpsertBuiltinTemplate({Name:"Web server"})` → `errors.Is(err, ErrNameTaken)` and the user row still has `Builtin == false`. Seed built-ins "A", "B"; `PruneBuiltinTemplates(ctx, []string{"A"})` → list has "A" and the user template, not "B".
- [ ] **Step 2:** Run `scripts/dev.sh go test ./internal/store/ -run Template` → FAIL.
- [ ] **Step 3:** Implement both.
- [ ] **Step 4:** Run again → PASS.
- [ ] **Step 5:** Commit `feat(store): never let a built-in template take over a user template`.

### Task 2: Template model, parameter types and rendering

**Files:**
- Create: `internal/web/tpl.go`, `internal/web/tpl_test.go`

**Interfaces:**
- Produces:
  ```go
  type tplParam struct{ Name, Type, Label, Default string }          // json: name,type,label,default
  type tplSchema struct{ Table, Chain, Policy string; Params []tplParam } // json: table,chain,policy,params
  type ruleTemplate struct {
      ID int64; Name, Description string; Builtin bool
      Schema tplSchema; Rules []string // specs without "-A CHAIN", with {{name}}
  }
  var paramTypes = []string{"cidr", "port", "iface", "text"}
  func templateFromStore(t store.Template) (ruleTemplate, error)
  func (t ruleTemplate) toStore() (store.Template, error)
  func checkParamValue(typ, v string) error
  func (t ruleTemplate) render(values map[string]string, chain string) ([]*rules.Rule, []fieldErr)
  func (t ruleTemplate) check() []fieldErr
  func builtinOf(table, chain string) string // "INPUT" for INPUT or RW-INPUT in that table's built-ins, else ""
  ```
- `fieldErr.Field` is `"p_<name>"` for a parameter value, `"rule_<n>"` (1-based) for a rule line, or a schema field name (`name`, `table`, `chain`, `policy`, `params`).

- [ ] **Step 1: Failing tests:**
  - `TestParamValues`: valid — cidr `192.0.2.1`, `198.51.100.0/24`; port `22`, `8000:8100`; iface `eth0`, `wg0`; text `admin lan`. Invalid — cidr `192.0.2.0/33`, `example.com`, `::1`; port `0`, `65536`, `90:80`, `80,443`; iface `eth0 -j ACCEPT`, 16 chars; text `a"b`, `a\b`, `a\nb`, `{{x}}`, empty.
  - `TestRenderTemplate`: template `filter`, rules `-s {{subnet}} -p tcp -m tcp --dport {{port}} -m comment --comment {{note}} -j ACCEPT` and `-p tcp -m tcp --dport {{port}} -j DROP`; values subnet `198.51.100.0/24`, port `9473`, note `admin lan` → rendered (`rules.RenderRule`) lines `-s 198.51.100.0/24 -p tcp -m tcp --dport 9473 -m comment --comment "admin lan" -j ACCEPT` and `-p tcp -m tcp --dport 9473 -j DROP`. Empty value with empty default → error on `p_subnet`. Default used when the value is empty.
  - `TestTemplateCheck`: errors for an undeclared placeholder, a declared-but-unused parameter, a bad parameter name (`Port`), an unknown type, a duplicate name, a rule that does not parse with sample values, `policy` set when `builtinOf(table, chain) == ""`, table `security`, `{{` without a valid placeholder, a text placeholder written inside quotes (`"{{note}}"`), empty rules.
  - `TestTemplateStoreRoundTrip`: `toStore` then `templateFromStore` gives the same value.
- [ ] **Step 2:** Run `scripts/dev.sh go test ./internal/web/ -run 'Param|Template'` → FAIL.
- [ ] **Step 3:** Implement. Value checks reuse `reAddr` + `netip`, `reIface`, `reComment` from `ruleform.go`; port is `^[0-9]{1,5}(:[0-9]{1,5})?$` with 1–65535 and lo ≤ hi. `render` validates each value, substitutes (`text` quoted), then `rules.ParseRule` and `rules.ValidateRule(table, chain, r)`. `check` renders with sample values (cidr `192.0.2.1`, port `1`, iface `eth0`, text `sample`) against `t.Schema.Chain`.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(web): template model with typed parameters`.

### Task 3: Built-in templates and seeding

**Files:**
- Create: `internal/web/tpl_builtin.go`, add tests to `internal/web/tpl_test.go`
- Modify: `internal/web/server.go` (`New` calls `s.seedTemplates(context.Background())`, logging failures with `s.Log.Warn`, never failing start-up)

**Interfaces:**
- Consumes: `ruleTemplate`, `check()` (Task 2); `UpsertBuiltinTemplate`, `PruneBuiltinTemplates` (Task 1).
- Produces: `func builtinTemplates(uiPort string) []ruleTemplate`, `func (s *Server) seedTemplates(ctx context.Context) error`. `uiPort` is the port of `s.Cfg.Listen`, `"9473"` when it can't be split.

Built-ins (all `table: filter`, `chain: RW-INPUT`), exact names:
1. `Baseline host` — params `admin_subnet` cidr (label "Admin subnet"), `ssh_port` port default `22`; rules `-i lo -j ACCEPT`; `-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`; `-p icmp -m icmp --icmp-type 8 -m limit --limit 5/sec --limit-burst 10 -j ACCEPT`; `-s {{admin_subnet}} -p tcp -m tcp --dport {{ssh_port}} -j ACCEPT`; policy `DROP`.
2. `Restrict the rulewarden UI to a subnet` — `subnet` cidr, `ui_port` port default uiPort; `-s {{subnet}} -p tcp -m tcp --dport {{ui_port}} -j ACCEPT`; `-p tcp -m tcp --dport {{ui_port}} -j DROP`.
3. `Web server` — no params; `-p tcp -m tcp --dport 80 -j ACCEPT`; `-p tcp -m tcp --dport 443 -j ACCEPT`.
4. `WireGuard endpoint` — `port` port default `51820`; `-p udp -m udp --dport {{port}} -j ACCEPT`.
5. `Log and drop` — `prefix` text default `rw-drop: `; `-m limit --limit 5/min --limit-burst 10 -j LOG --log-prefix {{prefix}}`; `-j DROP`. Its description says the DROP ends evaluation for everything not accepted before it, and in RW-INPUT that is before INPUT's own later rules (Docker's, loopback).

Each description is one or two plain sentences.

- [ ] **Step 1: Failing tests:** `TestBuiltinTemplates`: each built-in has empty `check()`; `Baseline host` rendered with `admin_subnet=198.51.100.0/24` gives the four canonical lines (take the exact strings from `rules.RenderRule`, then pin them); the UI template's `ui_port` default equals the argument. `TestSeedTemplates` (harness from `handlers_test.go`): after `newHarness`, the store lists the five built-ins; a user template named `Web server` created first is left untouched by a second `seedTemplates`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. If the parser canonicalises `5/sec` differently, adjust the spec string to the canonical form so the stored rule matches what `RenderRule` prints.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(web): ship five built-in templates`.

### Task 4: Adding a template's rules to the draft

**Files:**
- Modify: `internal/web/tpl.go`; tests in `internal/web/tpl_test.go`

**Interfaces:**
- Consumes: `ensureManaged`, `InsertRule`, `SetPolicy`, `DraftChain`, `liveState.editable`, `rules.Owner`.
- Produces:
  ```go
  type tplTarget struct {
      Table, Chain string
      Pos          int    // 0 top, -1 bottom, N>0 before rule N (1-based)
      Policy       string // "" leaves the policy alone
  }
  func applyTemplate(base *rules.Ruleset, cs *rules.ChangeSet, view *rules.Ruleset,
      editable func(rules.Owner) bool, tgt tplTarget, rs []*rules.Rule) ([]string, error)
  ```
  Returns notes like `applyWizard`. `view` is the classified draft ruleset; a missing chain is created (with hook) only when `builtinOf(table, chain)` returns a built-in and the chain name has the managed prefix; otherwise it must exist in `view`. Rules keep their order. `Policy` is set on `builtinOf(table, chain)`.

- [ ] **Step 1: Failing tests:** on `classifiedRS(t, fixture)`:
  - `TestApplyTemplate`: bottom of RW-INPUT appends in order; top inserts both at 0,1 in order; before rule 1 equals top; a missing `RW-OUTPUT` is created and hooked (notes mention both); `Policy: "DROP"` sets INPUT's policy in the draft.
  - `TestApplyTemplateRefuses`: target `DOCKER` with `editable` returning false → error containing "locked"; a chain not in `view` and not managed → error; `Pos` 99 on a 2-rule chain → error containing "2 rules".
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(web): add a template's rules to the draft`.

### Task 5: Audit event types

**Files:**
- Modify: `internal/audit/types.go`, the audit types test (count 32 → 35), `internal/web/templates/audit.html` (category list gets `template`)

**Interfaces:**
- Produces: `audit.TemplateCreated = "template.created"`, `audit.TemplateUpdated = "template.updated"`, `audit.TemplateDeleted = "template.deleted"`, all in `allTypes`.

- [ ] **Step 1:** Update the count test to 35 and add `CategoryTypes("template")` length 3 → FAIL.
- [ ] **Step 2:** Add the types → PASS.
- [ ] **Step 3:** Commit `feat(audit): template event types`.

### Task 6: Pages and handlers

**Files:**
- Create: `internal/web/h_templates.go`, `internal/web/templates/templates.html`, `template_use.html`, `template_edit.html`, `internal/web/tpl_pages_test.go`
- Modify: `internal/web/server.go` (routes), `templates/layout.html` (nav "Templates" after "Wizards"), `templates/chain.html` ("Template" button next to "+ Add rule" linking `/templates?table=&chain=`; a checkbox per rule row with an Index, `form="save-tpl"`, and a "Save selected as template" GET form to `/templates/new`)

Routes (`v` viewer, `o` operator, as in `routes`):
- `GET /templates` (v) list; keeps `table`/`chain` query on the Use links.
- `GET /templates/new` (o): prefill from `?table=&chain=&rule=N...` (rule specs via `rules.RenderRule` of the draft chain's rules, chain from the query) or `?from=<id>` (duplicate, name `"<name> (copy)"`).
- `POST /templates` (o) create; `GET /templates/{id}/edit`, `POST /templates/{id}` (o) update (built-ins → 403 page "Built-in templates are read-only. Duplicate it to change it."); `POST /templates/{id}/delete` (o).
- `GET`/`POST /templates/{id}/use` (o): fields `p_<name>`, `chain`, `pos` (`top`, `bottom`, `before`) + `before_n`, `policy=1`, `do=preview|add`. Preview mirrors `wizardForm`: clone `cs.Changes`, `applyTemplate`, then `classifyDraft` issues; `add` saves and redirects to the chain with flash `"<name>: N rules added to your draft."`.

Edit form fields: `name`, `description`, `table`, `chain`, `policy` (`""`, `ACCEPT`, `DROP`), `rules` (textarea, one spec per line, blank lines ignored), and parameter rows `param_name`, `param_type`, `param_label`, `param_default` (existing rows plus 3 blank; rows with an empty name are ignored). Errors re-render with status 422 and field messages from `check()`. Audit on create/update/delete with target = template name and details `{"id": id}`.

Use page chain choices: the editable chains of the template's table in the draft view, plus the template's default chain even if it does not exist yet (it will be created).

- [ ] **Step 1: Failing tests** (`newHarness`, follow `TestWizardPages`):
  - viewer: `GET /templates` 200 lists `Baseline host`; `GET /templates/1/use` 403.
  - operator: `POST /templates/{baseline}/use` with `p_admin_subnet=198.51.100.0/24`, `do=preview` → 200 and body contains `--dport 22`; `do=add` → 303, then the draft's RW-INPUT has 4 rules and INPUT policy DROP; with `policy` unset the policy is unchanged.
  - create from the chain page: `GET /templates/new?table=filter&chain=RW-INPUT&rule=1` prefills the line; `POST /templates` with an undeclared `{{x}}` → 422 mentioning `x`; a valid one → 303, audit has `template.created`; edit it → `template.updated`; delete → `template.deleted`; editing a built-in → 403.
  - duplicate: `GET /templates/new?from=<baseline id>` shows `Baseline host (copy)`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement handlers and templates, matching the wizard page's markup (fieldsets, `.errors` block, preview table, `actions` div).
- [ ] **Step 4:** Run `scripts/dev.sh go test ./internal/web/` → PASS.
- [ ] **Step 5:** Commit `feat(web): template pages, use and save-as-template`.

### Task 7: Docs, lint, coverage, PR

**Files:**
- Modify: `docs/ui/ui-ux-spec.md` §4.5 ("As built" paragraph), `README.md` (feature list), `CHANGELOG.md` (Unreleased → Added), `docs/threat-model.md` (template parameters under the input-validation threat: typed values, no quotes, parsed by `internal/rules`).

- [ ] **Step 1:** Update the docs.
- [ ] **Step 2:** `scripts/dev.sh golangci-lint run` → `0 issues`; `scripts/dev.sh go test ./...` → all ok; `scripts/dev.sh go test -cover ./internal/web/` and report coverage of `tpl.go` (target ≥ 85%).
- [ ] **Step 3:** Commit `docs: templates`, push `feat/templates`, open the PR against `main` with a test plan, body ending in the Claude Code line.
