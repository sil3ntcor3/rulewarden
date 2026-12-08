# Templates (ui-ux-spec §4.5): design

## Intent

Reusable, parameterised sets of rules. Built-ins cover the common host setups; operators save
their own from rules they already have. Like the wizards, a template only ever adds to the
draft: the diff, the lockout check and the rollback timer still guard the apply.

## Approaches

1. **One chain per template (picked by the maintainer, 2026-12-08).** A template is an ordered list of
   rule specs for one table. At use time you pick the chain and position. Fits "Add from
   template" on the chain page and "Save as template" from a chain's selected rules; all five
   built-ins fit.
2. Each rule names its own chain, like the wizards. Allows multi-chain templates (WireGuard plus
   NAT), but the insertion position becomes meaningless and saving from several chains is
   awkward.

## Model (stored in the existing `templates` table)

- `params_schema` (JSON object):
  `{"table":"filter","chain":"RW-INPUT","policy":"DROP","params":[{"name":"subnet","type":"cidr","label":"Admin subnet","default":""}]}`
  - `table` filter, nat, mangle or raw. `chain` is the default target chain. When the target
    is rulewarden's chain for a built-in (RW-INPUT), it is created and hooked like the wizards
    do (`ensureManaged`).
  - `policy` is optional: a policy the template suggests for the built-in chain behind the
    target (INPUT for RW-INPUT or INPUT), shown as a checkbox that is ticked by default and can
    be unticked. It is offered only when the target is a built-in chain or rulewarden's chain
    for one.
  - Parameter names `[a-z][a-z0-9_]{0,31}`; types `cidr` (IPv4 address or subnet), `port`
    (1–65535 or a range `a:b`), `iface` (interface name), `text` (comment-safe text, ≤ 255).
- `rules` (JSON array of strings): rule specs without `-A CHAIN`, with `{{name}}` placeholders,
  e.g. `-s {{subnet}} -p tcp -m tcp --dport {{port}} -j ACCEPT`.

## Rendering a template

1. Each value is validated by its type with the rule editor's strict regexes. No value can
   contain a quote, backslash or newline.
2. Placeholders are substituted; `text` values are inserted quoted.
3. Each resulting spec goes through `rules.ParseRule` and `rules.ValidateRule(table, chain)`,
   exactly like a hand-written rule. Errors point at the parameter or rule line.

Built-ins are seeded when the web service starts. A built-in never takes over a user template
of the same name (that built-in is skipped and a warning is logged), and built-ins the app no
longer ships are removed.

Saving a user template checks that every placeholder is declared, every declared parameter is
used, and every rule parses and validates when the placeholders are filled with sample values of
their type (RFC 5737 addresses).

## Built-ins (seeded at web start-up, refreshed by name, read-only)

| Name | Params | Rules (for RW-INPUT) | Policy |
|---|---|---|---|
| Baseline host | `admin_subnet` cidr, `ssh_port` port = 22 | `-i lo` ACCEPT; ctstate RELATED,ESTABLISHED ACCEPT; ICMP echo-request with `limit 5/s burst 10` ACCEPT; `-s {{admin_subnet}} --dport {{ssh_port}}` ACCEPT | INPUT DROP |
| Restrict the rulewarden UI to a subnet | `subnet` cidr, `ui_port` port = the UI's port | `-s {{subnet}} --dport {{ui_port}}` ACCEPT; `--dport {{ui_port}}` DROP | – |
| Web server | – | tcp 80 ACCEPT; tcp 443 ACCEPT | – |
| WireGuard endpoint | `port` port = 51820 | udp `--dport {{port}}` ACCEPT | – |
| Log and drop | `prefix` text = `rw-drop: ` | `limit 5/min burst 10` LOG `--log-prefix`; DROP | – |

The UI uses host networking, so its traffic meets INPUT, and the UI template works there.
Log and drop warns that its DROP ends the chain's evaluation for everything not accepted before
it; in RW-INPUT that is before INPUT's own later rules (Docker's, loopback).

## Pages (operator and admin; viewers see the list read-only)

- `/templates`: built-ins first, then user templates; each has Use, and user templates also
  have Edit and Delete. Built-ins have "Duplicate", which creates an editable copy.
- `/templates/{id}/use` (also linked from a chain's "Template" button with `?table=&chain=`):
  parameters, target chain (the editable chains of the template's table in the draft view,
  default RW-<builtin>), position (top, bottom or before rule N), the policy checkbox. "Preview"
  shows the exact rules, the chains or hooks the draft gets and the draft's validation issues;
  "Add to draft" saves them. Tool-owned chains are offered only while their owner is unlocked.
- "Save as template" on a chain page: tick rules, then a form prefilled with their specs. You
  replace values with `{{name}}` and declare each parameter (name, type, label, default).
- `/templates/new` and `/templates/{id}/edit`: name, description, table, default chain, policy,
  parameters and the rules, one per line.

## Audit

New types `template.created`, `template.updated` and `template.deleted` (category `template`).
Using a template is a draft change, like a wizard, and is not audited separately.

## Non-goals

- Multi-chain templates, templates that create user chains, sharing templates between hosts
  (import/export covers rules).
- Auto-detecting parameters in saved rules. You mark them yourself.
- Template versioning beyond `updated_at`.

## Left to the builder

The parameter-row UI, the exact help texts and the test layout follow the wizards' patterns.
