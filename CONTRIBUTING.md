# Contributing to rulewarden

Thanks for your interest! rulewarden manages live firewalls, so correctness and safety come
before features.

## Ground rules

- **Discuss first** for anything non-trivial: open an issue describing the problem and the
  approach.
- **Security issues** go through [SECURITY.md](SECURITY.md), not public issues.
- Read [`docs/architecture.md`](docs/architecture.md) and the [ADRs](docs/adr/) before changing
  the apply, rollback, ownership or executor code. Changes to those decisions need a new or
  superseding ADR.

## Workflow

1. Fork the repo or create a feature branch: `feat/…`, `fix/…`, `docs/…`, `chore/…`.
2. Use [Conventional Commits](https://www.conventionalcommits.org/) for messages, for example
   `feat(executor): pre-validate rollback payload` or `fix(ui): keyboard reorder focus`.
3. Open a pull request into `main`. CI must be green: lint, format, unit tests, integration
   tests, CodeQL, dependency review, image build and the Trivy scan.
4. At least one maintainer review is needed. Squash-merge is the default.

## Development

- Go (see `go.mod` for the version), Docker with Compose v2, and Linux for the integration tests.
- `make test` runs the unit tests with the race detector and coverage. No root needed.
- `make test-integration` runs executor tests against the real `iptables` binaries inside a
  **throwaway network namespace** (`sudo unshare --net`). Your host's ruleset is never touched.
- `make lint` runs `gofmt`, `go vet`, `staticcheck`, `golangci-lint` and `govulncheck`.
- **Never** test against your host's live ruleset without a saved baseline and a dead-man switch.
  See the runbook.

## Code standards

- Never build shell commands from strings. Use `exec.Command` with a fixed argv, and pass restore
  payloads on stdin.
- All rule input goes through the typed model and validator in `internal/rules`. Add tests for
  every new option, both accepted and rejected.
- Keep the executor small. New executor operations need an ADR update and threat model review.
- Coverage must stay at 80% or above for `internal/rules`, `internal/diff`, `internal/lockout` and
  the executor apply path.
- UI changes must keep WCAG 2.1 AA contrast and full keyboard operation in both themes.
- Use only placeholder data in fixtures, docs and screenshots: RFC 5737 addresses, `example.com`,
  and no real hostnames.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
