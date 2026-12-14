# rulewarden

**A safe-by-default web UI for managing IPv4 iptables rules on a single Linux host.**

rulewarden is for homelab operators and small teams who want to view and change a host
firewall without SSH-ing in and typing `iptables` commands by hand. Every change goes through
a staged draft, a rule-level diff, validation, an atomic apply and an automatic rollback
timer, so a bad rule can't permanently lock you out.

> **Status: pre-release (0.9.x).** Working end to end, but not yet production-hardened.
> Images are published to Docker Hub as `sil3ntcor3/rulewarden` and
> `sil3ntcor3/rulewarden-executor`: each release as its version (the newest is
> [0.9.1](https://github.com/sil3ntcor3/rulewarden/releases/tag/v0.9.1)) and as `latest`, and
> `edge` follows `main`. Try it only on a host you can reach from a console. See
> [`docs/`](docs/) for the design and the [CHANGELOG](CHANGELOG.md) for what each release holds.

## Features

- Browse the filter, nat, mangle and raw tables, including chains, policies, counters and rule order.
- Create, edit, delete and reorder rules in a staged draft, and review a diff before applying.
- Use named [IP sets](#ip-sets) for individual hosts, lists of IPv4 networks or groups of
  address sets. Edit membership once to update every rule that uses the set.
- Apply atomically with `iptables-restore`. A **backend-owned rollback timer** restores the
  previous rules if you don't confirm, even if your browser or network connection is gone.
- Lockout protection for SSH, the UI's own port and your current source IP.
- Wizards for common tasks: allow a port or service, block an address or range, port forward
  (DNAT) and NAT/masquerade. They create rulewarden's chains and hooks as needed and add the
  rules to your draft.
- Templates: five built-ins (baseline host, restrict the UI to a subnet, web server, WireGuard
  endpoint, log and drop) and your own, saved from selected rules with typed `{{placeholders}}`.
  Fill in the values, preview the rules and add them to any editable chain of your draft.
- Versioned change history with one-click revert, plus drift detection. Hooks that Docker or
  another tool pushes down or copies are put back first automatically (audited, with a
  backoff and a **Repair now** button). A hook deleted outright, as the emergency unhook does,
  waits for Repair now.
- Import an `iptables-save` file into a draft (other tools' chains skipped unless unlocked),
  and export the live ruleset, a draft or any version, in full or only the persistable part.
- Edit **any** iptables chain. Rules owned by Docker, ufw and other tools are locked by
  default. An admin can unlock them per owner, and edits to them come with impact analysis
  (for example "this breaks forwarding to your containers"). Native nftables tables from other
  software (VPN clients, firewalld) are shown read-only. A Coexistence page explains Docker,
  ufw, firewalld, native tables and other tools, and while ufw or firewalld is active an admin
  must acknowledge it before changes can be applied.
- Local users with Argon2id passwords, optional TOTP 2FA, admin, operator and viewer roles,
  and a tamper-evident audit log.
- User management for admins, with adjustable session and lockout limits and one step-up
  re-authentication window for sensitive changes.
- A hash-chained audit log with actor and date filters, a verified-chain status and NDJSON
  export, optional forwarding to a syslog server (udp, tcp or tls), `rulewarden verify-audit`
  to check a remote copy, and `rulewarden recover` to get an admin back into the UI.

## Security warning

Managing the host firewall from a container requires host networking and `CAP_NET_ADMIN`.
**Anyone who can apply rules in rulewarden effectively controls the host's network stack.**
Expose the UI only to trusted networks, enable 2FA, and read [SECURITY.md](SECURITY.md) and
the threat model in [`docs/`](docs/) before deploying.

## Quick start

You need Docker with Compose on an Ubuntu or Debian host.

### From Docker Hub

No build step. Pin a release, both the compose files (the clone) and the images (`.env`), so an
upgrade happens only when you change it. The example uses 0.9.1, the newest release. To run
`edge` instead, omit `--branch v0.9.1` and replace `0.9.1` with `edge` in the `sed` command.
The 0.9.1 example predates [IP sets](#ip-sets).

```bash
git clone --branch v0.9.1 https://github.com/sil3ntcor3/rulewarden.git && cd rulewarden
cp .env.example .env        # then set RULEWARDEN_SECRET_KEY (openssl rand -base64 32) and RULEWARDEN_LISTEN
sed -i 's/^RULEWARDEN_VERSION=.*/RULEWARDEN_VERSION=0.9.1/' .env
docker compose up -d
docker compose logs web | grep setup_token
```

### From source

```bash
git clone https://github.com/sil3ntcor3/rulewarden.git && cd rulewarden
docker build --target executor -t sil3ntcor3/rulewarden-executor:dev .
docker build --target web -t sil3ntcor3/rulewarden:dev .
cp .env.example .env        # then set RULEWARDEN_SECRET_KEY (openssl rand -base64 32) and RULEWARDEN_LISTEN
sed -i 's/^RULEWARDEN_VERSION=.*/RULEWARDEN_VERSION=dev/' .env
docker compose up -d
docker compose logs web | grep setup_token
```

Either way, every later `docker compose` command reads `RULEWARDEN_VERSION` from `.env`, so it
uses the same images. Open `https://<RULEWARDEN_LISTEN>/setup`, check the certificate
fingerprint printed in the log, enter the setup token and create the first admin. Every apply
rolls back automatically unless you confirm it. If you ever lose access, run
`docker compose run --rm executor rollback-pending` from a console (see the
[operations runbook](docs/operations-runbook.md)). The same runbook covers
[upgrading](docs/operations-runbook.md#5-upgrade) and
[backup and restore](docs/operations-runbook.md#6-backup-and-restore).

### Persistence across reboots

Confirmed rules survive a reboot through the standard `netfilter-persistent` package. Install
it once, preseeded so the installer does **not** save the current ruleset (which includes
Docker's rules):

```bash
echo "iptables-persistent iptables-persistent/autosave_v4 boolean false" | sudo debconf-set-selections
echo "iptables-persistent iptables-persistent/autosave_v6 boolean false" | sudo debconf-set-selections
sudo apt-get install -y iptables-persistent
```

On Ubuntu the package conflicts with `ufw`, so installing it removes ufw. A disabled ufw is
removed without touching the ruleset, and its settings in `/etc/ufw` are kept. If ufw is
enabled, decide first: rulewarden then manages the host firewall in its place. Check with
`sudo apt-get -s install iptables-persistent` before installing.

After each confirm, the executor writes rulewarden's and unowned rules and the built-in
policies to `/etc/iptables/rules.v4`, which loads early in boot. Other tools' rules are never
written, because Docker and ufw rebuild their own. Never run `netfilter-persistent save` or
`reload` on a Docker host: the UI warns if the file was changed and can rewrite it. Without the
package, the UI warns that changes will not survive a reboot, and the executor restores the
last confirmed state when it starts and finds rulewarden's chains missing. Set
`RULEWARDEN_PERSIST=none` to never write the boot file.

### IP sets

**Already see the IP sets page?** You can keep your current images and follow steps 1–3
below. Operators can save a draft while resolving [setup warnings](#troubleshoot-ip-set-warnings).
If you're upgrading from an older build or missing files, follow the
[existing installation steps](docs/operations-runbook.md#52-enable-ip-sets-on-an-existing-installation).

For a new install, use [Docker Hub's `edge` images](#from-docker-hub), a
[tagged release](CHANGELOG.md) that lists IP sets, or a [source build](#from-source).
Match both images, the Compose files and the boot helper to the same version.
The executor includes `ipset`. The host kernel must support
`ip_set`, `ip_set_hash_net`, `ip_set_list_set` and `xt_set`.

Run these commands on the **Linux host**, from the directory containing `.env` and
`docker-compose.yml`. On a running installation, check the backend and persistence
settings first with `docker compose exec executor rulewarden-executor status`.

#### 1. Enable set matching

On **nft**, the iptables set matcher opens a raw socket. Add the
[ipset override](docker-compose.ipset.yml) to `.env` to give only the executor
`NET_RAW`. Use this line if you have no other overrides.

```dotenv
COMPOSE_FILE=docker-compose.yml:docker-compose.ipset.yml
```

If you use other [Compose files](https://docs.docker.com/compose/how-tos/environment-variables/envvars/#compose_file),
keep them in the same list, including any previously automatic `docker-compose.override.yml`.
Include the ipset file in commands that pass explicit `-f` flags too. On **legacy**,
use the [legacy override](docs/operations-runbook.md#44-host-settings-in-env), which
already grants `NET_RAW`. Keep the appropriate override enabled while you have managed sets.

#### 2. Install the boot plugin

This step is required when the host loads rules through `netfilter-persistent` on either
backend. If `persist_mode` is `none`, skip it. If you want boot persistence and
`persist_detected` is false, first follow [Persistence across reboots](#persistence-across-reboots),
including the check for conflicts with ufw. Then install the host package and helper.

```bash
sudo apt-get install -y ipset
sudo install -m 0755 scripts/12-rulewarden-ipset /usr/share/netfilter-persistent/plugins.d/12-rulewarden-ipset
```

The [boot plugin](scripts/12-rulewarden-ipset) creates the sets from comments in
`/etc/iptables/rules.v4` before `15-ip4tables` restores rules that reference them.
Use rulewarden's export to preserve these comments. A plain `iptables-save` omits them.
Without boot persistence, the executor can restore missing confirmed state on startup,
leaving a gap before the container starts.

#### 3. Apply the configuration and verify

Confirm or roll back any pending apply first. [Compose up](https://docs.docker.com/reference/cli/docker/compose/up/)
recreates the executor when its permissions change. A [restart](https://docs.docker.com/reference/cli/docker/compose/restart/)
alone keeps the old configuration.

```bash
docker compose config --quiet
docker compose up -d
docker compose ps
docker inspect --format '{{json .HostConfig.CapAdd}}' "$(docker compose ps -q executor)"
docker compose exec -T executor grep '^CapEff:' /proc/1/status
docker compose exec -T executor ipset list -name
```

Wait for both services to be healthy. Expect `NET_ADMIN` and `NET_RAW` on the executor.
With the supplied overrides those two effective capabilities give `CapEff: 0000000000003000`.
An empty set list is normal on a new host. Reload **IP sets** and check that the setup
warnings have cleared. For boot persistence,
[verify the plugin and a confirmed set across a reboot](docs/operations-runbook.md#46-verify-ip-set-persistence).

#### Troubleshoot IP set warnings

| Warning | What to check |
| --- | --- |
| **IP set matches need NET_RAW** | Listing sets can succeed without this capability. Check the active backend, `COMPOSE_FILE` and any `-f` flags in [step 1](#1-enable-set-matching). After resolving any pending apply, run `docker compose up -d --force-recreate executor` and repeat the checks in step 3. |
| **Install the 12-rulewarden-ipset boot plugin** | Repeat [step 2](#2-install-the-boot-plugin) on the host. Check the filename, executable permission and [executor mount](docs/operations-runbook.md#46-verify-ip-set-persistence). Installing `ipset` alone leaves the plugin missing. |
| **Cannot list IP sets** | Run `docker compose exec -T executor ipset list -name` to see the error. For a missing executable, check the executor image version. For a kernel error, check the host's ipset module support and `docker compose logs executor`. |

#### Manage hosts and groups

Reserve `RWSET-` for rulewarden. It treats existing sets with matching names as its own.
Keep other tools and external lists out of that namespace. Other set names appear read-only.

1. Open **IP sets → New address set**. Name a host `laptop` and enter `192.0.2.10`, or
   paste addresses and networks such as `198.51.100.0/24`, separated by commas or lines.
   Save to draft.
2. Optionally choose **New group** and select the address sets to combine. A group
   matches any address in its member sets. An empty set matches nothing.
3. Choose a set or group under **Source** or **Destination** in the rule editor.
   Review the draft, apply, test access and confirm. New sets and their rules can be
   applied together.
4. Use **Used by** to check dependencies before editing or deleting a set. Remove
   references before deleting. Apply changes to one already referenced set at a time,
   separately from rule changes. This keeps the live membership switch atomic.

Names are case-sensitive and up to 25 characters before the automatic `RWSET-` prefix.
The limits are 128 sets and 8,192 total members, including group references. Only
static IPv4 hosts and networks (`/1` through `/32`) and one level of groups are
supported. See [ADR-0006](docs/adr/0006-ipset.md) for recovery and ownership details.

## Development

The host needs only Docker; Go runs in a dev container.

```bash
scripts/dev.sh make lint test   # gofmt, vet, golangci-lint, unit tests
scripts/integration.sh          # kernel tests as root in a throwaway network namespace
```

The browser end-to-end suite (`e2e/`) runs only in CI, on a GitHub-hosted runner, because it
changes the host firewall. Do not run it on your own machine; see [`e2e/README.md`](e2e/README.md).

## Scope

- IPv4 iptables only, using either the `nf_tables` or the legacy backend, matched to the host.
- Ubuntu and Debian family hosts, deployed with Docker Compose.
- ip6tables and native nftables management are possible future work. The design keeps them in mind.

## License

[Apache License 2.0](LICENSE).

rulewarden is an independent project. It is not affiliated with or endorsed by the netfilter
project or netfilter.org.
