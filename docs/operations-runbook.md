# Operations runbook

> **Status:** outline written during design. The lockout recovery procedure below is part of
> the design and is tested in Phase 2. The other sections are completed in Phase 3.

## 1. Recovering from a lockout without the UI

You have console access (physical, IPMI, or your hypervisor's console) or a still-open SSH session.

**First, wait.** If the lockout was caused by an apply that wasn't confirmed, the executor rolls
it back automatically when the timer expires (60 seconds by default).

**If you are still locked out**, use the steps below, in order from least to most invasive.

### 1.1 Disable all of rulewarden's rules immediately (the "unhook")

rulewarden's rules hang off one jump rule per built-in chain. Removing the jump disables them
without touching Docker or anything else:

```bash
sudo iptables -D INPUT -j RW-INPUT          # repeat with -t nat / -t mangle / -t raw as needed
sudo iptables -D DOCKER-USER -j RW-FORWARD  # or: sudo iptables -D FORWARD -j RW-FORWARD
sudo iptables -S INPUT | head -3            # check the policy
sudo iptables -P INPUT ACCEPT               # only if rulewarden had set a DROP policy
```

### 1.2 Roll back a pending apply from the CLI

```bash
docker compose run --rm rulewarden-executor rollback-pending
```

### 1.3 Stop rulewarden from re-applying on start

The executor re-applies the last **confirmed** state when it starts. If that state is the
problem:

```bash
docker compose stop rulewarden-executor
# Edit or remove the persisted state, then restore manually as needed:
sudo mv /etc/iptables/rules.v4 /etc/iptables/rules.v4.disabled
```

### 1.4 Never do this on a Docker host

- `iptables -F` (flushes Docker's rules too; recover with `sudo systemctl restart docker`)
- `netfilter-persistent save` (writes Docker's rules into the boot file)
- `netfilter-persistent reload` (flushes whole tables, including Docker's)

## 2. Install (Phase 3)

## 3. Upgrade (Phase 3)

## 4. Backup and restore (Phase 3)

## 5. Health checks and logs (Phase 3)
