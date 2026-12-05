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
docker compose run --rm executor rollback-pending
```

### 1.3 Keep a bad confirmed state from coming back

A **confirmed** state comes back in two ways:

- **At boot**, from `/etc/iptables/rules.v4` (netfilter-persistent). Move the file aside so the
  next boot starts without it:

  ```bash
  sudo mv /etc/iptables/rules.v4 /etc/iptables/rules.v4.disabled
  ```

- **When the executor starts**, but only if rulewarden's `RW-*` chains are **entirely
  missing** (for example after a reboot without the boot file). Any other difference is
  shown as drift and never re-applied automatically. The unhook in 1.1 leaves the chains in
  place, so it survives an executor restart. If you flushed everything instead, stop the
  executor before it can restore:

  ```bash
  docker compose stop executor
  ```

Once you can reach the UI again, fix the rules there, or adopt the current state on the Drift
page. Either way the boot file is rewritten from the new confirmed state.

### 1.4 Never do this on a Docker host

- `iptables -F` (flushes Docker's rules too; recover with `sudo systemctl restart docker`)
- `netfilter-persistent save` (writes Docker's rules into the boot file; the UI flags it and
  an admin can rewrite the file in Settings → Persistence)
- `netfilter-persistent reload` (flushes whole tables, including Docker's)

## 2. Install (Phase 3)

## 3. Upgrade (Phase 3)

## 4. Backup and restore (Phase 3)

## 5. Health checks and logs (Phase 3)
