<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/logo-dark-bg.svg">
    <img src="assets/branding/logo-light-bg.svg" alt="FileEngine logo" width="160">
  </picture>
</p>

# redaction_manager

> ⚠️ **Scaffold only.** The design is captured and unscheduled; no capability is
> implemented. `/readyz` is red without credentials in the environment, and that
> is the safe direction — with none, nothing can be destroyed.

The application that **destroys approved payloads in the offsite backup**, on
the backup account, with a human in the authorisation path.

Read [`design_documents/PROPOSAL_offsite_redaction.md`](design_documents/PROPOSAL_offsite_redaction.md).

## Why this exists

Erasure destroys a file's version rows, its local bytes and its payload in the
**live** object store, and fails loudly if it cannot. It has no way to reach the
offsite copy: that bucket denies `s3:DeleteObjectVersion` to everything but a
break-glass role, the mirror runs with no `--remove`, and versioning is on — so
every payload ever mirrored is still there.

**That is correct and must not be weakened.** A backup a compromised production
host can delete from is not a backup. So the capability lives here, on the far
side, where the deployment cannot reach it.

The platform's honest position until this is built: an erased file is
**unreachable and unrestorable**, not gone.

## The four properties that govern every change here

1. **No route to the deployment.** Not a queue, not a webhook, not a polled
   bucket. Its input is a file an administrator carried here. A fully
   compromised deployment can produce any request it likes and nobody collects
   it.
2. **Single purpose.** It briefly holds the only credential in the estate that
   can destroy backup history. Every feature that is not redaction is more code
   within reach of that credential.
3. **On demand.** It runs for the operation and stops. Credentials come from
   the environment and end with the process — export them for the operation,
   and do not persist them in a dotfile, in shell history, or in a `.env` that
   outlives the afternoon.
4. **Never unattended** — including execution after the hold period. An
   unattended executor is an automated deletion path with a delay on it.

## Reaching it

Two shapes, chosen explicitly:

| | |
|---|---|
| **Loopback** (default) | The operator reaches it over an SSH tunnel. Not on the network, so there is no network control to get wrong. |
| **Allowlisted** | Bound to an interface, with the firewall admitting only known administrator addresses via `RM_ALLOWED_IPS`. |

**Off-loopback with no allowlist is refused.** It is the one combination never
intended, and it is exactly what a hurried "it wasn't reachable from my laptop"
change produces.

The firewall is the enforcement. The application's own peer check is a second
line, because a firewall rule is a thing someone edits on a Friday — and it
compares the **socket peer**, never `X-Forwarded-For`. There is no proxy in
front of this by design, and trusting a header would let a caller choose the
address that authorises it.

The dependency list is part of this, not incidental to it: `grpcio`, `ldap3`,
`redis` and `psycopg` are absent deliberately, and a test asserts their absence
so "no route to the deployment" is structural rather than aspirational.

## Authentication

**A password is not sufficient**, and the deployment cannot be configured as
though it were. An operator presents a password *and* a device: an authenticator
app (TOTP) or a hardware security key. A single reusable secret can be phished,
reused from another breach, or read over a shoulder, and no length policy
changes that.

| | |
|---|---|
| `totp` | Implemented. Base32 secret of at least 128 bits — the 80-bit secrets some setups still hand out are refused. Codes are **single-use within their window** and skew is one step, not a generous one. |
| `webauthn` | Accepted configuration, **not implemented**. A build configured for it refuses to operate rather than accepting the password alone. |

That last row is the rule the module exists to enforce: **an unimplemented
factor fails closed.** A configuration naming a factor this build cannot verify
must refuse — not skip the step, not log a warning and continue. An operator who
registered a hardware key would reasonably believe it was being checked.

## The procedure it serves

The administration application raises the signal, an administrator confirms with
the end customer, approves, and **carries the request here**. Then: verify each
`erasure_id` against the retained accountability chain, show the volume before
the rows, hold for the cooling period, execute, and prove it — listing every
version of each key and expecting none.

## Known design gaps

- **The return path.** The administrator should carry the completion receipt
  back too; otherwise an automated channel is reintroduced in the other
  direction. Until settled, `ListPendingErasures` cannot tell the truth about
  the whole system.
- **How chain evidence reaches here in a verifiable form.** §4.2 requires
  checking requests against the retained chain, and the meta bucket holds
  database dumps. Verifying a hash chain from a `pg_dump` means loading it
  somewhere — so either this tool loads a dump locally, or the deployment
  exports a purpose-built chain manifest. Not decided.

## Develop

```bash
pip install -e ".[dev]"
cp .env.example .env
pytest src/tests -q
redaction-manager            # loopback review UI; stop it when the operation ends
```

## License

Copyright (C) 2026 James Hickman <james@rationalboxes.com>

Licensed under the **GNU Affero General Public License, version 3 (or later)** —
see [LICENSE](LICENSE).
