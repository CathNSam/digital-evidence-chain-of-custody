# Threat Model

## Protected assets (priority order)

1. **Integrity of evidence records** — hash + signature must detect tampering.
2. **Integrity of the audit trail** — HMAC chain (SEQ + PREV link) must detect forged, deleted, or reordered entries.
3. **Authenticity of the signer** — the private key must not be forgeable.
4. **Confidentiality of the PIN** — hashed at rest, never logged.

## Attackers defended against

- A local unprivileged user on the workstation (cannot read `0o600` files owned by the investigator).
- An investigator later trying to retroactively alter records without the private-key passphrase.
- A remote attacker with a copy of the evidence directory but no live workstation access.

## Out of scope

- **Root / Administrator on the workstation** — can read process memory and bypass any user-space protection.
- **An attacker holding both the passphrase AND the private key** — indistinguishable from the legitimate signer; no software can fix this, only an HSM/hardware token.
- **Side-channel / timing attacks** on the bcrypt check.

## Key invariants (enforced in code)

- The audit HMAC key and the private-key passphrase come from **different** sources — one leak does not compromise both.
- Audit lines are chained (SEQ + PREV); deletion or reordering of a line breaks `verify-audit`, not just content edits.
- The PIN check hard-fails and exits if `bcrypt` is absent — no silent bypass.
- PIN lockout state is persisted to disk, so restarting the process does not reset the failed-attempt counter.
- Timestamps are marked `legally_trusted: false` unless a real TSA confirmed them; a token is trusted only after its PKIStatus is *granted* and its messageImprint matches the evidence hash; simulated mode requires explicit opt-in.
- The private-key passphrase is never stored on disk alongside the key.

---

## Memory Hygiene — honest disclaimer

This project **cannot securely erase secrets from memory**, by the nature of the Python runtime.

In CPython, `str` and `bytes` are **immutable**. Code like `pin = "0" * len(pin)` does NOT overwrite the original object — it binds the name to a new object and leaves the old one on the heap until GC reclaims it. `del` decrements a refcount; it does not erase memory. Even `bytearray` does not defend against OS swap, core dumps, `/proc/<pid>/mem`, attached debuggers, or ptrace.

Earlier versions of this tool contained fake "memory-wiping" code that has been removed — removing security theatre is itself an improvement. Secrets live in process memory for the lifetime of the process; the tool relies on (a) prompt process termination, (b) the OS not being compromised (root is out of scope), and (c) `0o600` on the on-disk copies.

If your threat model genuinely requires memory protection, you need a hardware token / HSM / mlocked secure-memory library — that is a different system from this one.
