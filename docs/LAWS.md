# The 27 Laws of Bitcoin UTXO Recovery

These are the inviolable operational rules governing the Hunter recovery
framework. Every sweep operation is validated against these laws before
execution. Violations block the operation.

---

## Ownership (Laws 1–5)

### Law 1 — Proof of Ownership
Every UTXO targeted for recovery **MUST** have a corresponding private key
under the operator's control. No key, no claim.

### Law 2 — Key Provenance
Private keys must originate from the operator's own wallet files, seed
phrases, or backup media. Keys of unknown origin shall not be used.

### Law 3 — Address Verification
Every derived address must be cryptographically verified against its source
key before scanning. No assumptions — verify the math.

### Law 4 — Recovery Address Validation
The recovery (destination) address must be validated for correctness and
confirmed to be under the operator's control before any sweep.

### Law 5 — No Third-Party Claims
The framework shall never attempt to spend, redirect, or claim UTXOs
belonging to addresses for which the operator holds no private key.

---

## Security (Laws 6–10)

### Law 6 — Key Isolation
Private keys shall exist in memory only during active signing operations.
Keys must never be written to disk in plaintext or transmitted over networks.

### Law 7 — Minimal Exposure
The framework shall request only the minimum data necessary from external
systems. RPC calls are limited to read operations plus final broadcast.

### Law 8 — No Exfiltration
Private keys, seed phrases, and signing material shall never be transmitted
over any network, serial link, or IPC channel. Only signed transactions
leave the signing environment.

### Law 9 — Tether Allowlist
The USB tether bridge shall only proxy an explicit allowlist of safe,
read-oriented RPC methods plus `sendrawtransaction` for broadcast.

### Law 10 — Audit Trail
Every scan, derivation, match, and broadcast shall be logged with timestamps
and checksums for post-operation audit and verification.

---

## Transaction Integrity (Laws 11–16)

### Law 11 — Dust Exclusion
UTXOs below the dust threshold (546 sat) shall be excluded from sweep
transactions to avoid uneconomical spending.

### Law 12 — Fee Sanity Check
Transaction fees must be within a sane range: at minimum 1 sat/vB, at
maximum 1000 sat/vB. Fees exceeding 50% of the sweep value are rejected.

### Law 13 — Output Positivity
The sweep output value must be strictly positive after fee deduction. A
transaction that produces zero or negative output shall never be built.

### Law 14 — Single Destination
Sweep transactions shall pay to exactly one output: the recovery address.
No change outputs, no multi-recipient splits.

### Law 15 — Mempool Validation
Before broadcast, the signed transaction must pass `testmempoolaccept` to
confirm consensus validity. No blind broadcasting.

### Law 16 — No Replace-By-Fee Abuse
RBF signaling (nSequence < 0xFFFFFFFE) is permitted for fee-bumping the
operator's own transactions only. Never for double-spend attempts.

---

## Operational (Laws 17–22)

### Law 17 — Scan Before Sweep
A fresh UTXO scan must be performed immediately before building any sweep
transaction. Stale scan data shall not be used for transaction inputs.

### Law 18 — Confirmation Awareness
The scanner must track confirmation counts. Unconfirmed UTXOs shall be
flagged and optionally excluded from sweeps depending on operator policy.

### Law 19 — Gap Limit Compliance
HD key derivation must respect the configured gap limit to avoid missing
funds, while not scanning infinitely. Default: 20 consecutive empty addresses.

### Law 20 — Idempotent Scans
Scanning operations must be idempotent and safe to repeat. Running a scan
must never alter chain state, wallet state, or previously found results.

### Law 21 — Graceful Degradation
If a scanning mode fails (e.g., RPC unreachable), the engine must report
clearly and not silently fall through to a destructive action.

### Law 22 — Broadcast Requires Explicit Consent
Transaction broadcast is disabled by default. The operator must explicitly
enable it via `--broadcast` flag or configuration. No auto-broadcasting.

---

## Verification (Laws 23–25)

### Law 23 — Double-Check Derivation
Address derivation logic must be tested against known test vectors
(BIP32/39/44/49/84) before trusting scan results.

### Law 24 — Transaction Dry Run
Every sweep must first be executed as a dry run (no broadcast) to allow the
operator to inspect inputs, outputs, and fees before committing.

### Law 25 — Checksum Everything
All address encodings (base58check, bech32) must be validated with their
respective checksums. Invalid addresses abort the operation.

---

## Ethical (Laws 26–27)

### Law 26 — Legitimate Recovery Only
This framework exists solely to recover Bitcoin from keys the operator
rightfully possesses. It shall not be used to scan for, guess, or
brute-force keys belonging to others.

### Law 27 — Transparency of Operation
All recovery operations must be fully logged and auditable. The operator
must be able to prove, after the fact, that every recovered UTXO was spent
using a legitimately held private key.
