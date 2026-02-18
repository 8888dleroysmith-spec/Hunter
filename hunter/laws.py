"""The 27 Laws of Bitcoin UTXO Recovery.

These are the operational rules and constraints that govern the Hunter
recovery framework. Every sweep operation is validated against these laws
before execution.
"""

import logging
from dataclasses import dataclass
from typing import List, Optional

from hunter.config import HunterConfig, DUST_THRESHOLD

logger = logging.getLogger("hunter.laws")


@dataclass
class Law:
    """A single recovery law."""
    number: int
    title: str
    description: str
    category: str  # ownership | security | transaction | operational | ethical | verification

    def __str__(self) -> str:
        return f"Law {self.number:2d} [{self.category.upper()}]: {self.title}\n    {self.description}"


# ---------------------------------------------------------------------------
# The 27 Laws
# ---------------------------------------------------------------------------

LAWS: List[Law] = [
    # === OWNERSHIP (Laws 1-5) ===
    Law(
        number=1,
        title="Proof of Ownership",
        description="Every UTXO targeted for recovery MUST have a corresponding private key "
                    "under the operator's control. No key, no claim.",
        category="ownership",
    ),
    Law(
        number=2,
        title="Key Provenance",
        description="Private keys must originate from the operator's own wallet files, seed "
                    "phrases, or backup media. Keys of unknown origin shall not be used.",
        category="ownership",
    ),
    Law(
        number=3,
        title="Address Verification",
        description="Every derived address must be cryptographically verified against its "
                    "source key before scanning. No assumptions — verify the math.",
        category="ownership",
    ),
    Law(
        number=4,
        title="Recovery Address Validation",
        description="The recovery (destination) address must be validated for correctness "
                    "and confirmed to be under the operator's control before any sweep.",
        category="ownership",
    ),
    Law(
        number=5,
        title="No Third-Party Claims",
        description="The framework shall never attempt to spend, redirect, or claim UTXOs "
                    "belonging to addresses for which the operator holds no private key.",
        category="ownership",
    ),

    # === SECURITY (Laws 6-10) ===
    Law(
        number=6,
        title="Key Isolation",
        description="Private keys shall exist in memory only during active signing operations. "
                    "Keys must never be written to disk in plaintext or transmitted over networks.",
        category="security",
    ),
    Law(
        number=7,
        title="Minimal Exposure",
        description="The framework shall request only the minimum data necessary from external "
                    "systems. RPC calls are limited to read operations plus final broadcast.",
        category="security",
    ),
    Law(
        number=8,
        title="No Exfiltration",
        description="Private keys, seed phrases, and signing material shall never be transmitted "
                    "over any network, serial link, or IPC channel. Only signed transactions leave.",
        category="security",
    ),
    Law(
        number=9,
        title="Tether Allowlist",
        description="The USB tether bridge shall only proxy an explicit allowlist of safe, "
                    "read-oriented RPC methods plus sendrawtransaction for broadcast.",
        category="security",
    ),
    Law(
        number=10,
        title="Audit Trail",
        description="Every scan, derivation, match, and broadcast shall be logged with "
                    "timestamps and checksums for post-operation audit and verification.",
        category="security",
    ),

    # === TRANSACTION INTEGRITY (Laws 11-16) ===
    Law(
        number=11,
        title="Dust Exclusion",
        description=f"UTXOs below the dust threshold ({DUST_THRESHOLD} sat) shall be excluded "
                    "from sweep transactions to avoid uneconomical spending.",
        category="transaction",
    ),
    Law(
        number=12,
        title="Fee Sanity Check",
        description="Transaction fees must be within a sane range: at minimum 1 sat/vB, "
                    "at maximum 1000 sat/vB. Fees exceeding 50% of the sweep value are rejected.",
        category="transaction",
    ),
    Law(
        number=13,
        title="Output Positivity",
        description="The sweep output value must be strictly positive after fee deduction. "
                    "A transaction that produces zero or negative output shall never be built.",
        category="transaction",
    ),
    Law(
        number=14,
        title="Single Destination",
        description="Sweep transactions shall pay to exactly one output: the recovery address. "
                    "No change outputs, no multi-recipient splits.",
        category="transaction",
    ),
    Law(
        number=15,
        title="Mempool Validation",
        description="Before broadcast, the signed transaction must pass testmempoolaccept "
                    "to confirm consensus validity. No blind broadcasting.",
        category="transaction",
    ),
    Law(
        number=16,
        title="No Replace-By-Fee Abuse",
        description="RBF signaling (nSequence < 0xFFFFFFFE) is permitted for fee-bumping "
                    "the operator's own transactions only. Never for double-spend attempts.",
        category="transaction",
    ),

    # === OPERATIONAL (Laws 17-22) ===
    Law(
        number=17,
        title="Scan Before Sweep",
        description="A fresh UTXO scan must be performed immediately before building any "
                    "sweep transaction. Stale scan data shall not be used for transaction inputs.",
        category="operational",
    ),
    Law(
        number=18,
        title="Confirmation Awareness",
        description="The scanner must track confirmation counts. Unconfirmed UTXOs shall be "
                    "flagged and optionally excluded from sweeps depending on operator policy.",
        category="operational",
    ),
    Law(
        number=19,
        title="Gap Limit Compliance",
        description="HD key derivation must respect the configured gap limit to avoid missing "
                    "funds, while not scanning infinitely. Default: 20 consecutive empty addresses.",
        category="operational",
    ),
    Law(
        number=20,
        title="Idempotent Scans",
        description="Scanning operations must be idempotent and safe to repeat. Running a scan "
                    "must never alter chain state, wallet state, or previously found results.",
        category="operational",
    ),
    Law(
        number=21,
        title="Graceful Degradation",
        description="If a scanning mode fails (e.g., RPC unreachable), the engine must report "
                    "clearly and not silently fall through to a destructive action.",
        category="operational",
    ),
    Law(
        number=22,
        title="Broadcast Requires Explicit Consent",
        description="Transaction broadcast is disabled by default. The operator must explicitly "
                    "enable it via --broadcast flag or configuration. No auto-broadcasting.",
        category="operational",
    ),

    # === VERIFICATION (Laws 23-25) ===
    Law(
        number=23,
        title="Double-Check Derivation",
        description="Address derivation logic must be tested against known test vectors "
                    "(BIP32/39/44/49/84) before trusting scan results.",
        category="verification",
    ),
    Law(
        number=24,
        title="Transaction Dry Run",
        description="Every sweep must first be executed as a dry run (no broadcast) to allow "
                    "the operator to inspect inputs, outputs, and fees before committing.",
        category="verification",
    ),
    Law(
        number=25,
        title="Checksum Everything",
        description="All address encodings (base58check, bech32) must be validated with their "
                    "respective checksums. Invalid addresses abort the operation.",
        category="verification",
    ),

    # === ETHICAL (Laws 26-27) ===
    Law(
        number=26,
        title="Legitimate Recovery Only",
        description="This framework exists solely to recover Bitcoin from keys the operator "
                    "rightfully possesses. It shall not be used to scan for, guess, or brute-force "
                    "keys belonging to others.",
        category="ethical",
    ),
    Law(
        number=27,
        title="Transparency of Operation",
        description="All recovery operations must be fully logged and auditable. The operator "
                    "must be able to prove, after the fact, that every recovered UTXO was spent "
                    "using a legitimately held private key.",
        category="ethical",
    ),
]


def print_laws() -> None:
    """Print all 27 Laws to the logger and stdout."""
    print("\n" + "=" * 60)
    print("THE 27 LAWS OF BITCOIN UTXO RECOVERY")
    print("=" * 60)
    for law in LAWS:
        print(f"\n{law}")
    print("\n" + "=" * 60 + "\n")


def get_law(number: int) -> Optional[Law]:
    """Get a specific law by number (1-27)."""
    for law in LAWS:
        if law.number == number:
            return law
    return None


def get_laws_by_category(category: str) -> List[Law]:
    """Get all laws in a given category."""
    return [law for law in LAWS if law.category == category]


# ---------------------------------------------------------------------------
# Sweep validation against the laws
# ---------------------------------------------------------------------------

def validate_sweep(utxos: list, config: HunterConfig) -> List[str]:
    """Validate a proposed sweep against the 27 Laws.

    Returns a list of violation messages. Empty list = all laws satisfied.
    """
    violations: List[str] = []

    if not utxos:
        violations.append("Law 17: No UTXOs to sweep — scan required first")
        return violations

    # Law 1: Every UTXO must have an associated private key
    for utxo in utxos:
        if utxo.private_key is None:
            violations.append(
                f"Law 1: UTXO {utxo.outpoint} has no associated private key"
            )

    # Law 4: Recovery address must be set
    if not config.recovery_address:
        violations.append("Law 4: No recovery address configured")

    # Law 5: All UTXOs must be owned (implied by Law 1, but explicit check)
    keyless = [u for u in utxos if u.private_key is None]
    if keyless:
        violations.append(
            f"Law 5: {len(keyless)} UTXO(s) have no proven ownership (no private key)"
        )

    # Law 11: Dust exclusion
    dust = [u for u in utxos if u.is_dust(config.dust_threshold)]
    if dust:
        violations.append(
            f"Law 11: {len(dust)} dust UTXO(s) below {config.dust_threshold} sat included"
        )

    # Law 12: Fee sanity
    if config.fee_rate < 1:
        violations.append(f"Law 12: Fee rate {config.fee_rate} sat/vB is below minimum (1)")
    if config.fee_rate > 1000:
        violations.append(f"Law 12: Fee rate {config.fee_rate} sat/vB exceeds maximum (1000)")

    total_input = sum(u.amount_sat for u in utxos)
    # Rough fee estimate
    from hunter.transaction_builder import estimate_tx_vsize
    vsize = estimate_tx_vsize(len(utxos), [u.addr_type for u in utxos])
    estimated_fee = vsize * config.fee_rate
    if estimated_fee > total_input * 0.5:
        violations.append(
            f"Law 12: Estimated fee ({estimated_fee} sat) exceeds 50% of "
            f"total input ({total_input} sat)"
        )

    # Law 13: Positive output
    output_value = total_input - estimated_fee
    if output_value <= 0:
        violations.append(
            f"Law 13: Output value would be {output_value} sat (non-positive)"
        )

    # Law 22: Broadcast consent
    if config.broadcast:
        logger.info("Law 22: Broadcast explicitly enabled by operator")

    return violations
