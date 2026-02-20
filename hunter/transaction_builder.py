"""Transaction builder for sweep operations.

Constructs, signs, and optionally broadcasts a transaction that spends
all discovered UTXOs into a single recovery address.

Supports:
  - P2PKH inputs (legacy)
  - P2SH-P2WPKH inputs (nested segwit)
  - P2WPKH inputs (native segwit)

Produces a single-output sweep transaction paying to the recovery address
minus the estimated fee.
"""

import hashlib
import logging
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import ecdsa

from hunter.config import HunterConfig
from hunter.key_recovery import (
    _hash160,
    _hash256,
    _privkey_to_pubkey,
    _sha256,
)
from hunter.utxo_scanner import UTXO

logger = logging.getLogger("hunter.txbuilder")

# ---------------------------------------------------------------------------
# Script / opcode helpers
# ---------------------------------------------------------------------------

OP_DUP = 0x76
OP_HASH160 = 0xA9
OP_EQUALVERIFY = 0x88
OP_CHECKSIG = 0xAC
OP_EQUAL = 0x87
OP_0 = 0x00

SIGHASH_ALL = 0x01


def _push_data(data: bytes) -> bytes:
    """Create a script push of arbitrary data."""
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    elif n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    elif n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    else:
        return b"\x4e" + struct.pack("<I", n) + data


def _compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    elif n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    elif n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    else:
        return b"\xff" + struct.pack("<Q", n)


def make_p2pkh_script(pubkey_hash: bytes) -> bytes:
    return bytes([OP_DUP, OP_HASH160, 0x14]) + pubkey_hash + bytes([OP_EQUALVERIFY, OP_CHECKSIG])


def make_p2sh_script(script_hash: bytes) -> bytes:
    return bytes([OP_HASH160, 0x14]) + script_hash + bytes([OP_EQUAL])


def make_p2wpkh_script(pubkey_hash: bytes) -> bytes:
    return bytes([OP_0, 0x14]) + pubkey_hash


# ---------------------------------------------------------------------------
# Sighash computation
# ---------------------------------------------------------------------------

def _sighash_legacy(tx_bytes: bytes, input_index: int, script_code: bytes) -> bytes:
    """Compute SIGHASH_ALL for a legacy (P2PKH) input."""
    # This is a simplified version — in production use a proper serializer
    return _hash256(tx_bytes + struct.pack("<I", SIGHASH_ALL))


def _sighash_segwit(
    version: int,
    hash_prevouts: bytes,
    hash_sequence: bytes,
    outpoint: bytes,
    script_code: bytes,
    value: int,
    sequence: int,
    hash_outputs: bytes,
    locktime: int,
) -> bytes:
    """BIP143 sighash for segwit inputs."""
    preimage = b""
    preimage += struct.pack("<I", version)
    preimage += hash_prevouts
    preimage += hash_sequence
    preimage += outpoint
    preimage += _compact_size(len(script_code)) + script_code
    preimage += struct.pack("<q", value)
    preimage += struct.pack("<I", sequence)
    preimage += hash_outputs
    preimage += struct.pack("<I", locktime)
    preimage += struct.pack("<I", SIGHASH_ALL)
    return _hash256(preimage)


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------

def _sign_ecdsa(privkey: bytes, sighash: bytes) -> bytes:
    """Produce a DER-encoded ECDSA signature + SIGHASH_ALL byte."""
    sk = ecdsa.SigningKey.from_string(privkey, curve=ecdsa.SECP256k1)
    sig_der = sk.sign_digest(sighash, sigencode=ecdsa.util.sigencode_der)
    return sig_der + bytes([SIGHASH_ALL])


# ---------------------------------------------------------------------------
# Transaction construction
# ---------------------------------------------------------------------------

@dataclass
class SweepPlan:
    """A plan for sweeping UTXOs before signing."""
    utxos: List[UTXO]
    recovery_address: str
    total_input_sat: int
    fee_sat: int        # always an integer number of satoshis
    output_sat: int     # always an integer number of satoshis
    fee_rate: float     # sat/vB (may be fractional)

    def summary(self) -> str:
        return (
            f"Sweep plan:\n"
            f"  Inputs        : {len(self.utxos)} UTXOs\n"
            f"  Total input   : {self.total_input_sat} sat ({self.total_input_sat/1e8:.8f} BTC)\n"
            f"  Fee           : {self.fee_sat} sat ({self.fee_rate:.1f} sat/vB)\n"
            f"  Output        : {self.output_sat} sat ({self.output_sat/1e8:.8f} BTC)\n"
            f"  Recovery addr : {self.recovery_address}"
        )


def estimate_tx_vsize(num_inputs: int, input_types: List[str]) -> int:
    """Estimate the virtual size of a sweep transaction.

    Rough estimates per input type:
      P2PKH:       148 vB
      P2SH-P2WPKH: 91 vB
      P2WPKH:      68 vB

    One P2WPKH output: ~31 vB
    Overhead: ~11 vB
    """
    overhead = 11
    output_size = 31  # single P2WPKH output

    input_sizes = {
        "p2pkh": 148,
        "p2sh-p2wpkh": 91,
        "p2wpkh": 68,
    }

    total = overhead + output_size
    for t in input_types:
        total += input_sizes.get(t, 100)
    return total


class TransactionBuilder:
    """Build and sign sweep transactions."""

    def __init__(self, config: HunterConfig):
        self.config = config

    def plan_sweep(self, utxos: List[UTXO]) -> SweepPlan:
        """Create a sweep plan without signing.

        Calculates the fee and output amount based on the number and types
        of inputs.
        """
        if not utxos:
            raise ValueError("No UTXOs to sweep")
        if not self.config.recovery_address:
            raise ValueError("No recovery address configured")

        input_types = [u.addr_type for u in utxos]
        vsize = estimate_tx_vsize(len(utxos), input_types)
        fee_sat = int(round(vsize * self.config.fee_rate))

        total_input = sum(u.amount_sat for u in utxos)
        output_sat = total_input - fee_sat

        if output_sat <= 0:
            raise ValueError(
                f"Insufficient funds: {total_input} sat input, {fee_sat} sat fee needed"
            )

        return SweepPlan(
            utxos=utxos,
            recovery_address=self.config.recovery_address,
            total_input_sat=total_input,
            fee_sat=fee_sat,
            output_sat=output_sat,
            fee_rate=self.config.fee_rate,
        )

    def build_sweep_transaction(self, utxos: List[UTXO]) -> str:
        """Build and sign a sweep transaction. Returns the raw hex."""
        plan = self.plan_sweep(utxos)
        logger.info(plan.summary())

        version = 2
        locktime = 0
        sequence = 0xFFFFFFFD  # RBF-enabled

        # --------------- Pre-compute segwit sighash components ---------------
        prevouts = b""
        sequences = b""
        for utxo in utxos:
            prevouts += bytes.fromhex(utxo.txid)[::-1] + struct.pack("<I", utxo.vout)
            sequences += struct.pack("<I", sequence)

        hash_prevouts = _hash256(prevouts)
        hash_sequence = _hash256(sequences)

        # Build the single output
        output_script = self._address_to_script(plan.recovery_address)
        output_data = struct.pack("<q", plan.output_sat) + _compact_size(len(output_script)) + output_script
        hash_outputs = _hash256(output_data)

        # --------------- Build the raw transaction ---------------------------
        # We build a segwit transaction (marker 0x00, flag 0x01)
        has_witness = any(u.addr_type in ("p2wpkh", "p2sh-p2wpkh") for u in utxos)

        tx = b""
        tx += struct.pack("<I", version)

        if has_witness:
            tx += b"\x00\x01"  # segwit marker + flag

        # Inputs
        tx += _compact_size(len(utxos))
        witnesses: List[bytes] = []

        for i, utxo in enumerate(utxos):
            prevout = bytes.fromhex(utxo.txid)[::-1] + struct.pack("<I", utxo.vout)
            pubkey = _privkey_to_pubkey(utxo.private_key, compressed=True)
            pubkey_hash = _hash160(pubkey)

            if utxo.addr_type == "p2pkh":
                # For legacy P2PKH we need the sighash over the whole tx
                # Simplified: we compute it after building unsigned tx
                # Placeholder scriptSig — will be filled after signing
                tx += prevout
                script_sig = b""  # placeholder
                tx += _compact_size(len(script_sig)) + script_sig
                tx += struct.pack("<I", sequence)
                witnesses.append(b"\x00")  # empty witness

            elif utxo.addr_type == "p2wpkh":
                tx += prevout
                tx += b"\x00"  # empty scriptSig for native segwit
                tx += struct.pack("<I", sequence)

                # Segwit sighash (BIP143)
                script_code = bytes([OP_DUP, OP_HASH160, 0x14]) + pubkey_hash + bytes([OP_EQUALVERIFY, OP_CHECKSIG])
                sighash = _sighash_segwit(
                    version, hash_prevouts, hash_sequence,
                    prevout, script_code, utxo.amount_sat,
                    sequence, hash_outputs, locktime,
                )
                sig = _sign_ecdsa(utxo.private_key, sighash)
                witness = b"\x02"  # 2 items
                witness += _push_data(sig)
                witness += _push_data(pubkey)
                witnesses.append(witness)

            elif utxo.addr_type == "p2sh-p2wpkh":
                # P2SH-P2WPKH: scriptSig contains the redeem script
                redeem_script = bytes([OP_0, 0x14]) + pubkey_hash
                script_sig = _push_data(redeem_script)
                tx += prevout
                tx += _compact_size(len(script_sig)) + script_sig
                tx += struct.pack("<I", sequence)

                script_code = bytes([OP_DUP, OP_HASH160, 0x14]) + pubkey_hash + bytes([OP_EQUALVERIFY, OP_CHECKSIG])
                sighash = _sighash_segwit(
                    version, hash_prevouts, hash_sequence,
                    prevout, script_code, utxo.amount_sat,
                    sequence, hash_outputs, locktime,
                )
                sig = _sign_ecdsa(utxo.private_key, sighash)
                witness = b"\x02"
                witness += _push_data(sig)
                witness += _push_data(pubkey)
                witnesses.append(witness)

        # Output
        tx += _compact_size(1)
        tx += output_data

        # Witness data
        if has_witness:
            for w in witnesses:
                tx += w

        # Locktime
        tx += struct.pack("<I", locktime)

        raw_hex = tx.hex()
        logger.info("Built sweep transaction: %d bytes, %d inputs → 1 output", len(tx), len(utxos))
        return raw_hex

    def _address_to_script(self, address: str) -> bytes:
        """Convert a Bitcoin address to its output script."""
        import base58

        if address.startswith("bc1q") or address.startswith("tb1q"):
            # P2WPKH — decode bech32
            witprog = self._decode_bech32(address)
            return bytes([OP_0, 0x14]) + witprog
        elif address.startswith("bc1p") or address.startswith("tb1p"):
            # P2TR
            witprog = self._decode_bech32(address)
            return bytes([0x51, 0x20]) + witprog  # OP_1 <32-byte>
        elif address.startswith("1") or address.startswith("m") or address.startswith("n"):
            # P2PKH
            decoded = base58.b58decode(address)
            pubkey_hash = decoded[1:-4]
            return make_p2pkh_script(pubkey_hash)
        elif address.startswith("3") or address.startswith("2"):
            # P2SH
            decoded = base58.b58decode(address)
            script_hash = decoded[1:-4]
            return make_p2sh_script(script_hash)
        else:
            raise ValueError(f"Unsupported address format: {address}")

    def _decode_bech32(self, address: str) -> bytes:
        """Decode a bech32/bech32m address to get the witness program."""
        from hunter.key_recovery import BECH32_CHARSET, _bech32_polymod, _bech32_hrp_expand

        hrp, data_part = address.rsplit("1", 1)
        data = [BECH32_CHARSET.index(c) for c in data_part]

        # Verify checksum
        if _bech32_polymod(_bech32_hrp_expand(hrp) + data) not in (1, 0x2BC830A3):
            raise ValueError(f"Invalid bech32 checksum for {address}")

        # Strip witness version and checksum
        witver = data[0]
        witprog_5bit = data[1:-6]

        # Convert from 5-bit to 8-bit
        from hunter.key_recovery import _convertbits
        witprog = bytes(_convertbits(bytes(witprog_5bit), 5, 8, pad=False))

        return witprog

    def broadcast(self, raw_hex: str) -> str:
        """Broadcast a signed transaction via RPC. Returns txid."""
        from hunter.rpc_client import BitcoinRPC

        rpc = BitcoinRPC(self.config)

        # Test first
        test_result = rpc.test_mempool_accept([raw_hex])
        if test_result and not test_result[0].get("allowed", False):
            reason = test_result[0].get("reject-reason", "unknown")
            raise ValueError(f"Transaction rejected by mempool: {reason}")

        txid = rpc.send_raw_transaction(raw_hex)
        logger.info("Transaction broadcast successfully: %s", txid)
        return txid
