"""Raw block file parser.

Reads Bitcoin Core's blk*.dat files directly to perform historical
transaction archaeology — scanning every transaction output for addresses
matching the user's key set.

This is the slowest but most thorough scanning method, useful when the
chainstate is unavailable or you need to find spent outputs for
forensic/accounting purposes.
"""

import hashlib
import logging
import os
import struct
from dataclasses import dataclass
from typing import BinaryIO, Callable, Dict, List, Optional, Set

from hunter.config import HunterConfig, MAINNET_MAGIC, TESTNET_MAGIC
from hunter.key_recovery import DerivedAddress, _hash160, _privkey_to_pubkey

logger = logging.getLogger("hunter.blockparser")


# ---------------------------------------------------------------------------
# Script parsing helpers
# ---------------------------------------------------------------------------

# Standard script templates
OP_DUP = 0x76
OP_HASH160 = 0xA9
OP_EQUALVERIFY = 0x88
OP_CHECKSIG = 0xAC
OP_EQUAL = 0x87
OP_0 = 0x00


def extract_address_hash_from_script(script: bytes) -> Optional[bytes]:
    """Extract the hash160 from standard output scripts.

    Supports:
      P2PKH:       OP_DUP OP_HASH160 <20> <hash> OP_EQUALVERIFY OP_CHECKSIG
      P2SH:        OP_HASH160 <20> <hash> OP_EQUAL
      P2WPKH:      OP_0 <20> <hash>
      P2WSH:       OP_0 <32> <hash>  (returns 32-byte hash)
      P2PK:        <33|65> <pubkey> OP_CHECKSIG  (hashes the pubkey)
    """
    slen = len(script)

    # P2PKH: 25 bytes
    if (slen == 25 and script[0] == OP_DUP and script[1] == OP_HASH160
            and script[2] == 0x14 and script[23] == OP_EQUALVERIFY
            and script[24] == OP_CHECKSIG):
        return script[3:23]

    # P2SH: 23 bytes
    if (slen == 23 and script[0] == OP_HASH160 and script[1] == 0x14
            and script[22] == OP_EQUAL):
        return script[2:22]

    # P2WPKH: 22 bytes
    if slen == 22 and script[0] == OP_0 and script[1] == 0x14:
        return script[2:22]

    # P2WSH: 34 bytes (we still return it for matching)
    if slen == 34 and script[0] == OP_0 and script[1] == 0x20:
        return script[2:34]

    # P2PK compressed: 35 bytes
    if slen == 35 and script[0] == 0x21 and script[34] == OP_CHECKSIG:
        pubkey = script[1:34]
        return _hash160(pubkey)

    # P2PK uncompressed: 67 bytes
    if slen == 67 and script[0] == 0x41 and script[66] == OP_CHECKSIG:
        pubkey = script[1:66]
        return _hash160(pubkey)

    return None


# ---------------------------------------------------------------------------
# Block / transaction deserialization
# ---------------------------------------------------------------------------

def _read_bytes(f: BinaryIO, n: int) -> bytes:
    data = f.read(n)
    if len(data) < n:
        raise EOFError(f"Expected {n} bytes, got {len(data)}")
    return data


def _read_uint32(f: BinaryIO) -> int:
    return struct.unpack("<I", _read_bytes(f, 4))[0]


def _read_uint64(f: BinaryIO) -> int:
    return struct.unpack("<Q", _read_bytes(f, 8))[0]


def _read_compact_size(f: BinaryIO) -> int:
    """Read a Bitcoin compact size unsigned integer."""
    n = struct.unpack("<B", _read_bytes(f, 1))[0]
    if n < 253:
        return n
    elif n == 253:
        return struct.unpack("<H", _read_bytes(f, 2))[0]
    elif n == 254:
        return struct.unpack("<I", _read_bytes(f, 4))[0]
    else:
        return struct.unpack("<Q", _read_bytes(f, 8))[0]


@dataclass
class TxOutput:
    """A parsed transaction output."""
    value: int          # satoshis
    script_pubkey: bytes
    tx_index: int       # index within the transaction
    txid: str = ""


@dataclass
class ParsedTransaction:
    """Minimal parsed transaction — we only need outputs for UTXO matching."""
    txid: str
    outputs: List[TxOutput]


def _hash256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def parse_transaction(f: BinaryIO) -> ParsedTransaction:
    """Parse a single transaction from a file stream."""
    start_pos = f.tell()

    version = _read_bytes(f, 4)

    # Check for segwit marker
    marker = _read_bytes(f, 1)
    has_witness = False
    if marker == b"\x00":
        flag = _read_bytes(f, 1)
        if flag != b"\x01":
            raise ValueError("Invalid segwit flag")
        has_witness = True
    else:
        # Not segwit — the byte we read is part of vin count
        f.seek(f.tell() - 1)

    # Inputs (we skip them but must parse to advance the stream)
    vin_count = _read_compact_size(f)
    for _ in range(vin_count):
        _read_bytes(f, 32)  # prev txid
        _read_bytes(f, 4)   # prev vout
        script_len = _read_compact_size(f)
        _read_bytes(f, script_len)  # scriptSig
        _read_bytes(f, 4)   # sequence

    # Outputs (this is what we care about)
    vout_count = _read_compact_size(f)
    outputs = []
    for i in range(vout_count):
        value = struct.unpack("<q", _read_bytes(f, 8))[0]
        script_len = _read_compact_size(f)
        script = _read_bytes(f, script_len)
        outputs.append(TxOutput(value=value, script_pubkey=script, tx_index=i))

    # Witness data (skip)
    if has_witness:
        for _ in range(vin_count):
            witness_count = _read_compact_size(f)
            for _ in range(witness_count):
                item_len = _read_compact_size(f)
                _read_bytes(f, item_len)

    # Locktime
    _read_bytes(f, 4)

    end_pos = f.tell()

    # Compute txid from the non-witness serialization
    # For simplicity with witness tx, we'd need to reconstruct — use a placeholder
    # In production, you'd serialize without witness and double-SHA256
    # For now, use position-based ID (the scanner matches by address, not txid)
    raw_txid = f"blk_tx_{start_pos:016x}"

    for out in outputs:
        out.txid = raw_txid

    return ParsedTransaction(txid=raw_txid, outputs=outputs)


# ---------------------------------------------------------------------------
# Block file scanner
# ---------------------------------------------------------------------------

class BlockFileScanner:
    """Scan raw blk*.dat files for transaction outputs matching user addresses."""

    def __init__(self, config: HunterConfig):
        self.config = config
        self.magic = MAINNET_MAGIC if config.network == "mainnet" else TESTNET_MAGIC

    def _list_block_files(self) -> List[str]:
        """List all blk*.dat files in sorted order."""
        blocks_dir = self.config.blocks_dir
        if not os.path.isdir(blocks_dir):
            logger.error("Blocks directory not found: %s", blocks_dir)
            return []
        files = sorted(
            f for f in os.listdir(blocks_dir)
            if f.startswith("blk") and f.endswith(".dat")
        )
        return [os.path.join(blocks_dir, f) for f in files]

    def scan(
        self,
        addresses: List[DerivedAddress],
        progress_callback: Optional[Callable[[int, int], None]] = None,
    ) -> List[TxOutput]:
        """Scan all block files for outputs matching the address set.

        Returns a list of TxOutput objects whose scriptPubKey matches
        one of the derived addresses.
        """
        # Build hash→address lookup
        hash_map: Dict[bytes, DerivedAddress] = {}
        for da in addresses:
            pubkey = _privkey_to_pubkey(da.private_key, da.compressed)
            h160 = _hash160(pubkey)
            hash_map[h160] = da

        block_files = self._list_block_files()
        if not block_files:
            logger.warning("No block files found in %s", self.config.blocks_dir)
            return []

        total_files = len(block_files)
        matched_outputs: List[TxOutput] = []

        for file_idx, block_file in enumerate(block_files):
            logger.info("Scanning %s (%d/%d) …", block_file, file_idx + 1, total_files)

            if progress_callback:
                progress_callback(file_idx + 1, total_files)

            try:
                with open(block_file, "rb") as f:
                    file_size = os.path.getsize(block_file)

                    while f.tell() < file_size - 8:
                        try:
                            # Read block header: magic + size
                            magic = f.read(4)
                            if len(magic) < 4:
                                break
                            if magic == b"\x00\x00\x00\x00":
                                # Padding — skip
                                continue
                            if magic != self.magic:
                                # Try to resync by scanning for magic bytes
                                f.seek(f.tell() - 3)
                                continue

                            block_size = _read_uint32(f)
                            block_start = f.tell()

                            # Block header (80 bytes) — skip
                            _read_bytes(f, 80)

                            # Transaction count
                            tx_count = _read_compact_size(f)

                            for _ in range(tx_count):
                                try:
                                    tx = parse_transaction(f)
                                    for out in tx.outputs:
                                        h = extract_address_hash_from_script(out.script_pubkey)
                                        if h and h in hash_map:
                                            matched_outputs.append(out)
                                            da = hash_map[h]
                                            logger.info(
                                                "Block file match: %s vout %d — %d sat → %s",
                                                out.txid, out.tx_index,
                                                out.value, da.address,
                                            )
                                except Exception as e:
                                    logger.debug("Error parsing tx: %s", e)
                                    # Try to recover by seeking to end of block
                                    f.seek(block_start + block_size)
                                    break

                        except EOFError:
                            break
                        except Exception as e:
                            logger.debug("Error in block file %s: %s", block_file, e)
                            break

            except FileNotFoundError:
                logger.error("Block file not found: %s", block_file)
            except PermissionError:
                logger.error("Permission denied: %s", block_file)

        logger.info("Block scan complete: %d matching outputs found", len(matched_outputs))
        return matched_outputs
