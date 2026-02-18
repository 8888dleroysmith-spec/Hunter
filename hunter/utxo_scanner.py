"""UTXO scanner module.

Two scanning strategies:
  1. RPC-based: uses Bitcoin Core's `scantxoutset` to query the live UTXO set
  2. Chainstate-based: reads the LevelDB chainstate directly (offline)

Both strategies match found UTXOs against a set of addresses derived from
the user's imported keys.
"""

import logging
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from hunter.config import HunterConfig, DUST_THRESHOLD
from hunter.key_recovery import DerivedAddress

logger = logging.getLogger("hunter.scanner")


@dataclass
class UTXO:
    """A single unspent transaction output."""
    txid: str
    vout: int
    address: str
    amount_sat: int
    script_pubkey: str
    height: int = 0
    confirmations: int = 0
    addr_type: str = ""
    derivation_path: Optional[str] = None
    private_key: Optional[bytes] = None  # associated signing key

    @property
    def amount_btc(self) -> float:
        return self.amount_sat / 1e8

    @property
    def outpoint(self) -> str:
        return f"{self.txid}:{self.vout}"

    def is_dust(self, threshold: int = DUST_THRESHOLD) -> bool:
        return self.amount_sat < threshold


@dataclass
class ScanResult:
    """Aggregated result of a UTXO scan."""
    utxos: List[UTXO] = field(default_factory=list)
    total_sat: int = 0
    addresses_scanned: int = 0
    addresses_with_funds: int = 0
    dust_utxos: List[UTXO] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def total_btc(self) -> float:
        return self.total_sat / 1e8

    @property
    def sweepable_utxos(self) -> List[UTXO]:
        """UTXOs that are above dust and worth sweeping."""
        return [u for u in self.utxos if not u.is_dust()]

    def summary(self) -> str:
        lines = [
            f"Scan complete:",
            f"  Addresses scanned : {self.addresses_scanned}",
            f"  Addresses w/funds : {self.addresses_with_funds}",
            f"  UTXOs found       : {len(self.utxos)}",
            f"  Total balance     : {self.total_btc:.8f} BTC ({self.total_sat} sat)",
            f"  Sweepable UTXOs   : {len(self.sweepable_utxos)}",
            f"  Dust UTXOs        : {len(self.dust_utxos)}",
        ]
        if self.errors:
            lines.append(f"  Errors            : {len(self.errors)}")
        return "\n".join(lines)


class UTXOScanner:
    """Scan the UTXO set for addresses derived from user-owned keys."""

    def __init__(self, config: HunterConfig):
        self.config = config

    # ------------------------------------------------------------------
    # RPC-based scanning (requires running Bitcoin Core)
    # ------------------------------------------------------------------

    def scan_via_rpc(self, addresses: List[DerivedAddress]) -> ScanResult:
        """Scan using scantxoutset RPC.

        Builds 'addr(...)' descriptors for each address and queries the
        full UTXO set in one pass.
        """
        from hunter.rpc_client import BitcoinRPC

        rpc = BitcoinRPC(self.config)
        result = ScanResult()

        # Build address→key lookup
        addr_map: Dict[str, DerivedAddress] = {}
        for da in addresses:
            addr_map[da.address] = da

        unique_addresses = list(addr_map.keys())
        result.addresses_scanned = len(unique_addresses)

        # scantxoutset accepts descriptors — use addr() for simplicity
        # Process in batches to avoid overly large RPC calls
        BATCH_SIZE = 500
        addresses_with_funds: Set[str] = set()

        for i in range(0, len(unique_addresses), BATCH_SIZE):
            batch = unique_addresses[i:i + BATCH_SIZE]
            descriptors = [f"addr({addr})" for addr in batch]

            try:
                scan_result = rpc.scan_txout_set(descriptors)
            except Exception as e:
                error_msg = f"scantxoutset failed for batch {i//BATCH_SIZE}: {e}"
                logger.error(error_msg)
                result.errors.append(error_msg)
                continue

            if not scan_result or "unspents" not in scan_result:
                continue

            for unspent in scan_result["unspents"]:
                addr = unspent.get("desc", "")
                # Extract address from descriptor like "addr(1abc...)#checksum"
                if "addr(" in addr:
                    addr = addr.split("addr(")[1].split(")")[0]
                else:
                    addr = unspent.get("scriptPubKey", {}).get("address", "")

                amount_sat = int(round(unspent.get("amount", 0) * 1e8))

                # Look up the derived address info
                da = addr_map.get(addr)

                utxo = UTXO(
                    txid=unspent.get("txid", ""),
                    vout=unspent.get("vout", 0),
                    address=addr,
                    amount_sat=amount_sat,
                    script_pubkey=unspent.get("scriptPubKey", ""),
                    height=unspent.get("height", 0),
                    addr_type=da.addr_type if da else "",
                    derivation_path=da.derivation_path if da else None,
                    private_key=da.private_key if da else None,
                )

                if utxo.is_dust(self.config.dust_threshold):
                    result.dust_utxos.append(utxo)
                    logger.debug("Dust UTXO: %s (%d sat)", utxo.outpoint, amount_sat)
                else:
                    result.utxos.append(utxo)
                    result.total_sat += amount_sat
                    addresses_with_funds.add(addr)
                    logger.info("Found UTXO: %s at %s — %d sat",
                                utxo.outpoint, addr, amount_sat)

        result.addresses_with_funds = len(addresses_with_funds)
        logger.info(result.summary())
        return result

    # ------------------------------------------------------------------
    # Chainstate (LevelDB) direct scanning — offline mode
    # ------------------------------------------------------------------

    def scan_chainstate(self, addresses: List[DerivedAddress]) -> ScanResult:
        """Scan the LevelDB chainstate directly for matching UTXOs.

        This allows recovery scanning without a running Bitcoin Core node,
        as long as you have access to the chainstate directory.

        The chainstate uses an obfuscation key and a custom serialization
        format for UTXO entries.
        """
        result = ScanResult()

        try:
            import plyvel
        except ImportError:
            result.errors.append("plyvel not installed — cannot read LevelDB chainstate")
            logger.error("plyvel required for chainstate scanning: pip install plyvel")
            return result

        # Build lookup sets for script hashes
        from hunter.key_recovery import _hash160, _privkey_to_pubkey
        script_hash_map: Dict[bytes, DerivedAddress] = {}
        for da in addresses:
            pubkey = _privkey_to_pubkey(da.private_key, da.compressed)
            h160 = _hash160(pubkey)
            script_hash_map[h160] = da

        result.addresses_scanned = len(addresses)

        try:
            db = plyvel.DB(self.config.chainstate_dir, create_if_missing=False)
        except Exception as e:
            result.errors.append(f"Cannot open chainstate DB: {e}")
            logger.error("Failed to open chainstate: %s", e)
            return result

        # Read obfuscation key
        obfuscation_key = b""
        try:
            raw = db.get(b"\x0e\x00obfuscate_key")
            if raw and len(raw) > 1:
                obfuscation_key = raw[1:]  # first byte is length
        except Exception:
            pass

        def deobfuscate(data: bytes) -> bytes:
            if not obfuscation_key:
                return data
            key_len = len(obfuscation_key)
            return bytes(
                data[i] ^ obfuscation_key[i % key_len]
                for i in range(len(data))
            )

        def decode_varint(data: bytes, offset: int) -> tuple:
            """Decode a Bitcoin Core compressed varint."""
            n = 0
            while True:
                b = data[offset]
                offset += 1
                n = (n << 7) | (b & 0x7F)
                if b & 0x80:
                    n += 1
                else:
                    break
            return n, offset

        def decompress_amount(x: int) -> int:
            """Decompress a Bitcoin Core compressed amount."""
            if x == 0:
                return 0
            x -= 1
            e = x % 10
            x //= 10
            if e < 9:
                d = x % 9 + 1
                x //= 9
                n = x * 10 + d
            else:
                n = x + 1
            while e > 0:
                n *= 10
                e -= 1
            return n

        addresses_with_funds: Set[str] = set()

        # Iterate UTXO entries (key prefix 'C')
        count = 0
        for key, value in db.iterator(prefix=b"C"):
            try:
                value = deobfuscate(value)
                offset = 0

                # Decode code (height << 1 | coinbase)
                code, offset = decode_varint(value, offset)
                height = code >> 1

                # Decode compressed amount
                amount_compressed, offset = decode_varint(value, offset)
                amount_sat = decompress_amount(amount_compressed)

                # Decode script type + script data
                script_type, offset = decode_varint(value, offset)

                # Script types: 0=P2PKH, 1=P2SH, 2-3=compressed pubkey,
                #               4-5=uncompressed pubkey, others=raw script
                h160 = None
                if script_type in (0, 1):
                    # Next 20 bytes are the hash160
                    h160 = value[offset:offset + 20]
                elif script_type in (2, 3):
                    # Compressed pubkey — hash it
                    prefix = bytes([script_type])
                    pubkey = prefix + value[offset:offset + 32]
                    h160 = _hash160(pubkey)

                if h160 and h160 in script_hash_map:
                    da = script_hash_map[h160]

                    # Decode outpoint from key: 'C' + txid + varint(vout)
                    txid_bytes = key[1:33]
                    txid = txid_bytes[::-1].hex()
                    vout_data = key[33:]
                    vout, _ = decode_varint(vout_data, 0)

                    utxo = UTXO(
                        txid=txid,
                        vout=vout,
                        address=da.address,
                        amount_sat=amount_sat,
                        script_pubkey="",
                        height=height,
                        addr_type=da.addr_type,
                        derivation_path=da.derivation_path,
                        private_key=da.private_key,
                    )

                    if utxo.is_dust(self.config.dust_threshold):
                        result.dust_utxos.append(utxo)
                    else:
                        result.utxos.append(utxo)
                        result.total_sat += amount_sat
                        addresses_with_funds.add(da.address)
                        logger.info("Chainstate UTXO: %s — %d sat at height %d",
                                    utxo.outpoint, amount_sat, height)

                count += 1
                if count % 1_000_000 == 0:
                    logger.info("Scanned %d chainstate entries …", count)

            except Exception as e:
                logger.debug("Error parsing chainstate entry: %s", e)
                continue

        db.close()
        result.addresses_with_funds = len(addresses_with_funds)
        logger.info(result.summary())
        return result
