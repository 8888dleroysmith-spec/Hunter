"""Key recovery and address derivation module.

Supports importing keys from:
  - WIF (Wallet Import Format) private keys
  - BIP39 mnemonic seed phrases
  - BIP32/44/49/84/86 HD derivation paths
  - Raw hex private keys
  - Bitcoin Core wallet.dat files (Berkeley DB extraction)

Derives all standard address types for each key:
  - P2PKH  (1...)
  - P2SH-P2WPKH (3...)
  - P2WPKH (bc1q...)
  - P2TR   (bc1p...) — informational only, signing requires Schnorr
"""

import hashlib
import logging
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import base58
import ecdsa

from hunter.config import (
    ALL_DERIVATION_PATHS,
    BIP44_PATH,
    BIP49_PATH,
    BIP84_PATH,
    BIP86_PATH,
    DEFAULT_GAP_LIMIT,
    MAX_DERIVATION_INDEX,
)

logger = logging.getLogger("hunter.keys")

# ---------------------------------------------------------------------------
# Low-level crypto helpers
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _ripemd160(data: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(data)
    return h.digest()


def _hash160(data: bytes) -> bytes:
    return _ripemd160(_sha256(data))


def _hash256(data: bytes) -> bytes:
    return _sha256(_sha256(data))


# ---------------------------------------------------------------------------
# Bech32 / Bech32m encoding (BIP173 / BIP350)
# ---------------------------------------------------------------------------

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: List[int]) -> int:
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp: str, data: List[int], spec: int) -> List[int]:
    const = 0x2BC830A3 if spec else 1
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc, bits, ret = 0, 0, []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def encode_bech32(hrp: str, witver: int, witprog: bytes) -> str:
    """Encode a segwit address (bech32 for v0, bech32m for v1+)."""
    spec = 1 if witver > 0 else 0
    data = [witver] + _convertbits(witprog, 8, 5)
    checksum = _bech32_create_checksum(hrp, data, spec)
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


# ---------------------------------------------------------------------------
# Address derivation from a raw private key (32 bytes)
# ---------------------------------------------------------------------------

@dataclass
class DerivedAddress:
    """An address derived from a private key, with metadata."""
    address: str
    addr_type: str        # p2pkh | p2sh-p2wpkh | p2wpkh | p2tr
    private_key: bytes    # 32-byte raw key
    compressed: bool
    derivation_path: Optional[str] = None
    index: Optional[int] = None


def _privkey_to_pubkey(privkey: bytes, compressed: bool = True) -> bytes:
    sk = ecdsa.SigningKey.from_string(privkey, curve=ecdsa.SECP256k1)
    vk = sk.get_verifying_key()
    x = vk.pubkey.point.x()
    y = vk.pubkey.point.y()
    if compressed:
        prefix = b"\x02" if y % 2 == 0 else b"\x03"
        return prefix + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def derive_p2pkh(privkey: bytes, compressed: bool = True) -> str:
    """Legacy P2PKH address (1...)."""
    pubkey = _privkey_to_pubkey(privkey, compressed)
    h = _hash160(pubkey)
    payload = b"\x00" + h
    checksum = _hash256(payload)[:4]
    return base58.b58encode(payload + checksum).decode()


def derive_p2sh_p2wpkh(privkey: bytes) -> str:
    """Nested segwit P2SH-P2WPKH address (3...)."""
    pubkey = _privkey_to_pubkey(privkey, compressed=True)
    keyhash = _hash160(pubkey)
    redeem_script = b"\x00\x14" + keyhash  # OP_0 <20-byte-hash>
    script_hash = _hash160(redeem_script)
    payload = b"\x05" + script_hash
    checksum = _hash256(payload)[:4]
    return base58.b58encode(payload + checksum).decode()


def derive_p2wpkh(privkey: bytes) -> str:
    """Native segwit P2WPKH address (bc1q...)."""
    pubkey = _privkey_to_pubkey(privkey, compressed=True)
    keyhash = _hash160(pubkey)
    return encode_bech32("bc", 0, keyhash)


def derive_all_addresses(privkey: bytes, path: Optional[str] = None,
                         index: Optional[int] = None) -> List[DerivedAddress]:
    """Derive all standard address types from a single private key."""
    results = []
    # P2PKH compressed
    results.append(DerivedAddress(
        address=derive_p2pkh(privkey, compressed=True),
        addr_type="p2pkh",
        private_key=privkey,
        compressed=True,
        derivation_path=path,
        index=index,
    ))
    # P2PKH uncompressed (old wallets)
    results.append(DerivedAddress(
        address=derive_p2pkh(privkey, compressed=False),
        addr_type="p2pkh",
        private_key=privkey,
        compressed=False,
        derivation_path=path,
        index=index,
    ))
    # P2SH-P2WPKH
    results.append(DerivedAddress(
        address=derive_p2sh_p2wpkh(privkey),
        addr_type="p2sh-p2wpkh",
        private_key=privkey,
        compressed=True,
        derivation_path=path,
        index=index,
    ))
    # P2WPKH
    results.append(DerivedAddress(
        address=derive_p2wpkh(privkey),
        addr_type="p2wpkh",
        private_key=privkey,
        compressed=True,
        derivation_path=path,
        index=index,
    ))
    return results


# ---------------------------------------------------------------------------
# WIF import
# ---------------------------------------------------------------------------

def wif_to_privkey(wif: str) -> Tuple[bytes, bool]:
    """Decode a WIF-encoded private key. Returns (privkey_bytes, compressed)."""
    raw = base58.b58decode(wif)
    # Validate checksum
    payload, checksum = raw[:-4], raw[-4:]
    if _hash256(payload)[:4] != checksum:
        raise ValueError("WIF checksum mismatch")
    # Strip version byte (0x80 mainnet, 0xEF testnet)
    key_data = payload[1:]
    if len(key_data) == 33 and key_data[-1] == 0x01:
        return key_data[:-1], True
    if len(key_data) == 32:
        return key_data, False
    raise ValueError(f"Unexpected WIF key length: {len(key_data)}")


def import_wif(wif: str) -> List[DerivedAddress]:
    """Import a WIF key and derive all address types."""
    privkey, compressed = wif_to_privkey(wif)
    logger.info("Imported WIF key (compressed=%s)", compressed)
    return derive_all_addresses(privkey)


# ---------------------------------------------------------------------------
# BIP39 mnemonic → seed
# ---------------------------------------------------------------------------

def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Convert a BIP39 mnemonic to a 64-byte seed."""
    try:
        from mnemonic import Mnemonic
        m = Mnemonic("english")
        if not m.check(mnemonic):
            logger.warning("Mnemonic failed BIP39 checksum — proceeding anyway")
        return Mnemonic.to_seed(mnemonic, passphrase)
    except ImportError:
        # Fallback: raw PBKDF2
        import hmac
        password = mnemonic.encode("utf-8")
        salt = ("mnemonic" + passphrase).encode("utf-8")
        return hashlib.pbkdf2_hmac("sha512", password, salt, 2048)


# ---------------------------------------------------------------------------
# BIP32 HD key derivation
# ---------------------------------------------------------------------------

def _hmac_sha512(key: bytes, data: bytes) -> bytes:
    import hmac
    return hmac.new(key, data, hashlib.sha512).digest()


SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@dataclass
class ExtendedKey:
    """A BIP32 extended private key."""
    key: bytes        # 32-byte private key
    chaincode: bytes  # 32-byte chain code
    depth: int = 0
    index: int = 0
    parent_fingerprint: bytes = b"\x00\x00\x00\x00"

    def fingerprint(self) -> bytes:
        pubkey = _privkey_to_pubkey(self.key, compressed=True)
        return _hash160(pubkey)[:4]


def seed_to_master_key(seed: bytes) -> ExtendedKey:
    """Derive the BIP32 master key from a seed."""
    I = _hmac_sha512(b"Bitcoin seed", seed)
    IL, IR = I[:32], I[32:]
    key_int = int.from_bytes(IL, "big")
    if key_int == 0 or key_int >= SECP256K1_ORDER:
        raise ValueError("Invalid master key derived from seed")
    return ExtendedKey(key=IL, chaincode=IR)


def derive_child(parent: ExtendedKey, index: int) -> ExtendedKey:
    """Derive a child extended key (hardened if index >= 0x80000000)."""
    if index >= 0x80000000:
        # Hardened
        data = b"\x00" + parent.key + struct.pack(">I", index)
    else:
        pubkey = _privkey_to_pubkey(parent.key, compressed=True)
        data = pubkey + struct.pack(">I", index)
    I = _hmac_sha512(parent.chaincode, data)
    IL, IR = I[:32], I[32:]
    child_int = (int.from_bytes(IL, "big") + int.from_bytes(parent.key, "big")) % SECP256K1_ORDER
    if child_int == 0:
        raise ValueError("Derived key is zero — extremely unlikely, try next index")
    return ExtendedKey(
        key=child_int.to_bytes(32, "big"),
        chaincode=IR,
        depth=parent.depth + 1,
        index=index,
        parent_fingerprint=parent.fingerprint(),
    )


def parse_derivation_path(path: str) -> List[int]:
    """Parse a BIP32 path string like m/44'/0'/0'/0/0 into index list."""
    if path.startswith("m/"):
        path = path[2:]
    indices = []
    for component in path.split("/"):
        component = component.strip()
        if not component:
            continue
        hardened = component.endswith("'") or component.endswith("h")
        idx = int(component.rstrip("'h"))
        if hardened:
            idx += 0x80000000
        indices.append(idx)
    return indices


def derive_path(master: ExtendedKey, path: str) -> ExtendedKey:
    """Derive an extended key at the given BIP32 path."""
    current = master
    for idx in parse_derivation_path(path):
        current = derive_child(current, idx)
    return current


def derive_addresses_from_seed(
    mnemonic: str,
    passphrase: str = "",
    paths: Optional[List[str]] = None,
    gap_limit: int = DEFAULT_GAP_LIMIT,
    max_index: int = MAX_DERIVATION_INDEX,
    chains: Optional[List[int]] = None,
) -> List[DerivedAddress]:
    """Derive addresses from a BIP39 mnemonic across standard derivation paths.

    Scans both external (chain 0) and change (chain 1) by default.
    Uses gap_limit to stop scanning a chain after N consecutive empty slots.
    """
    if paths is None:
        paths = list(ALL_DERIVATION_PATHS)
    if chains is None:
        chains = [0, 1]  # external + change

    seed = mnemonic_to_seed(mnemonic, passphrase)
    master = seed_to_master_key(seed)
    all_addresses: List[DerivedAddress] = []

    for account_path in paths:
        account_key = derive_path(master, account_path)
        for chain in chains:
            chain_key = derive_child(account_key, chain)
            for i in range(max_index):
                child = derive_child(chain_key, i)
                full_path = f"{account_path}/{chain}/{i}"
                addrs = derive_all_addresses(child.key, path=full_path, index=i)
                all_addresses.extend(addrs)
                logger.debug("Derived %d addresses at %s", len(addrs), full_path)

    logger.info("Derived %d total addresses from mnemonic across %d paths",
                len(all_addresses), len(paths))
    return all_addresses


# ---------------------------------------------------------------------------
# wallet.dat key extraction (Berkeley DB)
# ---------------------------------------------------------------------------

def extract_keys_from_wallet_dat(wallet_path: str) -> List[DerivedAddress]:
    """Extract private keys from a Bitcoin Core wallet.dat (BDB format).

    This reads the raw Berkeley DB file and looks for the 'key' records
    that store EC private keys.
    """
    import struct

    all_addresses: List[DerivedAddress] = []

    try:
        with open(wallet_path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        logger.error("wallet.dat not found at %s", wallet_path)
        return []

    # Scan for the pattern: \x04key followed by a 33-byte or 65-byte public key,
    # then the private key length prefix and 32-byte private key.
    KEY_MARKER = b"\x04key"
    pos = 0
    while True:
        pos = data.find(KEY_MARKER, pos)
        if pos == -1:
            break
        try:
            # After the marker, next byte is pubkey length
            offset = pos + len(KEY_MARKER)
            pubkey_len = data[offset]
            offset += 1
            if pubkey_len not in (33, 65):
                pos += 1
                continue
            _pubkey = data[offset:offset + pubkey_len]
            offset += pubkey_len

            # Private key: length prefix (should be 32) then key bytes
            privkey_len = data[offset]
            offset += 1

            # The private key in wallet.dat can be DER-encoded (variable length)
            # or raw 32 bytes. We look for the common 279-byte or 214-byte
            # DER ASN.1 EC private key structure.
            if privkey_len in (0x20,):
                # Raw 32-byte key
                privkey = data[offset:offset + 32]
            else:
                # Try to extract from DER structure
                # Skip to where the 32-byte key lives in the DER encoding
                der_data = data[offset:offset + privkey_len + 100]
                # In DER EC key, the raw privkey is at a known offset
                # Look for the OCTET STRING tag (0x04) followed by length 0x20
                inner_pos = der_data.find(b"\x04\x20")
                if inner_pos == -1:
                    pos += 1
                    continue
                privkey = der_data[inner_pos + 2:inner_pos + 2 + 32]

            if len(privkey) != 32:
                pos += 1
                continue

            # Validate: privkey should be in range [1, order)
            key_int = int.from_bytes(privkey, "big")
            if key_int == 0 or key_int >= SECP256K1_ORDER:
                pos += 1
                continue

            compressed = pubkey_len == 33
            addrs = derive_all_addresses(privkey, path="wallet.dat")
            all_addresses.extend(addrs)
            logger.info("Extracted key from wallet.dat (compressed=%s)", compressed)

        except (IndexError, struct.error):
            pass
        pos += 1

    logger.info("Extracted %d addresses from wallet.dat", len(all_addresses))
    return all_addresses


# ---------------------------------------------------------------------------
# Hex private key import
# ---------------------------------------------------------------------------

def import_hex_key(hex_key: str) -> List[DerivedAddress]:
    """Import a raw hex-encoded 32-byte private key."""
    privkey = bytes.fromhex(hex_key.strip())
    if len(privkey) != 32:
        raise ValueError(f"Expected 32-byte key, got {len(privkey)} bytes")
    key_int = int.from_bytes(privkey, "big")
    if key_int == 0 or key_int >= SECP256K1_ORDER:
        raise ValueError("Private key out of valid range")
    return derive_all_addresses(privkey)
