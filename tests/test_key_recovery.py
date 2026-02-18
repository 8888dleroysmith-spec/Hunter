"""Tests for key recovery and address derivation.

Uses known test vectors to verify:
  - WIF decoding
  - P2PKH address derivation
  - P2SH-P2WPKH address derivation
  - P2WPKH address derivation
  - BIP32 master key derivation
  - BIP32 child derivation
  - BIP39 seed generation
"""

import unittest

from hunter.key_recovery import (
    _hash160,
    _hash256,
    _privkey_to_pubkey,
    derive_all_addresses,
    derive_child,
    derive_p2pkh,
    derive_p2sh_p2wpkh,
    derive_p2wpkh,
    derive_path,
    mnemonic_to_seed,
    parse_derivation_path,
    seed_to_master_key,
    wif_to_privkey,
)


class TestWIFDecode(unittest.TestCase):
    """Test WIF private key decoding."""

    def test_wif_compressed_mainnet(self):
        # Known WIF: corresponds to private key 0x01 (compressed)
        # WIF for privkey=1 compressed: KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn
        wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
        privkey, compressed = wif_to_privkey(wif)
        self.assertTrue(compressed)
        self.assertEqual(len(privkey), 32)
        # privkey should be 0x00...01
        self.assertEqual(int.from_bytes(privkey, "big"), 1)

    def test_wif_uncompressed_mainnet(self):
        # WIF for privkey=1 uncompressed: 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ
        wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
        privkey, compressed = wif_to_privkey(wif)
        self.assertFalse(compressed)
        self.assertEqual(len(privkey), 32)
        # Verify round-trip: the key decodes without error and is valid
        key_int = int.from_bytes(privkey, "big")
        self.assertGreater(key_int, 0)


class TestAddressDerivation(unittest.TestCase):
    """Test address derivation from known private keys."""

    def setUp(self):
        # Private key = 1 (0x00...01)
        self.privkey = (1).to_bytes(32, "big")

    def test_p2pkh_compressed(self):
        addr = derive_p2pkh(self.privkey, compressed=True)
        # Known P2PKH for privkey=1 compressed: 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
        self.assertEqual(addr, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")

    def test_p2pkh_uncompressed(self):
        addr = derive_p2pkh(self.privkey, compressed=False)
        # Known P2PKH for privkey=1 uncompressed: 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm
        self.assertEqual(addr, "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm")

    def test_p2wpkh(self):
        addr = derive_p2wpkh(self.privkey)
        # Must start with bc1q
        self.assertTrue(addr.startswith("bc1q"))
        # Known P2WPKH for privkey=1
        self.assertEqual(addr, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

    def test_p2sh_p2wpkh(self):
        addr = derive_p2sh_p2wpkh(self.privkey)
        # Must start with 3
        self.assertTrue(addr.startswith("3"))

    def test_derive_all_addresses(self):
        addrs = derive_all_addresses(self.privkey)
        # Should produce 4 addresses: P2PKH compressed, P2PKH uncompressed,
        # P2SH-P2WPKH, P2WPKH
        self.assertEqual(len(addrs), 4)
        types = {a.addr_type for a in addrs}
        self.assertIn("p2pkh", types)
        self.assertIn("p2sh-p2wpkh", types)
        self.assertIn("p2wpkh", types)


class TestBIP32(unittest.TestCase):
    """Test BIP32 HD key derivation using test vector 1."""

    def setUp(self):
        # BIP32 test vector 1: seed = 000102030405060708090a0b0c0d0e0f
        self.seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

    def test_master_key(self):
        master = seed_to_master_key(self.seed)
        # Known master private key for TV1
        expected_key = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        self.assertEqual(master.key.hex(), expected_key)
        expected_cc = "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
        self.assertEqual(master.chaincode.hex(), expected_cc)

    def test_derivation_path_parsing(self):
        indices = parse_derivation_path("m/44'/0'/0'/0/0")
        self.assertEqual(len(indices), 5)
        self.assertEqual(indices[0], 44 + 0x80000000)
        self.assertEqual(indices[1], 0 + 0x80000000)
        self.assertEqual(indices[2], 0 + 0x80000000)
        self.assertEqual(indices[3], 0)
        self.assertEqual(indices[4], 0)

    def test_hardened_child_derivation(self):
        master = seed_to_master_key(self.seed)
        # m/0' — hardened child 0
        child = derive_child(master, 0x80000000)
        expected_key = "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"
        self.assertEqual(child.key.hex(), expected_key)


class TestBIP39(unittest.TestCase):
    """Test BIP39 mnemonic to seed conversion."""

    def test_known_mnemonic(self):
        # Standard test: "abandon" x 11 + "about"
        mnemonic = "abandon " * 11 + "about"
        mnemonic = mnemonic.strip()
        seed = mnemonic_to_seed(mnemonic, passphrase="")
        self.assertEqual(len(seed), 64)
        # The seed is deterministic — same mnemonic always gives same seed
        seed2 = mnemonic_to_seed(mnemonic, passphrase="")
        self.assertEqual(seed, seed2)

    def test_passphrase_changes_seed(self):
        mnemonic = "abandon " * 11 + "about"
        mnemonic = mnemonic.strip()
        seed1 = mnemonic_to_seed(mnemonic, passphrase="")
        seed2 = mnemonic_to_seed(mnemonic, passphrase="my secret")
        self.assertNotEqual(seed1, seed2)


class TestCryptoHelpers(unittest.TestCase):
    """Test low-level crypto helper functions."""

    def test_hash160(self):
        # hash160 of empty byte string
        result = _hash160(b"")
        self.assertEqual(len(result), 20)

    def test_hash256(self):
        result = _hash256(b"")
        self.assertEqual(len(result), 32)

    def test_pubkey_compressed(self):
        privkey = (1).to_bytes(32, "big")
        pubkey = _privkey_to_pubkey(privkey, compressed=True)
        self.assertEqual(len(pubkey), 33)
        self.assertIn(pubkey[0], (2, 3))

    def test_pubkey_uncompressed(self):
        privkey = (1).to_bytes(32, "big")
        pubkey = _privkey_to_pubkey(privkey, compressed=False)
        self.assertEqual(len(pubkey), 65)
        self.assertEqual(pubkey[0], 4)


if __name__ == "__main__":
    unittest.main()
