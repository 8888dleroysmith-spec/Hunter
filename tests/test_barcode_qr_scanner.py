"""Tests for hunter.barcode_qr_scanner — layered scanning, masking, held inputs."""

import unittest

from hunter.barcode_qr_scanner import (
    BarcodeQRScanner,
    LayerStrategy,
    LayeredKeyAssembler,
    MaskedValue,
    ScanLayer,
    ScanType,
    detect_key_type,
)


# ---------------------------------------------------------------------------
# MaskedValue
# ---------------------------------------------------------------------------

class TestMaskedValue(unittest.TestCase):

    def test_long_value_shows_prefix_and_suffix(self):
        mv = MaskedValue("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")
        masked = mv.masked()
        self.assertTrue(masked.startswith("KwDi"))
        self.assertTrue(masked.endswith("oWn") or masked.endswith("Wn"))
        self.assertIn("*", masked)
        self.assertEqual(len(masked), len("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"))

    def test_short_value_fully_masked(self):
        mv = MaskedValue("abc", visible_prefix=4, visible_suffix=4)
        # len("abc") == 3 <= 4+4, so entire string is masked
        self.assertEqual(mv.masked(), "***")

    def test_custom_prefix_suffix(self):
        mv = MaskedValue("1234567890", visible_prefix=2, visible_suffix=2)
        masked = mv.masked()
        self.assertTrue(masked.startswith("12"))
        self.assertTrue(masked.endswith("90"))
        self.assertIn("*", masked)

    def test_custom_mask_char(self):
        mv = MaskedValue("ABCDEFGH", mask_char="#", visible_prefix=1, visible_suffix=1)
        masked = mv.masked()
        self.assertTrue(masked.startswith("A"))
        self.assertTrue(masked.endswith("H"))
        self.assertNotIn("*", masked)
        self.assertIn("#", masked)

    def test_repr_does_not_leak_raw(self):
        raw = "supersecret"
        mv = MaskedValue(raw)
        self.assertNotIn(raw, repr(mv))


# ---------------------------------------------------------------------------
# LayeredKeyAssembler — strategy: CONCATENATE
# ---------------------------------------------------------------------------

class TestAssemblerConcatenate(unittest.TestCase):

    def _make(self, *fragments: str) -> str:
        asm = LayeredKeyAssembler(LayerStrategy.CONCATENATE)
        for i, frag in enumerate(fragments):
            asm.add_layer(ScanLayer(ScanType.BARCODE, frag, i))
        return asm.assemble()

    def test_two_layers(self):
        result = self._make("Hello", " World")
        self.assertEqual(result, "Hello World")

    def test_single_layer(self):
        self.assertEqual(self._make("only"), "only")

    def test_empty_with_no_layers(self):
        asm = LayeredKeyAssembler()
        self.assertEqual(asm.assemble(), "")

    def test_held_layer_excluded_from_assembly(self):
        asm = LayeredKeyAssembler(LayerStrategy.CONCATENATE)
        asm.add_layer(ScanLayer(ScanType.BARCODE, "PART1", 0, held=False))
        asm.add_layer(ScanLayer(ScanType.QR_CODE, "IGNORED", 1, held=True))
        asm.add_layer(ScanLayer(ScanType.BARCODE, "PART2", 2, held=False))
        self.assertEqual(asm.assemble(), "PART1PART2")


# ---------------------------------------------------------------------------
# LayeredKeyAssembler — strategy: INTERLEAVE
# ---------------------------------------------------------------------------

class TestAssemblerInterleave(unittest.TestCase):

    def _make(self, *fragments: str) -> str:
        asm = LayeredKeyAssembler(LayerStrategy.INTERLEAVE)
        for i, frag in enumerate(fragments):
            asm.add_layer(ScanLayer(ScanType.BARCODE, frag, i))
        return asm.assemble()

    def test_equal_length(self):
        # "ABC" + "xyz" → "AxByCz"
        result = self._make("ABC", "xyz")
        self.assertEqual(result, "AxByCz")

    def test_unequal_length(self):
        result = self._make("AB", "xyz")
        # A x B y z  (second layer has extra 'z')
        self.assertEqual(result, "AxByz")

    def test_single_layer(self):
        self.assertEqual(self._make("hello"), "hello")


# ---------------------------------------------------------------------------
# LayeredKeyAssembler — strategy: XOR
# ---------------------------------------------------------------------------

class TestAssemblerXOR(unittest.TestCase):

    def test_xor_hex_layers(self):
        # XOR of identical hex values should yield all-zero bytes
        asm = LayeredKeyAssembler(LayerStrategy.XOR)
        asm.add_layer(ScanLayer(ScanType.BARCODE, "ff00", 0))
        asm.add_layer(ScanLayer(ScanType.QR_CODE, "ff00", 1))
        result = asm.assemble()
        self.assertEqual(result, "0000")

    def test_xor_known_values(self):
        # 0x0f XOR 0xf0 = 0xff
        asm = LayeredKeyAssembler(LayerStrategy.XOR)
        asm.add_layer(ScanLayer(ScanType.BARCODE, "0f", 0))
        asm.add_layer(ScanLayer(ScanType.QR_CODE, "f0", 1))
        result = asm.assemble()
        self.assertEqual(result, "ff")

    def test_xor_fallback_utf8(self):
        # Non-hex data falls back to raw UTF-8 XOR — just verify it runs
        asm = LayeredKeyAssembler(LayerStrategy.XOR)
        asm.add_layer(ScanLayer(ScanType.BARCODE, "hello", 0))
        asm.add_layer(ScanLayer(ScanType.QR_CODE, "hello", 1))
        result = asm.assemble()
        # XOR of identical bytes → all zeros → "0000000000"
        self.assertEqual(result, "0000000000")


# ---------------------------------------------------------------------------
# LayeredKeyAssembler — strategy: REPLACE
# ---------------------------------------------------------------------------

class TestAssemblerReplace(unittest.TestCase):

    def test_replace_uses_last_layer(self):
        asm = LayeredKeyAssembler(LayerStrategy.REPLACE)
        asm.add_layer(ScanLayer(ScanType.BARCODE, "first", 0))
        asm.add_layer(ScanLayer(ScanType.QR_CODE, "second", 1))
        asm.add_layer(ScanLayer(ScanType.BARCODE, "third", 2))
        self.assertEqual(asm.assemble(), "third")

    def test_replace_single_layer(self):
        asm = LayeredKeyAssembler(LayerStrategy.REPLACE)
        asm.add_layer(ScanLayer(ScanType.QR_CODE, "only", 0))
        self.assertEqual(asm.assemble(), "only")


# ---------------------------------------------------------------------------
# Held inputs
# ---------------------------------------------------------------------------

class TestHeldInputs(unittest.TestCase):

    def test_hold_and_retrieve(self):
        asm = LayeredKeyAssembler()
        asm.hold_input("recovery_address", "bc1qtest123")
        self.assertEqual(asm.get_held_input("recovery_address"), "bc1qtest123")

    def test_held_inputs_masked_dict(self):
        asm = LayeredKeyAssembler()
        asm.hold_input("recovery_address", "bc1qverylongaddresshere")
        masked = asm.held_inputs_masked()
        self.assertIn("recovery_address", masked)
        # The masked value should not be the raw value
        self.assertNotEqual(masked["recovery_address"], "bc1qverylongaddresshere")
        self.assertIn("*", masked["recovery_address"])

    def test_missing_held_input_returns_none(self):
        asm = LayeredKeyAssembler()
        self.assertIsNone(asm.get_held_input("nonexistent"))

    def test_release_input(self):
        asm = LayeredKeyAssembler()
        asm.hold_input("key", "value")
        asm.release_input("key")
        self.assertIsNone(asm.get_held_input("key"))

    def test_reset_preserves_held_inputs(self):
        asm = LayeredKeyAssembler()
        asm.hold_input("addr", "bc1qsaved")
        asm.add_layer(ScanLayer(ScanType.BARCODE, "fragment", 0))
        asm.reset(clear_held=False)
        self.assertEqual(asm.get_held_input("addr"), "bc1qsaved")
        self.assertEqual(asm.assemble(), "")

    def test_reset_clears_held_inputs(self):
        asm = LayeredKeyAssembler()
        asm.hold_input("addr", "bc1qsaved")
        asm.reset(clear_held=True)
        self.assertIsNone(asm.get_held_input("addr"))


# ---------------------------------------------------------------------------
# BarcodeQRScanner — high-level API
# ---------------------------------------------------------------------------

class TestBarcodeQRScanner(unittest.TestCase):

    def test_scan_raw_returns_layer(self):
        scanner = BarcodeQRScanner()
        layer = scanner.scan_raw("HELLO", ScanType.BARCODE)
        self.assertIsInstance(layer, ScanLayer)
        self.assertEqual(layer.raw_data, "HELLO")
        self.assertEqual(layer.scan_type, ScanType.BARCODE)

    def test_two_layer_concatenate(self):
        scanner = BarcodeQRScanner(strategy=LayerStrategy.CONCATENATE)
        scanner.scan_raw("FIRST_", ScanType.BARCODE)
        scanner.scan_raw("SECOND", ScanType.QR_CODE)
        self.assertEqual(scanner.assemble_key(), "FIRST_SECOND")

    def test_mask_method(self):
        scanner = BarcodeQRScanner()
        masked = scanner.mask("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")
        self.assertIn("*", masked)
        self.assertFalse(masked == "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")

    def test_hold_input_persists_across_reset(self):
        scanner = BarcodeQRScanner()
        scanner.hold_input("recovery_address", "bc1qtest")
        scanner.scan_raw("fragment", ScanType.BARCODE)
        scanner.reset(clear_held=False)
        self.assertEqual(scanner.get_held_input("recovery_address"), "bc1qtest")
        self.assertEqual(scanner.layer_count, 0)

    def test_reset_clears_layers(self):
        scanner = BarcodeQRScanner()
        scanner.scan_raw("A", ScanType.BARCODE)
        scanner.scan_raw("B", ScanType.QR_CODE)
        self.assertEqual(scanner.layer_count, 2)
        scanner.reset()
        self.assertEqual(scanner.layer_count, 0)

    def test_held_inputs_excluded_from_assembly(self):
        scanner = BarcodeQRScanner(strategy=LayerStrategy.CONCATENATE)
        scanner.hold_input("recovery_address", "bc1qneverincluded")
        scanner.scan_raw("KEY_PART_A", ScanType.BARCODE)
        scanner.scan_raw("KEY_PART_B", ScanType.QR_CODE)
        result = scanner.assemble_key()
        self.assertNotIn("bc1qneverincluded", result)
        self.assertEqual(result, "KEY_PART_AKEY_PART_B")

    def test_held_inputs_masked_display(self):
        scanner = BarcodeQRScanner()
        scanner.hold_input("recovery_address", "bc1qverylongaddress123")
        display = scanner.held_inputs_masked()
        self.assertIn("recovery_address", display)
        self.assertNotEqual(display["recovery_address"], "bc1qverylongaddress123")

    def test_strategy_property(self):
        scanner = BarcodeQRScanner(strategy=LayerStrategy.XOR)
        self.assertEqual(scanner.strategy, LayerStrategy.XOR)

    def test_scan_image_raises_without_pyzbar(self):
        scanner = BarcodeQRScanner()
        scanner._has_pyzbar = False
        with self.assertRaises(ImportError):
            scanner.scan_image("any_path.png")

    def test_layer_count_tracks_scans(self):
        scanner = BarcodeQRScanner()
        self.assertEqual(scanner.layer_count, 0)
        scanner.scan_raw("a", ScanType.BARCODE)
        self.assertEqual(scanner.layer_count, 1)
        scanner.scan_raw("b", ScanType.QR_CODE)
        self.assertEqual(scanner.layer_count, 2)

    def test_interleave_strategy_via_scanner(self):
        scanner = BarcodeQRScanner(strategy=LayerStrategy.INTERLEAVE)
        scanner.scan_raw("ACE", ScanType.BARCODE)
        scanner.scan_raw("BDF", ScanType.QR_CODE)
        self.assertEqual(scanner.assemble_key(), "ABCDEF")


# ---------------------------------------------------------------------------
# Key type detection
# ---------------------------------------------------------------------------

class TestDetectKeyType(unittest.TestCase):

    def test_wif_compressed(self):
        wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
        self.assertEqual(detect_key_type(wif), "wif")

    def test_wif_uncompressed(self):
        wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
        self.assertEqual(detect_key_type(wif), "wif")

    def test_hex_key(self):
        hex_key = "0000000000000000000000000000000000000000000000000000000000000001"
        self.assertEqual(detect_key_type(hex_key), "hex")

    def test_mnemonic_12_words(self):
        mnemonic = "abandon " * 11 + "about"
        self.assertEqual(detect_key_type(mnemonic.strip()), "mnemonic")

    def test_mnemonic_24_words(self):
        mnemonic = " ".join(["abandon"] * 23 + ["art"])
        self.assertEqual(detect_key_type(mnemonic), "mnemonic")

    def test_unknown(self):
        self.assertEqual(detect_key_type("notakey"), "unknown")

    def test_strips_whitespace(self):
        wif = "  KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn  "
        self.assertEqual(detect_key_type(wif), "wif")


# ---------------------------------------------------------------------------
# End-to-end: split → assemble → detect
# ---------------------------------------------------------------------------

class TestEndToEnd(unittest.TestCase):

    def test_wif_split_concatenate(self):
        """Split a WIF key into two halves, encode each, reassemble."""
        wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
        mid = len(wif) // 2
        part1, part2 = wif[:mid], wif[mid:]

        scanner = BarcodeQRScanner(strategy=LayerStrategy.CONCATENATE)
        scanner.hold_input("recovery_address", "bc1qtest", visible_prefix=3, visible_suffix=3)
        scanner.scan_raw(part1, ScanType.BARCODE)
        scanner.scan_raw(part2, ScanType.QR_CODE)

        assembled = scanner.assemble_key()
        self.assertEqual(assembled, wif)
        self.assertEqual(detect_key_type(assembled), "wif")

    def test_hex_split_xor_roundtrip(self):
        """XOR two hex fragments to recover the original hex key."""
        original = "deadbeefcafe0123456789abcdef0123deadbeefcafe0123456789abcdef0123"
        # Create a random mask layer (all 0x55 bytes)
        mask = "55" * 32
        # Compute masked = original XOR mask
        orig_bytes = bytes.fromhex(original)
        mask_bytes = bytes.fromhex(mask)
        masked_bytes = bytes(a ^ b for a, b in zip(orig_bytes, mask_bytes))
        masked_hex = masked_bytes.hex()

        scanner = BarcodeQRScanner(strategy=LayerStrategy.XOR)
        scanner.scan_raw(mask, ScanType.BARCODE)       # layer 1: mask
        scanner.scan_raw(masked_hex, ScanType.QR_CODE)  # layer 2: masked key

        assembled = scanner.assemble_key()
        self.assertEqual(assembled, original)
        self.assertEqual(detect_key_type(assembled), "hex")

    def test_mnemonic_interleaved_split(self):
        """Interleave two halves of a mnemonic word and verify reassembly."""
        # Use a simple word for testing
        word = "abandon"
        # Split: odd indices to BARCODE, even to QR
        part_barcode = word[0::2]   # a,a,d,n  → "aadn"
        part_qr = word[1::2]        # b,n,o    → "bno"

        scanner = BarcodeQRScanner(strategy=LayerStrategy.INTERLEAVE)
        scanner.scan_raw(part_barcode, ScanType.BARCODE)
        scanner.scan_raw(part_qr, ScanType.QR_CODE)
        assembled = scanner.assemble_key()
        # interleave("aadn", "bno") → a b a n d o n
        self.assertEqual(assembled, "abandon")


if __name__ == "__main__":
    unittest.main()
