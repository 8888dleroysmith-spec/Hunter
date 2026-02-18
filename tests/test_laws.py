"""Tests for the 27 Laws validation system."""

import unittest
from unittest.mock import MagicMock

from hunter.config import HunterConfig
from hunter.laws import LAWS, get_law, get_laws_by_category, validate_sweep
from hunter.utxo_scanner import UTXO


class TestLawsDefinition(unittest.TestCase):
    """Test that all 27 Laws are properly defined."""

    def test_all_27_laws_exist(self):
        self.assertEqual(len(LAWS), 27)

    def test_laws_numbered_1_to_27(self):
        numbers = [law.number for law in LAWS]
        self.assertEqual(numbers, list(range(1, 28)))

    def test_all_laws_have_titles(self):
        for law in LAWS:
            self.assertTrue(len(law.title) > 0, f"Law {law.number} has empty title")

    def test_all_laws_have_descriptions(self):
        for law in LAWS:
            self.assertTrue(len(law.description) > 0,
                            f"Law {law.number} has empty description")

    def test_all_laws_have_categories(self):
        valid_categories = {"ownership", "security", "transaction",
                            "operational", "verification", "ethical"}
        for law in LAWS:
            self.assertIn(law.category, valid_categories,
                          f"Law {law.number} has invalid category: {law.category}")

    def test_get_law_by_number(self):
        law = get_law(1)
        self.assertIsNotNone(law)
        self.assertEqual(law.title, "Proof of Ownership")

    def test_get_law_invalid_number(self):
        self.assertIsNone(get_law(0))
        self.assertIsNone(get_law(28))

    def test_get_laws_by_category(self):
        ownership = get_laws_by_category("ownership")
        self.assertEqual(len(ownership), 5)
        security = get_laws_by_category("security")
        self.assertEqual(len(security), 5)
        ethical = get_laws_by_category("ethical")
        self.assertEqual(len(ethical), 2)


class TestSweepValidation(unittest.TestCase):
    """Test sweep validation against the Laws."""

    def _make_utxo(self, amount_sat=100000, private_key=b"\x01" * 32,
                   addr_type="p2wpkh") -> UTXO:
        return UTXO(
            txid="a" * 64,
            vout=0,
            address="bc1qtest",
            amount_sat=amount_sat,
            script_pubkey="0014" + "ab" * 20,
            addr_type=addr_type,
            private_key=private_key,
        )

    def _make_config(self, **kwargs) -> HunterConfig:
        defaults = {
            "recovery_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "fee_rate": 10,
        }
        defaults.update(kwargs)
        return HunterConfig(**defaults)

    def test_valid_sweep(self):
        utxos = [self._make_utxo()]
        config = self._make_config()
        violations = validate_sweep(utxos, config)
        self.assertEqual(len(violations), 0)

    def test_no_utxos(self):
        config = self._make_config()
        violations = validate_sweep([], config)
        self.assertTrue(any("Law 17" in v for v in violations))

    def test_missing_private_key(self):
        utxo = self._make_utxo(private_key=None)
        config = self._make_config()
        violations = validate_sweep([utxo], config)
        self.assertTrue(any("Law 1" in v for v in violations))

    def test_no_recovery_address(self):
        utxos = [self._make_utxo()]
        config = self._make_config(recovery_address="")
        violations = validate_sweep(utxos, config)
        self.assertTrue(any("Law 4" in v for v in violations))

    def test_dust_utxo(self):
        utxo = self._make_utxo(amount_sat=100)  # below 546 dust threshold
        config = self._make_config()
        violations = validate_sweep([utxo], config)
        self.assertTrue(any("Law 11" in v for v in violations))

    def test_fee_rate_too_low(self):
        utxos = [self._make_utxo()]
        config = self._make_config(fee_rate=0)
        violations = validate_sweep(utxos, config)
        self.assertTrue(any("Law 12" in v for v in violations))

    def test_fee_rate_too_high(self):
        utxos = [self._make_utxo()]
        config = self._make_config(fee_rate=2000)
        violations = validate_sweep(utxos, config)
        self.assertTrue(any("Law 12" in v for v in violations))

    def test_fee_exceeds_50_percent(self):
        # Small UTXO with high fee rate = fee > 50% of value
        utxo = self._make_utxo(amount_sat=1000)
        config = self._make_config(fee_rate=100)
        violations = validate_sweep([utxo], config)
        self.assertTrue(any("Law 12" in v for v in violations))


if __name__ == "__main__":
    unittest.main()
