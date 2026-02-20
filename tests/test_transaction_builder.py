"""Tests for transaction builder module."""

import unittest

from hunter.config import HunterConfig
from hunter.transaction_builder import TransactionBuilder, estimate_tx_vsize
from hunter.utxo_scanner import UTXO


class TestFeeEstimation(unittest.TestCase):
    """Test virtual size estimation."""

    def test_single_p2wpkh(self):
        vsize = estimate_tx_vsize(1, ["p2wpkh"])
        # 11 (overhead) + 31 (output) + 68 (input) = 110
        self.assertEqual(vsize, 110)

    def test_single_p2pkh(self):
        vsize = estimate_tx_vsize(1, ["p2pkh"])
        # 11 + 31 + 148 = 190
        self.assertEqual(vsize, 190)

    def test_mixed_inputs(self):
        vsize = estimate_tx_vsize(3, ["p2wpkh", "p2sh-p2wpkh", "p2pkh"])
        # 11 + 31 + 68 + 91 + 148 = 349
        self.assertEqual(vsize, 349)


class TestSweepPlan(unittest.TestCase):
    """Test sweep plan creation."""

    def _make_utxo(self, amount_sat=100000, addr_type="p2wpkh") -> UTXO:
        return UTXO(
            txid="aa" * 32,
            vout=0,
            address="bc1qtest",
            amount_sat=amount_sat,
            script_pubkey="0014" + "ab" * 20,
            addr_type=addr_type,
            private_key=b"\x01" * 32,
        )

    def test_plan_single_utxo(self):
        config = HunterConfig(
            recovery_address="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            fee_rate=10,
        )
        builder = TransactionBuilder(config)
        utxos = [self._make_utxo(100000)]
        plan = builder.plan_sweep(utxos)

        self.assertEqual(plan.total_input_sat, 100000)
        self.assertEqual(plan.fee_sat, 1100)  # 110 vB * 10 sat/vB
        self.assertEqual(plan.output_sat, 98900)

    def test_plan_no_utxos_raises(self):
        config = HunterConfig(
            recovery_address="bc1qtest",
            fee_rate=10,
        )
        builder = TransactionBuilder(config)
        with self.assertRaises(ValueError):
            builder.plan_sweep([])

    def test_plan_no_recovery_address_raises(self):
        config = HunterConfig(fee_rate=10)
        builder = TransactionBuilder(config)
        utxos = [self._make_utxo()]
        with self.assertRaises(ValueError):
            builder.plan_sweep(utxos)

    def test_plan_insufficient_funds_raises(self):
        config = HunterConfig(
            recovery_address="bc1qtest",
            fee_rate=1000,  # very high fee
        )
        builder = TransactionBuilder(config)
        utxos = [self._make_utxo(amount_sat=100)]  # tiny amount
        with self.assertRaises(ValueError):
            builder.plan_sweep(utxos)

    def test_plan_float_fee_rate_produces_integer_amounts(self):
        """Float fee rates (e.g. 1.5 sat/vB) must not produce float output_sat."""
        config = HunterConfig(
            recovery_address="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            fee_rate=1.5,
        )
        builder = TransactionBuilder(config)
        utxos = [self._make_utxo(amount_sat=10_000_000)]
        plan = builder.plan_sweep(utxos)

        self.assertIsInstance(plan.fee_sat, int)
        self.assertIsInstance(plan.output_sat, int)
        # fee = round(110 vB * 1.5) = 165 sat
        self.assertEqual(plan.fee_sat, 165)
        self.assertEqual(plan.output_sat, 10_000_000 - 165)

    def test_plan_large_utxo_count(self):
        """10000 UTXOs should produce a valid sweep plan."""
        config = HunterConfig(
            recovery_address="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            fee_rate=10,
        )
        builder = TransactionBuilder(config)
        # 10000 UTXOs each with 10000 sat (total 0.1 BTC)
        utxos = [self._make_utxo(amount_sat=10_000) for _ in range(10_000)]
        plan = builder.plan_sweep(utxos)

        self.assertEqual(plan.total_input_sat, 100_000_000)
        self.assertEqual(len(plan.utxos), 10_000)
        self.assertIsInstance(plan.fee_sat, int)
        self.assertIsInstance(plan.output_sat, int)
        self.assertGreater(plan.output_sat, 0)

    def test_plan_large_btc_amount(self):
        """Large BTC amounts (e.g. 10000 BTC) must be handled as integers."""
        config = HunterConfig(
            recovery_address="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            fee_rate=10,
        )
        builder = TransactionBuilder(config)
        # 10000 BTC in satoshis
        large_amount = 10_000 * 100_000_000  # 1_000_000_000_000 sat
        utxos = [self._make_utxo(amount_sat=large_amount)]
        plan = builder.plan_sweep(utxos)

        self.assertEqual(plan.total_input_sat, large_amount)
        self.assertIsInstance(plan.fee_sat, int)
        self.assertIsInstance(plan.output_sat, int)
        self.assertEqual(plan.output_sat, large_amount - plan.fee_sat)


if __name__ == "__main__":
    unittest.main()
