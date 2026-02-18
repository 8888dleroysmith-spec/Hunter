"""Tests for configuration module."""

import json
import os
import tempfile
import unittest

from hunter.config import HunterConfig, MAINNET_PORT, TESTNET_PORT


class TestHunterConfig(unittest.TestCase):
    """Test configuration dataclass."""

    def test_defaults(self):
        config = HunterConfig()
        self.assertEqual(config.rpc_host, "127.0.0.1")
        self.assertEqual(config.rpc_port, MAINNET_PORT)
        self.assertEqual(config.network, "mainnet")
        self.assertFalse(config.broadcast)
        self.assertEqual(config.fee_rate, 10)

    def test_rpc_url(self):
        config = HunterConfig(rpc_user="alice", rpc_password="secret")
        url = config.rpc_url()
        self.assertEqual(url, "http://alice:secret@127.0.0.1:8332")

    def test_save_and_load(self):
        config = HunterConfig(
            rpc_user="testuser",
            rpc_password="testpass",
            network="testnet",
            fee_rate=20,
        )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            path = f.name

        try:
            config.save(path)
            loaded = HunterConfig.load(path)
            self.assertEqual(loaded.rpc_user, "testuser")
            self.assertEqual(loaded.rpc_password, "testpass")
            self.assertEqual(loaded.network, "testnet")
            self.assertEqual(loaded.fee_rate, 20)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
