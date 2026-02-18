"""Bitcoin Core RPC client wrapper.

Provides a thin abstraction over python-bitcoinrpc with reconnection logic,
timeout handling, and convenience methods used by the recovery pipeline.
"""

import logging
import time
from typing import Any, Dict, List, Optional

from bitcoinrpc.authproxy import AuthServiceProxy, JSONRPCException

from hunter.config import HunterConfig

logger = logging.getLogger("hunter.rpc")

# ---------------------------------------------------------------------------
# Retry / backoff parameters
# ---------------------------------------------------------------------------
MAX_RETRIES = 4
BACKOFF_BASE = 2  # seconds


class RPCError(Exception):
    """Raised when an RPC call fails after retries."""


class BitcoinRPC:
    """Wrapper around AuthServiceProxy with automatic retry and helpers."""

    def __init__(self, config: HunterConfig):
        self.config = config
        self._conn: Optional[AuthServiceProxy] = None

    # ------------------------------------------------------------------
    # Connection management
    # ------------------------------------------------------------------

    def _connect(self) -> AuthServiceProxy:
        """Create a fresh RPC connection."""
        url = self.config.rpc_url()
        logger.debug("Connecting to Bitcoin Core RPC at %s:%s",
                      self.config.rpc_host, self.config.rpc_port)
        return AuthServiceProxy(url, timeout=120)

    @property
    def conn(self) -> AuthServiceProxy:
        if self._conn is None:
            self._conn = self._connect()
        return self._conn

    def reconnect(self) -> None:
        self._conn = self._connect()

    # ------------------------------------------------------------------
    # Generic call with retry
    # ------------------------------------------------------------------

    def call(self, method: str, *params: Any) -> Any:
        """Call an RPC method with exponential-backoff retry."""
        last_err: Optional[Exception] = None
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                result = getattr(self.conn, method)(*params)
                return result
            except (ConnectionError, OSError, JSONRPCException) as exc:
                last_err = exc
                wait = BACKOFF_BASE ** attempt
                logger.warning("RPC call %s failed (attempt %d/%d): %s — retrying in %ds",
                               method, attempt, MAX_RETRIES, exc, wait)
                time.sleep(wait)
                self.reconnect()
        raise RPCError(f"RPC {method} failed after {MAX_RETRIES} attempts: {last_err}")

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    def get_blockchain_info(self) -> Dict[str, Any]:
        return self.call("getblockchaininfo")

    def get_block_count(self) -> int:
        return self.call("getblockcount")

    def get_block_hash(self, height: int) -> str:
        return self.call("getblockhash", height)

    def get_block(self, blockhash: str, verbosity: int = 2) -> Dict[str, Any]:
        return self.call("getblock", blockhash, verbosity)

    def get_raw_transaction(self, txid: str, verbose: bool = True) -> Dict[str, Any]:
        return self.call("getrawtransaction", txid, verbose)

    def send_raw_transaction(self, hex_tx: str) -> str:
        """Broadcast a signed transaction. Returns the txid."""
        return self.call("sendrawtransaction", hex_tx)

    def test_mempool_accept(self, rawtxs: List[str]) -> List[Dict[str, Any]]:
        return self.call("testmempoolaccept", rawtxs)

    def scan_txout_set(self, descriptors: List[str]) -> Dict[str, Any]:
        """Use the scantxoutset RPC to find UTXOs matching output descriptors.

        Descriptors examples:
            - "addr(1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa)"
            - "combo(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)"
            - "pkh([d34db33f/44'/0'/0']xpub.../0/*)"
        """
        logger.info("Starting scantxoutset with %d descriptor(s) …", len(descriptors))
        return self.call("scantxoutset", "start", descriptors)

    def estimate_smart_fee(self, conf_target: int = 6) -> float:
        """Return estimated fee rate in BTC/kB. Falls back to config default."""
        try:
            result = self.call("estimatesmartfee", conf_target)
            if "feerate" in result:
                return result["feerate"]
        except RPCError:
            pass
        # Fallback: convert sat/vB to BTC/kB
        return self.config.fee_rate * 1e-8 * 1000

    def get_network_info(self) -> Dict[str, Any]:
        return self.call("getnetworkinfo")

    def ping(self) -> bool:
        """Quick connectivity check."""
        try:
            self.call("getblockchaininfo")
            return True
        except RPCError:
            return False
