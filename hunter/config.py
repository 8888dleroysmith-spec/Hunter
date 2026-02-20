"""Configuration constants and settings for the Hunter recovery framework."""

import os
import json
import logging
from dataclasses import dataclass, field, asdict
from typing import List, Optional
from pathlib import Path

logger = logging.getLogger("hunter")

# ---------------------------------------------------------------------------
# Network constants
# ---------------------------------------------------------------------------
MAINNET_PORT = 8332
TESTNET_PORT = 18332
SIGNET_PORT = 38332
REGTEST_PORT = 18443

MAINNET_MAGIC = b"\xf9\xbe\xb4\xd9"
TESTNET_MAGIC = b"\x0b\x11\x09\x07"

# BIP44 coin types
BTC_COIN_TYPE = 0
BTC_TESTNET_COIN_TYPE = 1

# Default derivation gap limit — how many empty addresses to scan before
# concluding that no more funds exist along a derivation path.
DEFAULT_GAP_LIMIT = 20

# Maximum number of addresses to derive per path when scanning
MAX_DERIVATION_INDEX = 1000

# Default fee rate in sat/vB for sweep transactions
DEFAULT_FEE_RATE = 10

# Dust threshold in satoshis — UTXOs below this are uneconomical to sweep
DUST_THRESHOLD = 546

# ---------------------------------------------------------------------------
# BIP derivation paths (account 0, external chain)
# ---------------------------------------------------------------------------
BIP44_PATH = "m/44'/0'/0'"   # P2PKH   (1...)
BIP49_PATH = "m/49'/0'/0'"   # P2SH-P2WPKH (3...)
BIP84_PATH = "m/84'/0'/0'"   # P2WPKH  (bc1q...)
BIP86_PATH = "m/86'/0'/0'"   # P2TR    (bc1p...)

ALL_DERIVATION_PATHS = [BIP44_PATH, BIP49_PATH, BIP84_PATH, BIP86_PATH]

# ---------------------------------------------------------------------------
# File paths
# ---------------------------------------------------------------------------
DEFAULT_BITCOIN_DATADIR = os.path.expanduser("~/.bitcoin")
DEFAULT_BLOCKS_DIR = os.path.join(DEFAULT_BITCOIN_DATADIR, "blocks")
DEFAULT_CHAINSTATE_DIR = os.path.join(DEFAULT_BITCOIN_DATADIR, "chainstate")

# ---------------------------------------------------------------------------
# Runtime configuration dataclass
# ---------------------------------------------------------------------------

@dataclass
class HunterConfig:
    """Runtime configuration for a Hunter recovery session."""

    # RPC connection
    rpc_host: str = "127.0.0.1"
    rpc_port: int = MAINNET_PORT
    rpc_user: str = ""
    rpc_password: str = ""

    # Network
    network: str = "mainnet"  # mainnet | testnet | signet | regtest

    # Scanning
    gap_limit: int = DEFAULT_GAP_LIMIT
    max_derivation_index: int = MAX_DERIVATION_INDEX
    derivation_paths: List[str] = field(default_factory=lambda: list(ALL_DERIVATION_PATHS))

    # Transaction building
    recovery_address: str = ""
    fee_rate: float = DEFAULT_FEE_RATE
    dust_threshold: int = DUST_THRESHOLD
    broadcast: bool = False  # safety default: do NOT auto-broadcast

    # Block file / chainstate paths
    blocks_dir: str = DEFAULT_BLOCKS_DIR
    chainstate_dir: str = DEFAULT_CHAINSTATE_DIR

    # Tether / USB
    serial_port: Optional[str] = None
    serial_baud: int = 115200

    # Daemon
    daemon: bool = False
    scan_interval: int = 300  # seconds between scans in daemon mode

    # Logging
    log_level: str = "INFO"
    log_file: Optional[str] = None

    def rpc_url(self) -> str:
        """Return the full RPC URL for python-bitcoinrpc."""
        return f"http://{self.rpc_user}:{self.rpc_password}@{self.rpc_host}:{self.rpc_port}"

    def configure_logging(self) -> None:
        """Set up logging based on current config."""
        level = getattr(logging, self.log_level.upper(), logging.INFO)
        handlers: list = [logging.StreamHandler()]
        if self.log_file:
            handlers.append(logging.FileHandler(self.log_file))
        logging.basicConfig(
            level=level,
            format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
            handlers=handlers,
        )

    def save(self, path: str) -> None:
        """Persist config to a JSON file."""
        Path(path).write_text(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls, path: str) -> "HunterConfig":
        """Load config from a JSON file."""
        data = json.loads(Path(path).read_text())
        return cls(**data)
