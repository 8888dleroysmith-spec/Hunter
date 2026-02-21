"""Recovery engine — the main orchestrator and background daemon.

This is the entry point for the Hunter framework. It:
  1. Parses CLI arguments and loads configuration
  2. Imports keys from the specified sources
  3. Derives all addresses from those keys
  4. Scans the UTXO set using the selected mode (RPC, chainstate, blockfiles, tether)
  5. Plans and optionally executes sweep transactions
  6. Optionally runs as a daemon, re-scanning periodically

Usage:
    hunter --mode rpc --seed "mnemonic ..." --recovery-address bc1q...
    hunter --mode blockfiles --datadir /path/to/blocks --wif L1abc...
    hunter --mode tether --serial-port /dev/ttyUSB0 --seed "mnemonic ..."
    hunter --mode chainstate --wif L1abc... --recovery-address bc1q...
"""

import argparse
import logging
import signal
import sys
import time
from typing import List, Optional

from hunter.barcode_qr_scanner import (
    BarcodeQRScanner,
    LayerStrategy,
    ScanType,
    detect_key_type,
)
from hunter.config import HunterConfig
from hunter.key_recovery import (
    DerivedAddress,
    derive_addresses_from_seed,
    extract_keys_from_wallet_dat,
    import_hex_key,
    import_wif,
)
from hunter.laws import LAWS, print_laws, validate_sweep
from hunter.utxo_scanner import ScanResult, UTXO, UTXOScanner
from hunter.transaction_builder import TransactionBuilder

logger = logging.getLogger("hunter.engine")

# ---------------------------------------------------------------------------
# Signal handling for graceful shutdown
# ---------------------------------------------------------------------------
_shutdown = False


def _signal_handler(signum, frame):
    global _shutdown
    logger.info("Received signal %d — shutting down …", signum)
    _shutdown = True


# ---------------------------------------------------------------------------
# Core pipeline
# ---------------------------------------------------------------------------

def _import_from_scanner(
    args: argparse.Namespace,
    all_addresses: List[DerivedAddress],
) -> None:
    """Assemble a key from layered barcode/QR scans and import it."""
    if not getattr(args, "barcode_image", None) and not getattr(args, "qr_image", None):
        return

    strategy = LayerStrategy(getattr(args, "layer_strategy", "concatenate"))
    scanner = BarcodeQRScanner(strategy=strategy)

    # Hold the recovery address so it is never mixed into the assembled key.
    if getattr(args, "recovery_address", None):
        scanner.hold_input("recovery_address", args.recovery_address,
                           visible_prefix=6, visible_suffix=6)
        logger.info(
            "Held recovery_address: %s",
            scanner.held_inputs_masked()["recovery_address"],
        )

    # Layer 1 — barcode (typically the first fragment / mask key)
    if getattr(args, "barcode_image", None):
        layer = scanner.scan_image(args.barcode_image)
        if layer is None:
            logger.error("No barcode found in %s — aborting scan-layer import",
                         args.barcode_image)
            return
        logger.info("Barcode layer: %s", scanner.mask(layer.raw_data))

    # Layer 2 — QR code (typically the main / second fragment)
    if getattr(args, "qr_image", None):
        layer = scanner.scan_image(args.qr_image)
        if layer is None:
            logger.error("No QR code found in %s — aborting scan-layer import",
                         args.qr_image)
            return
        logger.info("QR layer: %s", scanner.mask(layer.raw_data))

    assembled = scanner.assemble_key()
    if not assembled:
        logger.error("Scan layer assembly produced an empty key — skipping")
        return

    key_type = detect_key_type(assembled)
    logger.info(
        "Assembled key (strategy=%s, type=%s): %s",
        strategy.value,
        key_type,
        scanner.mask(assembled),
    )

    if key_type == "wif":
        addrs = import_wif(assembled)
        all_addresses.extend(addrs)
    elif key_type == "hex":
        addrs = import_hex_key(assembled)
        all_addresses.extend(addrs)
    elif key_type == "mnemonic":
        passphrase = getattr(args, "passphrase", "") or ""
        max_idx = getattr(args, "max_index", None)
        addrs = derive_addresses_from_seed(
            mnemonic=assembled,
            passphrase=passphrase,
            gap_limit=20,
            max_index=max_idx or 20,
        )
        all_addresses.extend(addrs)
    else:
        logger.error(
            "Assembled scan-layer data has unknown key type — cannot import. "
            "Check your layer strategy and image files."
        )


def import_keys(args: argparse.Namespace, config: HunterConfig) -> List[DerivedAddress]:
    """Import keys from all specified sources and derive addresses."""
    all_addresses: List[DerivedAddress] = []

    # Layered barcode + QR scan import
    _import_from_scanner(args, all_addresses)

    # BIP39 seed
    if args.seed:
        logger.info("Importing BIP39 mnemonic …")
        passphrase = args.passphrase or ""
        addrs = derive_addresses_from_seed(
            mnemonic=args.seed,
            passphrase=passphrase,
            gap_limit=config.gap_limit,
            max_index=args.max_index or config.max_derivation_index,
        )
        all_addresses.extend(addrs)

    # WIF keys
    if args.wif:
        for wif in args.wif:
            logger.info("Importing WIF key …")
            addrs = import_wif(wif)
            all_addresses.extend(addrs)

    # Hex keys
    if args.hex_key:
        for hk in args.hex_key:
            logger.info("Importing hex key …")
            addrs = import_hex_key(hk)
            all_addresses.extend(addrs)

    # wallet.dat
    if args.wallet_dat:
        logger.info("Extracting keys from wallet.dat: %s", args.wallet_dat)
        addrs = extract_keys_from_wallet_dat(args.wallet_dat)
        all_addresses.extend(addrs)

    if not all_addresses:
        logger.error("No keys imported. Provide --seed, --wif, --hex-key, or --wallet-dat")
        sys.exit(1)

    # Deduplicate by address string
    seen = set()
    unique = []
    for da in all_addresses:
        if da.address not in seen:
            seen.add(da.address)
            unique.append(da)

    logger.info("Imported %d unique addresses from %d total derivations",
                len(unique), len(all_addresses))
    return unique


def scan(mode: str, config: HunterConfig, addresses: List[DerivedAddress]) -> ScanResult:
    """Run a UTXO scan using the selected mode."""
    scanner = UTXOScanner(config)

    if mode == "rpc":
        return scanner.scan_via_rpc(addresses)

    elif mode == "chainstate":
        return scanner.scan_chainstate(addresses)

    elif mode == "blockfiles":
        from hunter.block_parser import BlockFileScanner
        block_scanner = BlockFileScanner(config)
        outputs = block_scanner.scan(addresses)
        # Convert block parser outputs to a ScanResult
        # (block parser finds historical outputs — some may already be spent)
        result = ScanResult()
        result.addresses_scanned = len(addresses)
        for out in outputs:
            utxo = UTXO(
                txid=out.txid,
                vout=out.tx_index,
                address="",
                amount_sat=out.value,
                script_pubkey=out.script_pubkey.hex(),
            )
            result.utxos.append(utxo)
            result.total_sat += out.value
        logger.warning(
            "Block file scan found %d outputs — note: some may already be spent. "
            "Use RPC or chainstate mode for confirmed UTXO status.",
            len(outputs),
        )
        return result

    elif mode == "tether":
        from hunter.tether import TetherClient
        client = TetherClient(config)
        if not client.connect():
            logger.error("Tether connection failed")
            return ScanResult(errors=["Tether connection failed"])

        try:
            # Use tether as RPC proxy
            unique_addrs = list({da.address for da in addresses})
            addr_map = {da.address: da for da in addresses}
            result = ScanResult()
            result.addresses_scanned = len(unique_addrs)

            BATCH_SIZE = 500
            for i in range(0, len(unique_addrs), BATCH_SIZE):
                batch = unique_addrs[i:i + BATCH_SIZE]
                descriptors = [f"addr({addr})" for addr in batch]

                scan_result = client.scan_txout_set(descriptors)
                if not scan_result or "unspents" not in scan_result:
                    continue

                for unspent in scan_result["unspents"]:
                    addr = unspent.get("desc", "")
                    if "addr(" in addr:
                        addr = addr.split("addr(")[1].split(")")[0]

                    amount_sat = int(round(unspent.get("amount", 0) * 1e8))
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
                    result.utxos.append(utxo)
                    result.total_sat += amount_sat

            return result
        finally:
            client.disconnect()

    else:
        logger.error("Unknown scan mode: %s", mode)
        return ScanResult(errors=[f"Unknown mode: {mode}"])


def execute_sweep(config: HunterConfig, scan_result: ScanResult) -> Optional[str]:
    """Build and optionally broadcast a sweep transaction."""
    sweepable = scan_result.sweepable_utxos
    if not sweepable:
        logger.info("No sweepable UTXOs found")
        return None

    # Validate against the 27 Laws
    violations = validate_sweep(sweepable, config)
    if violations:
        for v in violations:
            logger.warning("Law violation: %s", v)
        logger.error("Sweep blocked by recovery laws — review violations above")
        return None

    builder = TransactionBuilder(config)

    # Show the plan
    plan = builder.plan_sweep(sweepable)
    logger.info(plan.summary())

    # Build the transaction
    raw_hex = builder.build_sweep_transaction(sweepable)
    logger.info("Raw transaction hex (%d chars): %s…", len(raw_hex), raw_hex[:80])

    if config.broadcast:
        txid = builder.broadcast(raw_hex)
        logger.info("Sweep broadcast! TXID: %s", txid)
        return txid
    else:
        logger.info("Broadcast disabled (--broadcast to enable). Raw hex saved.")
        # Write raw tx to file
        tx_file = "sweep_transaction.hex"
        with open(tx_file, "w") as f:
            f.write(raw_hex)
        logger.info("Raw transaction written to %s", tx_file)
        return raw_hex


# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hunter",
        description="Hunter — Bitcoin UTXO Recovery Framework",
    )

    # Mode
    parser.add_argument(
        "--mode", choices=["rpc", "chainstate", "blockfiles", "tether"],
        default="rpc",
        help="Scanning mode (default: rpc)",
    )

    # Key sources
    key_group = parser.add_argument_group("Key import")
    key_group.add_argument("--seed", type=str, help="BIP39 mnemonic seed phrase")
    key_group.add_argument("--passphrase", type=str, default="", help="BIP39 passphrase")
    key_group.add_argument("--wif", type=str, nargs="+", help="WIF private key(s)")
    key_group.add_argument("--hex-key", type=str, nargs="+", help="Raw hex private key(s)")
    key_group.add_argument("--wallet-dat", type=str, help="Path to wallet.dat file")
    key_group.add_argument("--max-index", type=int, help="Max derivation index to scan")

    # Layered barcode + QR scan import
    scan_group = parser.add_argument_group(
        "Layered scan import (barcode + QR)",
        description=(
            "Import a key by layering a barcode scan and a QR code scan. "
            "Neither image alone contains the full key. "
            "Sensitive values are masked in all log output. "
            "The recovery address is held constant and never included in the assembled key."
        ),
    )
    scan_group.add_argument(
        "--barcode-image", type=str, metavar="PATH",
        help="Image file containing a barcode (layer 1 / mask fragment)",
    )
    scan_group.add_argument(
        "--qr-image", type=str, metavar="PATH",
        help="Image file containing a QR code (layer 2 / main fragment)",
    )
    scan_group.add_argument(
        "--layer-strategy",
        choices=["concatenate", "interleave", "xor", "replace"],
        default="concatenate",
        help=(
            "How to combine the barcode and QR layers into one key. "
            "concatenate (default): barcode_data + qr_data. "
            "interleave: characters alternate between layers. "
            "xor: byte-wise XOR (layers must encode hex). "
            "replace: QR layer overrides the barcode layer."
        ),
    )

    # Recovery target
    parser.add_argument("--recovery-address", type=str, required=True,
                        help="Bitcoin address to sweep recovered funds to")

    # RPC settings
    rpc_group = parser.add_argument_group("RPC connection")
    rpc_group.add_argument("--rpc-host", default="127.0.0.1")
    rpc_group.add_argument("--rpc-port", type=int, default=8332)
    rpc_group.add_argument("--rpc-user", default="")
    rpc_group.add_argument("--rpc-pass", default="")

    # Block file / chainstate paths
    parser.add_argument("--datadir", type=str, help="Bitcoin data directory")
    parser.add_argument("--blocks-dir", type=str, help="Path to blocks/ directory")
    parser.add_argument("--chainstate-dir", type=str, help="Path to chainstate/ directory")

    # Tether
    tether_group = parser.add_argument_group("USB tether")
    tether_group.add_argument("--serial-port", type=str, help="Serial port (e.g. /dev/ttyUSB0)")
    tether_group.add_argument("--serial-baud", type=int, default=115200)

    # Transaction
    tx_group = parser.add_argument_group("Transaction")
    tx_group.add_argument("--fee-rate", type=int, default=10, help="Fee rate in sat/vB")
    tx_group.add_argument("--broadcast", action="store_true", help="Broadcast the sweep tx")

    # Daemon
    parser.add_argument("--daemon", action="store_true", help="Run as background daemon")
    parser.add_argument("--scan-interval", type=int, default=300,
                        help="Seconds between scans in daemon mode")

    # Misc
    parser.add_argument("--network", choices=["mainnet", "testnet", "signet", "regtest"],
                        default="mainnet")
    parser.add_argument("--log-level", default="INFO")
    parser.add_argument("--log-file", type=str)
    parser.add_argument("--show-laws", action="store_true", help="Print the 27 Laws and exit")
    parser.add_argument("--config", type=str, help="Path to JSON config file")

    return parser


def args_to_config(args: argparse.Namespace) -> HunterConfig:
    """Build a HunterConfig from parsed CLI arguments."""
    config = HunterConfig()

    if args.config:
        config = HunterConfig.load(args.config)

    # Overlay CLI args
    config.rpc_host = args.rpc_host
    config.rpc_port = args.rpc_port
    config.rpc_user = args.rpc_user
    config.rpc_password = args.rpc_pass
    config.network = args.network
    config.recovery_address = args.recovery_address
    config.fee_rate = args.fee_rate
    config.broadcast = args.broadcast
    config.daemon = args.daemon
    config.scan_interval = args.scan_interval
    config.log_level = args.log_level
    config.log_file = args.log_file

    if args.serial_port:
        config.serial_port = args.serial_port
    config.serial_baud = args.serial_baud

    if args.datadir:
        import os
        config.blocks_dir = os.path.join(args.datadir, "blocks")
        config.chainstate_dir = os.path.join(args.datadir, "chainstate")
    if args.blocks_dir:
        config.blocks_dir = args.blocks_dir
    if args.chainstate_dir:
        config.chainstate_dir = args.chainstate_dir

    return config


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def main():
    parser = build_parser()
    args = parser.parse_args()

    # Show laws and exit
    if args.show_laws:
        print_laws()
        sys.exit(0)

    config = args_to_config(args)
    config.configure_logging()

    logger.info("=" * 60)
    logger.info("Hunter — Bitcoin UTXO Recovery Framework v0.1.0")
    logger.info("=" * 60)
    logger.info("Mode: %s | Network: %s", args.mode, config.network)

    # Print the 27 Laws
    print_laws()

    # Set up signal handlers
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    # Import keys
    addresses = import_keys(args, config)
    logger.info("Ready to scan %d addresses", len(addresses))

    if config.daemon:
        # Daemon mode — scan repeatedly
        logger.info("Running in daemon mode (interval: %ds)", config.scan_interval)
        while not _shutdown:
            result = scan(args.mode, config, addresses)
            if result.utxos:
                execute_sweep(config, result)
            if _shutdown:
                break
            logger.info("Next scan in %d seconds …", config.scan_interval)
            for _ in range(config.scan_interval):
                if _shutdown:
                    break
                time.sleep(1)
    else:
        # Single scan
        result = scan(args.mode, config, addresses)
        print(result.summary())
        if result.utxos:
            execute_sweep(config, result)

    logger.info("Hunter shutdown complete")


if __name__ == "__main__":
    main()
