# Hunter — Bitcoin UTXO Recovery Framework

Hunter is a legitimate Bitcoin recovery tool that helps you find and sweep
unspent transaction outputs (UTXOs) belonging to keys **you already possess**.

## What This Does

1. **Key Import** — accepts WIF private keys, BIP39 mnemonic seeds,
   BIP32/44/49/84 HD derivation paths, and raw `wallet.dat` files.
2. **Address Derivation** — derives all associated addresses (P2PKH, P2SH-P2WPKH,
   P2WPKH, P2TR) from your keys.
3. **UTXO Scanning** — queries a Bitcoin Core full node via RPC (`scantxoutset`)
   or parses the LevelDB chainstate and raw `blk*.dat` files directly.
4. **Sweep Transactions** — builds, signs, and optionally broadcasts transactions
   that consolidate found UTXOs into a single recovery wallet address.
5. **USB Tether Mode** — connects to a remote PC running Bitcoin Core over a
   serial/USB link for air-gapped or mobile recovery scenarios.
6. **Background Daemon** — runs as a long-lived process, continuously scanning
   for newly confirmed UTXOs matching your key set.

## Important

- This tool **cannot** spend UTXOs you do not have keys for.
- Every Bitcoin UTXO is locked by a script that requires the matching private key.
- This is a recovery tool, not a mining or hacking tool.

## Quick Start

```bash
pip install -e .

# Scan using a BIP39 seed via RPC
hunter --mode rpc \
       --rpc-host 127.0.0.1 --rpc-port 8332 \
       --rpc-user youruser --rpc-pass yourpass \
       --seed "abandon abandon abandon ... about" \
       --recovery-address bc1q...your_address

# Scan raw block files directly
hunter --mode blockfiles \
       --datadir /path/to/bitcoin/blocks \
       --wif L1a2b3c4... \
       --recovery-address bc1q...your_address

# USB tether mode
hunter --mode tether \
       --serial-port /dev/ttyUSB0 \
       --seed "your mnemonic ..." \
       --recovery-address bc1q...your_address
```

## The 27 Laws

See [docs/LAWS.md](docs/LAWS.md) for the operational rules governing recovery.

## License

MIT
