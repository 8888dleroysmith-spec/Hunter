from setuptools import setup, find_packages

setup(
    name="hunter",
    version="0.1.0",
    description="Bitcoin UTXO Recovery Framework — recover BTC from keys you own",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "python-bitcoinrpc>=1.0",
        "ecdsa>=0.18.0",
        "base58>=2.1.1",
        "mnemonic>=0.20",
        "bip32utils>=0.3.post4",
        "requests>=2.28.0",
        "pyserial>=3.5",
        "plyvel>=1.5.0",
        "flask>=3.0.0",
        "werkzeug>=3.0.0",
    ],
    entry_points={
        "console_scripts": [
            "hunter=hunter.recovery_engine:main",
            "hunter-web=hunter.web.app:main",
        ],
    },
)
