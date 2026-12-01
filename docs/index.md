# BTCRecover
[![Last Push - All Tests (Base Modules)](https://github.com/3rdIteration/btcrecover/workflows/Last%20Push%20-%20All%20Tests%20(Base%20Modules)/badge.svg)](https://github.com/3rdIteration/btcrecover/actions?query=workflow%3A%22Last+Push+-+All+Tests+%28Base+Modules%29%22) [![Weekly - All Tests (Base Modules)](https://github.com/3rdIteration/btcrecover/workflows/Weekly%20-%20All%20Tests%20(Base%20Modules)/badge.svg)](https://github.com/3rdIteration/btcrecover/actions?query=workflow%3A%22Weekly+-+All+Tests+%28Base+Modules%29%22) [![Weekly Run All Tests (Base Modules)](https://github.com/3rdIteration/btcrecover/workflows/Weekly%20-%20All%20Tests%20(+Optional%20Modules)//badge.svg)](https://github.com/3rdIteration/btcrecover/actions?query=workflow%3A%22Weekly+-+All+Tests+%28%2BOptional+Modules%29%22) [![Documentation Status](https://readthedocs.org/projects/btcrecover/badge/?version=latest)](https://btcrecover.readthedocs.io/en/latest/?badge=latest) ![license](https://img.shields.io/badge/license-GPLv2-blue.svg) 

*BTCRecover* is an open source wallet password and seed recovery tool.

For seed based recovery, this is primarily useful in situations where you have lost/forgotten parts of your mnemonic, or have made an error transcribing it. (So you are either seeing an empty wallet or gettign an error that your seed is invalid)

For wallet password or passphrase recovery, it is primarily useful if you have a reasonable idea about what your password might be.

## Getting Started
Your best bet is to follow the [Installing BTCRecover guide](INSTALL.md), then read the "Quick Start" for the recovery type you want. [(Or look at some usage examples)](UsageExamples.md)

## Wallet Scanning

Not sure where your wallet files are? `walletfinder.py` can scan directories to locate supported wallet files and mnemonic seed phrases. It has two modes: **Wallet Mode** auto-detects BTCRecover-supported wallet formats, while **Mnemonic Mode** scans text files for BIP39/SLIP39/Electrum wordlist words. See **[WalletFinder Usage Examples](Usage_Examples/basic_wallet_scanning.md)** for details and examples.

## Getting Support

If you need help, [your best bet is to look at my BTCRecover playlist on YouTube](https://www.youtube.com/playlist?list=PL7rfJxwogDzmd1IanPrmlTg3ewAIq-BZJ) and ask a question in the comments section for any of video closest to your situation.

If you have found a bug, please open an issue on Github here: [https://github.com/3rdIteration/btcrecover/issues](https://github.com/3rdIteration/btcrecover/issues)

## What can I recover? ##

### A lost or mistyped seed phrase (mnemonic) ###

If you're seeing an empty wallet or an "invalid seed" error because you've lost, forgotten or mis-transcribed part of your seed phrase, start with the [Seed Recovery Quickstart](Seedrecover_Quick_Start_Guide.md). (Recovery without a known address requires an [Address Database](Creating_and_Using_AddressDB.md).)

Supported for Bitcoin and many other chains — including Avalanche, Bitcoin Cash, Cardano (Shelley), Cosmos (and Cosmos chains such as Nym and GravityBridge), Dash, DigiByte, Dogecoin, Ethereum, Groestlcoin, Helium, Litecoin, Monacoin, MultiversX, Polkadot (sr25519), Ripple, Secret Network, Solana, Stacks, Stellar, Tezos, Tron, Vertcoin, Zilliqa and many other "Bitcoin-like" coins — plus **SLIP39** shares/passphrases and [descrambling a seed whose word order is unknown](BIP39_descrambling_seedlists.md).

Wallets whose seed phrases are supported include Electrum (1.x–4.x), Electron-Cash, and BIP-32/39/44 wallets such as TREZOR, Ledger, Keepkey, Blockstream Jade, Coinomi, Mycelium, Exodus and MyEtherWallet.

### A forgotten wallet password or passphrase ###

See the **[Wallet Types overview](Wallet_Types/index.md)** for per-wallet guides — Blockchain.com, Metamask, Coinomi, imToken, MultiBit Classic, Yoroi, BitGo, Block.io, Dogechain.info, Ethereum Keystore, Toastwallet and HodlHodl — plus Bitcoin Core, Electrum, mSIGNA, MultiBit HD, btc.com and Bither.

Also supported, and covered in the [Basic Password/Passphrase Recovery Examples](Usage_Examples/basic_password_recoveries.md): BIP-39 passphrases ("25th word") and Electrum "extra words", BIP-38 encrypted paper-wallet keys, brainwallets (SHA-256 and scrypt/WarpWallet), raw private keys, and XLM.

## Capabilities ##

 * [Free and Open Source](http://en.wikipedia.org/wiki/Free_and_open-source_software) — anyone can download, inspect, use and redistribute it
 * Runs on Windows, Linux and macOS (and Android via Termux)
 * Supports Unicode passwords and seeds
 * Multithreaded, with a user-selectable thread count, and the ability to spread a search over multiple devices
 * [GPU acceleration](GPU_Acceleration.md) for Bitcoin Core, Blockchain.com (main and second password), Electrum passwords, and BIP39/Electrum seeds
 * Wildcard expansion and typo simulation for passwords (and typo simulation for seeds)
 * Searching multiple derivation paths at once via the `--pathlist` option
 * Progress bar and ETA display, with optional autosave to interrupt and resume a recovery
 * A simple graphical user interface for seed recovery
 * ["Offline" mode](Extract_Scripts.md) via extract scripts — test passwords on another machine without exposing any of your addresses or private keys

If you want the tool to support a crypto/wallet that isn't listed above, please test that it works and submit a PR which includes a unit test for that coin and also any required code to accept the address format.

**_If you are trying to do a recovery for a coin/wallet that isn't listed above, feel free to contact me as it may be possible for you to sponsor the addition of that crypto as part of an assisted recovery fee._**
