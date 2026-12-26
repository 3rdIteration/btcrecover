# Installing BTCRecover #

There are a few basic steps to installing BTCRecover.

1) Download and unzip the BTCRecover script

2) Download and install Python3 ([see which version is recommended for your system](#which-version-of-python-should-i-use))

3) Install required packages via Python PIP

4) (Optional) Install PyOpenCL module for GPU Acceleration

5) Test your installation (Optional, but a good idea)

These steps are also covered in Videos below for each supported Operating System.

**Note: Depending on your operating system and python environment, you may need to replace the `python` command with `python3`. (By default, the command to use will be `python` in Windows and `python3` in Linux) Most non-technical users are on Windows, so all example commands will use `python` to match the defaults for this platform** 

**Video Tutorials**

Windows: <https://youtu.be/JveLyJqEgLk>

Ubuntu Linux: <https://youtu.be/Met3NbxcZTU>

MacOS: <https://youtu.be/PMxkf4VYnkk>

Android via Termux: <https://youtu.be/QrCWigmJFjA>

## 1) Downloading *btcrecover* ##

Just download the latest version from <https://github.com/3rdIteration/btcrecover/archive/master.zip> and unzip it to a location of your choice. There’s no installation procedure for *btcrecover* itself, however there are additional requirements below depending on your operating system and the wallet type you’re trying to recover.

You can also use Git (If you have it installed) to do this with the command `git clone https://github.com/3rdIteration/btcrecover/`


## 2) Install Python ##

### Which version of Python should I use? ###

| Platform | Recommended version | How to get it |
|---|---|---|
| Windows | **Python 3.13** | [Microsoft Store](https://apps.microsoft.com/detail/9PNRBTZXMB4Z), see [Windows](#windows) |
| MacOS | **Python 3.13** | `brew install python@3.13`, **not** `brew install python`, see [MacOS](#macos) |
| Ubuntu 26.04 | **Python 3.14** | Already installed, see [Linux](#linux) |
| Ubuntu 24.04, Linux Mint 22, Debian 12 and 13 | **The version it comes with** (3.11, 3.12 or 3.13) | Already installed, see [Linux](#linux) |
| Android (Termux) | **The version it comes with** | Termux only provides one version, see [Termux](#android-via-termux) |

Python 3.11, 3.12, 3.13 and 3.14 all run at full speed and support every wallet type, so there is no need to change if you already have one of these. **Avoid Python 3.15 for now**, as some of the packages that BTCRecover uses don't support it yet:

| Python | Speed (secp256k1 backend) | Wallet support with `requirements-full.txt` |
|---|---|---|
| 3.11, 3.12, 3.13, 3.14 | Fast (`wallycore`) | Everything |
| 3.15 | Around 100× slower for public-key derivation (pure Python) | Everything except Avalanche, Cosmos, Hedera, MultiversX (Elrond), Polkadot, Secret Network, Solana, Tezos and Tron |
| 3.10 and older | Not supported | |

BTCRecover is automatically tested with Python 3.11, 3.12, 3.13, 3.14 and 3.15 on Linux and Windows. On MacOS it is tested with Python 3.13 and with the version that Homebrew currently installs by default. Some features may work on earlier versions of Python, your best bet is to use run-all-tests.py to see what works and what doesn't...

### Windows ###
Video Demo of Installing BTCRecover in Windows: <https://youtu.be/JveLyJqEgLk>

Install [Python 3.13 from the Microsoft Store](https://apps.microsoft.com/detail/9PNRBTZXMB4Z). Make sure that you choose **Python 3.13**, as the Store also lists newer versions.

Then check which version the `python` command uses:

    python --version

If this doesn't say 3.13, you have another version of Python installed as well. In that case, use `python3.13` in place of `python`, and `python3.13 -m pip` in place of `pip3`, for all of the commands in this documentation.

**Note for Large Multi-CPU Systems:** Windows limits the number of possible threads to 64. If your system has more logical/physical cores than this, your best bet is to run the tool in Linux. (Ubuntu is an easy place to start)

### Linux ###
Video Demo of Installing BTCRecover in Ubuntu Live USB: <https://youtu.be/Met3NbxcZTU>

Most modern distributions include Python 3 pre-installed. Check which version you have with the command:

    python3 --version

**If this says 3.11, 3.12, 3.13 or 3.14, you can use it as it is.** This includes Ubuntu 24.04 (3.12) and Ubuntu 26.04 (3.14).

**If this says 3.15 or later, install Python 3.13 alongside it.** On Ubuntu LTS releases, you can get it from the [deadsnakes PPA](https://launchpad.net/~deadsnakes/+archive/ubuntu/ppa), a widely used third-party package source:

    sudo add-apt-repository ppa:deadsnakes/ppa
    sudo apt install python3.13 python3.13-venv python3.13-tk python3.13-dev build-essential

On Fedora, use `sudo dnf install python3.13 python3.13-tkinter python3.13-devel gcc` instead.

Then, from inside the BTCRecover folder, create a virtual environment that uses it:

    python3.13 -m venv venv
    source venv/bin/activate

This makes the `python3` and `pip3` commands in the rest of this guide use Python 3.13. **Run the second command again each time you open a new terminal window.** Don't replace or remove the version of Python that came with your system, as other parts of the system depend on it.

If you are using SeedRecover, you will also need to install tkinter (python3-tk) if you want to use the default GUI popups for seedrecover. (Command line use will work find without this package)

Some distributions of Linux will bundle this with Python3, but for others like Ubuntu, you will need to manually install the tkinter module.

You can install this with the command: `sudo apt install python3-tk`

If any of the "pip3" commands below fail, you may also need to install PIP via the command: `sudo apt install python3-pip`

If your installation fails to build cffi, you may also need to install libffi-dev with the command: `sudo apt install libffi-dev`

Some of the packages in `requirements-full.txt` are compiled during installation, so if you are installing those you will also need: `sudo apt install build-essential python3-dev`

If you get a message that there is no installation candidate for Python3-pip, you will need to enable the "universe" repository with the command: `sudo add-apt-repository universe`

You can then re-run the command to install python3-pip from above.

### Android via Termux ###
Some warnings and notes...

* Termux support remains experimental, but automated tests now run weekly via the Termux Docker container on GitHub Actions
  
* Your phone may not have sufficient cooling to run BTCRecover for any meaninful length of time
  
* Performance will also vary dramatically between phones and Android versions... (Though it is actually fast enough to be useful for simple recoveries)
  
* Termux is not a standard Linux environment and is not officially supported, but might work following the process below... (And if it doesn't, just use a PC instead...)
  
* Install Termux following the instructions here: <https://termux.dev/en/> (Currently not officially distributed on Google Play and the version on Google Play is not currently up-to-date)

You will then need to install Python as well as some other packages (Mostly the Coincurve build requirements). Termux only provides one version of Python, so use that one. The version makes little difference here, as [Termux always uses the slower pure-Python backend](#termux-and-the-secp256k1-backends).

    pkg install python-pip git autoconf automake build-essential libtool pkg-config llvm lld rust libsodium

  The `python-pip` package already includes PIP. Attempting to upgrade it with
  `pip install --upgrade pip` will fail and is unnecessary.

Once this is done, you can install the base requirements for BTCRecover that allow recovery of common wallet types. (The full requirements have a lot of packages and will take a long time to build, like 15-20 minutes or more...)

If you want to install the full requirements (requirements-full.txt), some packages like `py-sr25519-bindings` and `cryptography` use maturin as their build backend. The pre-built maturin wheel does not work correctly on Termux, so you need to build maturin from source first and install the affected packages without build isolation:

    export ANDROID_API_LEVEL=24
    export SODIUM_INSTALL=system
    pip install maturin --no-binary maturin
    pip install py-sr25519-bindings==0.2.3 --no-build-isolation
    pip install -r requirements-full.txt

#### Termux and the secp256k1 backends

**coincurve does not work on Termux/aarch64 at all.** Even when it builds from
source, `import coincurve` fails at runtime with
`ImportError: dlopen failed: cannot locate symbol "_Py_NoneStruct"`
(see [ofek/coincurve#189](https://github.com/ofek/coincurve/issues/189)). The
`wallycore` package also has no Android/aarch64 wheel and its source build fails.
As a result, the only secp256k1 backend that works on Termux is the bundled
**pure-Python** implementation — which is correct but around 100× slower for
public-key derivation (see [secp256k1 Backends](#secp256k1-backends)).

Two practical consequences:

 * Install the **base** `requirements.txt` only (or install `wallycore` and
   `pycryptodome` individually). Avoid `requirements-full.txt` on
   Termux: its `bip-utils` package hard-requires `coincurve`, which cannot be
   installed on aarch64, so the full requirements will fail to install there.
 * Expect recoveries on a phone to be slow; this is a CPU/backend limitation,
   not a misconfiguration.

#### Enabling Native RIPEMD160 Support
As of OpenSSL v3 (Late 2021), ripemd160 is no longer enabled by default in some Linux environments and is now part of the "Legacy" set of hash functions. In Linux/MacOS environments, the hashlib module in Python relies on OpenSSL for ripemd160, so if you want full performance in these environments, you may need modify your OpenSSL settings to enable the legacy provider.

You can check if this is required by running `python check_ripemd160.py`

As of July 2022, BTCRecover does include a "pure Python" implementation of RIPEMD160, but this only offers about 1/3 of the performance when compared to a native implementation via hashlib.

Video Demo of this applying fix can be found here: <https://youtu.be/S3DWKp0i4i0>

An example of the modified configuration file can be found here: <https://github.com/3rdIteration/btcrecover/blob/master/docs/example_openssl.cnf>

For more information, see the relevant issue on the OpenSSL Github repository: <https://github.com/openssl/openssl/issues/16994>

### MacOS ###

Video Demo of Installing BTCRecover in MacOS: <https://youtu.be/PMxkf4VYnkk>

The `python3` command that Apple provides (as part of its Command Line Tools) is Python 3.9, which is too old for BTCRecover. Rather than use that, we will use Python 3.13 installed via Brew. These exact steps are run as part of BTCRecover's automatic tests.

1) [Install brew via instructions at brew.sh](https://brew.sh)
   
The Install command is:  

    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

**Then after that has completed, follow the "next steps" instructions too.** They add Homebrew to `~/.zprofile`. If the `brew` command still isn't found after that, open a new terminal window or run:

    source ~/.zprofile
   
2) Install Python 3.13

The Install command is:

    brew install python@3.13 python-tk@3.13

**Don't use plain `brew install python`.** That installs the newest version of Python, which several of the packages BTCRecover uses don't support yet. (See the table above)

3) Create a virtual environment

From inside the BTCRecover folder, run:

    python3.13 -m venv venv
    source venv/bin/activate

This keeps BTCRecover's packages separate from everything else on your Mac, and makes sure that the `python3` and `pip3` commands in the rest of this guide use Python 3.13. **Run the second command again each time you open a new terminal window.**

A few of the packages in `requirements-full.txt` are compiled during installation. This uses Apple's Command Line Tools, which are installed along with Homebrew.

## 3) Install requirements via Python Pip ##

Once both Python3 and PIP have been installed, you can install the requirements for BTCRecover.

### Essential Requirements
You will first want to install the basic packages required for BTCRecover with the command:

`pip3 install -r requirements.txt`

This will give you the functionality needed for recovery of Bitcoin and Ethereum wallets (and clones of these chains) from BIP39/SLIP39 seeds and mnemonics. Support for wallet *files* and other coins needs additional packages; see [Packages for Extended Wallet Support](#packages-for-extended-wallet-support) and the [Wallet Python Package Requirements](#wallet-python-package-requirements) list below.

If when run this command, you get an error message similar to **error: externally-managed-environment** then you need to add an additional argument `--break-system-packages` to the above command. (So the command will be `pip3 install -r requirements.txt --break-system-packages`) 

Note: If you use Python for other things beyond BTCRecover, then the `--break-system-packages` could cause other issues, but in such situations, managing your python virtual environments for your specific system is beyond the scope of this documentation.

<a id="python-314-and-coincurve"></a>

#### Python 3.15 ####

`wallycore`, the library that BTCRecover uses for fast public-key derivation, does not have a pre-built package for Python 3.15 yet, so `requirements.txt` skips it there. BTCRecover still works, using its bundled pure-Python implementation (with a startup warning), but this is around 100× slower for public-key derivation. See [secp256k1 Backends](#secp256k1-backends).

For the same reason, `requirements-full.txt` skips `bip-utils` and `py_crypto_hd_wallet` on Python 3.15, so these wallets won't work: Avalanche, Cosmos, Hedera, MultiversX (Elrond), Polkadot, Secret Network, Solana, Tezos and Tron.

If either of these affects you, use the [recommended version of Python](#which-version-of-python-should-i-use) for your platform instead.

### Packages for Extended Wallet Support
Depending on your wallet type, you may also want to install the packages required for full wallet support. This is a much larger download and may also require that you install additional software on your PC for these packages to build and install.

`pip3 install -r requirements-full.txt`

### Installing individual packages
If you are an advanced user, you may choose to install only those additional packages that are required for the specific recovery you are attempting. More information about which wallets require which packages is at the bottom of this guide.*

## 4) Install PyOpenCL for GPU Acceleration ##

GPU Support will require additional OpenCL libraries to be installed that aren't covered by the above commands... 

For more information and instructions, [see the GPU acceleration page here](./GPU_Acceleration.md)

## 5) Testing your Installation ##

Once you have downloaded and unzipped BTCRecover, installed Python and all required libraries, you can test the program with the command:

`python run-all-tests.py -vv`

This command will take a few minutes to run and should complete without errors, indicating that your system is ready to use all features of BTCRecover.

## Wallet Python Package Requirements ##

**If you want to install all requirements for all wallet types, you can simply use the command `pip3 install -r requirements-full.txt`**

Locate your wallet type in the list below, and follow the instructions for only the sections listed next to your wallet. Wallet types not listed below (for example Metamask and HodlHodl) just need [PyCryptoDome](#pycryptodome) — or simply install everything with `requirements-full.txt` as noted above.

 * Bitcoin Core - optional: [PyCryptoDome](#pycryptodome)
 * MultiBit Classic - recommended: [PyCryptoDome](#pycryptodome)
 * MultiBit HD - optional: [PyCryptoDome](#pycryptodome)
 * Electrum (1.x or 2.x) - recommended: [PyCryptoDome](#pycryptodome)
 * Electrum 2.8+ fully encrypted wallets - [wallycore](#secp256k1-backends), optional: [PyCryptoDome](#pycryptodome)
 * BIP-39 Bitcoin passphrases (e.g. TREZOR) - [wallycore](#secp256k1-backends)
 * BIP-39 Ethereum passphrases (e.g. TREZOR) - [PyCryptoDome](#pycryptodome) [wallycore](#secp256k1-backends)
 * Bitcoinj & Coinomi seed recovery (seedrecover.py) - [Google protobuf](https://pypi.org/project/protobuf/)
 * Block.io - [ecdsa](https://pypi.org/project/ecdsa/)
 * BitGo - [sjcl](https://pypi.org/project/sjcl/)
 * Cardano (Shelley) BIP39 Wallets - works out of the box via the bundled pure-Python ed25519 library; [pynacl](https://pypi.org/project/PyNaCl/) recommended (roughly 70x faster derivation)
 * Yoroi (Cardano) wallet files - [requirements-full.txt](#packages-for-extended-wallet-support) (bundled EMIP-3 support)
 * Hedera BIP39 Wallets: [bip_utils](https://pypi.org/project/bip-utils/)
 * Stellar (XLM) BIP39 Wallets: [slip10](https://pypi.org/project/slip10/) and [stellar_sdk](https://pypi.org/project/stellar-sdk/)
 * Ripple, Stacks and Zilliqa BIP39 Wallets - base [requirements.txt](#essential-requirements) only
 * Hive for OS X - [Google protobuf](https://pypi.org/project/protobuf/), optional: [PyCryptoDome](#pycryptodome)
 * mSIGNA (CoinVault) - recommended: [PyCryptoDome](#pycryptodome)
 * Blockchain.info - recommended: [PyCryptoDome](#pycryptodome)
 * Bitcoin Wallet for Android/BlackBerry backup - recommended: [PyCryptoDome](#pycryptodome)
 * Bitcoin Wallet for Android/BlackBerry spending PIN - [scrypt](#scrypt), [Google protobuf](https://pypi.org/project/protobuf/), optional: [PyCryptoDome](#pycryptodome)
 * KnC Wallet for Android backup - recommended: [PyCryptoDome](#pycryptodome)
 * Bither - [wallycore](#secp256k1-backends), optional: [PyCryptoDome](#pycryptodome)
 * Litecoin-Qt -  optional: [PyCryptoDome](#pycryptodome)
 * Electrum-LTC - recommended: [PyCryptoDome](#pycryptodome)
 * Litecoin Wallet for Android - recommended: [PyCryptoDome](#pycryptodome)
 * Dogecoin Core -  optional: [PyCryptoDome](#pycryptodome)
 * MultiDoge - recommended: [PyCryptoDome](#pycryptodome)
 * Dogecoin Wallet for Android - recommended: [PyCryptoDome](#pycryptodome)
 * SLIP39 Wallets: [shamir-mnemonic](https://pypi.org/project/shamir-mnemonic/)
 * Py_Crypto_HD_Wallet Based BIP39 Wallets: [py_crypto_hd_wallet](https://pypi.org/project/py-crypto-hd-wallet/)
    * Avalanche
    * Cosmos (Atom)
    * Polkadot
    * Secret Network
    * Solana
    * Stellar
    * Tezos
    * Tron
 * Helium BIP39 Wallets: [pynacl](https://pypi.org/project/PyNaCl/) and [bitstring](https://pypi.org/project/bitstring/)
 * Eth Keystore Files: [eth-keyfile](https://pypi.org/project/eth-keyfile/)
 * Eth2 Validator Seed Recovery: [staking-deposit](https://github.com/ethereum/staking-deposit-cli/)
 * Groestlecoin BIP39 Wallets: [groestlcoin_hash](https://pypi.org/project/groestlcoin-hash/)

* BIP38 Encrypted Private Keys: [scrypt](#scrypt); recommended for speed:
  [wallycore](#secp256k1-backends)
  and [PyCryptoDome](#pycryptodome). BIP38 uses bundled Python fallbacks when the
  native ECC or AES libraries are unavailable; `ecdsa` is no longer required
  for BIP38. Optional [CUDA acceleration](GPU_Acceleration.md#cuda-acceleration-for-bip38-nvidia)
  is available for NVIDIA GPUs.

### scrypt

BTCRecover prefers the `wallycore` implementation of `scrypt` when available.
If `wallycore` is not installed it falls back to `pylibscrypt`, which is
approximately 20% slower for BIP38 operations and other wallet formats that rely
on scrypt.

----------

<a id="secp256k1-backends"></a>

### secp256k1 Backends (wallycore / coincurve / pure-Python)

BTCRecover uses one of three libraries for secp256k1 operations
(public-key derivation, including BIP38 verification, P2TR taproot tweaking,
and Electrum 2.8 ECIES). It selects one automatically, in this order:

 1. **wallycore** — The default, installed by both `requirements.txt` and
    `requirements-full.txt`. It is actively maintained and has pre-built
    packages for Python 3.11 to 3.14.
 2. **coincurve** — Used only when `wallycore` is not installed. It runs at
    roughly the same speed (see Performance below), but its last release was in
    March 2025 and it doesn't support Python 3.14 or later. If there is no
    pre-built `wallycore` package for your system (such as Windows on ARM), you
    can use Python 3.13 or earlier and install it with `pip install coincurve`.
 3. **pure-Python** — Used only when neither `wallycore` nor `coincurve` is
    available. A warning is printed on startup. This keeps BTCRecover working in
    minimal environments (e.g. Termux, or platforms without pre-built C
    extension wheels), but it is dramatically slower for secp256k1-heavy
    recoveries.

You can force a specific backend (for testing, or to avoid an unwanted
dependency) by setting the `BTCR_BACKEND` environment variable to `wallycore`,
`coincurve`, or `purepython` before running BTCRecover. If the forced backend is
not available, BTCRecover warns and falls back to the next available one — so
setting `BTCR_BACKEND` is not by itself proof of which backend ran. To check
what is actually in use:

    python -c "from btcrecover import crypto_backends; print(crypto_backends.BACKEND_NAME)"

`benchmark.py --backend NAME` makes this check for you, and aborts rather than
reporting results labelled with a backend that did not actually run.

#### Performance

**`coincurve` and `wallycore` perform roughly the same on most systems.** Both
wrap a C implementation of secp256k1, so the gap between them is typically within
run-to-run noise, and there is no speed advantage in switching from the default.

Both are **well over 100× faster** than the pure-Python backend at public-key
derivation, which is what dominates a standard BIP-39 wallet recovery. Indicative
single-threaded figures (AMD Ryzen 9 9950X, Python 3.13) — absolute numbers vary
widely with hardware, so the ratios are the point:

| Backend            | Public-key derivations/sec | Electrum 2.8 ECIES mult/sec | Relative speed |
|--------------------|---------------------------:|----------------------------:|---------------:|
| coincurve          | ~70,000                    | ~31,000                     | ~1× (baseline) |
| wallycore          | ~71,000                    | ~31,000                     | ~1×            |
| pure-Python        | ~600                       | ~530                        | ~115× slower   |

The pure-Python backend is perfectly usable for small
jobs and for verifying dependencies aren't required, but for large password or
seed searches you should install `wallycore` to avoid runtimes
that are two orders of magnitude longer.

For **simple recoveries** — 1–2 missing or wrong BIP-39 words (e.g. a wrong
word from a known wallet, or one word you don't fully remember) — the
pure-Python backend is fast enough: on an average computer the search finishes
in **well under 24 hours** without any additional modules installed. You can
start with just Python + the base `requirements.txt` and only bother with the
C-backed packages if your recovery turns out to be more complex.

You can compare the backends on your own hardware with
`python benchmark_crypto_backends.py`, which reports each operation separately
for every backend you have installed.

----------

### PyCryptoDome ###

With the exception of Ethereum wallets, PyCryptoDome is not strictly required for any wallet, however it offers a 20x speed improvement for wallets that tag it as recommended in the list above.

### Py_Crypto_HD_Wallet ###

This module is required for a number of different wallet types.

For Windows Users, you will also need to install the Microsoft Visual C++ Build Tools befor you will be able to successfully install the module. 

A video tutorial that covers this can be found here: <https://youtu.be/0LMUf0R9Pi4>

For MacOS and Linux users, the module should build/install just fine if you follow the installation instructions on this page for your platform.

### Staking-Deposit ###

This module isn't available as a pre-compiled package and must be downloaded and built from source.

It is installed as part of the collection of modules installed by `requirements-full.txt`.

Alternately, you can attempt to download, build and install it via pip3 with the following command:
   
`pip3 install git+https://github.com/ethereum/staking-deposit-cli.git@v2.5.0`

This module also requires the `py_ecc` module which can be installed with the command:

`pip3 install py_ecc`

[More information can be found at its repository](https://github.com/ethereum/staking-deposit-cli/)

Note: Some dependencies for this module won't always build if you are running the latest version of Python, if you run into build errors, you should try the previous major Python Versions until you find one that works on your system (eg: Something like 3.13)
