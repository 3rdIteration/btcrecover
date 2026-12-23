---
name: install-btcrecover-windows
description: Install BTCRecover on Windows (PowerShell) including Python setup, pip, virtual environment, and notes on newer Python versions.
---

# Install BTCRecover — Windows (PowerShell)

Primary docs: `docs/INSTALL.md`.

## Step 0 – Safety and execution mode

**Execution mode (see triage Step 6):** decide whether you can run commands — yes
in a sandbox/agent session, no in a plain chat — don't default to "I can't"
without checking. Offer on every response that contains a runnable command:

* Can run **AND** the sandbox OS is Windows (matches these PowerShell commands) →
  offer both:
  > "I can run these for you here if you say 'go ahead', or you can copy and paste
  > them and run them yourself."
* Can't run, **OR** the sandbox is Linux/macOS while the user is on Windows (these
  PowerShell commands would fail if run here) → copy/paste only — this is correct,
  not a missing offer:
  > "I can't run these for you in this session, so copy and paste the block below
  > and run it yourself."

Wait for explicit confirmation before running. Do not first offer to run and then
say you cannot.

Also clarify: install/validation happens online first; offline switch happens
later before real secrets are used.

## Step 1 – Check for existing install

```powershell
python btcrecover.py --help
python seedrecover.py --help
```

If both work, skip install. Also check `.\btcrecover\` and `.\btcrecover-master\`
subdirectories. Never install from piecemeal file downloads; require full repo
checkout or zip.

## Step 2 – Clone and install

**Use Python 3.13.** Python 3.11 to 3.14 all work equally well, so don't change a version
that is already installed. Avoid 3.15 (see Step 3). Check with `python --version`. If it
isn't 3.11 to 3.14, install Python 3.13 from the Microsoft Store
(<https://apps.microsoft.com/detail/9PNRBTZXMB4Z>) and use `python3.13 -m venv venv` in
place of `python -m venv venv` below. Once the virtual environment is active, `python` is
the right version.

```powershell
# Clone
git clone https://github.com/3rdIteration/btcrecover.git
cd btcrecover

# Virtual environment (recommended)
python -m venv venv
.\venv\Scripts\Activate.ps1

# Base requirements
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# Validate
python btcrecover.py --help
python seedrecover.py --help
```

## Step 3 – If BTCRecover warns about the pure-Python secp256k1 backend

This warning means that `wallycore` isn't installed, so recovery is around 100× slower.
The usual cause is Python 3.15, which has no `wallycore` package yet. Install Python 3.13
and recreate the virtual environment.

You can force a backend with the `BTCR_BACKEND` environment variable (`wallycore`,
`coincurve`, or `purepython`).

## Step 4 – Targeted extras (add only what the wallet type needs)

After base install, add extras only when needed:

* SLIP39: `pip install "shamir-mnemonic[cli]"`
* BIP38/block.io: `pip install ecdsa`
* Ethereum UTC/JSON keystore: `pip install eth-keyfile`
* Groestlcoin BIP39: `pip install groestlcoin-hash`
* Cosmos/Polkadot/Solana/Tezos/Tron/Avalanche/Secret/Elrond:
  `pip install py-crypto-hd-wallet`

Use `requirements-full.txt` for multi-package installs or unclear wallet type.

> **Python 3.15 note:** `requirements-full.txt` skips `bip-utils` and
> `py_crypto_hd_wallet` on 3.15, because their dependencies have no packages there yet.
> For Avalanche, Cosmos, Hedera, MultiversX (Elrond), Polkadot,
> Secret Network, Solana, Tezos and Tron, use Python 3.11 to 3.14.

## Step 5 – Optional GPU mode

Only for large password searches on supported targets.
See `docs/GPU_Acceleration.md`.

## Step 6 – Validate

```powershell
python btcrecover.py --help
python seedrecover.py --help
```

For full feature validation: `python run-all-tests.py -vv`

### Runtime ImportError fix

If base install succeeded but a wallet command fails with `ModuleNotFoundError`,
identify the missing module from the traceback, map it to Step 4 extras, and
install only that module. Do not reinstall everything.

## Step 7 – If still blocked

`https://cryptoguide.tips/recovery-services-consultations/`

## Done criteria

Report: full validation succeeded (`run-all-tests.py -vv`), or selective
validation succeeded (`--help` commands + matching usage example).
