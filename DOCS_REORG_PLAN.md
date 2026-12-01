# Documentation review & reorganization plan

Internal planning note (kept at the repo root so it is **not** published to the
mkdocs site). Tracks the review of the `docs/` stack and the plan to make it more
manageable, remove out-of-date content, and fill documentation gaps.

## Review summary

**Strong parts:** the `docs/Wallet_Types/` section (per-wallet pages), the
Seed/Password quickstarts, and the cross-cutting concept pages (Typos, Tokenlists,
Wildcards, AddressDB, GPU).

**Structural problems (manageability):**

1. `docs/index.md` is a large flat feature wall (~115 lines of nested bullets)
   that overlaps the Wallet Types pages and the Seed Recovery section, and goes
   stale fastest. It should become a concise "what can I recover?" router that
   links out.
2. Nav duplication in `mkdocs.yml`: "Basic Seed Recovery Examples" and "Basic
   Password Recovery Examples" each appeared twice (fixed in step 1 — removed the
   copies under the "Usage Examples" group).
3. `TUTORIAL.md` is nav-titled "Password Recovery Quickstart" but is a long mixed
   doc; now that per-wallet download steps are gone it should be reframed as the
   password overview/quickstart.
4. No landing page for the Wallet Types section.
5. Two parallel "how to recover wallet X" trails: the Wallet Types pages vs. the
   flat list in `Usage_Examples/basic_password_recoveries.md` (now linked; the
   examples list should shrink to concept-only types over time).

**Out-of-date content:**

- Python-2 / old-version references (AddressDB "Python2 vs Python3 branches";
  Extract_Scripts "Python 3.7 or above"). — fixed in step 1.
- Legacy-GPU paragraph in `TUTORIAL.md` ("experimental… Bitcoin
  Unlimited/Classic/XT/Core or Litecoin-Qt") conflicting with the accurate modern
  list in `index.md`. — fixed in step 1.
- `Extract_Scripts.md` "Usage for Blockchain.com" prose still describes the
  removed download tool's behaviour (named references already fixed).
- `INSTALL.md` dependency list mixes in dead/unsupported wallets (Hive for OS X,
  KnC Wallet, CoinVault naming).

**Features present in code but missing/thin in the docs:**

- HodlHodl was missing from `index.md`'s feature list. — fixed in step 1.
- Registered wallet classes with test wallets but no page/example and only a
  one-line index mention: **btc.com / blocktrail**, **Bither**, **mSIGNA**,
  **MultiBit HD**, **Electrum wallet-file password** (documented as seed recovery
  only), **bitcoinj / Hive**, and **Bitcoin Core** (TUTORIAL/decrypt-dump only, no
  Wallet Types page).

## Target nav shape

```
Home (index)            # trimmed to a short intro + "what can I recover?" router
Installation & Testing  # prune dead-wallet deps; fix Python version wording
Seed Recovery           # quickstart + concepts (wordlists, paths/altcoins, AddressDB, descrambling)
Password Recovery       # quickstart (reframed TUTORIAL) + concepts (typos, tokenlists, wildcards, passwordlists)
Wallet Types            # NEW overview page + per-wallet pages (the single "how to recover wallet X" home)
Advanced / Offline      # Extract Scripts, Decrypt & Dump, Multi-device/GPU
Usage Examples          # dated worked examples only
Benchmarks / About / AI-Assisted / Donate
```

## Execution order (incremental, each build-verified)

1. **Staleness + quick wins** (DONE): fix Python-version lines, replace the
   legacy-GPU paragraph, add HodlHodl to the home page, de-duplicate the nav.
2. **Wallet Types overview page** and make it the section landing page.
3. **Rework `index.md`** into a concise "what can I recover?" router that links
   each wallet to its Wallet Types page and lists the seed-recovery coins.
   **Constraint:** GitHub renders `README.md` (repo root) for the project landing
   and cannot be repointed at `index.md`, so `README.md` stays the canonical,
   full GitHub landing (it already links to the docs site). `index.md` and
   `README.md` therefore diverge by purpose — docs-site router vs GitHub face —
   and the long supported-wallet detail stays authoritative in `README.md` /
   the Wallet Types pages rather than being duplicated in `index.md`.
4. **Add the missing wallet pages:** Bitcoin Core, Electrum (wallet-file
   password), btc.com/blocktrail, Bither, mSIGNA, MultiBit HD, bitcoinj/Hive.
5. **Trim `Usage_Examples/basic_password_recoveries.md`** to concept-level types
   (BIP38/BIP39/SLIP39/brainwallet/raw/XLM) once every wallet has a page.
6. **Prune `INSTALL.md`** dependency list to match currently-supported wallets;
   clean the `Extract_Scripts.md` Blockchain prose.
