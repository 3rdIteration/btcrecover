# Repository Instructions

## Code Quality
- Ensure that all code changes conform to PEP 8 guidelines, including converting any tab-based indentation to spaces.

## Required Tests
- Always run `python run-all-tests.py` before completing work on this repository.
- Every wallet class needs a generator in [`btcrecover/test/wallet_generators.py`](btcrecover/test/wallet_generators.py): a function that makes a wallet with any given password, based on the vendor's code or the spec and not on BTCRecover's own code. `test_generated_wallets.py` uses it to check passwords of many lengths and styles on the CPU, with OpenCL and from the command line, and fails if a wallet class has no generator.
- If you add or change a wallet type, a hash or KDF, or anything in `lib/opencl_brute` or `btcrecover/opencl_helpers.py`, also test **every password length**: `python run-all-tests.py --no-pause --every-length`. Without this option, slow wallet types are only tested with some of the lengths.
  - To test just the wallets, set `BTCRECOVER_TEST_EVERY_LENGTH=1` and run `python -m unittest btcrecover.test.test_generated_wallets`.
  - This matters most for OpenCL. Mistakes with padding or buffer sizes only show up at certain lengths, and they are silent: the right password is tried, but reported as wrong. They can also depend on the GPU, so a kernel that works on NVIDIA can fail on AMD. Run this on a real GPU, check that the OpenCL tests weren't skipped, and say in the pull request which GPUs were tested.
  - New OpenCL kernels need a test in [`test_opencl_hashes.py`](btcrecover/test/test_opencl_hashes.py) that compares them with `hashlib` at every password and salt length they accept. Set the `opencl` limit of the wallet's generator to the longest password that the kernel accepts.

## WalletFinder Exclusion List
- `walletfinder.py` skips the repository's own test wallets and example seed/key files (so `python walletfinder.py --folder .` stays clean) using the path substrings in [`walletfinder-exclusionlist.txt`](walletfinder-exclusionlist.txt).
- If you **add, remove, or rename repo files** that contain example seeds, private keys, or wallet files (e.g. under `docs/`, `lib/`, `btcrecover/test/`), regenerate the list so a repo scan still reports zero matches:
  ```
  python walletfinder.py --update-exclusions
  ```
  This rescans the repo and unions any newly-matching files into the exclusion list (existing/hand-added entries are preserved). Commit the updated `walletfinder-exclusionlist.txt`.

## AddressDBs
- If you are asked to **create, update or package an AddressDB**, follow [`skills/build-addressdb/SKILL.md`](skills/build-addressdb/SKILL.md). It has a recipe for each source of data.
- If you change the options of `create-address-db.py`, `check-address-db.py` or `utilities/addrListsFromBigQuery.py`, or how they work, then update that skill and its recipes as well as [`docs/Creating_and_Using_AddressDB.md`](docs/Creating_and_Using_AddressDB.md).

## AI-Assisted Recovery Skill
- If you are an AI agent helping a user **recover a wallet** with BTCRecover (rather than making code changes), follow the workflow in [`SKILL.md`](SKILL.md) at the repository root.
- For installation guidance on where to drop `SKILL.md` for Claude Code, GitHub Copilot, ChatGPT or Cline, see [`docs/AI_Assisted_Recovery.md`](docs/AI_Assisted_Recovery.md).

