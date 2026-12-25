---
name: build-addressdb
description: Create, update, check or package an AddressDB (address database) for BTCRecover from a full node's block files, an Ethereum/BSC node snapshot, Google BigQuery, or a list of addresses. Load when an AddressDB has to be built or refreshed, not for running a recovery.
---

# Build an AddressDB

An AddressDB lets BTCRecover search for a wallet without knowing any of its
addresses. This skill is about building one. To *use* one, return to the main
`SKILL.md`.

**No secrets are needed for any of this.** Only public blockchain data is used.
Never ask for a seed phrase, password, private key or wallet file, and suggest
doing this before (or on a different machine to) any step that involves them.

Background and every option: `docs/Creating_and_Using_AddressDB.md`.

## Rules

1. **Ask before anything that is large, slow or costs money**, stating the
   numbers: download size, disk space, expected time, BigQuery cost.
2. **The source data is read-only.** Never write to, move, or delete a node's
   folder or a snapshot. Never unpack a snapshot, it isn't necessary.
3. **Never overwrite or delete an existing AddressDB** without asking. Use a new
   name. `--force` replaces the file which has that name.
4. **Save outside of the repository folder.** These files are gigabytes in size,
   and are easily committed by accident.
5. **Always check the result** (Step 4) before saying that it worked.

## Step 1: Is a build necessary?

* If there's a recent enough pre-made one at
  <https://cryptoguide.tips/btcrecover-addressdbs/>, use that instead.
* If the user already has one that's only a bit old, update it: see "Updating"
  in the recipe. This is a lot faster than building a new one.

## Step 2: Choose a recipe

| Blockchain | Recipe |
|---|---|
| Bitcoin, Bitcoin Cash, Litecoin, Vertcoin, Monacoin, with a full node's files | `load_skill("skills/build-addressdb/recipes/block-files.md")` |
| Ethereum or BSC, everything with a balance of ETH/BNB | `load_skill("skills/build-addressdb/recipes/ethereum-snapshot.md")` |
| Ethereum including wallets with only tokens; or BTC, BCH, LTC, DOGE without a node | `load_skill("skills/build-addressdb/recipes/bigquery.md")` |
| Any other coin that BTCRecover supports, with a list of addresses | "From a list", below |

For the most complete Ethereum AddressDB, use a snapshot and a list from BigQuery
together. The snapshot recipe explains how.

### From a list

A text file with one address per line, or a folder of these. They can be `.gz`.

```
python create-address-db.py --inputlistfile addresses.txt --dbfilename /path/addresses-COIN-YYYYMMDD.db
```

## Step 3: Prepare

1. Install BTCRecover if necessary (`skills/install-btcrecover/SKILL.md`), and
   then NumPy: `pip3 install numpy`.
2. Check the free space of each drive. Also find out which are SSDs. Put the
   AddressDB and `--temp-dir` on an SSD if there's one with enough space; the
   source data can be on an HDD.
3. About 3 GB of free RAM is enough for any blockchain.
4. Name it `addresses-COIN-YYYYMMDD.db`, using the date (UTC) of the newest data
   in it, not today's date. The recipes explain how to find this.

**Running for hours.** Most agents' commands are stopped after some minutes. Start
the build as a separate background process with its output saved to a log, and
then check the log occasionally:

```
# Linux / macOS
nohup python3 -u create-address-db.py ARGUMENTS > build.log 2>&1 &

# Windows PowerShell
Start-Process python -ArgumentList '-u','create-address-db.py',ARGUMENTS -WindowStyle Hidden -RedirectStandardOutput build.log -RedirectStandardError build-err.log
```

* Only do one thing at a time with each HDD. Two jobs which read from the same one
  are much slower than running one after the other.
* Tell the user to keep the computer on, and to prevent it from going to sleep.
* If it fails then nothing is saved, and any existing file is unchanged. Read the
  end of the log, fix the cause, and start it again.

## Step 4: Check it

```
python check-address-db.py --dbfilename /path/addresses-COIN-YYYYMMDD.db --checkaddresslist addressdb-checklists/COIN.txt
```

Each address in a checklist has the date when it was first used.

* Every address from **before** the date of the data must be `Found!`. If one isn't
  then the AddressDB is incomplete. Don't use or publish it, find out why first.
* `Not Found!` is **correct** for addresses from after that date.
* With a snapshot, an address which only ever had tokens is correctly not found.
* If the checklist ends long before the date of the data, then it doesn't prove that
  the newest data is included. Say so, and offer to extend it using
  `load_skill("skills/build-addressdb/recipes/checklists.md")`.

Report to the user: the count of addresses, the size of the file, the date of its
data, how many of the checklist were found, and anything which couldn't be checked.

## Step 5: Use or publish it

* **Use:** `--addressdb /path/addresses-COIN-YYYYMMDD.db`. If it's 1 GiB or more, a
  `.filter` file is created next to it. Keep the two together. Only the filter needs
  to fit in RAM.
* **Publish:** zip the `.db` file only. Leave out the `.filter`, as it's large, doesn't
  compress, and is created automatically. Verify the zip (e.g. `unzip -t`) before
  offering it. Tell people to unzip it before use, since that needs less RAM.
* Don't use `--compact` for publishing. It can't use a filter or be updated, and older
  versions of BTCRecover can't load it.
