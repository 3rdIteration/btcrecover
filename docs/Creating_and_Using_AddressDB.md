# Recovery with an Address Database

## Background
When trying to recover BIP39/44 wallets, *seedrecover.py* and *btcrecover.py* tries different guesses based on the seed you entered, it needs a way to determine which seed guess is correct. Normally it uses each seed guess to create a master public key (an *mpk*) and compare it to the mpk you entered, or to create Bitcoin addresses and compare them to the addresses you entered. If you have neither your mpk nor any of your addresses, it's still possible to use *seedrecover.py* but it is more complicated and time consuming. **The main time cost in this process is in downloading the blockchain and generating the AddressDB, the actual checking part of the process runs at about the same speed regardless of whether it is being tested against a single address or an addressDB with 600,000 addresses in it... So if you are even a bit unsure about the addresses your wallet used, an AddressDB is very worthwhile**

This works by generating addresses, just as above, and then looking for each generated address in the entire blockchain. In order to do this, you must first create a database of addresses based on the blockchain.

If there isn't a [pre-made AddressDB](#pre-made-addressdb-files) for your blockchain, or it's too old, then you can create one. Which way is best depends on the blockchain:

| Blockchain | Create it from |
| -----------|----------------|
| Bitcoin, Bitcoin Cash, Litecoin, Vertcoin, Monacoin | [The block files of a full node](#creating-an-addressdb-from-blockchain-data) |
| Ethereum | [An address list from Google BigQuery](#generating-address-lists-from-google-bigquery) (includes accounts that only have tokens), or [a snapshot of a node](#creating-an-addressdb-from-an-ethereum-or-bsc-snapshot) (a very large download, but doesn't depend on Google). Both together is the most complete. |
| BSC | [A snapshot of a node](#creating-an-addressdb-from-an-ethereum-or-bsc-snapshot) |
| Dogecoin | [An address list from Google BigQuery](#generating-address-lists-from-google-bigquery) (only up to November 2024) |
| Anything else that BTCRecover supports | [A list of addresses](#creating-an-addressdb-from-an-address-list), which can include addresses from multiple coins |

If you use an AI agent such as Claude Code, it can do all of this for you by following the `build-addressdb` skill, see [AI-Assisted Recovery](AI_Assisted_Recovery.md#building-an-addressdb-with-an-ai-agent).

## Pre-Made AddressDB Files
**Note: AddressDB files created by very old (Python 2) versions of BTCRecover are not compatible with current versions. If you have an old AddressDB, regenerate it with a current version.**

I have created and uploaded AddressDatabases for some supported chains and will update them periodically.

**[You can download them from my website here...](https://cryptoguide.tips/btcrecover-addressdbs/)** (You can then use --addressdb to include the full path and filename to tell seedrecover.py or btcrecover.py where to look. You should unzip them first, as this requires a lot less RAM for larger ones, see [Compressed AddressDBs](#compressed-addressdbs))

## Parameters to Manage AddressDB Size

The size of an AddressDB is chosen automatically, based on how many addresses are in it. It's always a power of 2, and at most 75% full:

| Up to this many addresses | AddressDB Size |
| -------------------------:| --------------:|
| 3.1 million               | 32 MiB         |
| 100 million               | 1 GiB          |
| 400 million               | 4 GiB          |
| 800 million               | 8 GiB          |
| 1.6 billion               | 16 GiB         |
| 3.2 billion               | 32 GiB         |

**Leaving room for updates**

You don't normally need `--dblength`. Its only use is to leave more room for adding addresses later with `--update`, as an existing AddressDB can't grow. For example `--dblength 31` makes it at least 2^31 x 8 bytes = 16 GiB. If an AddressDB does run out of room then the update stops with an error, but the AddressDB remains usable, and it can be created again to get a larger one.

**Limiting Date Range for AddressDB Creation**

It is possible to create an address database that includes only addresses for transactions that happened between specific dates. This can be useful in that it requires less additional space for the AddressDB file. (Eg: You may select to only consider addresses that were used after you ordered your hardware wallet) This is done via the --blocks-startdate BLOCKS_STARTDATE and --blocks-enddate BLOCKS_ENDDATE arguments, with the date in the format of YYYY-MM-DD

Blocks aren't stored in date order, so all of the block files are checked even if you use these. Skipping blocks which aren't in range is fast, particularly with an SSD.

**Skipping X Number of Block Files in AddressDB Creation**

It is also possible to tell the AddressDB creation script to start processing at a certain blockfile. This is helpful to speed up the processing of larger blockchains. (Eg: If you only wanted the addresses used in 2018 for Bitcoin) This is done via --first-block-file FIRST_BLOCK_FILE, with FIRST_BLOCK_FILE being the number of the block file. **This feature won't warn you if you tell it to start counting blocks AFTER the start-date if used with --blocks-startdate**

## Using Less RAM with a Filter

An AddressDB of 1 GiB or more isn't loaded into RAM. It stays on the disk, and a much smaller filter is loaded instead. The AddressDB is only read to confirm the filter's possible matches. Results are the same as without a filter: matching addresses are never missed, and there are no extra false positives.

This is automatic. The first time that you use an AddressDB, eg: `--addressdb addresses-BTC.db`, its filter is saved in the same folder as `addresses-BTC.db.filter`. This can take several minutes for a full Bitcoin AddressDB, and is faster if NumPy is installed (`pip3 install numpy`). After that the filter is reused, and it's recreated if the AddressDB changes. If it can't be saved, eg: because the folder is read-only, then the entire AddressDB is loaded into RAM instead.

If a filter is stored somewhere else, or has a different name, then include it with the AddressDB:

    python seedrecover.py --addressdb addresses-BTC.db /another/folder/addresses-BTC.db.filter

You can also create a filter in advance, which lets you choose how much of each address is in it:

    python create-address-db.py --make-filter addresses-BTC.db --filter-bytes 3

These figures are for an AddressDB with 1.4 billion addresses, which by itself needs 17.2 GB of RAM:

| `--filter-bytes` | RAM needed | Disk reads when checking 100,000 addresses per second |
| -----------------|-----------:|------------------------------------------------------:|
| 1                | 1.7 GB     | 1,400 per second (requires an SSD)                    |
| 2                | 3.1 GB     | 5 per second                                          |
| 3 (default)      | 4.5 GB     | 80 per hour                                           |
| 4                | 5.9 GB     | Less than 1 per hour                                  |

Leave some RAM free for everything else that's running. If the filter doesn't fit then searches become extremely slow.

A computer with 8 GB of RAM is enough for the full Bitcoin AddressDB. This was tested on a Mac mini (M1, 8 GB) without NumPy: creating the filter took 6 minutes and used 0.5 GB of RAM, and loading it after that takes less than 10 seconds.

Filters work with standard and [multiple](#using-multiple-addressdbs) AddressDBs, but not with compact or compressed ones, which need more RAM.

## Compact AddressDBs

A standard AddressDB is a hash table that is always partly empty, and which has to double in size each time it fills up. A compact AddressDB holds the same data without the empty space. It gives identical results, so there are no extra false positives. Each lookup takes slightly longer, but this is small compared to the time taken to generate the address being looked up.

To convert an existing AddressDB (which can also be a .zip, .gz, .bz2 or .xz file):

    python create-address-db.py --convert addresses-BTC.db --dbfilename addresses-BTC-compact.db

Conversion needs very little RAM. It takes a few minutes for a full Bitcoin AddressDB if NumPy is installed (`pip3 install numpy`), and longer without it. You can also add `--compact` when creating a new AddressDB.

The size in bytes of a compact AddressDB is about:

    (number of addresses x 8) + (size of the standard AddressDB / 57)

For example, 1.4 billion addresses takes 11.5 GB instead of 17.2 GB. This is useful if you are short of disk space. It needs more RAM than a standard AddressDB with a [filter](#using-less-ram-with-a-filter), because it all has to be loaded.

**Compact AddressDBs can't be updated with --update**, nor can they be converted back, and versions of BTCRecover from before this feature can't load them. If you update your AddressDBs then keep the standard one, and convert it again after each update.

## Compressed AddressDBs

`--addressdb` can load .zip (containing a single .db file), .gz, .bz2 and .xz files directly. A compressed file can't be searched in place, so each time you run a recovery it is decompressed to a temporary compact AddressDB, which is deleted afterwards. This needs enough free space in your temporary folder, and takes a while for large files. If you need to use a different folder, set the `TMPDIR` environment variable.

**Extracting it yourself is better if you have enough disk space.** A standard AddressDB that isn't compressed can use a [filter](#using-less-ram-with-a-filter), while a compressed one all has to be loaded into RAM. For the full Bitcoin blockchain that's about 5 GB of RAM instead of 12 GB, and you don't need to wait for it to be decompressed each time.

## Using Multiple AddressDBs

`--addressdb` accepts any number of files, in any mix of standard, compact and compressed. An address matches if it is in any of them.

    python seedrecover.py --addressdb addresses-BTC-2009-2020.db addresses-BTC-2021-2026.db

This can be used to search several blockchains at once, or to add a small AddressDB of recent addresses to an older one (created with `--blocks-startdate`) without having to update it. Every address checked has to be looked up in each file, so use a few large files rather than many small ones.

It isn't necessary to split a blockchain into several date ranges in order to use less RAM, as a single AddressDB with a [filter](#using-less-ram-with-a-filter) needs less than its parts would.

## Creating an AddressDB from Blockchain Data

You can generate an addressDB by parsing raw blockchain data from:
* Bitcoin
* Bitcoin Cash
* Litecoin
* Vertcoin
* Monacoin

**These addresses are included:** all of the normal types (Legacy, P2SH, Native SegWit and Taproot), as well as the public keys which many early Bitcoin transactions paid to directly (P2PK). These aren't: Native SegWit script addresses, such as multisig ones starting with bc1q that are 62 characters long, and Litecoin's MWEB addresses, as these are confidential.

The parsers also recognise DigiByte and Groestlcoin, but this hasn't been tested with their real block files. It may also work with other 'bitcoin like' blockchains via attempting to foce it via the --dbyolo flag. (Every byte of every block is checked, so if its format is different then this will fail with an error)

It **doesn't** work with the block files of
* Dash
* Dogecoin
* Verge
* Zcash and Zencash
* Monero
* Ethereum and similar blockchains, use [a snapshot](#creating-an-addressdb-from-an-ethereum-or-bsc-snapshot) or an address list instead

For the others, you will need to obtain a list of addresses (through something like Google BigQuery) and generate the addressDB from this list.

**Altcoin Blockchains**

This tool is tested to work with the blockchains specified above. By default, it will scan the default Bitcoin install directory and use that. If you have installed Bitcoin somewhere else, or you want to create an AddressDB from an alternative blockchain, you will need to manually specifiy its location with the --datadir argument.

The question of which blockchain you want to use comes down to your personal situation. That said, if you have a BIP39 wallet that you know you used to store Litecoin or Vertcoin at some point, then you may prefer to start by downloading and using one of these chains rather than downloading the full BTC blockchain. Your BIP39/44 wallet will use the same seed for all currencies, so it doesn't matter which one you use to recover your seed. 

**Examples to Reproduce**

If you want to run some tests against an AddressDB, there are for test DBs that are in the [./btcrecover/test/test-addressdbs](https://github.com/3rdIteration/btcrecover/tree/master/btcrecover/test/test-addressdbs) folder of this project. Basically they are small because they only contain 24hr hours worth of addresses from each block. (They were created with the --blocks-startdate and enddate arguments) 

You can run a test using one of these databases with the command:

   `python seedrecover.py --no-dupchecks --addr-limit 2 --bip32-path "m/44'/28'/1'/0" --big-typos 1 --addressdb ./btcrecover/test/test-addressdbs/addresses-VTC-Test.db --wallet-type bip39
`

And the seed with the number 1 instead of the first word...

   `1 entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby
`

You can find more examples of tests that use the small AddressDBs in the unit tests covered in [test_seeds.py](https://github.com/3rdIteration/btcrecover/blob/master/btcrecover/test/test_seeds.py) , just search for the methods starting with "test_addressdb_" and the parameters will list the addressDB limit, test phrase, derivation path and AddressDB used.

**Steps to Create an AddressDb from the Blockchain Data:**
 1. You must use a computer with enough space for the full blockchain that you want to process, plus the AddressDB, plus temporary files (about 20 GB for Bitcoin, use `--temp-dir` to save them on a different drive). About 3 GB of free RAM is enough regardless of the size of the blockchain. You must have the 64-bit version of Python and NumPy (`pip3 install numpy`) installed; NumPy is optional for blockchains smaller than 10 GB.

 2. Install a full-node client for your blockchain of choice, such as [Bitcoin Core](https://bitcoincore.org/), [Bitcoin ABC](https://bitcoinabc.org), [Litecoin Core](https://litecoin.org), [Vertcoin](https://vertcoin.org/download-wallet/), [Monacoin Core](https://monacoin.org/). (A lite-client like Electrum, etc, won't work for this...)

 3. Start your full-node client and allow it to fully sync. Depending on your Internet connection and your computer, fully syncing a node can take one or more days. Starting `bitcoin-qt` (or `bitcoind`) with the `-dbcache #` option can help: the `#` is the amount of RAM, in MB, to use for the database cache. If your computer has at least 8 GB of RAM, giving up to `4000` MB to the `-dbcache` will speed things up. Installing Bitcoin on a computer with an SSD can also help.

 4. Once your full-node client is synced, close the full-node client software.

 5. (On OS X, rename the `create-address-db.py` script file to `create-address-db.command`.) Double-click on the `create-address-db.py` script (in the same folder as `seedrecover.py`) to build the address database using the fully-synced blockchain (it will be saved into the same directory as `create-address-db.py` with the name `addresses.db`) . This takes about an hour for a full Bitcoin blockchain on a fast computer, even if it's on an HDD (as long as the AddressDB and temporary files are on an SSD).

 6. Follow the steps listed in the [Running *seedrecover.py*](Seedrecover_Quick_Start_Guide.md#running-seedrecoverpy) section, except that when you get to the address entry window in step 4, click `Cancel`.

 7. For the next step, you still need to choose an address generation limit. This should be the number of unused addresses you suspect you have at the beginning of your wallet before the first one you ever used. If you're sure you used the very first address in your wallet, you can use `1` here, but if you're not so sure, you should choose a higher estimate (although it may take longer for *seedrecover.py* to run).

These are some examples of real blockchains. The block files were on an HDD, and the AddressDB and temporary files on an SSD:

| Blockchain              | Block Files | Time   | Temporary Files | Addresses     | AddressDB | Filter (RAM needed to use it) |
| ------------------------|------------:|-------:|----------------:|--------------:|----------:|------------------------------:|
| Bitcoin (Sep 2026)      | 766 GB      | 65 min | 20 GB           | 1,502 million | 17.2 GB   | 4.8 GB                        |
| Bitcoin Cash (May 2022) | 182 GB      | 14 min | 4 GB            | 330 million   | 4.3 GB    | 1.1 GB                        |
| Litecoin (Oct 2023)     | 125 GB      | 10 min | 3 GB            | 216 million   | 4.3 GB    | 0.7 GB                        |

Bitcoin Core v28 and later normally obfuscate their block files. These are supported, but take longer to read.

Note that an AddressDB smaller than 1 GiB uses about the same amount of RAM as the size of its file while running. Larger ones need much less, see [Using Less RAM with a Filter](#using-less-ram-with-a-filter).

## Creating an AddressDB from an Ethereum or BSC Snapshot

For Ethereum, and blockchains whose nodes are based on Geth such as Binance Smart Chain (BSC), an AddressDB can be created from a snapshot of a node. This is a copy of a node's files that is provided for setting up new ones quickly, so you don't have to run a node yourself. It includes every account which has a balance of ETH (or BNB, etc), or that has ever sent a transaction.

This has been tested with complete snapshots of Ethereum and BSC. It should also work with other blockchains whose nodes are based on Geth.

**1. Choose a snapshot.** It must have been created by Geth (or BSC's version of it), as those of other software such as Reth aren't supported. **Get a pruned one if there is one,** because it's smaller and old blocks aren't used. These are some places which provide them, with their approximate sizes in December 2026. The compressed file is all that has to fit on your drive.

| Blockchain | Where | Size |
| -----------|-------|-----:|
| Ethereum   | <https://ethpandaops.io/data/snapshots/>, choose Mainnet and Geth | 0.8 to 1.2 TB |
| BSC        | <https://github.com/bnb-chain/bsc-snapshots>, only the file with "base" in its name is needed | 2 TB |

**2. Download it.** Web browsers often stall with files of this size. These commands reconnect and continue until it's complete, and you can run them again if they are stopped:

    # Linux / macOS
    until curl -L --fail -C - --speed-limit 1000 --speed-time 60 -o snapshot.tar.zst URL; do sleep 10; done

    # Windows PowerShell
    do { curl.exe -L --fail -C - --speed-limit 1000 --speed-time 60 -o snapshot.tar.zst URL; if ($LASTEXITCODE) { Start-Sleep 10 } } while ($LASTEXITCODE)

If the website has a checksum for the file, compare it before continuing.

**3. Install the required modules:**

    pip3 install numpy lz4 zstandard cramjam

**4. Create the AddressDB.** The snapshot doesn't need to be extracted.

    python create-address-db.py --snapshot snapshot.tar.zst --dbfilename addresses-ETH.db

This needs about 3 GB of RAM, and some temporary disk space (use `--temp-dir` to save this on a different drive). The number of accounts can stay the same for an hour or more while old blocks are being read. As long as the file name which is displayed is changing, it's still working.

| Snapshot            | Size     | Time (from an HDD) | Accounts    | AddressDB | Filter (RAM needed to use it) |
| --------------------|---------:|-------------------:|------------:|----------:|------------------------------:|
| Ethereum (Dec 2026) | 1.27 TB  | 2 hours 20 minutes | 440 million | 8.6 GB    | 1.5 GB                        |
| Ethereum (Dec 2026) and the list from BigQuery | 1.27 TB | 3 hours | 552 million | 8.6 GB | 1.8 GB |

You can then check it using the lists for ETH and BSC in the `addressdb-checklists` folder, see [Checking/Validating AddressDBs](#checkingvalidating-addressdbs).

**Accounts with only tokens aren't included,** unless they have also had a balance of ETH or sent a transaction. For Ethereum this is a lot of them, about 110 million in December 2026. To include these, get a list [from BigQuery](#generating-address-lists-from-google-bigquery) and create the AddressDB from both:

    python create-address-db.py --snapshot snapshot.tar.zst --inputlistfile addresses-ETH-20261224 --dbfilename addresses-ETH.db

You can also add a small list to an existing AddressDB by using `--update`, but that's very slow for hundreds of millions of addresses.

Snapshots contain a hash of each address instead of the address itself, so each address that's checked is hashed too. This is done automatically. These AddressDBs can't be loaded by versions of BTCRecover from before this feature.

## Creating an AddressDB from an Address List

An alternative way to create an addressDB is to use a list of addresses. (eg: A list of all Eth addresses from something like Google BigQuery)

You simply need to specify the input list using the --inputlistfile parameter. This can be a single file, or a folder in which case all of the files in it are used, such as those automatically created when you export data from bigquery to Google Cloud Storage. NumPy is required if there are more than about 16 million addresses.

If you want to combine addresses from multiple lists, or add a list of addresses to an existing blockchain generated addressDB, you can do this with the --update argument.

An AddressDB created from block files by an older version of BTCRecover doesn't include addresses which only ever received P2PK outputs, such as most mining rewards from 2009 and 2010. To add these, make a backup of the AddressDB and then use:

    python create-address-db.py --update --first-block-file 0 --blocks-enddate 2012-12-31 --dbfilename addresses-BTC.db

If it was created with --blocks-enddate then create it again instead, as some blocks from shortly before that date might also be missing.

Adding a file with 10 million addresses takes about 30 seconds. If a list can't be read completely, eg: because its download was interrupted, then the AddressDB isn't created.

### Generating Address Lists from Google BigQuery

Google hosts copies of several blockchains which can be searched using BigQuery. This is the easiest way to get a list of all Ethereum addresses. The `utilities/addrListsFromBigQuery.py` script does all of this from the console, apart from signing in to Google which uses your web browser. It supports ETH, BTC, BCH, LTC and DOGE.

For BTC, BCH and LTC it's better to [use block files](#creating-an-addressdb-from-blockchain-data) if you have them. That's free, and doesn't depend on Google keeping its data up to date. BSC isn't available from BigQuery, use [a snapshot](#creating-an-addressdb-from-an-ethereum-or-bsc-snapshot) instead.

**How up to date is it?**

Several of the datasets are no longer being updated, even though they are still available. A wallet that was first used after its dataset stopped can't be found using it. This was checked on 24 December 2026, use `--status` to check it again:

| Blockchain       | Supported by the script | Latest data    |
| -----------------|:-----------------------:|----------------|
| Bitcoin          | Yes                     | Current        |
| Ethereum         | Yes                     | Current        |
| Litecoin         | Yes                     | June 2026      |
| Dogecoin         | Yes                     | November 2024  |
| Bitcoin Cash     | Yes                     | May 2024       |
| Arbitrum, Avalanche (C-Chain), Cronos, Optimism, Polygon, Tron | No | Current |
| XRP              | No                      | March 2024     |
| Dash             | No                      | May 2023       |
| Zilliqa          | No                      | September 2022 |
| Zcash            | No                      | May 2022       |
| Ethereum Classic | No                      | November 2020  |

**Setup (only needed once)**

 1. Install the required modules:

        pip3 install -r requirements.txt google-cloud-bigquery google-cloud-bigquery-storage pyarrow pydata-google-auth

 2. [Create a Google Cloud project](https://console.cloud.google.com/projectcreate). If you already have several, add `--project` followed by a project's ID to each of the commands below. Leaving it out lists them.

**Usage**

 1. Check how up to date the data for each blockchain is. If your wallet was first used after this date then its addresses won't be included. You will be asked to sign in to Google the first time.

        python utilities/addrListsFromBigQuery.py --status

 2. See how much data the query will read, and its cost. This doesn't run the query.

        python utilities/addrListsFromBigQuery.py ETH --dry-run

 3. Run the query and download the addresses. This displays the cost again, and asks before running it.

        python utilities/addrListsFromBigQuery.py ETH

 4. Run the `create-address-db.py` command which is displayed at the end.

**Cost:** Google charges for the amount of data that a query reads, but there is a free allowance each month. See [BigQuery pricing](https://cloud.google.com/bigquery/pricing) for the current details. The script can't tell how much of your allowance has already been used. BigQuery will refuse to run the query if it would read significantly more than was displayed.

**Updating an existing AddressDB:** use `--since` with the date that the previous download finished at (which it displays), and then use `--update` with `create-address-db.py`. This reads much less data.

    python utilities/addrListsFromBigQuery.py ETH --since 2026-12-01

**Ethereum addresses:** this includes every address that has a balance of ETH or a token, as well as nearly all of those which had one previously but are now empty. For ETH received before July 2025, it relies on Google's own list of accounts. In tests this was missing about 1 in 1,000 (or fewer) of the addresses that received ETH, not including contracts. Adding `--eth-complete` gets these from the blockchain itself instead, but costs about twice as much.

**If signing in doesn't work,** install the [Google Cloud CLI](https://cloud.google.com/sdk/docs/install) and run `gcloud auth application-default login`. The script uses this automatically.

The results are temporarily saved in your project, in a dataset named `btcrecover_address_lists`. If the download is interrupted, run the same command again within a day to continue without paying for the query again.

### Generating Address Lists from Blockchair Database Dumps
Blockchair distribute a range of different database dumps, specifically lists of addresses and balance. They can be found here: <https://blockchair.com/dumps#database>

The .tsv.gz files can be directly used to create address databases without decompressing the file via the --inputlistfile argument.

**Note: These lists of addresses only include addresses that currently have a balance, as opposed to the other methods here which will include all addresses which have ever had a balance. What this means is that if you use this data from blockchair, you may run in to issues with address-generation-limits. (Which are normally not a consideration when using address databases)**

### Generating Address Lists using Ethereum-ETL
Confirmed working for: 
* Binance Smart Chain with Geth Node installed as per: <https://docs.bnbchain.org/docs/validator/fullnode>

For EVM type chains (eg: Binance Smart Chain), another option is to use the Ethereum-ETL tool. **For most people, [using a snapshot](#creating-an-addressdb-from-an-ethereum-or-bsc-snapshot) is a lot easier,** and doesn't require running a node. The advantage of this method is that it also finds accounts which only have tokens. This allows you to query a full node (Running Geth or Parity, or a fork of these) and retrieve human readable CSV data representing transations.

Once you have a Geth-Like node running, you can retrieve ETL data with a command like:

``
ethereumetl export_blocks_and_transactions --start-block STARTBLOCKNUMBER --end-block ENDBLOCKNUMBER --provider-uri http://FULLNODEIP:8545 --blocks-output LOCAL_BLOCKS_CSV_FILE --transactions-output LOCAL_TRANSACTIONS_CSV_FILE
``

Once you exported the transactions, you can then use the `addrListsFromETLTransactions.py` file in the `utilities` folder within this repository to produce files containing lists of addresses. These address lists can then be used to create an addressDB using the same process covered earlier.

The key thing to understand with this approach is that you will need several TB worth of disk space to store/run and several TB worth of additional space for the full Ethereum ETL output. (So you probably want about 10TB of space...)

## Checking/Validating AddressDBs
This works with every type of AddressDB, and `--dbfilename` accepts several of them. You can use the check-address-db.py file to test any addresslist file for whether it includes any given addresses.

For example, you could validate that the Dogecoin AddressDB (downloadable above) contains a few specific addresses with the command:

    python check-address-db.py --dbfilename "E:\CryptoGuide\OneDrive\AddressDBs (Mega)\addresses-DOGE.db" --checkaddresses DMQ6uuLAtNoe5y6DCpxk2Hy83nYSPDwb5T DFgLZmxFnzv2wR4GAGS3GeHvoEeSkz9ubU DKTHYZwd81xT7qJF33YRi7ftDkvouGdxxN

This will produce the following output

    Starting CheckAddressDB 1.9.0-CryptoGuide
    Loading address database ...
    Loaded 60750752 addresses from database ...
    DMQ6uuLAtNoe5y6DCpxk2Hy83nYSPDwb5T Found!
    DFgLZmxFnzv2wR4GAGS3GeHvoEeSkz9ubU Found!
    DKTHYZwd81xT7qJF33YRi7ftDkvouGdxxN Found!

### Checklist File

The BTCRecover repository comes bundled with some basic lists of addresses that can be used to check that an addressDB contains addresses which were first seed over a specific time interval. These addresses were randomly selected off the blockchain and are spaced at approximately 6 month intervals. (So can be used to ensure that a given addressDB roughly covers the dates you need)

For example, you could validate that the Dogecoin AddressDB (downloadable above) contains addresses through to Feb 2021 with the command.
 
    python check-address-db.py --dbfilename addresses-DOGE.db --checkaddresslist ./addressdb-checklists/DOGE.txt
    
This will produce the following output

    Starting CheckAddressDB 1.9.0-CryptoGuide
    Loading address database ...
    Loaded 60750752 addresses from database ...
    Loading:  ./addressdb-checklists/DOGE.txt
    DMQ6uuLAtNoe5y6DCpxk2Hy83nYSPDwb5T Found! First Seen 2021-01-31
    DFgLZmxFnzv2wR4GAGS3GeHvoEeSkz9ubU Found! First seen 2020-06-29
    DKTHYZwd81xT7qJF33YRi7ftDkvouGdxxN Found! First seen 2019-12-30
    DPPg5BVqn7Ck5YVf6ei7NbXGVPDSzXnCBL Found! First seen 2019-05-17
    DBbTFW9PZJj9EsXu5Ji59Tp6ZdKNrTZmWq Found! First seen 2018-12-05
    DFJRDVzjk7NPbApWsLDreML7RDawp8UmoF Found! First seen 2018-05-16
    D9dWXJjYb4HDrXpdef234GHDDggrnGsfxm Found! First seen 2017-11-05
    D6A894uLhQjwSRpEroPMop4MPpUL4BZZHc Found! First seen 2017-05-19
    DGVxem7KdNBCJWygpRcypS5pMJgJVRZEXD Found! First seen 2016-12-25
    DMPHyer3WdKrSmwmFarXtXCxbbp4BMwo9J Found! First seen 2016-05-22
    DRusoAd1Q9PJq3KpkhXjpZAoCqdQzGS6AH Found! First seen 2015-12-29
    D6sxvQRSriU4pkozdYxDVRKRmoRYCVmqKv Found! First seen 2015-05-10
    DNULsd2gbojENHtRRx45PUWvPgkrbL2vjE Found! First seen 2014-12-15
    D5mrYgNeLwVXFyy9t9NhBpTqVaa58gUYAC Found! First seen 2014-04-29
    DLAznsPDLDRgsVcTFWRMYMG5uH6GddDtv8 Found! First seen 2013-12-07
