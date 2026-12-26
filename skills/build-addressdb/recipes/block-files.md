# Recipe: AddressDB from a full node's block files

For Bitcoin, Bitcoin Cash, Litecoin, Vertcoin and Monacoin. Follow
`skills/build-addressdb/SKILL.md` first, this is its Step 2.

## Requirements

* A synced full node. Its data folder must contain `blocks/blk00000.dat` and all of
  the ones after it. **A pruned node can't be used**, its old files are gone.
* The space for the AddressDB (see below), its filter, and temporary files.

Real examples, with the blocks on an HDD and everything else on an SSD:

| Blockchain | Block files | Time | Temporary | AddressDB | Filter |
|---|---|---|---|---|---|
| Bitcoin (Sep 2026) | 766 GB | 65 min | 20 GB | 17.2 GB | 4.8 GB |
| Bitcoin Cash (May 2022) | 182 GB | 14 min | 4 GB | 4.3 GB | 1.1 GB |
| Litecoin (Oct 2023) | 125 GB | 10 min | 3 GB | 4.3 GB | 0.7 GB |

It takes up to twice as long if `blocks/xor.dat` contains anything other than zeros,
which is normal for nodes that were first synced using Bitcoin Core v28 or later.

## Build

1. Ask the user to close the node's software, so that its files don't change.
2. `--datadir` is the folder that *contains* `blocks`, not `blocks` itself.

   ```
   python create-address-db.py --datadir /path/Bitcoin --dbfilename /path/addresses-BTC-YYYYMMDD.db --temp-dir /path/temp
   ```

3. Find the date (UTC) of the newest block. Don't use the last line of the log, as
   blocks aren't stored in order of date.

   ```python
   import datetime, glob, struct
   newest = 0
   for name in sorted(glob.glob("/path/Bitcoin/blocks/blk*.dat"))[-6:]:
       with open(name, "rb") as f:
           while len(header := f.read(8)) == 8 and any(header):
               newest = max(newest, struct.unpack_from("<I", f.read(80), 68)[0])
               f.seek(struct.unpack_from("<I", header, 4)[0] - 80, 1)
   print(datetime.datetime.fromtimestamp(newest, datetime.timezone.utc))
   ```

   This is only correct if `blocks/xor.dat` doesn't exist or is all zeros. Otherwise
   use the date that the node's software displays for its latest block.

Then continue with Step 4 (Check it) of the main skill.

## Updating

This only reads the block files which are new since last time:

```
python create-address-db.py --update --datadir /path/Bitcoin --dbfilename /path/addresses-BTC-YYYYMMDD.db
```

* It changes the file directly, so back it up first, and rename it afterwards.
* It must be on an SSD, or this will be very slow.
* If it says that the AddressDB is full then create a new one, which will be larger.

## If it fails

* **"can't parse a block":** the blockchain isn't supported, or the file is damaged.
  Don't work around it by using `--dbyolo`, that doesn't help for a known blockchain.
* **"isn't supported" (Dogecoin, Dash, Verge):** use the BigQuery recipe or a list.
