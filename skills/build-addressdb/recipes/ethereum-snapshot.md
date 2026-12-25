# Recipe: AddressDB from an Ethereum or BSC snapshot

For Ethereum, and blockchains whose node software is based on Geth, such as BSC. Follow
`skills/build-addressdb/SKILL.md` first, this is its Step 2.

It finds every account that has a balance of ETH/BNB, or that has ever sent a
transaction. **Wallets which have only ever received tokens aren't included,** see
"Adding token-only wallets".

## 1. Choose a snapshot

* It has to be from **Geth** (or BSC's version of it). Those from Reth, Erigon,
  Nethermind and Besu aren't supported.
* Get a **pruned** one if possible. Old blocks aren't used.
* Ethereum: <https://ethpandaops.io/data/snapshots/>, choose Mainnet and Geth. About 0.8
  to 1.2 TB.
* BSC: <https://github.com/bnb-chain/bsc-snapshots>. Only the file with `base` in its name
  is needed, about 2 TB. Ignore all of the ones with `blocks` in their name.

**Tell the user its size, and that this can take most of a day, before downloading it.**
Only the compressed file needs to fit on the drive.

## 2. Download it

Don't use a web browser, they stall and can delete an incomplete download. These commands
reconnect and continue until it's complete, and can be run again if they were stopped:

```
# Linux / macOS
until curl -L --fail -C - --speed-limit 1000 --speed-time 60 -o snapshot.tar.zst URL; do sleep 10; done

# Windows PowerShell
do { curl.exe -L --fail -C - --speed-limit 1000 --speed-time 60 -o snapshot.tar.zst URL; if ($LASTEXITCODE) { Start-Sleep 10 } } while ($LASTEXITCODE)
```

Don't use curl's `--retry` option instead, it starts from the beginning each time. If the
size of the file isn't increasing then look at the error, e.g. the URL might have expired.

**Verify it.** If the site provides a checksum then compare it. Otherwise look at
`curl -sIL URL`: the size must equal `Content-Length`. If the `ETag` looks like
`"<32 hex digits>-<number>"`, then it's the MD5 of the MD5s of that many parts. The size
of a part is a whole number of MiB, usually a multiple of 5 or 8:

```python
import hashlib, os
name, etag, part_mib = "snapshot.tar.zst", "ETAG", 300   # try part sizes for which the count is right
part, size = part_mib << 20, os.path.getsize(name)
assert -(-size // part) == int(etag.split("-")[1]), "wrong part size"
digests = b""
with open(name, "rb") as f:
    for _ in range(-(-size // part)):
        md5, left = hashlib.md5(), part
        while left and (data := f.read(min(left, 8 << 20))):
            md5.update(data)
            left -= len(data)
        digests += md5.digest()
print(hashlib.md5(digests).hexdigest() == etag.split("-")[0])
```

## 3. Build

```
pip3 install numpy lz4 zstandard cramjam
python create-address-db.py --snapshot /path/snapshot.tar.zst --dbfilename /path/addresses-ETH-YYYYMMDD.db --temp-dir /path/temp
```

* **Don't extract it.** `.tar.zst` and `.tar.lz4` are read directly.
* Reading 1.3 TB of Ethereum from an HDD took 2 hours 20 minutes, and found 440 million accounts.
* The count of accounts in the log can stay the same for an hour or more while it reads
  old blocks. This is normal, the file name at the end of each line should be changing.
* Use the date of the snapshot in the name of the AddressDB.

Then continue with Step 4 (Check it) of the main skill, using `ETH.txt` or `BSC.txt`.
The address in `ETH.txt` with the comment "ERC20 Transactions Only" might not be found.

## Adding token-only wallets

This is worthwhile for Ethereum, about 110 million addresses only have tokens. Get a list
from BigQuery first (see `recipes/bigquery.md`), and then create the AddressDB from both:

```
python create-address-db.py --snapshot /path/snapshot.tar.zst --inputlistfile /path/addresses-ETH-YYYYMMDD --dbfilename /path/addresses-ETH-YYYYMMDD.db --temp-dir /path/temp
```

Every address in `ETH.txt` must then be found. Don't use `--update` to add a list of
hundreds of millions of addresses to an existing AddressDB, that can take days.

## Updating

Snapshots don't record what changed, so build a new AddressDB from a newer one.

## If it fails

* **"unsupported table format" or "version":** it's from other software, or Geth has
  changed its format. Report this to the user, don't try to work around it.
* **Unexpected end of data:** the download is incomplete, go back to verifying it.
