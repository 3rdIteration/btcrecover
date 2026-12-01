# Bitcoin Core

*btcrecover* can recover the password for a [Bitcoin Core](https://bitcoincore.org)
`wallet.dat`. The same format is used by many Core-derived wallets — **Litecoin-Qt**,
**Dogecoin Core** and other `*-Qt`/Core clones — so those work too.

----------

## Getting your wallet file ##

Make a copy of your `wallet.dat`:

* **Windows:** `%appdata%\Bitcoin` (Litecoin: `%appdata%\Litecoin`, etc.)
* **Linux:** `~/.bitcoin`
* **macOS:** `~/Library/Application Support/Bitcoin`

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/bitcoincore-wallet.dat --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* Older Core wallets store keys in a Berkeley DB `wallet.dat`; newer ones use
  SQLite — *btcrecover* handles both (a pure-python Berkeley DB reader is bundled
  if your system lacks one).
* **GPU (OpenCL) acceleration** is available for Bitcoin Core passwords — add
  `--enable-opencl` (see [GPU Acceleration](../GPU_Acceleration.md)).
* You can run this **offline** with an extract script — see
  [Creating Wallet Extracts](../Extract_Scripts.md#usage-for-bitcoin-core) — and
  decrypt/dump keys afterwards via
  [Extracting Private Keys from Wallet Files](../Decrypting_dumping_walletfiles.md).
