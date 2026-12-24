# bitcoinj / Hive

*btcrecover* can recover the password for wallets based on
[bitcoinj](https://bitcoinj.github.io), including **Hive for OS X** and other
bitcoinj `.wallet` files.

> Many popular wallets are bitcoinj-based but have their own pages — see
> [MultiBit HD](MultiBit_HD.md) and the Android wallets covered in the
> [Password Recovery Quickstart](../TUTORIAL.md). This page covers generic
> bitcoinj `.wallet` files.

----------

## Getting your wallet file ##

Make a copy of the bitcoinj `.wallet` file produced by your wallet software (for
Hive for OS X, the wallet file from its application-support folder).

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/bitcoinj-wallet.wallet --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* bitcoinj wallets are protected with scrypt, so the search is relatively slow per
  guess. The scrypt KDF is GPU-accelerated via the CUDA backend on NVIDIA GPUs
  (auto-selected, or force it with `--enable-cuda` — see
  [GPU Acceleration](../GPU_Acceleration.md)).
