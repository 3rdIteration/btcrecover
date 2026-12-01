# mSIGNA (CoinVault)

*btcrecover* can recover the password for an
[mSIGNA (CoinVault)](https://ciphrex.com/products/) wallet (a `.vault` file).

----------

## Getting your wallet file ##

Make a copy of your `.vault` file:

* **Windows:** it's in `%homedrive%%homepath%` (your user folder), with a `.vault`
  extension.

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/msigna-wallet.vault --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* You can run this **offline** with an extract script — see
  [Creating Wallet Extracts](../Extract_Scripts.md#usage-for-msigna).
