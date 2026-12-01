# Bither

*btcrecover* can recover the password for a [Bither](https://bither.net) wallet
(`address.db`).

----------

## Getting your wallet file ##

Make a copy of your Bither database:

* **Windows:** `%appdata%\Bither` (it's named `address.db`)

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/bither-wallet.db --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* Bither keys are protected with scrypt, so the search is relatively slow per
  guess.
* You can run this **offline** with an extract script — see
  [Creating Wallet Extracts](../Extract_Scripts.md#usage-for-bither).
