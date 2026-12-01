# Ethereum Keystore (UTC / JSON)

*btcrecover* can recover the password for an Ethereum **UTC / JSON keystore** file.
These are used by [MyEtherWallet](https://myetherwallet.com), MyCrypto, Geth and
many Ethereum clones (Theta, etc.), and by imToken. The file is encrypted with
either **scrypt** or **PBKDF2**.

----------

## Getting your wallet file ##

The keystore is a single JSON file, usually named like
`UTC--<date>--<address>`:

* **MyEtherWallet / MyCrypto:** export/download the **Keystore File (UTC / JSON)**
  from the wallet.
* **Geth and similar clients:** it's in the client's `keystore` directory (for
  Geth, e.g. `~/.ethereum/keystore`).

----------

## Running the recovery ##

Basic example against the sample keystore bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/utc-keystore-v3-scrypt-myetherwallet.json --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* Keystores use either **scrypt** (memory-hard, slow — and GPU offers little
  benefit) or **PBKDF2**; *btcrecover* reads which from the file.
* Requires the `eth-keyfile` library (installed with the full *btcrecover*
  requirements).
* imToken keystores use this same format — see the [imToken page](imToken.md).
