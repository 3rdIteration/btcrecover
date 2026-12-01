# Electrum

*btcrecover* can recover the **password of an encrypted Electrum wallet file**
(Electrum 1.x–4.x, as well as **Electron-Cash** and **Electrum-LTC**).

> Recovering a lost or mistyped **seed phrase** is a different task — start with
> the [Seed Recovery Quickstart](../Seedrecover_Quick_Start_Guide.md). This page
> is about the *wallet-file password*.

----------

## Getting your wallet file ##

Make a copy of your Electrum wallet file:

* **Windows:** `%appdata%\Electrum\wallets`
* **Linux:** `~/.electrum/wallets`
* **macOS:** `~/.electrum/wallets`

(Electron-Cash and Electrum-LTC use similarly named folders.)

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/electrum28-wallet --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* *btcrecover* reads the Electrum version/format from the wallet file; you don't
  need to specify it. (2FA wallets are not supported.)
* **GPU (OpenCL) acceleration** is available for Electrum passwords — add
  `--enable-opencl` (see [GPU Acceleration](../GPU_Acceleration.md)).
* You can run this **offline** with an extract script — see
  [Creating Wallet Extracts](../Extract_Scripts.md#usage-for-electrum).
