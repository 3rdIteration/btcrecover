# Coinomi

[Coinomi](https://www.coinomi.com) is a multi-coin desktop and mobile wallet. Its
`.wallet` file is encrypted with your wallet password, and *btcrecover* can search
for that password.

> **Password-protected wallets only.** This works for wallets protected by a
> password. If you chose "no password", "biometrics", or "password + biometrics",
> you will also need material from your phone's keystore, which may be impossible
> to retrieve.

----------

## Getting your wallet file ##

* **Windows:** `%localappdata%\Coinomi\Coinomi\wallets`
* **Android:** you need a **rooted** phone; the `.wallet` file is under
  `data\data\com.coinomi.wallet\files\wallets`. (Rooting is beyond the scope of
  this guide, and some rooting methods factory-reset the device.)

If there are multiple wallets and you're not sure which is which, each wallet's
name appears in clear text at the end of its file.

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/coinomi.wallet.desktop --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* Once you know the password you can decrypt and dump the keys — see
  [Extracting Private Keys from Wallet Files](../Decrypting_dumping_walletfiles.md).
* GPU acceleration is available on NVIDIA GPUs via the CUDA backend (Coinomi's
  scrypt KDF) — auto-selected, or add `--enable-cuda` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
