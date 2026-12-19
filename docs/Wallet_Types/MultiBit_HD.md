# MultiBit HD

*btcrecover* can recover the password for a [MultiBit HD](https://multibit.org)
wallet (`mbhd.wallet.aes`).

> **Not the same as MultiBit Classic.** MultiBit HD (`mbhd.wallet.aes`) and
> MultiBit Classic (`.wallet` / `.key`) are different formats — see the
> [MultiBit Classic page](MultiBit_Classic.md) for the Classic version.

----------

## Getting your wallet file ##

Make a copy of your `mbhd.wallet.aes`:

* **Windows:** `%appdata%\MultiBitHD` — it's inside one of the wallet folders
  there, named `mbhd.wallet.aes`.

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/multibithd-v0.5.0/mbhd.wallet.aes --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* MultiBit HD keys are protected with scrypt, so the search is relatively slow per
  guess. The scrypt KDF is GPU-accelerated via the CUDA backend on NVIDIA GPUs
  (auto-selected, or force it with `--enable-cuda` — see
  [GPU Acceleration](../GPU_Acceleration.md)).
* You can run this **offline** with an extract script — see
  [Creating Wallet Extracts](../Extract_Scripts.md#usage-for-multibit-hd).
