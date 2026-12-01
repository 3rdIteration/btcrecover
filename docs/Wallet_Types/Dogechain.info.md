# Dogechain.info

*btcrecover* can recover the password for a dogechain.info web-wallet file.

> **dogechain.info has shut down.** You can no longer create or log in to wallets
> on the service. However, if you still have a **saved copy of your wallet file**,
> you can recover its password and extract your keys with *btcrecover* as normal.

----------

## Getting your wallet file ##

If you still have access to the service, the wallet file was obtained from your
browser's **Developer Tools**: attempt to log in (even with the *wrong* password)
and save the wallet file that the page downloads.

![Download Dogechain Wallet](../Images/download_dogechain_wallet.png)

If you already have a saved wallet file, use it directly — nothing needs to be
re-downloaded.

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/dogechain.wallet.aes.json --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Trustless (cloud) recovery with extract scripts ##

You can extract just enough data to search for the password without exposing your
keys, so the search can run on rented hardware — see
[Creating Wallet Extracts](../Extract_Scripts.md#usage-for-dogechaininfo).

----------

## Notes ##

* Once you know the password you can decrypt and dump the keys — see
  [Extracting Private Keys from Wallet Files](../Decrypting_dumping_walletfiles.md).
* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
