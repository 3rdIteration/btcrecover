# Toastwallet

*btcrecover* can recover the passphrase for a
[Toastwallet](https://toastwallet.github.io/browser/) backup.

----------

## Getting your wallet file ##

Create a backup from within Toastwallet and save it to a text file; that backup is
what you pass to `--wallet`. (See the bundled `toastwallet.txt` test wallet for the
expected shape.)

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/toastwallet.txt --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered passphrase.

----------

## Notes ##

* Once you know the passphrase you can dump the private keys by adding
  `--dump-privkeys` — see
  [Extracting Private Keys from Wallet Files](../Decrypting_dumping_walletfiles.md).
* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
