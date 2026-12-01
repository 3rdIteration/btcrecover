# BitGo KeyCard

*btcrecover* can recover the password that protects the **user key** on your
[BitGo](https://www.bitgo.com) KeyCard.

----------

## Getting your wallet file ##

Your BitGo **KeyCard** is the PDF/printout you were given when the wallet was
created. It contains your **encrypted user key**. Copy that encrypted user key
into a JSON file and use it with `--wallet` (see the bundled
`bitgo_keycard_userkey.json` test wallet for the expected shape).

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/bitgo_keycard_userkey.json --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* BitGo wallets require the `sjcl` Python module — install it with
  `pip3 install sjcl` if you get a "Cannot load SJCL module" error.
* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
