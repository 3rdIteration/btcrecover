# imToken

[imToken](https://token.im) is a mobile wallet. Its keystore (`identity.json`) is
encrypted with your wallet password, and *btcrecover* can search for that password.

----------

## Getting your wallet file ##

The wallet file is `identity.json`:

* **Android:** you need a **rooted** phone; the file is at
  `/data/data/im.token.app/files/wallets/identity.json`.
* **iOS:** the file has the same name in a similar location, but you need a
  **jailbroken** device to access it.

(Rooting/jailbreaking is beyond the scope of this guide, and some methods
factory-reset the device.)

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/imtoken-identity.json --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* imToken keystores use the same scheme as Ethereum keystores.
* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
