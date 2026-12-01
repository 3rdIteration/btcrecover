# btc.com (blocktrail)

*btcrecover* can recover the password for a [btc.com](https://btc.com) wallet
(formerly **blocktrail**) — the password needed to **decrypt your PDF backup
sheets**.

----------

## Getting your wallet file ##

btc.com / blocktrail wallets are backed up as **PDF backup sheets**. The wallet
data parsed from those sheets (the encrypted payload) is what *btcrecover* uses —
see the bundled `btc_com_parsed_wallet_data_v3_random.json` test wallet for the
expected JSON shape. Recovering the password lets you decrypt the backup.

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/btc_com_parsed_wallet_data_v3_random.json --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
