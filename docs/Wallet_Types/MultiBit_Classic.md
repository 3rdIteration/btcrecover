# MultiBit Classic

*btcrecover* can recover the password for MultiBit Classic wallets. You can use it
with either the `.wallet` file **or** a private-key backup `.key` file — **prefer
the `.key` backup**: passwords are tried against it over **1,000× faster** than
against the `.wallet` file.

The `.key` backups are created when you first set a password, and again each time
you add a receiving address or change the password.

----------

## Getting your wallet file ##

The key backups live in a `key-backup` directory near the wallet file. For the
default wallet created on first install:

```
%appdata%\MultiBit\multibit-data\key-backup
```

The key files are named like `walletname-20140407200743.key`. If you created
additional wallets, their `key-backup` directories are elsewhere — locate them
yourself. **Choose the most recent `.key` file.**

----------

## Running the recovery ##

Basic example against the sample key backup bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/multibit-wallet.key --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* MultiBit **HD** wallets are a different format from MultiBit **Classic**.
* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
