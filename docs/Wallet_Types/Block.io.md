# Block.io

*btcrecover* can recover the **Secret PIN** for a block.io wallet from a saved
wallet file.

----------

## Getting your wallet file ##

Obtain the wallet file from your browser's **Developer Tools**: log in, open the
**Settings** screen, then open Developer Tools and do the following.

1. Select the **Network** tab.
2. Enter a placeholder PIN in the **Current PIN** field (anything, e.g. `123`).
3. Enter a placeholder password in the **New Secret PIN** field — it must be
   valid, e.g. `btcrtestpassword2022`.
4. Click **Change Secret PIN** (it will error that your Secret PIN is incorrect,
   which doesn't matter).
5. Select **Responses**.
6. Select the **initiate_change_secrets** file.
7. Copy the response (it will look like wallet data) and paste it into a text file
   — that is your wallet file.

![Download Block.io Wallet](../Images/download_block_io_wallet.png)

----------

## Running the recovery ##

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/block.io.request.json --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered Secret PIN.

----------

## Notes ##

* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
