# Blockchain.com

[Blockchain.com](https://blockchain.com) (formerly blockchain.info) is a web and
mobile wallet. Your keys live in an AES-encrypted wallet file — usually named
`wallet.aes.json` — protected by your **main password**, with an optional
**second password** that adds a second layer of encryption over the private keys.

*btcrecover* can search for either password. All of the common wallet-file
versions are supported (v0.0 through v4.x, including the Android exports).

----------

## Getting your wallet file ##

You need a copy of your `wallet.aes.json`. There are two ways to obtain it.

### Option A — the download tool (if you know your Wallet ID) ###

Run the bundled helper in the `extract-scripts` directory and enter your Wallet ID
(and approve the email/2FA login when prompted); it saves your `wallet.aes.json`:

```
python3 extract-scripts/download-blockchain-wallet.py
```

### Option B — from your browser (Developer Tools) ###

Attempt to log in to your wallet (even with the *wrong* password) and save the
wallet payload that the page downloads:

1. Open your browser's **Developer Tools** and select the **Network** tab.
2. Go to the blockchain.com wallet login page, enter your **Wallet ID** and any
   placeholder password.
3. Approve the login via email (if applicable) and enter your **2FA** code (if
   applicable), then click **Log In** — it will say "Wrong Password", which is
   normal.
4. Select the **wallet** item in the Network list, open the **Response** tab, and
   find the **payload** (the response containing the wallet data).
5. Right-click the wallet item, copy it, and paste it into a text file.

----------

## Running the recovery ##

### Main password ###

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/blockchain-v2.0-wallet.aes.json --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

### Second password ###

If your wallet uses the Second Password feature, first recover (or supply) the
main password, then search for the second password with `--blockchain-secondpass`:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/blockchain-v2.0-wallet.aes.json --blockchain-secondpass --correct-wallet-password btcr-test-password --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

----------

## Trustless (cloud) recovery with extract scripts ##

If you'd rather not run *btcrecover* on the computer that holds the wallet file,
the extract scripts pull out just enough data to search for the password without
exposing your keys — `extract-blockchain-main-data.py` for the main password and
`extract-blockchain-second-hash.py` for the second password. See
[Creating Wallet Extracts](../Extract_Scripts.md#usage-for-blockchaincom) for the
full workflow.

----------

## Decrypting / dumping private keys ##

Once you know the password you can decrypt and dump the wallet's keys — see
[Extracting Private Keys from Wallet Files](../Decrypting_dumping_walletfiles.md).

----------

## Worked example ##

For a full, step-by-step walkthrough (tokenlist + passwordlist), see
[Recovering a Blockchain.com wallet password](../Usage_Examples/2020-05-08_Recovering_Blockchain_Wallet_Passwords/Example_Recovering_Blockchain_Wallet_Passwords.md).

----------

## Notes & versions ##

* The main password uses PBKDF2-SHA1; older wallet versions use fewer iterations.
  *btcrecover* reads the iteration count and format from the wallet file, so you do
  not need to specify a version.
* The **second password** is a separate search and requires the main password
  first (the main password removes the first layer of encryption).
* GPU (OpenCL) acceleration is available for the main-password search — see
  [GPU Acceleration](../GPU_Acceleration.md).
