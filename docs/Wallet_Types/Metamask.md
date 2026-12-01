# Metamask

[Metamask](https://metamask.io) is a browser-extension and mobile wallet. Your
keys live in an encrypted **vault** (PBKDF2 + AES-GCM) protected by your Metamask
password. *btcrecover* searches for that password. The same format is used by
several Metamask-compatible wallets, so this also covers **Binance Chain Wallet**
and **Ronin**.

----------

## Getting your wallet file ##

### Chrome-based browser extensions ###

Point `--wallet` at the extension's data folder:

* **Metamask:** `%localappdata%\Google\Chrome\User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn`
* **Binance Chain Wallet:** `%localappdata%\Google\Chrome\User Data\Default\Local Extension Settings\fhbohimaelbohpjbbldcngcnapndodjp`
* **Ronin:** `%localappdata%\Google\Chrome\User Data\Default\Local Extension Settings\fnjhmkhhmkbjkkabndcnnogagogbneec`

If you need to recover anything other than the *most recent* vault, use the
extract script to list every vault stored in the extension data.

### Firefox / iOS ###

Retrieve your vault with MetaMask's
[Vault Decryptor process](https://metamask.zendesk.com/hc/en-us/articles/360018766351-How-to-use-the-Vault-Decryptor-with-the-MetaMask-Vault-Data),
then paste the vault JSON into a text file and use that file with `--wallet`.

### Mobile (iOS / Android) ###

The wallet file is `persist-root` — pass it to `--wallet` directly (no need to
hand-extract the vault; excess `\` characters etc. are handled automatically). On
Android (usually a rooted phone) it is at
`/data/data/io.metamask/files/persistStore/persist-root`.

----------

## Running the recovery ##

Basic example against the sample vault bundled with *btcrecover* (a copy-pasted
JSON vault):

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/metamask_vault_v11_12_1.txt --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

A Chrome extension data folder works the same way — point `--wallet` straight at
it:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/metamask/nkbihfbeogaeaoehlefnkodbefgpgknn --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Decrypting / dumping private keys ##

Once you know the password you can decrypt the vault and dump its keys/mnemonic —
see [Extracting Private Keys from Wallet Files](../Decrypting_dumping_walletfiles.md).

----------

## Notes & versions ##

* **Extension vaults** use PBKDF2-**SHA256**; the iteration count is read from the
  vault (older vaults use ~10,000, newer ones up to ~600,000), so you do not need
  to specify it.
* **Mobile vaults** use PBKDF2-**SHA512**.
* Reading a Chrome extension's LevelDB data folder requires **Python 3.8+**. If
  you cannot read the LevelDB store, copy/paste the vault JSON into a text file and
  use that instead.
* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)); it helps most on the high
  iteration-count newer vaults.
