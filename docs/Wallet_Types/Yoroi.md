# Yoroi

[Yoroi](https://yoroi-wallet.com) is a Cardano wallet. Your spending password
encrypts the wallet's **master key**; *btcrecover* recovers that password given
the encrypted master key. Unlike most wallets, you pass the extracted master key
with `--yoroi-master-password` rather than a wallet file with `--wallet`.

----------

## Getting your master key ##

### Chrome-based browsers ###

Open your Yoroi wallet, then open the browser **Developer Tools** → **Application**
→ **IndexedDB** → **Yoroi-Schema** → **Key**. You'll see a list of master keys;
you probably want the first encrypted key. Click its **Hash** field and copy the
value — that string is what you pass to `--yoroi-master-password`.

![Extracting the Yoroi master key (Chrome)](../Images/Yoroi_Extract_MasterKey_Chrome.jpg)

### Firefox ###

Open the extension's `.sqlite` file directly (in your browser profile folder, the
location of which varies by environment) with a text editor and look for the
string `Hash` or `isEncrypted`; your encrypted master password is visible in clear
text. That string is what you pass to `--yoroi-master-password`.

![Extracting the Yoroi master key (Firefox)](../Images/Yoroi_Extract_MasterKey_Firefox.jpg)

----------

## Running the recovery ##

Pass the master key with `--yoroi-master-password` (there is no `--wallet` file):

```
python btcrecover.py --yoroi-master-password <your_master_key> --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

Combine with the [typos engine](../Typos_Quick_Start_Guide.md) or a
[tokenlist](../tokenlist_file.md) to search around a remembered password.

----------

## Notes ##

* GPU (OpenCL) acceleration is available — add `--enable-opencl` (see
  [GPU Acceleration](../GPU_Acceleration.md)).
