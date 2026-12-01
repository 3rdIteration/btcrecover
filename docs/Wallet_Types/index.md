# Wallet Types

Each page below is a self-contained guide for recovering the password of one kind
of wallet: **how to obtain the wallet file**, a **runnable example**, and any
wallet-specific notes (versions, dependencies, GPU support, security). Point
`--wallet` at your file and *btcrecover* auto-detects the type — see each page for
details.

| Wallet | What you recover |
|--------|------------------|
| [BitGo KeyCard](BitGo.md) | The password protecting the encrypted **user key** on a BitGo KeyCard. |
| [Block.io](Block.io.md) | The wallet **Secret PIN**. |
| [Blockchain.com](Blockchain.com.md) | The **main password** (and optional **second password**) of a `wallet.aes.json`. |
| [Coinomi](Coinomi.md) | The password of a Coinomi `.wallet` file (password-protected wallets only). |
| [Dogechain.info](Dogechain.info.md) | The password of a dogechain.info wallet file (service shut down — saved files still recoverable). |
| [Ethereum Keystore](Ethereum_Keystore.md) | The password of a UTC/JSON keystore (MyEtherWallet, MyCrypto, Geth, clones). |
| [HodlHodl](HodlHodl.md) | The escrow **payment password** (account-wide on the exchange, per-contract on Lend). |
| [imToken](imToken.md) | The password of an imToken `identity.json` keystore. |
| [Metamask](Metamask.md) | The vault password (extension + mobile; also Binance Chain Wallet, Ronin). |
| [MultiBit Classic](MultiBit_Classic.md) | The password of a MultiBit Classic `.key` backup. |
| [Toastwallet](Toastwallet.md) | The Toastwallet passphrase. |
| [Yoroi](Yoroi.md) | The spending password protecting a Yoroi (Cardano) master key. |

## Not listed here? ##

* **Seed-phrase (mnemonic) recovery** — if you've lost or mistyped words of a
  BIP39/SLIP39/Electrum seed, start with the
  [Seed Recovery Quickstart](../Seedrecover_Quick_Start_Guide.md).
* **Key/passphrase types without a wallet file** — BIP38 encrypted private keys,
  BIP39 passphrases ("25th word"), SLIP39 passphrases, brainwallets, raw private
  keys and XLM are covered in the
  [Basic Password/Passphrase Recovery Examples](../Usage_Examples/basic_password_recoveries.md).
* **Bitcoin Core, Electrum, mSIGNA, MultiBit HD, btc.com, Bither and other
  wallet files** are supported too; see the
  [Password Recovery Quickstart](../TUTORIAL.md) and the examples page while
  dedicated pages are added.
