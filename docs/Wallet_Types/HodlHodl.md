# HodlHodl

[HodlHodl](https://hodlhodl.com) is a non-custodial, P2P Bitcoin exchange and
lending platform. Every escrow is a **2-of-3 multisig** (buyer, seller, HodlHodl),
and your key is derived from a BIP32 seed that is generated in your browser and
**encrypted client-side with a "payment password"**. HodlHodl only ever stores the
*encrypted* seed — an `ES1:…:pbkdf2:<iterations>` blob — and never sees your
payment password.

If you have **lost or mistyped your payment password**, recovering it is a
standard password-search problem: you already hold the encrypted blob, and
*btcrecover* finds the password that decrypts it. *btcrecover* auto-detects the
blob (there is no `--wallet-type` to set).

> **Two variants, one blob format.** The **P2P exchange** (`hodlhodl.com`) uses a
> **single account-wide** payment password — one encrypted seed for your whole
> account, every escrow key derived from it at `m/i`. **Lend**
> (`lend.hodlhodl.com`), and **most modern HodlHodl wallets**, use a **unique
> payment password per contract** — each contract has its own encrypted seed, so
> you recover one blob (and run one search) per contract. The encrypted artifact
> is the same `ES1` blob either way; only *where you fetch it* differs.

----------

## Getting your wallet file ##

### Lend — per contract (the modern default) ###

Open the contract page and click **"Download backup"**. You get a small JSON file
with everything needed, both for recovery and (afterwards) for an off-platform
payout:

```json
{
  "encryptedSeed": "ES1:…:pbkdf2:310000",
  "escrowAddress": "3…",
  "derivation_index": "…",
  "witness_script": "5221…53ae"
}
```

Point `--wallet` straight at that file — *btcrecover* finds the `ES1:` blob inside
the JSON automatically. (Older Lend builds download a plain-text file containing
just the raw `ES1:…:pbkdf2:310000` line; that works too.)

If you can't use the button, the same values are embedded as `data-*` attributes
on the `#contract` element of the contract page
(`https://lend.hodlhodl.com/contracts/<CONTRACT_ID>`):

```javascript
const d = document.getElementById('contract').dataset;
({ encryptedSeed: d.encryptedSeed, escrowAddress: d.escrowAddress,
   multisigIndex: d.multisigIndex, escrowRedeemScript: d.escrowRedeemScript })
```

(The per-contract `encryptedSeed` is **not** in `/contracts/<id>.json`; use the
Download backup button or the page dataset above.)

### P2P exchange — one account-wide seed (legacy) ###

While logged in, open this URL directly in your browser:

```
https://hodlhodl.com/api/frontend/users/me
```

Your session cookie authenticates automatically, so the page returns JSON. Search
it for `encrypted_seed` and copy the whole `ES1:…:pbkdf2:<iterations>` value into a
text file. (On testnet use `https://hhtestnet.com/api/frontend/users/me`.)

----------

## Running the recovery ##

Because the usual symptom is "my password is *almost* right", the
[typos engine](../Typos_Quick_Start_Guide.md) is the right tool: give your
best-guess password and let *btcrecover* try small edits around it.

Basic example against the sample wallet bundled with *btcrecover*:

```
python btcrecover.py --wallet ./btcrecover/test/test-wallets/hodlhodl-seed.txt --passwordlist ./docs/Usage_Examples/common_passwordlist.txt
```

A typo-style search around a remembered password looks like:

```
python btcrecover.py --wallet hodlhodl_seed.txt --passwordlist best-guess.txt --typos 1 --typos-insert %P --typos-delete --typos-replace %P
```

See the [Typos Quick Start Guide](../Typos_Quick_Start_Guide.md) for the full set
of typo options.

----------

## GPU acceleration ##

The PBKDF2-SHA256 key derivation is OpenCL-accelerated — add `--enable-opencl` for
a large speed-up, which matters because modern wallets use **310,000** iterations.
On CPU a modern multi-core machine does only a few hundred guesses/second at that
work factor, so a GPU is worth using for anything beyond a one- or two-character
typo.

----------

## Wallet versions & formats ##

* **Iteration count is not fixed.** HodlHodl's public API docs show `10000`, but
  the current live site uses **`310000`**. *btcrecover* reads whatever count is in
  the blob, so copy the string verbatim — don't "correct" the number.
* **Two backup file shapes:** the modern JSON bundle (with `encryptedSeed` +
  escrow details) and the older plain-text `ES1:` line. Both are auto-detected.
* **Two account models:** account-wide (exchange) vs per-contract (Lend); see the
  note above.

----------

## Security note ##

Recovering the payment password gives you **one** of the escrow's three keys — and
on its own that cannot move any funds, because a payout needs **2 of 3**
signatures. The second signature has to come from either:

* **HodlHodl**, which only co-signs through your account and is gated behind your
  **2FA**; or
* **the counterparty** (i.e. their seed).

So someone who obtained only your encrypted seed, *without* your 2FA, would also
need the **counterparty's** seed before they could sign anything. And on newer
accounts the encrypted seed is **per contract**, so a single compromised blob
exposes only that one contract — not your whole account. (The legacy exchange
instead uses one account-wide seed, so there the exposure spans every escrow
derived from it.)

The blob is still your own key material, so keep it private and run the recovery
on a computer you trust — but it is not, by itself, enough to spend your escrow.

----------

*Protocol details (the exact PBKDF2 / AES-128-GCM scheme, the salt-as-verifier
check and the `m/i` derivation) are documented in the `WalletHodlHodl` class in
`btcrecover/btcrpass.py`.*
