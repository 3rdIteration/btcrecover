# Recovering HodlHodl Payment Passwords #

[HodlHodl](https://hodlhodl.com) is a non-custodial, P2P Bitcoin exchange. Every
trade/loan is settled through a **2-of-3 multisig** escrow: one key for the
buyer, one for the seller, and one for HodlHodl. Your key is derived from a
BIP32 **seed** that is generated in your browser and then **encrypted with a
"payment password"** before it is sent to HodlHodl's servers. HodlHodl never
sees your payment password, and the seed is only ever decrypted client-side.

This means that if you have *lost or mistyped* your payment password, the problem
is a classic password-recovery problem: you already hold the encrypted seed, and
you "just" need to find the password that decrypts it. This document describes
**exactly what data you (or whoever runs *btcrecover* for you) needs to collect,
and how to extract it.** It does not cover running the search itself — for that,
see [TUTORIAL.md](TUTORIAL.md) and the
[Typos Quick Start Guide](Typos_Quick_Start_Guide.md).

> **Status:** *btcrecover* has native support for the HodlHodl encrypted-seed
> blob (the `WalletHodlHodl` type). It is **auto-detected** — point `--wallet` at
> a text file containing the `ES1:...` blob and *btcrecover* recognizes it; there
> is no `--wallet-type` to set.

----------

## ⚠️ Read this first — this is NOT a safe-to-share extract ##

For almost every other wallet type, *btcrecover*'s extract scripts pull out *just
enough* information to test passwords **without putting your coins at risk** — so
it is safe to hand that extract to a friend or a cloud VM. **HodlHodl is
different.**

The encrypted blob you need to collect (the `ES1:...` string below) contains your
**entire encrypted seed**. Anyone who recovers the payment password from it
obtains the *actual signing key* for your side of the escrow — and since two of
the three keys belong to the trade counterparties, a complete release transaction
can be built and broadcast **without HodlHodl's involvement**.

Treat the `ES1:` blob exactly like a live private key / wallet backup:

 * **Run the recovery only on a computer you fully trust and control.** Do not
   upload the blob to a third party, a "recovery service," a pastebin, a support
   ticket, or a shared cloud VM.
 * If *you* are the one helping someone else recover, understand that holding
   their blob + finding their password = **the ability to spend their escrow
   output.** Only accept it if the owner understands and accepts that trust.
 * A weak payment password means a weak key. If you suspect your blob may have
   leaked, move funds / close the contract as soon as you regain access.

----------

## What you need to collect ##

| # | Item | Required? | What it is |
|---|------|-----------|------------|
| 1 | **Encrypted seed blob** (`ES1:<ciphertext_hex>:<salt_hex>:pbkdf2:10000`) | **Yes** | Your whole seed, encrypted with the payment password. This is the thing *btcrecover* decrypts. |
| 2 | **Your best guess at the payment password** | **Yes** (in practice) | The known-mostly-correct password. The search is built *around* this (one character off, extra/missing character, wrong case, etc.). |
| 3 | **Escrow index** `i` (`contract.escrow.index`) | Optional | Lets you re-derive the per-contract key (`m/i`) once the password is found, to double-check it against the on-chain escrow. |
| 4 | **Escrow / multisig address** for the contract | Optional | A second confirmation target — the recovered key's pubkey should appear in that address's 2-of-3 witness script. |

Items 3 and 4 are **not needed to find the password** — the encryption uses
AES-GCM, whose authentication tag is a self-contained correctness check (a wrong
password simply fails to decrypt). They are only useful for *confirming* that the
recovered seed maps to the specific contract you care about.

### What the blob looks like ###

The blob is a single ASCII string with four colon-separated fields and a fixed
`ES1` / `pbkdf2` / `10000` template:

```
ES1:9f3c...a1:7b22...e4:pbkdf2:10000
    └ ciphertext ┘ └ salt ┘ │       │
    (hex)          (hex)    │       └ iteration count (fixed 10000)
                            └ KDF name (fixed pbkdf2)
```

You can sanity-check that you've grabbed the right string with this pattern
(it must match in full):

```
^ES1:[a-f0-9]+:[a-f0-9]+:pbkdf2:10000$
```

If the string you found matches that regex, you have the correct item.

----------

## How to get the encrypted seed blob ##

The seed is encrypted in your browser, so the `ES1:` blob exists wherever
HodlHodl keeps your client-side key material. In order of convenience, try:

### Method A — Your saved key backup ###

When you first set up keys, HodlHodl prompts you to **save/export an encrypted
backup of your private key(s)**. If you saved that file or text, open it and look
for the `ES1:...:pbkdf2:10000` string. This is the easiest source and requires no
login.

### Method B — Browser storage (while logged in) ###

The encrypted seed is cached in your browser for the account/contract.

 1. Log in to HodlHodl in the browser you normally use, and open the relevant
    contract page.
 2. Open the browser **Developer Tools** (F12 or Ctrl-Shift-I).
 3. Go to the **Application** (Chrome/Edge) or **Storage** (Firefox) tab, and
    look through **Local Storage** and **IndexedDB** for the HodlHodl origin.
 4. Search the stored values for the text `ES1:` — copy the full matching string.

A quick way to search everything at once is to paste this into the DevTools
**Console** while on the HodlHodl tab (it only *reads* local storage; it sends
nothing):

```javascript
Object.entries(localStorage)
  .filter(([k, v]) => /ES1:[a-f0-9]+:[a-f0-9]+:pbkdf2:10000/.test(v))
  .forEach(([k, v]) => console.log(k, '=>', v.match(/ES1:[a-f0-9]+:[a-f0-9]+:pbkdf2:10000/)[0]));
```

### Method C — Capture it from the API response ###

The encrypted seed is delivered to your browser by HodlHodl's API when you load a
contract. With DevTools open on the **Network** tab, (re)load the contract page,
click the contract/escrow request (JSON), and search the response for `ES1:`.
HodlHodl's [API](https://hodlhodl.com/api/docs) also exposes contract data to an
authenticated API key if you prefer to pull it programmatically — look for the
encrypted-seed field in the contract object, and the `escrow.index` value (item 3
above) in the same response.

> **Note:** The exact localStorage keys and JSON field names are not pinned down
> in HodlHodl's public docs and may change over time. Don't rely on a specific
> key name — rely on the self-identifying `ES1:...:pbkdf2:10000` **format**. If
> you find a string in that format, it's the right one.

### If you can only find the raw pieces ###

Some exports/responses may present the ciphertext and salt separately rather than
as a single `ES1:` string. If so, reassemble them in this exact order:

```
ES1:<ciphertext_hex>:<salt_hex>:pbkdf2:10000
```

where `<ciphertext_hex>` already includes the 12-byte IV at the front and the
16-byte GCM tag at the end (that is how HodlHodl stores it — do not strip them).

----------

## How the recovery works (technical reference) ##

For anyone implementing or verifying the search, the scheme (per HodlHodl's
[API docs](https://hodlhodl.com/api/docs)) is:

 1. **Key derivation:** `aesKey = PBKDF2-HMAC-SHA256(password, salt, dkLen=16, iterations=10000)`
    — a 16-byte (AES-128) key. `salt` is the `<salt_hex>` field.
 2. **Decryption:** `AES-128-GCM`, where the **IV is the first 12 bytes** of the
    ciphertext field and the **auth tag is the last 16 bytes**. If the tag does
    not verify, the password is wrong. This tag check is the password oracle —
    there are no false positives, unlike heuristic (non-authenticated) wallets.
 3. **Secondary check (optional):** HodlHodl also stores the salt such that
    `salt == HMAC-SHA256(password, seed)[:16]`. This can only be evaluated after a
    successful decryption (it needs the plaintext seed), so it serves as a second
    confirmation, not as the primary search oracle.
 4. **Seed → key:** the decrypted value is a BIP32 seed (recommended 64 bytes).
    The per-contract key is derived at path `m/i`, where `i` is
    `contract.escrow.index`.

Because the work factor is only 10,000 PBKDF2-SHA256 iterations, guesses are
cheap — this is a fast search, well suited to the typo/tokenlist tooling.

----------

## Running the recovery ##

Save the `ES1:...` blob on its own line in a plain text file (e.g.
`hodlhodl_seed.txt`) and point `--wallet` at it — *btcrecover* auto-detects the
HodlHodl type.

Because your scenario is "my password is *almost* right — maybe one character is
missing, extra, or wrong," the [typos engine](Typos_Quick_Start_Guide.md) is the
right tool. Put your best-guess password on a single line in `best-guess.txt` and
let *btcrecover* try small edits around it. The example below allows **one** typo
that is either an inserted character, a deleted character, or a replaced
character (`%P` is the "any printable ASCII" wildcard):

```
python btcrecover.py --wallet hodlhodl_seed.txt \
    --passwordlist best-guess.txt \
    --typos 1 --typos-insert %P --typos-delete --typos-replace %P
```

Raise `--typos` to `2` (and add `--max-typos-insert`/`--max-typos-replace` to
keep the search space sane) if you think more than one character is off. The
specific flags you want depend on how you think the password differs from what
you remember — see the [Typos Quick Start Guide](Typos_Quick_Start_Guide.md) for
the full menu (`--typos-capslock`, `--typos-case`, `--typos-swap`,
`--typos-repeat`, etc.).

When the password is found, *btcrecover* reports it; you can then log in to
HodlHodl normally (or, with items 3–4 above, derive the `m/i` key yourself to
co-sign the escrow release).

----------

## Quick collection checklist ##

 - [ ] Found a string matching `^ES1:[a-f0-9]+:[a-f0-9]+:pbkdf2:10000$` and saved
       it to a plain text file.
 - [ ] Wrote down your best guess at the payment password (and any variants you
       think are plausible).
 - [ ] (Optional) Noted the `escrow.index` and the escrow address for the
       contract.
 - [ ] Confirmed you are running on a **trusted, private** computer and are **not**
       sending the `ES1:` blob to anyone you wouldn't trust with your coins.
