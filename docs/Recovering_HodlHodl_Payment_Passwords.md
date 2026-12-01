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
> is no `--wallet-type` to set. The PBKDF2-SHA256 key derivation is also
> **OpenCL (GPU) accelerated** — add `--opencl` to use your GPU (see
> "Running the recovery" below).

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
| 1 | **Encrypted seed blob** (`ES1:<ciphertext_hex>:<salt_hex>:pbkdf2:<iterations>`) | **Yes** | Your whole seed, encrypted with the payment password. This is the thing *btcrecover* decrypts. |
| 2 | **Your best guess at the payment password** | **Yes** (in practice) | The known-mostly-correct password. The search is built *around* this (one character off, extra/missing character, wrong case, etc.). |
| 3 | **Escrow index** `i` (`contract.escrow.index`) | For payout | Derives the per-contract key at `m/i`. Needed to verify the recovered key against the escrow and to build a payout transaction. |
| 4 | **Escrow / multisig address** for the contract | For payout | The on-chain 2-of-3 address the funds sit in. |
| 5 | **Witness script** (the `OP_2 <server> <seller> <buyer> OP_3 CHECKMULTISIG` redeem script) | For off-platform payout only | The 2-of-3 redeem script. Only required if you extract funds without HodlHodl (see "Getting the funds out"). |

Items 3–5 are **not needed to find the password** — the encryption uses AES-GCM,
whose authentication tag is a self-contained correctness check (a wrong password
simply fails to decrypt). You need them *after* recovery, to derive the key and
build/verify the payout (see "Getting the funds out" below). Items 3 and 4 appear
in the contract data (`contract.escrow.index`, the escrow address); the witness
script is shown on the contract / in the deposit details.

### What the blob looks like ###

The blob is a single ASCII string with five colon-separated fields:

```
ES1:9f3c...a1:7b22...e4:pbkdf2:310000
    └ ciphertext ┘ └ salt ┘ │       │
    (hex)          (hex)    │       └ PBKDF2 iteration count
                            └ KDF name (always "pbkdf2")
```

> **The iteration count is not fixed.** HodlHodl's public API docs show `10000`,
> but the current live site uses **`310000`**. *btcrecover* reads whatever count
> is in your blob, so just copy the string verbatim — don't "correct" the number.

You can sanity-check that you've grabbed the right string with this pattern
(it must match in full):

```
^ES1:[a-f0-9]+:[a-f0-9]+:pbkdf2:[0-9]+$
```

If the string you found matches that regex, you have the correct item.

----------

## How to get the encrypted seed blob ##

**Key fact:** the encrypted seed is stored **once, on your account** — not per
offer or per contract. You create it the first time you set a payment password,
and HodlHodl keeps it on your user profile. Every escrow key is later derived
from that same seed (at path `m/i`), so **you only need to grab the blob once**,
and you can do it any time from an existing account — you do not have to catch it
during offer creation.

Internally the HodlHodl web app stores it with `POST users/me/encrypted_seed` and
reads it back from **`GET /api/frontend/users/me`** (cookie-authenticated), where
it appears as the `encrypted_seed` field of your `user` object. That is the thing
to retrieve. (The public, API-key-authenticated endpoint `GET /api/v1/users/me`
exposes the same field for programmatic access.)

### Method A — Open the URL directly (easiest) ###

While logged in, paste this straight into your browser's address bar:

```
https://hhtestnet.com/api/frontend/users/me
```

(On mainnet, use `https://hodlhodl.com/api/frontend/users/me`.) Your session
cookie authenticates automatically, so the page returns JSON. Press Ctrl-F, search
for `encrypted_seed`, and copy the whole `ES1:…:pbkdf2:<iterations>` value. No
developer tools needed.

### Method B — Network tab (if the direct URL is blocked) ###

 1. Log in to HodlHodl and open any page while signed in.
 2. Open **Developer Tools** (F12 or Ctrl-Shift-I) → **Network** tab.
 3. Reload the page, then type `users/me` into the Network filter box.
 4. Click the `/api/frontend/users/me` request → **Response** (or **Preview**),
    and find `"encrypted_seed": "ES1:…:pbkdf2:310000"`. Copy the whole `ES1:`
    string.

### Method C — Console one-liner (logged in) ###

On a logged-in HodlHodl tab, open **Console** and run (this only *reads* your own
profile over your existing session cookie; it sends nothing anywhere):

```javascript
fetch('/api/frontend/users/me', { credentials: 'include' })
  .then(r => r.json())
  .then(d => console.log((d.user || d).encrypted_seed));
```

If your instance serves its API from a different path/host, use Method A to see
the exact request URL. Whatever the transport, you are looking for the
self-identifying `ES1:…:pbkdf2:<iterations>` string — if you found one, it's the
right item.

### At creation time ###

When you *first* set the payment password, the same blob goes out in the body of
the `POST users/me/encrypted_seed` request (alongside `xpub` and
`client_ark_pubkey`). You can grab it there too via the Network tab — but Method A
above is simpler because it works at any time afterward.

### If you can only find the raw pieces ###

Some exports/responses may present the ciphertext and salt separately rather than
as a single `ES1:` string. If so, reassemble them in this exact order (using the
real iteration count from your data, e.g. `310000`):

```
ES1:<ciphertext_hex>:<salt_hex>:pbkdf2:<iterations>
```

where `<ciphertext_hex>` already includes the 12-byte IV at the front and the
16-byte GCM tag at the end (that is how HodlHodl stores it — do not strip them).

----------

## How the recovery works (technical reference) ##

For anyone implementing or verifying the search, HodlHodl's client (SJCL-based)
does the following — confirmed against both their published API-docs test vector
and a live testnet wallet:

 1. **Key derivation:** `aesKey = PBKDF2-HMAC-SHA256(password, salt, dkLen=16, iterations)`
    — a 16-byte (AES-128) key. `salt` is the decoded `<salt_hex>` field, and
    `iterations` is the number in the blob (**read it from the blob**; the docs
    show `10000`, the live site uses `310000`). The password is fed as raw UTF-8
    with no Unicode normalization.
 2. **Decryption:** `AES-128-GCM`, where the **IV is the first 12 bytes** of the
    ciphertext field and the **auth tag is the last 16 bytes**. If the tag does
    not verify, the password is wrong. This tag check is the password oracle —
    there are no false positives, unlike heuristic (non-authenticated) wallets.
 3. **Secondary check:** HodlHodl also sets the salt to
    `HMAC-SHA256(password, seed)[:16]`, so after a successful decrypt the app
    re-checks `salt == HMAC-SHA256(password, decrypted_seed)[:16]`. It needs the
    plaintext seed, so it's a second confirmation, not the primary search oracle.
 4. **Seed → key:** the decrypted value is a BIP32 seed (64 bytes). The
    per-contract key is derived at path `m/i`, where `i` is
    `contract.escrow.index`.

The work factor (310,000 PBKDF2-SHA256 iterations on the live site) is still
modest, so a typo-sized search runs quickly on a CPU. For larger searches, the
GPU makes a real difference — see "Speeding it up with your GPU" below.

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

### Speeding it up with your GPU ###

The HodlHodl PBKDF2-SHA256 derivation runs on GPU via OpenCL, exactly like the
Metamask and Dogechain wallets: just add `--enable-opencl` to any of the commands
above. The GPU does the PBKDF2 work; the (trivial) AES-GCM tag check stays on the
CPU.

```
python btcrecover.py --wallet hodlhodl_seed.txt \
    --passwordlist best-guess.txt \
    --typos 1 --typos-insert %P --typos-delete --typos-replace %P \
    --enable-opencl
```

*btcrecover* auto-selects the fastest OpenCL platform; use `--opencl-platform N`
(see `--opencl-info`) to pick a specific GPU. Unlike most wallets here, the
HodlHodl kernel is fed a large batch of passwords per kernel launch
(32,768 by default) because one work-item per password at the usual launch size
badly under-utilises modern GPUs. A single worker thread already saturates a
modern GPU, so you can *lower* `--threads` (e.g. `--threads 4`) to keep the rest
of the machine responsive.

Measured on an NVIDIA RTX 5090 vs a 32-thread CPU run (this machine),
`hodlhodl-seed-live-testnet.txt` (310,000 iterations):

| Path                       | passwords/sec |
| -------------------------- | ------------: |
| CPU, 1 thread              |           ~9  |
| CPU, 32 threads            |         ~125  |
| OpenCL (RTX 5090)          |      ~9,000   |

That is roughly a **70x** speedup over the fully loaded CPU at the live site's
310,000-iteration work factor. Older 10,000-iteration blobs see a similar ratio
(~270,000 p/s on GPU vs ~360 p/s on a single CPU thread).
End to end, a 20,001-password search took 110s on CPU vs 18s on GPU (including
~15s of startup).

When the password is found, *btcrecover* reports it. Getting the actual coins out
is a separate step, covered next.

### Try it against the bundled test wallet ###

The repository ships a real (testnet, throwaway) HodlHodl encrypted seed at
[`btcrecover/test/test-wallets/hodlhodl-seed-live-testnet.txt`](../btcrecover/test/test-wallets/hodlhodl-seed-live-testnet.txt),
created on the live `hhtestnet.com` site (310000 iterations). Its payment password
is `btcr-test-password!!`. Use it to confirm your install works end to end.

**1. Exact-match sanity check** — should print `Password found`:

```
printf 'btcr-test-password!!\n' > guess.txt
python btcrecover.py --wallet btcrecover/test/test-wallets/hodlhodl-seed-live-testnet.txt \
    --passwordlist guess.txt --skip-pre-start --dsw
```

**2. Typo-recovery demo** — pretend you only remember `btcr-test-password!` (one
`!` missing) and let *btcrecover* recover the full password by trying one inserted
character:

```
printf 'btcr-test-password!\n' > guess.txt
python btcrecover.py --wallet btcrecover/test/test-wallets/hodlhodl-seed-live-testnet.txt \
    --passwordlist guess.txt --typos 1 --typos-insert %P --skip-pre-start --dsw
```

Both print `Password found: 'btcr-test-password!!'`. (The `--dsw` flag just
suppresses the "run offline" security warning for this known-safe test wallet;
drop it when recovering a real wallet.)

----------

## Getting the funds out ##

Recovering the password gives you your **key**, but the escrow is **2-of-3**
(buyer, seller, HodlHodl), so a payout always needs a **second** signature. There
are two ways to get it, and which one applies depends on whether your counterparty
is reachable.

### Path A — through HodlHodl (you + the server) ###

The normal route: log in to HodlHodl with the recovered payment password and
complete the release/refund in the UI (or API). HodlHodl adds the **server's**
signature as the second key, and the funds go to your account-level **designated
release address** (which can't be set per-contract, and changing it needs an
email-confirmation code). This needs only **you + HodlHodl** — no counterparty —
so it's the path to use when the other party is unavailable or uncooperative. It
does require working HodlHodl **account access** (login / API key / 2FA) in
addition to the recovered password.

### Path B — off-platform, without HodlHodl (you + your counterparty) ###

If HodlHodl is down or won't help, the buyer and seller together hold 2 of the 3
keys, so the two of you can build and broadcast the payout yourselves — no server
involvement. HodlHodl publishes a single-page tool for exactly this,
[**`escrow_extractor`**](https://gitlab.com/hodlhodl-public/escrow_extractor):
each party enters their *encrypted seed*, *payment password* and *derivation
index* (item 3) to derive their key, one party builds a partially signed
transaction from the *escrow address* (item 4) and *witness script* (item 5), and
the other co-signs and broadcasts it via a public Esplora endpoint. The seed and
password never leave the page; only the escrow address, UTXOs and the final signed
transaction touch the network. (It implements the same `ES1` decrypt as
*btcrecover* and accepts both the `10000` and `310000` iteration counts.)

> **This path needs your counterparty's cooperation** — their key is the
> mandatory second signature. If the counterparty is **not available**, Path B
> cannot complete on its own, and you must use **Path A** (HodlHodl's server
> signature) instead. There is no way to satisfy the 2-of-3 with your key alone.

Even when you intend to use Path A, `escrow_extractor` (or btcrecover itself) is
useful as an **offline sanity check**: it confirms your recovered password
actually decrypts the seed and derives the expected escrow key/address, without
touching your HodlHodl account. It is third-party software that handles your seed
and password, so review it and run it **offline** on a trusted machine.

----------

## After a successful recovery (if someone else recovered it for you) ##

Recovery exposes your **seed**, not just the password — and the seed is the
account's permanent master secret. If a recovery service (or anyone) ran the
decryption, they now know your seed, and that cannot be un-learned:

 * **Changing your *payment* password does not help against them.** It only
   re-encrypts the *same* seed under a new password; someone who already has the
   plaintext seed can re-derive every `m/i` key regardless. The payment password
   only protects the seed from people who *don't* have it yet.
 * **You can keep using the account** — knowing your seed alone doesn't let anyone
   move funds, because every escrow still needs a *second* key. For contracts with
   ordinary, unrelated counterparties, a third party who knows your seed holds no
   second key, so they can't touch those funds.
 * **The real danger is trading with that person as your counterparty.** If you
   open a contract where the recovery helper is the buyer/seller on the other
   side, they legitimately hold one of the other two keys — combined with your
   seed-derived key that's 2-of-3, and they could drain *that* escrow unilaterally.
   So: **don't trade with anyone who has recovered your seed.**
 * **Lock down the account access** that recovery required: change your *account*
   login password and reset 2FA, so whoever helped can no longer log in, fetch
   release transactions, or change your release address.
 * For maximum caution, settle existing contracts, move the funds to a wallet you
   control, and use a **fresh account/seed** for future trading.

----------

## Quick collection checklist ##

 - [ ] Found a string matching `^ES1:[a-f0-9]+:[a-f0-9]+:pbkdf2:[0-9]+$` and saved
       it to a plain text file.
 - [ ] Wrote down your best guess at the payment password (and any variants you
       think are plausible).
 - [ ] (Optional) Noted the `escrow.index` and the escrow address for the
       contract.
 - [ ] Confirmed you are running on a **trusted, private** computer and are **not**
       sending the `ES1:` blob to anyone you wouldn't trust with your coins.
