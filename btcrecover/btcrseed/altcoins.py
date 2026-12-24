# altcoins.py -- Remaining altcoin wallets (Zilliqa, Helium, Ripple, Stacks, Stellar/XLM, SLIP39 shares) for the btcrseed (seed/mnemonic recovery) engine
# Copyright (C) 2014-2017 Christopher Gurnee
#               2019-2021 Stephen Rothery
#
# This file is part of btcrecover.
#
# btcrecover is free software: you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version
# 2 of the License, or (at your option) any later version.
#
# btcrecover is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see http://www.gnu.org/licenses/

"""Remaining altcoin wallets (Zilliqa, Helium, Ripple, Stacks, Stellar/XLM, SLIP39 shares).

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class
from ._base import WalletBase
from .bip39 import WalletBIP39

############### Zilliqa ###############

@register_selectable_wallet_class('Zilliqa Standard BIP39/44 (***Ledger Nano CURRENTLY UNSUPPORTED***)')
class WalletZilliqa(WalletBIP39):

    _has_change_addresses = False

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/ZIL.txt")
        super(WalletZilliqa, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletZilliqa, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            try:
                cur_hash160 = base64.b16decode(zilliqa_account(address=address).address, casefold=True)
            except Exception:
                raise ValueError("Invalid Zilliqa bech32 address: " + address)

            hash160s.add(cur_hash160)
        return hash160s

    _hash160_needs_uncompressed = True

    @staticmethod
    def pubkey_to_hash160(uncompressed_pubkey):
        """convert from an uncompressed public key to its Ethereum hash160 form

        :param uncompressed_pubkey: SEC 1 EllipticCurvePoint OctetString
        :type uncompressed_pubkey: str
        :return: last 20 bytes of sha256(raw_64_byte_pubkey)
        :rtype: str
        """
        assert len(uncompressed_pubkey) == 65 and uncompressed_pubkey[0] == 4
        #print(compress_pubkey(uncompressed_pubkey))
        #print(binascii.hexlify(compress_pubkey(uncompressed_pubkey)))
        hash160 = hashlib.sha256(compress_pubkey(uncompressed_pubkey)).digest()[-20:]

        return hash160

############### Helium ###############

@register_selectable_wallet_class('Helium BIP39/44 & Mobile')
class WalletHelium(WalletBIP39):

    _has_change_addresses = False

    def __init__(self, path = None, loading = False):
        if not nacl_available:
            exit("Helium Wallet Requires the nacl module, this can be installed via pip3 install pynacl")
        if not bitstring_available:
            exit("Helium Wallet Requires the bitstring module, this can be installed via pip3 install bitstring")
        super(WalletHelium, self).__init__(None, loading)


    def __setstate__(self, state):
        super(WalletHelium, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

    @classmethod
    def create_from_params(cls, *args, **kwargs):
        kwargs["address_limit"] = 1 #Address limit not relevant in Helium Wallets

        self = super(WalletHelium, cls).create_from_params(*args, **kwargs)
        return self

    def passwords_per_seconds(self, seconds):
        # A bit ugly to put this here, but a good spot in that it only gets called once before anyhting starts...
        if self._savevalidseeds:
            exit("Error: Save Valid Seeds not supported for Helium Wallets")
        if self._checksum_in_generator:
            exit("Error: Checksum in Generator not supported for Helium Wallets")
        if self.opencl:
            exit("Error: Wallet Type does not support OpenCL acceleration")

        return 20000

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()

        for address in addresses:

            try:
                address_data = base58.b58decode_check(address)
            except Exception:
                raise ValueError("Invalid Helium address: " + address)
            # Helium wallet addresses: 2-byte version (0x00 0x01) followed
            # by the 32-byte ed25519 public key
            if len(address_data) != 34 or address_data[:2] != b"\x00\x01":
                raise ValueError("Invalid Helium address: " + address)

            hash160s.add(address_data[2:])

        return hash160s

    # Pulled from https://github.com/trezor/python-mnemonic and modified to fix bug in Trezor derivation
    # See https://github.com/trezor/trezor-firmware/pull/1388
    def _verify_seed(self, words: Union[List[str], str]):
        wordlist = self.current_wordlist
        langcode = self._lang
        if not isinstance(words, tuple) and not isinstance(words, list):
            words = words.split(" ")
        if len(words) not in [12, 15, 18, 21, 24]:
            raise ValueError(
                "Number of words must be one of the following: [12, 15, 18, 21, 24], but it is not (%d)."
                % len(words)
            )
        # Look up all the words in the list and construct the
        # concatenation of the original entropy and the checksum.
        concatLenBits = len(words) * 11
        concatBits = [False] * concatLenBits
        wordindex = 0
        if langcode == "en":
            use_binary_search = True
        else:
            use_binary_search = False
        for word in words:
            # Find the words index in the wordlist
            ndx = (
                binary_search(wordlist, word)
                if use_binary_search
                else wordlist.index(word)
            )
            if ndx < 0:
                raise LookupError('Unable to find "%s" in word list.' % word)
            # Set the next 11 bits to the value of the index.
            for ii in range(11):
                concatBits[(wordindex * 11) + ii] = (ndx & (1 << (10 - ii))) != 0
            wordindex += 1
        checksumLengthBits = concatLenBits // 33
        entropyLengthBits = concatLenBits - checksumLengthBits
        # Extract original entropy as bytes.
        entropy = bytearray(entropyLengthBits // 8)

        for ii in range(len(entropy)):
            for jj in range(8):
                if concatBits[(ii * 8) + jj]:
                    entropy[ii] |= 1 << (7 - jj)
        # Take the digest of the entropy.
        hashBytes = hashlib.sha256(entropy).digest()
        hashBits = list(
            itertools.chain.from_iterable(
                [c & (1 << (7 - i)) != 0 for i in range(8)] for c in hashBytes
            )
        )

        # Need to just keep a copy of the BIP39 checksum
        entropyLengthBits = concatLenBits - checksumLengthBits
        checksumBits = BitArray(concatBits).bin[-checksumLengthBits:]

        # Mobile wallet generates seeds with a checksum of 0000
        if (checksumBits != '0000'):
            # Check all the checksum bits for BIP39 seeds
            for i in range(checksumLengthBits):
                if concatBits[entropyLengthBits + i] != hashBits[i]:
                    if not self._skip_worker_checksum: #Can ignore the checksum if forced
                        return False

        seed = bytes(entropy + entropy)

        public_key, secret_key = nacl.bindings.crypto_sign_seed_keypair(seed)

        if public_key in self._known_hash160s:
            return True

        return False

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a mnemonic
    # is correct return it, else return False for item 0; return a count of mnemonics checked for item 1
    def return_verified_password_or_false(self, mnemonic_ids_list):
        for count, mnemonic_ids in enumerate(mnemonic_ids_list, 1):

            if self._verify_seed(mnemonic_ids):
                return mnemonic_ids, count  # found it

        return False, len(mnemonic_ids_list)


############### Ripple  ###############

@register_selectable_wallet_class('Ripple Standard BIP39/44')
class WalletRipple(WalletBIP39):

    _has_change_addresses = False

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/XRP.txt")
        super(WalletRipple, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletRipple, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

############### Stacks (STX)  ###############

@register_selectable_wallet_class('Stacks Standard BIP39/44')
class WalletStacks(WalletBIP39):

    _has_change_addresses = False

    def __init__(self, path = None, loading = False):
        if not path: path = ["m/44'/5757'/0'/0"]
        super(WalletStacks, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletStacks, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            try:
                ver, hash160 = c32.c32addressDecode(address)
            except Exception:
                raise ValueError("Invalid Stacks address: " + address)
            hash160s.add(binascii.unhexlify(hash160))
        return hash160s

@register_selectable_wallet_class("Stellar (XLM) BIP39")
class WalletXLM(WalletBIP39):
    _has_change_addresses = False
    # Stellar (ed25519) derives keys directly from the BIP39 seed, without
    # the "Bitcoin seed" HMAC step that the secp256k1 wallets apply.
    _skip_bitcoin_seed_hmac = True

    def __init__(self, path=None, loading=False):
        # Use Stellar's default derivation path if none specified
        if not path: path = ["m/44'/148'"]
        super(WalletXLM, self).__init__(path, loading)
        # _verify_seed derives [bip, coin, account'] from the path, so custom
        # paths must have exactly two components (the account index is added
        # automatically for each candidate address).
        for p in self._path_indexes:
            if len(p) != 2:
                exit("Error: Stellar derivation paths must have exactly two components "
                     "(e.g. m/44'/148'); the address index is appended automatically.")

    def _verify_seed(self, arg_seed_bytes, passphrase=None):
        try:
            from slip10 import SLIP10, HARDENED_INDEX
        except ImportError:
            exit(
                "\nERROR: Cannot Load slip10, install it via pip3 install slip10")

        try:
            from stellar_sdk import Keypair
        except ImportError:
            exit(
                "\nERROR: Cannot Load stellar_sdk, install it via pip3 install stellar_sdk")

        """
        Verify whether BIP39-derived seed bytes match a known Stellar address.
        Uses SLIP-0010 / Ed25519 via Trezor python-slip10.
        """
        if passphrase:
            testSaltList = [passphrase]
        else:
            testSaltList = self._derivation_salts

        for salt in testSaltList:

            for account_index in range(self._address_start_index, self._address_start_index + self._addrs_to_generate):

                # Initialize SLIP10 with Ed25519 curve
                slip = SLIP10.from_seed(arg_seed_bytes, curve_name="ed25519")

                # Stellar increments addresses on what is normally the account index. All addresses are also hardened...
                bip, coin = self._path_indexes[0]
                path = [
                    bip,
                    coin,
                    account_index + HARDENED_INDEX
                ]

                derived = slip.get_child_from_path(path)

                # Extract private key (32 bytes)
                privkey = derived.get_privkey_from_path([])

                # Derive Stellar address (G...)
                kp = Keypair.from_raw_ed25519_seed(privkey)
                pubkey = kp.raw_public_key()

                # Check for match
                if pubkey in self._known_hash160s:
                    if salt and len(self._derivation_salts) > 1:
                        print("Passphrase:", salt.decode())
                    return True

        return False

    def _addresses_to_hash160s(self, addresses):
        """
        Override for Stellar: Just store the pubkey (despite the function name)
        """
        try:
            from stellar_sdk import StrKey
        except ImportError:
            exit(
                "\nERROR: Cannot Load stellar_sdk, install it via pip3 install stellar_sdk")

        hash160s = set()

        for addr in addresses:
            try:
                pubkey_bytes = StrKey.decode_ed25519_public_key(addr)
            except Exception as e:
                raise ValueError("Invalid Stellar address '{}': {}".format(addr, e))
            hash160s.add(pubkey_bytes)

        return hash160s

############### SLIP39 Seed Share ###############

@register_selectable_wallet_class("SLIP39 Seed Share")
class WalletSLIP39Seed(WalletBase):
    """Wallet class used to validate SLIP39 shares.

    This class allows :mod:`seedrecover.py` to recover SLIP39 shares with
    typographical errors.  It validates guesses using the ``shamir-mnemonic``
    library without requiring any address checking.
    """

    _words = None

    def __init__(self, path=None, loading=False):
        if not shamir_mnemonic_available:
            print()
            print(
                "ERROR: Cannot import shamir_mnemonic which is required for SLIP39 share recovery, install it via 'pip3 install shamir-mnemonic[cli]'"
            )
            exit()
        super(WalletSLIP39Seed, self).__init__(loading)

    @classmethod
    def _load_wordlist(cls):
        if not cls._words:
            from shamir_mnemonic import wordlist as sw
            cls._words = tuple(sw.WORDLIST)
            cls._word_to_id = {word: idx for idx, word in enumerate(cls._words)}

    @property
    def word_ids(self):
        return range(len(self._words))

    @classmethod
    def id_to_word(cls, idx):
        return cls._words[idx]

    @classmethod
    def config_mnemonic(cls, mnemonic_guess=None, closematch_cutoff=0.65, expected_len=None):
        """Configure globals for SLIP39 share recovery."""
        if not mnemonic_guess:
            init_gui()
            if _engine.tk_root:
                mnemonic_guess = _engine.tk.simpledialog.askstring(
                    "SLIP39 share", "Please enter your best guess for the SLIP39 share:")
            else:
                print("No mnemonic guess specified... Exiting...")
                exit()
            if not mnemonic_guess:
                sys.exit("canceled")

        cls._load_wordlist()
        mnemonic_guess = str(mnemonic_guess)

        _engine.mnemonic_ids_guess = ()
        _engine.close_mnemonic_ids = {}
        for word in mnemonic_guess.lower().split():
            close_words = difflib.get_close_matches(word, cls._words, sys.maxsize, closematch_cutoff)
            if close_words:
                if close_words[0] != word:
                    print(f"'{word}' was in your guess, but it's not a valid SLIP39 word;\n    trying '{close_words[0]}' instead.")
                _engine.mnemonic_ids_guess += cls._word_to_id[close_words[0]],
                _engine.close_mnemonic_ids[_engine.mnemonic_ids_guess[-1]] = tuple((cls._word_to_id[w],) for w in close_words[1:])
            else:
                if word != 'seed_token_placeholder':
                    print(f"'{word}' was in your guess, but there is no similar SLIP39 word;\n    trying all possible seed words here instead.")
                _engine.mnemonic_ids_guess += None,

        guess_len = len(_engine.mnemonic_ids_guess)
        if expected_len is None:
            expected_len = max(guess_len, slip39_min_words)
            if guess_len > 28:
                expected_len = 33
            print(
                "Assuming a",
                expected_len,
                "word share. (This can be overridden with --share-length)",
            )

        _engine.num_inserts = max(expected_len - len(_engine.mnemonic_ids_guess), 0)
        _engine.num_deletes = max(len(_engine.mnemonic_ids_guess) - expected_len, 0)

    @classmethod
    def create_from_params(cls, *args, **kwargs):
        self = cls(loading=True)
        self._load_wordlist()
        return self

    # Performs basic checks so that clearly invalid mnemonic_ids can be skipped
    @staticmethod
    def verify_mnemonic_syntax(mnemonic_ids):
        return (
            len(mnemonic_ids)
            == len(_engine.mnemonic_ids_guess) + _engine.num_inserts - _engine.num_deletes
            and None not in mnemonic_ids
        )

    def passwords_per_seconds(self, seconds):
        return max(int(seconds * 1000), 1)

    def _verify_checksum(self, mnemonic_ids):
        from shamir_mnemonic.share import Share
        try:
            Share.from_mnemonic(" ".join(self.id_to_word(i) for i in mnemonic_ids))
            return True
        except Exception:
            return False

    def return_verified_password_or_false(self, mnemonic_ids_list):
        for count, mnemonic_ids in enumerate(mnemonic_ids_list, 1):
            if None not in mnemonic_ids and self._verify_checksum(mnemonic_ids):
                return mnemonic_ids, count
        return False, len(mnemonic_ids_list)

    def performance_iterator(self):
        """Generate infinite SLIP39 share guesses for performance testing."""
        length = len(_engine.mnemonic_ids_guess) + _engine.num_inserts - _engine.num_deletes
        prefix = tuple(random.randrange(len(self._words)) for _ in range(max(length - 4, 0)))
        for guess in itertools.product(range(len(self._words)), repeat=min(length, 4)):
            yield prefix + guess
