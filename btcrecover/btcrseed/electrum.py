# electrum.py -- Electrum 1.x and Electrum 2+/Electron-Cash wallets for the btcrseed (seed/mnemonic recovery) engine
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

"""Electrum 1.x and Electrum 2+/Electron-Cash wallets.

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class
from ._base import WalletBase
from .bip39 import WalletBIP39

############### Electrum1 ###############

@register_selectable_wallet_class("Electrum 1.x (including wallets later upgraded to 2.x)")
class WalletElectrum1(WalletBase):

    _words = None
    @classmethod
    def _load_wordlist(cls):
        if not cls._words:
            cls._words      = tuple(map(str, load_wordlist("electrum1", "en")))  # also converts to ASCII
            cls._word_to_id = { word:id for id,word in enumerate(cls._words) }

    @property
    def word_ids(self):      return range(len(self._words))
    @classmethod
    def id_to_word(cls, id): return cls._words[id]

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        # returns "maybe yes" or "definitely no"
        return None if wallet_file.read(2) == b"{'" else False

    def __init__(self, loading = False):
        super(WalletElectrum1, self).__init__(loading)
        self._master_pubkey        = None
        self._passwords_per_second = None

        self._load_wordlist()
        self._num_words = len(self._words)  # needs to be an instance variable so it can be pickled

    def passwords_per_seconds(self, seconds):
        if not self._passwords_per_second:
            self._passwords_per_second = \
                calc_passwords_per_second(1, 0.12, 1 if self._master_pubkey else self._addrs_to_generate + 1)
        return max(int(round(self._passwords_per_second * seconds)), 1)

    # Load an Electrum1 wallet file (the part of it we need, just the master public key)
    @classmethod
    def load_from_filename(cls, wallet_filename):
        from ast import literal_eval
        with open(wallet_filename) as wallet_file:
            wallet = literal_eval(wallet_file.read(btcrpass.MAX_WALLET_FILE_SIZE))  # up to 64M, typical size is a few k
        return cls._load_from_dict(wallet)

    @classmethod
    def _load_from_dict(cls, wallet):
        seed_version = wallet.get("seed_version")
        if seed_version is None:             raise ValueError("Unrecognized wallet format (Electrum1 seed_version not found)")
        if seed_version != 4:               raise NotImplementedError("Unsupported Electrum1 seed version " + str(seed_version))
        if not wallet.get("use_encryption"): raise ValueError("Electrum1 wallet is not encrypted")
        master_pubkey = base64.b16decode(wallet["master_public_key"], casefold=True)
        if len(master_pubkey) != 64:         raise ValueError("Electrum1 master public key is not 64 bytes long")
        self = cls(loading=True)
        self._master_pubkey = "\x04".encode() + master_pubkey  # prepend the uncompressed tag
        return self

    # Creates a wallet instance from either an mpk, an addresses container and address_limit,
    # or a hash160s container. If none of these were supplied, prompts the user for each.
    @classmethod
    def create_from_params(cls, mpk = None, addresses = None, address_limit = None, hash160s = None, is_performance = False, address_start_index = None, force_p2sh = False, checksinglexpubaddress = False, force_p2tr = False, force_bip44 = False, force_bip84 = False, disable_p2sh = False, disable_p2tr = False, disable_bip44 = False, disable_bip84 = False):
        self = cls(loading=True)

        # Process the mpk (master public key) argument
        if mpk:
            if len(mpk) != 128:
                raise ValueError("an Electrum 1.x master public key must be exactly 128 hex digits long")
            try:
                mpk = base64.b16decode(mpk, casefold=True)
                # (it's assigned to the self._master_pubkey later)
            except TypeError as e:
                raise ValueError(e)  # consistently raise ValueError for any bad inputs

        # Process the hash160s argument
        if hash160s:
            if mpk:
                print("warning: addressdb is ignored when an mpk is provided", file=sys.stderr)
                hash160s = None
            else:
                self._known_hash160s = hash160s

        # Process the addresses argument
        if addresses:
            if mpk or hash160s:
                print("warning: addresses are ignored when an mpk or addressdb is provided", file=sys.stderr)
                addresses = None
            else:
                self._known_hash160s = self._addresses_to_hash160s(addresses)

        # Process the address_limit argument
        if address_limit:
            if mpk:
                print("warning: address limit is ignored when an mpk is provided", file=sys.stderr)
                address_limit = None
            else:
                address_limit = int(address_limit)
                if address_limit <= 0:
                    raise ValueError("the address limit must be > 0")
                # (it's assigned to self._addrs_to_generate later)

        if address_start_index:
            self._address_start_index = address_start_index
            if address_limit is not None and address_limit < 0:
                raise ValueError("the address limit must zero or positive")
        else:
            self._address_start_index = 0

        # If mpk, addresses, and hash160s arguments were all not provided, prompt the user for an mpk first
        if not mpk and not addresses and not hash160s:
            init_gui()
            while True:
                if _engine.tk_root:  # Skip if TK is not available...
                    mpk = _engine.tk.simpledialog.askstring("Electrum 1.x master public key",
                        "Please enter your master public key if you have it, or click Cancel to search by an address instead:",
                        initialvalue="c79b02697b32d9af63f7d2bd882f4c8198d04f0e4dfc5c232ca0c18a87ccc64ae8829404fdc48eec7111b99bda72a7196f9eb8eb42e92514a758f5122b6b5fea"
                            if is_performance else None)
                else:
                    print("Error: No MPK or addresses specified... Exiting...")
                    exit()

                if not mpk:
                    break  # if they pressed Cancel, stop prompting for an mpk
                mpk = mpk.strip()
                try:
                    if len(mpk) != 128:
                        raise TypeError()
                    mpk = base64.b16decode(mpk, casefold=True)  # raises TypeError() on failure
                    break
                except TypeError:
                    _engine.tk.messagebox.showerror("Master public key", "The entered Electrum 1.x key is not exactly 128 hex digits long")

        # If an mpk has been provided (in the function call or from a user), convert it to the needed format
        if mpk:
            assert len(mpk) == 64, "mpk is 64 bytes long (after decoding from hex)"
            self._master_pubkey = "\x04".encode() + mpk  # prepend the uncompressed tag

        # If an mpk wasn't provided (at all), and addresses and hash160s arguments also
        # weren't provided (in the original function call), prompt the user for addresses.
        else:
            if not addresses and not hash160s:
                # init_gui() was already called above
                self._known_hash160s = None
                while True:
                    addresses = _engine.tk.simpledialog.askstring("Addresses",
                        "Please enter at least one address from your wallet, "
                        "preferably some created early in your wallet's lifetime:",
                        initialvalue="1Hp6UXuJjzt9eSBa9LhtW97KPb44bq4CAQ" if is_performance else None)
                    if not addresses: break
                    addresses = addresses.replace(",", " ").replace(";", " ")
                    addresses = addresses.split()
                    if not addresses: break
                    try:
                        # (raises ValueError or TypeError on failure):
                        self._known_hash160s = self._addresses_to_hash160s(addresses)
                        break
                    except (ValueError, TypeError) as e:
                        _engine.tk.messagebox.showerror("Addresses", "An entered address is invalid ({})".format(e))

                # If there are still no hash160s available (and no mpk), check for an address database before giving up
                if not self._known_hash160s:
                    if os.path.isfile(ADDRESSDB_DEF_FILENAME):
                        print("Using address database file '"+ADDRESSDB_DEF_FILENAME+"' in the current directory.")
                    else:
                        print("notice: address database file '"+ADDRESSDB_DEF_FILENAME+"' does not exist in current directory", file=sys.stderr)
                        sys.exit("canceled")

            if not address_limit:
                init_gui()  # might not have been called yet
                before_the = "one(s) you just entered" if addresses else "first one in actual use"
                if _engine.tk_root:  # Skip if TK is not available...
                    address_limit = _engine.tk.simpledialog.askinteger("Address limit",
                        "Please enter the address generation limit. Smaller will\n"
                        "be faster, but it must be equal to at least the number\n"
                        "of addresses created before the "+before_the+":\n"
                        "(If unsure, 10 is a sensible default...)", minvalue=1, initialvalue=10)
                else:
                    print("No address generation limit specified... Exiting...")
                    exit()

                if not address_limit:
                    sys.exit("canceled")
            self._addrs_to_generate = address_limit

            if not self._known_hash160s:
                print("Loading address database ...")
                self._known_hash160s = AddressSet.fromfile(open(ADDRESSDB_DEF_FILENAME, "rb"))
                print("Loaded", len(self._known_hash160s), "addresses from database ...")

        return self

    # Performs basic checks so that clearly invalid mnemonic_ids can be completely skipped
    @staticmethod
    def verify_mnemonic_syntax(mnemonic_ids):
        return len(mnemonic_ids) in [12,24] and None not in mnemonic_ids

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a mnemonic
    # is correct return it, else return False for item 0; return a count of mnemonics checked for item 1
    def return_verified_password_or_false(self, mnemonic_ids_list):
        # Copy some vars into local for a small speed boost
        l_sha256     = hashlib.sha256
        hashlib_new  = hashlib.new
        num_words    = self._num_words
        num_words2   = num_words * num_words

        for count, mnemonic_ids in enumerate(mnemonic_ids_list, 1):
            # In the event that a tokenlist based recovery is happening, convert the list from string sback to ints
            if (type(mnemonic_ids[0]) == str):
                unknown_word = next((word for word in mnemonic_ids if word not in self._words), None)
                if unknown_word is not None:
                    btcrpass.skip_invalid(count, mnemonic_ids, "the word '{}' isn't in the word list".format(unknown_word))
                    continue
                mnemonic_ids = [self._words.index(word) for word in mnemonic_ids]

            # Compute the binary seed from the word list the Electrum1 way
            seed = ""
            for i in range(0, len(mnemonic_ids), 3):
                seed += "{:08x}".format( mnemonic_ids[i    ]
                     + num_words  * (   (mnemonic_ids[i + 1] - mnemonic_ids[i    ]) % num_words )
                     + num_words2 * (   (mnemonic_ids[i + 2] - mnemonic_ids[i + 1]) % num_words ))
            #

            # Convert to bytes once before the stretching loop to avoid
            # repeated type checks across 100,000 iterations
            seed = seed.encode()
            unstretched_seed = seed
            for i in range(100000):  # Electrum1's seed stretching
                seed = l_sha256(seed + unstretched_seed).digest()

            # If a master public key was provided, check the pubkey derived from the seed against it
            if self._master_pubkey:
                try:
                    if privkey_to_pubkey(seed, compressed=False) == self._master_pubkey:
                        return mnemonic_ids, count  # found it
                except ValueError: continue

            # Else derive addrs_to_generate addresses from the seed, searching for a match with known_hash160s
            else:
                master_privkey = bytes_to_int(seed)

                try: master_pubkey_bytes = privkey_to_pubkey(seed, compressed=False)[1:]
                except ValueError: continue

                # Cache instance attributes as locals for the inner loop
                l_known_hash160s = self._known_hash160s
                l_address_start_index = self._address_start_index
                l_addrs_to_generate = self._addrs_to_generate

                for seq_num in range(l_address_start_index, l_address_start_index + l_addrs_to_generate):
                    # Compute the next deterministic private/public key pair the Electrum1 way.
                    # FYI we derive a privkey first, and then a pubkey from that because it's
                    # likely faster than deriving a pubkey directly from the base point and
                    # seed -- it means doing a simple modular addition instead of a point
                    # addition (plus a scalar point multiplication which is needed for both).
                    derivation = b"".join([str(seq_num).encode(), b":0:", master_pubkey_bytes])
                    d_offset  = bytes_to_int( l_sha256(l_sha256(
                            derivation  # 0 means: not a change address
                        ).digest()).digest() )
                    d_privkey = int_to_bytes((master_privkey + d_offset) % GENERATOR_ORDER, 32)

                    d_pubkey  = privkey_to_pubkey(d_privkey, compressed=False)

                    # Compute the hash160 of the *uncompressed* public key, and check for a match

                    if ripemd160(l_sha256(d_pubkey).digest()) in l_known_hash160s:
                        return mnemonic_ids, count  # found it

        return False, len(mnemonic_ids_list)

    # Configures the values of four globals used later in config_btcrecover():
    # _engine.mnemonic_ids_guess, _engine.close_mnemonic_ids, _engine.num_inserts, and _engine.num_deletes
    @classmethod
    def config_mnemonic(cls, mnemonic_guess = None, closematch_cutoff = 0.65, expected_len = None):
        if expected_len:
            if expected_len not in [12,24]:
                raise ValueError("Electrum1 mnemonics can only be 12 or 24 words long")

        # If a mnemonic guess wasn't provided, prompt the user for one
        if not mnemonic_guess:
            init_gui()
            if _engine.tk_root:  # Skip if TK is not available...
                mnemonic_guess = _engine.tk.simpledialog.askstring("Electrum seed",
                    "Please enter your best guess for your Electrum seed:")
            else:
                print("No mnemonic guess specified... Exiting...")
                exit()

            if not mnemonic_guess:
                sys.exit("canceled")

        mnemonic_guess = str(mnemonic_guess)  # ensures it's ASCII

        # Convert the mnemonic words into numeric ids and pre-calculate similar mnemonic words
        _engine.mnemonic_ids_guess = ()
        # _engine.close_mnemonic_ids is a dict; each dict key is a mnemonic_id (int), and each
        # dict value is a tuple containing length 1 tuples, and finally each of the
        # length 1 tuples contains a single mnemonic_id which is similar to the dict's key
        _engine.close_mnemonic_ids = {}
        for word in mnemonic_guess.lower().split():
            close_words = difflib.get_close_matches(word, cls._words, sys.maxsize, closematch_cutoff)
            if close_words:
                if close_words[0] != word:
                    print("'{}' was in your guess, but it's not a valid Electrum seed word;\n"
                          "    trying '{}' instead.".format(word, close_words[0]))
                _engine.mnemonic_ids_guess += cls._word_to_id[close_words[0]],
                _engine.close_mnemonic_ids[_engine.mnemonic_ids_guess[-1]] = tuple( (cls._word_to_id[w],) for w in close_words[1:] )
            else:
                if word != 'seed_token_placeholder':
                    print("'{}' was in your guess, but there is no similar Electrum seed word;\n"
                          "    trying all possible seed words here instead.".format(word))
                _engine.mnemonic_ids_guess += None,

        guess_len = len(_engine.mnemonic_ids_guess)
        if not expected_len:
            if guess_len < 12:
                expected_len = 12
            elif guess_len > 24:
                expected_len = 24
            else:
                off_by = guess_len % 3
                if off_by == 0: # If the supplied guess is a valid length, assume that all words have been supplied
                    expected_len = guess_len
                else: # If less words have been supplied, round up to the nearest valid seed length (Assume words are missing by default)
                    expected_len = guess_len + 3 - off_by

            print("Assuming a", expected_len, "word mnemonic. (This can be overridden with --mnemonic-length)")

        _engine.num_inserts = max(expected_len - len(_engine.mnemonic_ids_guess), 0)
        _engine.num_deletes = max(len(_engine.mnemonic_ids_guess) - expected_len, 0)
        if _engine.num_inserts:
            print("Seed sentence was too short, inserting {} word{} into each guess."
                  .format(_engine.num_inserts, "s" if _engine.num_inserts > 1 else ""))
        if _engine.num_deletes:
            print("Seed sentence was too long, deleting {} word{} from each guess."
                  .format(_engine.num_deletes, "s" if _engine.num_deletes > 1 else ""))

    # Produces a long stream of differing and incorrect mnemonic_ids guesses (for testing)
    @staticmethod
    def performance_iterator():
        # See WalletBIP39.performance_iterator() for details
        prefix = tuple(random.randrange(len(WalletElectrum1._words)) for i in range(8))
        for guess in itertools.product(range(len(WalletElectrum1._words)), repeat = 4):
            yield prefix + guess

############### Electrum2 ###############
# Electron-Cash forked after Electrum 2.7, so this is the option to use with Electron-Cash (And likely other Electrum forks)

@register_selectable_wallet_class('Electrum 2+ or Electron-Cash ("standard" wallets initially created with Electrum 2 or later)')
class WalletElectrum2(WalletBIP39):

    # From Electrum 2.x's mnemonic.py (coalesced)
    CJK_INTERVALS = (
        ( 0x1100,  0x11ff),
        ( 0x2e80,  0x2fdf),
        ( 0x2ff0,  0x2fff),
        ( 0x3040,  0x31ff),
        ( 0x3400,  0x4dbf),
        ( 0x4e00,  0xa4ff),
        ( 0xa960,  0xa97f),
        ( 0xac00,  0xd7ff),
        ( 0xf900,  0xfaff),
        ( 0xff00,  0xffef),
        (0x16f00, 0x16f9f),
        (0x1b000, 0x1b0ff),
        (0x20000, 0x2a6df),
        (0x2a700, 0x2b81f),
        (0x2f800, 0x2fa1d),
        (0xe0100, 0xe01ef))

    # Electrum2 derives its seed with PBKDF2 using this prefix instead of
    # BIP39's "mnemonic" (see WalletBIP32._pbkdf2_salt_prefix).
    _pbkdf2_salt_prefix = b"electrum"

    # Load the wordlists for all languages (actual one to use is selected in config_mnemonic() )
    @classmethod
    def _load_wordlists(cls):
        assert not cls._language_words, "_load_wordlists() should only be called once from the first init()"
        # Load all standard BIP39 wordlists first so Electrum2-specific
        # lists cannot overwrite them if they share the same language code
        cls._do_load_wordlists("bip39")
        cls._do_load_wordlists("electrum2")
        for lang in list(cls._language_words):
            words = cls._language_words[lang]
            if len(words) == 2048 and lang in ("en", "es", "fr", "it", "pt", "cs"):
                cls._language_words[lang + cls.FIRSTFOUR_TAG] = [w[:4] for w in words]
        assert all(len(w) >= 1411 for w in cls._language_words.values()), \
               "Electrum2 wordlists are at least 1411 words long"  # because we assume a max mnemonic length of 13

    def __init__(self, path = None, loading = False):
        # Just calls WalletBIP39.__init__() with default Electrum path if none specified
        try:
            if not path:
                path = load_pathlist("./derivationpath-lists/Electrum.txt")

            #Throw a warning if someone is attempting to use a BIP39 derivation path with an Electrum wallet
            elif path[2] == '4':
                print("")
                print("* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * ")
                print("WARNINIG: Electrum wallets don't use standard BIP39 derivation Paths..")
                print("          You probably want to use m/0'/0 for a Segwit wallet, m/0 Legacy...")
                print("          (Or just run without --bip32-path to check both types")
                print("* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * ")
                print("")
        except IndexError:
            pass #Handle the error if only valid paths have been passed

        super(WalletElectrum2, self).__init__(path, loading)
        self._checksum_ratio   = 2.0 / 256.0  # 2 in 256 checksums are valid on average
        self._needs_passphrase = None

        for idx, path_str in enumerate(getattr(self, "_path_strings", ())):
            if path_str == "m/0'/0" and idx < len(self._path_script_types):
                self._path_script_types[idx] = None

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        data = wallet_file.read(8)
        if data[0] == ord('{'):
            return None  # "maybe yes"
        try:
            data = base64.b64decode(data)
        except TypeError: return False  # "definitely no"
        if data.startswith(b"BIE1"):
            sys.exit("error: Electrum 2.8+ fully-encrypted wallet files cannot be read,\n"
                     "try to recover from your master extended public key or an address instead")
        return False  # "definitely no"

    # Load an Electrum2 wallet file (the part of it we need, just the master public key)
    @classmethod
    def load_from_filename(cls, wallet_filename):
        import json

        with open(wallet_filename) as wallet_file:
            wallet = json.load(wallet_file)
        wallet_type = wallet.get("wallet_type")
        if not wallet_type:
            raise ValueError("Unrecognized wallet format (Electrum2 wallet_type not found)")
        if wallet_type == "old":  # if it's been converted from 1.x to 2.y (y<7), return a WalletElectrum1 object
            return WalletElectrum1._load_from_dict(wallet)
        if not wallet.get("use_encryption"):
            raise ValueError("Electrum2 wallet is not encrypted")
        seed_version = wallet.get("seed_version", "(not found)")
        if wallet.get("seed_version") not in (11, 12, 13):  # all 2.x versions as of April 2022
            raise NotImplementedError("Unsupported Electrum2 seed version " + str(seed_version))
        if wallet_type != "standard":
            raise NotImplementedError("Unsupported Electrum2 wallet type: " + wallet_type)

        mpk = needs_passphrase = None
        while True:  # "loops" exactly once; only here so we've something to break out of

            # Electrum 2.7+ standard wallets have a keystore
            keystore = wallet.get("keystore")
            if keystore:
                keystore_type = keystore.get("type", "(not found)")

                # Wallets originally created by an Electrum 2.x version
                if keystore_type == "bip32":
                    mpk = keystore["xpub"]
                    if keystore.get("passphrase"):
                        needs_passphrase = True
                    break

                # Former Electrum 1.x wallet after conversion to Electrum 2.7+ standard-wallet format
                elif keystore_type == "old":
                    # Construct and return a WalletElectrum1 object
                    mpk = base64.b16decode(keystore["mpk"], casefold=True)
                    if len(mpk) != 64:
                        raise ValueError("Electrum1 master public key is not 64 bytes long")
                    self = WalletElectrum1(loading=True)
                    self._master_pubkey = "\x04".encode() + mpk  # prepend the uncompressed tag
                    return self

                else:
                    print("warning: found unsupported keystore type " + keystore_type, file=sys.stderr)

            # Electrum 2.0 - 2.6.4 wallet (of any wallet type)
            mpks = wallet.get("master_public_keys")
            if mpks:
                mpk = list(mpks.values())[0]
                break

            raise RuntimeError("No master public keys found in Electrum2 wallet")

        assert mpk
        wallet = cls.create_from_params(mpk)
        wallet._needs_passphrase = needs_passphrase
        return wallet

    # Converts a mnemonic word from a Python unicode (as produced by load_wordlist())
    # into a bytestring (of type str) via the same method as Electrum 2.x
    @staticmethod
    def _unicode_to_bytes(word):
        assert isinstance(word, str)
        word = unicodedata.normalize("NFKD", word)
        word = filter(lambda c: not unicodedata.combining(c), word)  # Electrum 2.x removes combining marks
        return sys.intern("".join(word))

    def config_mnemonic(self, mnemonic_guess = None, lang = None, passphrases = [u"",], expected_len = None, closematch_cutoff = 0.65):
        if expected_len is None:
            expected_len_specified = False
            if self._needs_passphrase or getattr(self, "_passphrase_recovery", False):
                expected_len = 12
                print("notice: presence of a mnemonic passphrase implies a 12-word long Electrum 2.7+ mnemonic",
                      file=sys.stderr)
            else:
                init_gui()
                if _engine.tk_root:  # Skip if TK is not available...
                    if _engine.tk.messagebox.askyesno("Electrum 2.x version",
                            "Did you CREATE your wallet with Electrum version 2.7 (released Oct 2 2016) or later? (Or using a fork like Electron-Cash)"
                            "\n\nPlease choose No if you're unsure.",
                            default=_engine.tk.messagebox.NO):
                        expected_len = 12
                    else:
                        expected_len = 13
                else:
                    print("No You need to specify expected mnemonic length with this version of electrum2 wallet.. Exiting...")
                    exit()

            print("Assuming a", expected_len, "word mnemonic. (This can be overridden with --mnemonic-length)")

        else:
            expected_len_specified = True
            if expected_len > 13:
                print("WARNING: Maximum mnemonic length for standard Electrum2 wallets is 13 words, you specified", expected_len)

        # This Electrum seed was extended with "custom words" (a seed passphrase)
        # when it was created. In passphrase-recovery mode the passphrase is the
        # unknown being searched, so don't prompt; otherwise warn the user (or
        # exit in headless mode) since one must be supplied to continue.
        if self._needs_passphrase and not getattr(self, "_passphrase_recovery", False):
            init_gui()
            if _engine.tk_root:  # Skip if TK is not available...
                _engine.tk.messagebox.showwarning("Passphrase",
                    'This Electrum seed was extended with "custom words" (a seed passphrase) when it '
                    "was first created. You will need to enter it to continue.\n\nNote that this seed "
                    "passphrase is NOT the same as the wallet password that's entered to spend funds.")
            else:
                print("No passphrase specified... Exiting...")
                exit()

        # Calls WalletBIP39's generic version (note the leading _) with the mnemonic
        # length (which for Electrum2 wallets alone is treated only as a maximum length)
        passphrases = self._config_mnemonic(mnemonic_guess, lang, passphrases, expected_len, closematch_cutoff)

        # Python 2.x running Electrum 2.x has a Unicode bug where if there are any code points > 65535,
        # they might be normalized differently between different Python 2 builds (narrow vs. wide Unicode)
        self._derivation_salts = []
        for passphrase in passphrases:
            assert isinstance(passphrase, str)
            if sys.maxunicode < 65536:  # the check for narrow Unicode builds looks for UTF-16 surrogate pairs:
                maybe_buggy = any(0xD800 <= ord(c) <= 0xDBFF or 0xDC00 <= ord(c) <= 0xDFFF for c in passphrase)
            else:                       # the check for wide Unicode builds:
                maybe_buggy = any(ord(c) > 65535 for c in passphrase)
            if maybe_buggy:
                print("warning: due to Unicode incompatibilities, it's strongly recommended\n"
                      "         that you run seedrecover.py on the same computer (or at least\n"
                      "         the same OS) where you created your wallet", file=sys.stderr)

            if expected_len_specified and _engine.num_inserts:
                print("notice: for Electrum 2.x, --mnemonic-length is the max length tried, but not necessarily the min",
                      file=sys.stderr)

            # The pbkdf2-derived salt (needed by _derive_seed()); Electrum 2.x is similar to BIP39,
            # however it differs in the iffy(?) normalization procedure and the prepended string
            self._derivation_salts.append(self._normalize_passphrase(passphrase).encode())

        # Electrum 2.x doesn't separate mnemonic words with spaces in sentences for any CJK
        # scripts when calculating the checksum or deriving a binary seed (even though this
        # seem inappropriate for some CJK scripts such as Hiragana as used by the ja wordlist)
        self._space = "" if self._lang in ("ja", "zh-hans", "zh-hant") else " "

    # The same as Electrum's normalize_text()
    @classmethod
    def _normalize_passphrase(cls, passphrase):
        passphrase = unicodedata.normalize("NFKD", passphrase)
        passphrase = passphrase.lower()
        # remove combining marks
        passphrase = "".join(c for c in passphrase if not unicodedata.combining(c))
        # replace whitespace sequences with a single ASCII space
        passphrase = " ".join(passphrase.split())

        def is_cjk(character):
            return any(first <= ord(character) <= last for first, last in cls.CJK_INTERVALS)

        # remove spaces between CJK characters
        return "".join(
            c for i, c in enumerate(passphrase)
            if not (c == " " and is_cjk(passphrase[i - 1]) and is_cjk(passphrase[i + 1]))
        )

    # Performs basic checks so that clearly invalid mnemonic_ids can be completely skipped
    @staticmethod
    def verify_mnemonic_syntax(mnemonic_ids):
        # a valid electrum mnemonic is at most 13 words long (and all ids must be present)
        # Some wallets (Cakewallet) also create 24 word seeds that use electrum checksum & derivation.
        return len(mnemonic_ids) in (list(range(1,14)) + [24]) and None not in mnemonic_ids

    # Called by WalletBIP32.return_verified_password_or_false() to verify an Electrum2 checksum
    def _verify_checksum(self, mnemonic_words):
        testDigest = hmac.new("Seed version".encode(), self._space.join(mnemonic_words).encode(), hashlib.sha512) \
            .digest()[0]
        return testDigest in [1,16]

    # Called by WalletBIP32.return_verified_password_or_false() to create a binary seed
    def _derive_seed(self, mnemonic_words):
        # Note: the words are already in Electrum2's normalized form
        seedList = []
        for salt in self._derivation_salts:
            seedList.append(btcrpass.pbkdf2_hmac("sha512", self._space.join(mnemonic_words).encode(), b"electrum" + salt, 2048))

        return zip(seedList,self._derivation_salts)

    # Returns a dummy xpub for performance testing purposes
    @staticmethod
    def _performance_xpub():
        # an xpub at path m, as Electrum would export
        return "xpub661MyMwAqRbcGsUXkGBkytQkYZ6M16bFWwTocQDdPSm6eJ1wUsxG5qty1kTCUq7EztwMscUstHVo1XCJMxWyLn4PP1asLjt4gPt3HkA81qe"


