# bip39.py -- BIP39 mnemonic wallets (BIP39, LND aezeed and bitcoinj) for the btcrseed (seed/mnemonic recovery) engine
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

"""BIP39 mnemonic wallets (BIP39, LND aezeed and bitcoinj).

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class
from .bip32 import WalletBIP32

############### BIP39 ###############

@register_selectable_wallet_class("Bitcoin Standard BIP39/BIP44")
class WalletBIP39(WalletBIP32):
    FIRSTFOUR_TAG = "-firstfour"
    _checksum_in_generator = False

    # Load the wordlists for all languages (actual one to use is selected in config_mnemonic() )
    _language_words = {}
    @classmethod
    def _load_wordlists(cls):
        assert not cls._language_words, "_load_wordlists() should only be called once from the first init()"
        cls._do_load_wordlists("bip39")
        for wordlist_lang in list(cls._language_words):  # takes a copy of the keys so the dict can be safely changed
            wordlist = cls._language_words[wordlist_lang]
            assert len(wordlist) == 2048, "BIP39 wordlist has 2048 words"
            # Special case for the languages whose words may be truncated to the first four letters
            if wordlist_lang in ("en", "es", "fr", "it", "pt", "cs"):
                cls._language_words[wordlist_lang + cls.FIRSTFOUR_TAG] = [ w[:4] for w in wordlist ]
    #
    @classmethod
    def _do_load_wordlists(cls, name, wordlist_langs = None):
        if not wordlist_langs:
            wordlist_langs = []
            for filename in glob.iglob(os.path.join(wordlists_dir, name + "-??*.txt")):
                wordlist_langs.append(os.path.basename(filename)[len(name)+1:-4])  # e.g. "en", or "zh-hant"
        for lang in wordlist_langs:
            if lang in cls._language_words:
                continue
            cls._language_words[lang] = load_wordlist(name, lang)

    @property
    def word_ids(self): return self._words
    @staticmethod
    def id_to_word(id): return id  # returns a UTF-8 encoded bytestring

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/BTC.txt")
        super(WalletBIP39, self).__init__(path, loading)
        if not self._language_words:
            self._load_wordlists()
        pbkdf2_library_name = btcrpass.load_pbkdf2_library().__name__  # btcrpass's pbkdf2 library is used in _derive_seed()
        self._kdf_overhead = 0.0026 if pbkdf2_library_name == "hashlib" else 0.013

    def __setstate__(self, state):
        # (Re)load the pbkdf2 library if necessary
        btcrpass.load_pbkdf2_library()
        self.__dict__ = state

    # Converts a mnemonic word from a Python unicode (as produced by load_wordlist())
    # into a bytestring (of type str) in the format required by BIP39
    @staticmethod
    def _unicode_to_bytes(word):
        assert isinstance(word, str)
        return sys.intern(unicodedata.normalize("NFKD", word))

    # Configures the values of four globals used later in config_btcrecover():
    # _engine.mnemonic_ids_guess, _engine.close_mnemonic_ids, _engine.num_inserts, and _engine.num_deletes;
    # also selects the appropriate wordlist language to use
    def config_mnemonic(self, mnemonic_guess = None, lang = None, passphrases = [u"",], expected_len = None, closematch_cutoff = 0.65):
        if expected_len:
            if expected_len < 12:
                raise ValueError("minimum BIP39 sentence length is 12 words")
            if expected_len > 24:
                raise ValueError("maximum BIP39 sentence length is 24 words")
            if expected_len % 3 != 0:
                raise ValueError("BIP39 sentence length must be evenly divisible by 3")

        # Do most of the work in this function:
        passphrases = self._config_mnemonic(mnemonic_guess, lang, passphrases, expected_len, closematch_cutoff)

        self._derivation_salts = []

        # The pbkdf2-derived salt, based on the passphrase, as per BIP39 (needed by _derive_seed());
        # first ensure that this version of Python supports the characters present in the passphrase
        for passphrase in passphrases:
            if sys.maxunicode < 65536:  # if this Python is a "narrow" Unicode build
                for c in passphrase:
                    c = ord(c)
                    if 0xD800 <= c <= 0xDBFF or 0xDC00 <= c <= 0xDFFF:
                        raise ValueError("this version of Python doesn't support passphrases with Unicode code points > "+str(sys.maxunicode))

            _derivation_salt = self._unicode_to_bytes(passphrase)

            self._derivation_salts.append(_derivation_salt.encode())

        # Special case for wallets which tell users to record only the first four letters of each word;
        # convert all short words into long ones (intentionally done *after* the finding of close words).
        # Specifically, update self._words and the globals _engine.mnemonic_ids_guess and _engine.close_mnemonic_ids.
        if self._lang.endswith(self.FIRSTFOUR_TAG):
            long_lang_words = self._language_words[self._lang[:-len(self.FIRSTFOUR_TAG)]]
            assert isinstance(long_lang_words[0], str),  "long words haven't yet been converted into bytes"
            assert isinstance(self._words[0],     str),    "short words have already been converted into bytes"
            assert len(long_lang_words) == len(self._words), "long and short word lists have the same length"
            long_lang_words = [ self._unicode_to_bytes(l) for l in long_lang_words ]
            short_to_long   = { s:l for s,l in zip(self._words, long_lang_words) }
            self._words     = long_lang_words
            #
            long_ids_guess = ()        # the new long-words guess
            for short_id in _engine.mnemonic_ids_guess:
                long_ids_guess += None if short_id is None else short_to_long[short_id],
            _engine.mnemonic_ids_guess = long_ids_guess
            #
            close_mnemonic_ids_forKeys = copy.deepcopy(_engine.close_mnemonic_ids) # Make a copy of the dictionary so that we can edit the keys safely
            if _engine.close_mnemonic_ids:
                assert isinstance(iter(_engine.close_mnemonic_ids).__next__(),       str), "close word keys have already been converted into bytes"
                assert isinstance(iter(_engine.close_mnemonic_ids.values()).__next__()[0][0], str), "close word values have already been converted into bytes"
                for key in close_mnemonic_ids_forKeys.keys():
                    vals = _engine.close_mnemonic_ids.pop(key)
                    # vals is a tuple containing length-1 tuples which in turn each contain one word in bytes-format
                    expanded_vals = []
                    for v in vals:
                        expanded_vals.append((short_to_long[v[0]],))

                    _engine.close_mnemonic_ids.update({short_to_long[key] : tuple(expanded_vals)})

        # Calculate each word's index in binary (needed by _verify_checksum())
        self._word_to_binary = { word : "{:011b}".format(i) for i,word in enumerate(self._words) }

        # Chances a checksum is valid, e.g. 1/16 for 12 words, 1/256 for 24 words
        self._checksum_ratio = 2.0**( -( len(_engine.mnemonic_ids_guess) + _engine.num_inserts - _engine.num_deletes )//3 )
    #
    def _config_mnemonic(self, mnemonic_guess, lang, passphrases, expected_len, closematch_cutoff):

        # If a mnemonic guess wasn't provided, prompt the user for one
        if not mnemonic_guess:
            init_gui()
            if _engine.tk_root:  # Skip if TK is not available...
                mnemonic_guess = _engine.tk.simpledialog.askstring("Seed",
                    "Please enter your best guess for your seed (mnemonic):")
            else:
                print("No mnemonic guess specified... Exiting...")
                exit()

            if not mnemonic_guess:
                sys.exit("canceled")

        # Note: this is not in BIP39's preferred encoded form yet, instead it's
        # in the same format as load_wordlist creates (NFC normalized Unicode)
        mnemonic_guess = unicodedata.normalize("NFC", str(mnemonic_guess).lower()).split()
        if len(mnemonic_guess) == 1:  # assume it's a logographic script (no spaces, e.g. Chinese)
            mnemonic_guess = tuple(mnemonic_guess)

        # Select the appropriate wordlist language to use
        if not lang:
            #print("Debug Loaded Languages")
            #for lang, one_languages_words in self._language_words.items():
            #        print(lang)
            language_word_hits = {}  # maps a language id to the # of words found in that language
            for word in mnemonic_guess:
                for lang, one_languages_words in self._language_words.items():
                    if word in one_languages_words:
                        language_word_hits.setdefault(lang, 0)
                        language_word_hits[lang] += 1
            if len(language_word_hits) == 0:
                raise ValueError("can't guess wordlist language: 0 valid words")
            if len(language_word_hits) == 1:
                best_guess = language_word_hits.popitem()
            else:
                sorted_hits = language_word_hits.items()
                #sorted_hits.sort(key=lambda x: x[1])  # sort based on hit count
                sorted_hits = sorted(sorted_hits, key=lambda x: x[1])
                best_guess   = sorted_hits[-1]
                second_guess = sorted_hits[-2]
                # at least 20% must be exclusive to the best_guess language
                if best_guess[1] - second_guess[1] < 0.2 * len(mnemonic_guess):
                    if (best_guess[1] == second_guess[1] and
                        best_guess[0][:2] == second_guess[0][:2] and
                        "-firstfour" in best_guess[0]+second_guess[0]):
                        pass
                    else:
                        raise ValueError("can't guess wordlist language: top best guesses ({}, {}) are too close ({}, {})"
                                     .format(best_guess[0], second_guess[0], best_guess[1], second_guess[1]))
            # at least half must be valid words
            if best_guess[1] < 0.5 * len(mnemonic_guess):
                raise ValueError("can't guess wordlist language: best guess ({}) has only {} valid word(s)"
                                 .format(best_guess[0], best_guess[1]))
            lang = best_guess[0]
        #
        try:
            words = self._language_words[lang]
            self.current_wordlist = words
        except KeyError:  # consistently raise ValueError for any bad inputs
            raise ValueError("can't find wordlist for language code '{}'".format(lang))
        self._lang = lang

        print("Using the '{}' wordlist.".format(lang))

        # Build the _engine.mnemonic_ids_guess and pre-calculate similar mnemonic words
        self._initial_words_valid = True  # start off by assuming they're all valid
        _engine.mnemonic_ids_guess        = ()    # the best initial guess (w/no invalid words)
        #
        # _engine.close_mnemonic_ids is a dict; each dict key is a mnemonic_id (a string), and
        # each dict value is a tuple containing length 1 tuples, and finally each of the
        # length 1 tuples contains a single mnemonic_id which is similar to the dict's key;
        # e.g.: { "a-word" : ( ("a-ward", ), ("a-work",) ), "other-word" : ... }
        _engine.close_mnemonic_ids = {}
        for word in mnemonic_guess:
            close_words = difflib.get_close_matches(word, words, sys.maxsize, closematch_cutoff)
            if close_words:
                if close_words[0] != word:
                    print(u"'{}' was in your guess, but it's not a valid seed word;\n"
                          u"    trying '{}' instead.".format(word, close_words[0]))
                    self._initial_words_valid = False
                _engine.mnemonic_ids_guess += self._unicode_to_bytes(close_words[0]),  # *now* convert to BIP39's format
                _engine.close_mnemonic_ids[_engine.mnemonic_ids_guess[-1]] = \
                    tuple( (self._unicode_to_bytes(w),) for w in close_words[1:] )
            else:
                if __name__ == "__main__":
                    print(u"'{}' was in your guess, but there is no similar seed word;\n"
                          u"    trying all possible seed words here instead.".format(word))
                else:
                    if word != 'seed_token_placeholder':
                        print(u"'{}' was in your seed, but there is no similar seed word.".format(word))
                self._initial_words_valid = False
                _engine.mnemonic_ids_guess += None,

        guess_len = len(_engine.mnemonic_ids_guess)
        if not expected_len:  # (this is always explicitly specified for Electrum 2 seeds)
            from .electrum import WalletElectrum2  # deferred import; electrum imports this module
            assert not isinstance(self, WalletElectrum2), "WalletBIP39._config_mnemonic: expected_len is specified for WalletElectrum2 objects"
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
            if expected_len not in (12,24):
                print("WARNING: Assuming an uncommon mnemonic length... (Normally 12 or 24) Double check your wallet documentation to see what mnemonic lengths it supports...")

        _engine.num_inserts = max(expected_len - guess_len, 0)
        _engine.num_deletes = max(guess_len - expected_len, 0)
        if _engine.num_inserts and not isinstance(self, WalletElectrum2):
            print("Seed sentence was too short, inserting {} word{} into each guess."
                  .format(_engine.num_inserts, "s" if _engine.num_inserts > 1 else ""))
        if _engine.num_deletes:
            print("Seed sentence was too long, deleting {} word{} from each guess."
                  .format(_engine.num_deletes, "s" if _engine.num_deletes > 1 else ""))

        # Now that we're done with the words in Unicode format,
        # convert them to BIP39's encoding and save for future reference
        self._words = tuple(map(self._unicode_to_bytes, words))

        if passphrases is True:
            init_gui()
            while True:
                if _engine.tk_root:  # Skip if TK is not available...
                    entered_passphrase = _engine.tk.simpledialog.askstring("Passphrase",
                        "Please enter the passphrase you added when the seed was first created:", show="*")
                else:
                    print("No passphrase specified... Exiting...")
                    exit()

                if not entered_passphrase:
                    sys.exit("canceled")
                if entered_passphrase == _engine.tk.simpledialog.askstring("Passphrase", "Please re-enter the passphrase:", show="*"):
                    passphrases = [entered_passphrase, ]
                    break
                _engine.tk.messagebox.showerror("Passphrase", "The passphrases did not match, try again.")

        return passphrases

    # Called by WalletBIP32.return_verified_password_or_false() to verify a BIP39 checksum
    def _verify_checksum(self, mnemonic_words):
        # Convert from the mnemonic_words (ids) back to the entropy bytes + checksum
        try:
            bit_string        = "".join(self._word_to_binary[w] for w in mnemonic_words)
        except:
            # only get here if there was something wrong with the nemonic words
            print ("invalid nemonic sentence: ")
            print (mnemonic_words)
            return False
        cksum_len_in_bits = len(mnemonic_words) // 3  # as per BIP39
        # Convert the entropy bits to bytes with a single big-int conversion
        # (the entropy bit count is always a multiple of 8 for valid mnemonics)
        entropy_bits  = len(bit_string) - cksum_len_in_bits
        entropy_bytes = int(bit_string[:entropy_bits], 2).to_bytes(entropy_bits // 8, "big")
        cksum_int = int(bit_string[-cksum_len_in_bits:], 2)
        #
        # Calculate and verify the checksum
        return ord(hashlib.sha256(entropy_bytes).digest()[:1]) >> 8-cksum_len_in_bits \
               == cksum_int

    # Called by WalletBIP32.return_verified_password_or_false() to create a binary seed
    def _derive_seed(self, mnemonic_words):
        # Note: the words are already in BIP39's normalized form
        mnemonic_bytes = " ".join(mnemonic_words).encode('utf-8')  # loop-invariant across salts
        seedList = []
        for salt in self._derivation_salts:
            seedList.append(btcrpass.pbkdf2_hmac("sha512", mnemonic_bytes, b"mnemonic" + salt, 2048))

        return zip(seedList,self._derivation_salts)

    # Produces a long stream of differing and incorrect mnemonic_ids guesses (for testing)
    # (uses _engine.mnemonic_ids_guess, _engine.num_inserts, and _engine.num_deletes globals as set by config_mnemonic())
    def performance_iterator(self):
        # This used to just itereate through the entire space, starting at "abandon abandon abandon ..."
        # and "counting" up from there. However "abandon abandon ... abandon about" is actually in use
        # in the blockchain (buggy software or people just messing around), and in address-database
        # mode this creates an unwanted positive hit, so now we have to start with a random prefix.
        length = len(_engine.mnemonic_ids_guess) + _engine.num_inserts - _engine.num_deletes
        assert length >= 12
        prefix = tuple(random.choice(self._words) for i in range(length-4))
        for guess in itertools.product(self._words, repeat=4):
            yield prefix + guess


    def init_opencl_kernel(self):
        # keep btcrseed checks happy
        pass


@register_selectable_wallet_class("LND aezeed (CipherSeed)")
class WalletAezeed(WalletBIP39):
    def __init__(self, path=None, loading=False):
        super(WalletAezeed, self).__init__(path, loading)
        self._word_to_index = {
            word: idx for idx, word in enumerate(self._language_words["en"])
        }
        self._passphrases = []
        self._last_cipherseed = None  # type: Optional[aezeed.DecipheredCipherSeed]
        self._checksum_only_mode = False

    @classmethod
    def create_from_params(
        cls,
        mpk=None,
        addresses=None,
        address_limit=None,
        hash160s=None,
        path=None,
        is_performance=False,
        address_start_index=None,
        force_p2sh=False,
        checksinglexpubaddress=False,
        force_p2tr=False,
        force_bip44=False,
        force_bip84=False,
        disable_p2sh=False,
        disable_p2tr=False,
        disable_bip44=False,
        disable_bip84=False,
        check_change_addresses=True,
    ):
        if mpk or addresses or hash160s:
            wallet = super(WalletAezeed, cls).create_from_params(
                mpk=mpk,
                addresses=addresses,
                address_limit=address_limit,
                hash160s=hash160s,
                path=path,
                is_performance=is_performance,
                address_start_index=address_start_index,
                force_p2sh=force_p2sh,
                checksinglexpubaddress=checksinglexpubaddress,
                force_p2tr=force_p2tr,
                force_bip44=force_bip44,
                force_bip84=force_bip84,
                disable_p2sh=disable_p2sh,
                disable_p2tr=disable_p2tr,
                disable_bip44=disable_bip44,
                disable_bip84=disable_bip84,
                check_change_addresses=check_change_addresses,
            )
            wallet._checksum_only_mode = False
            return wallet

        wallet = cls(path, loading=True)
        wallet.check_change_addresses = check_change_addresses

        if wallet._append_last_index:
            for idx, current_path_indexes in enumerate(wallet._path_indexes):
                current_path_indexes += 0,
                if idx < len(wallet._path_strings):
                    wallet._path_strings[idx] = wallet._format_path(current_path_indexes)

        wallet._expand_paths_for_change_addresses()

        wallet._addrs_to_generate = 0
        wallet._address_start_index = 0
        wallet._known_hash160s = set()

        wallet.force_p2sh = force_p2sh
        wallet.checksinglexpubaddress = checksinglexpubaddress
        wallet.force_p2tr = force_p2tr
        wallet.force_bip44 = force_bip44
        wallet.force_bip84 = force_bip84
        wallet.disable_p2sh = disable_p2sh
        wallet.disable_p2tr = disable_p2tr
        wallet.disable_bip44 = disable_bip44
        wallet.disable_bip84 = disable_bip84
        wallet._auto_detected_script_types = None
        wallet._apply_script_type_filters()

        if address_limit:
            print(
                "warning: address limit is ignored when no addresses are supplied; "
                "running in checksum-only mode",
                file=sys.stderr,
            )

        if address_start_index not in (None, 0):
            print(
                "warning: address start index is ignored when running in checksum-only mode",
                file=sys.stderr,
            )

        wallet._checksum_only_mode = True
        print(
            "WARNING: No addresses or xpub supplied for aezeed recovery. "
            "Only checksum validation will be performed; manually verify any "
            "recovered seed before use.",
        )
        return wallet

    def config_mnemonic(
        self,
        mnemonic_guess=None,
        lang=None,
        passphrases=[u""],
        expected_len=None,
        closematch_cutoff=0.65,
    ):
        if lang is None:
            lang = "en"
        elif lang != "en":
            raise ValueError("aezeed mnemonics are only defined for the English wordlist")
        if expected_len is None:
            expected_len = 24
        if expected_len != 24:
            raise ValueError("aezeed mnemonics must be exactly 24 words long")

        selected_passphrases = super(WalletAezeed, self).config_mnemonic(
            mnemonic_guess=mnemonic_guess,
            lang=lang,
            passphrases=passphrases,
            expected_len=expected_len,
            closematch_cutoff=closematch_cutoff,
        )
        if selected_passphrases is None:
            selected_passphrases = passphrases
        self._passphrases = [str(p) for p in selected_passphrases]
        self._derivation_salts = [
            (p.encode("utf-8") if p else aezeed.DEFAULT_PASSPHRASE.encode("utf-8"))
            for p in self._passphrases
        ]
        self._checksum_ratio = 1.0 / (2 ** 32)
        return selected_passphrases

    def _verify_checksum(self, mnemonic_words):
        return aezeed.validate_mnemonic(mnemonic_words, self._word_to_index)

    def _derive_seed(self, mnemonic_words):
        seeds = []
        self._last_cipherseed = None
        for passphrase in self._passphrases:
            try:
                cipherseed = aezeed.decode_mnemonic(
                    mnemonic_words, passphrase, self._word_to_index
                )
            except aezeed.InvalidPassphraseError:
                continue
            self._last_cipherseed = cipherseed
            salt_bytes = (
                passphrase.encode("utf-8")
                if passphrase
                else aezeed.DEFAULT_PASSPHRASE.encode("utf-8")
            )
            seeds.append((cipherseed.entropy, salt_bytes))
        return seeds

    def _verify_seed(self, arg_seed_bytes, salt=None):
        if self._checksum_only_mode:
            return self._last_cipherseed is not None
        return super(WalletAezeed, self)._verify_seed(arg_seed_bytes, salt)


############### bitcoinj ###############

@register_selectable_wallet_class("Bitcoinj compatible")
class WalletBitcoinj(WalletBIP39):

    def __init__(self, path = None, loading = False):
        # Just calls WalletBIP39.__init__() with a hardcoded path
        if path: raise ValueError("can't specify a BIP32 path with Bitcoinj wallets")
        super(WalletBitcoinj, self).__init__(["m/0'/0/"], loading)

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        if wallet_file.read(1) == b"\x0a":  # protobuf field number 1 of type length-delimited
            network_identifier_len = ord(wallet_file.read(1))
            if 1 <= network_identifier_len < 128:
                wallet_file.seek(2 + network_identifier_len)
                if wallet_file.read(1) in b"\x12\x1a":   # field number 2 or 3 of type length-delimited
                    return True
        return False

    # Load a bitcoinj wallet file (the part of it we need, just the chaincode)
    @classmethod
    def load_from_filename(cls, wallet_filename):
        try:
            from .. import bitcoinj_pb2 as wallet_pb2
        except ModuleNotFoundError:
            raise ValueError(
                "Cannot load protobuf module, unable to process this bitcoinj wallet."
                " Install protobuf with: pip3 install protobuf"
                " (see https://btcrecover.readthedocs.io/en/latest/INSTALL/)")
        pb_wallet = wallet_pb2.Wallet()
        with open(wallet_filename, "rb") as wallet_file:
            pb_wallet.ParseFromString(wallet_file.read(btcrpass.MAX_WALLET_FILE_SIZE))  # up to 64M, typical size is a few k
        if pb_wallet.encryption_type == wallet_pb2.Wallet.UNENCRYPTED:
            raise ValueError("this bitcoinj wallet is not encrypted")

        # Search for the (one and only) master public extended key (whose path length is 0)
        self = None
        for key in pb_wallet.key:
            if  key.HasField("deterministic_key") and len(key.deterministic_key.path) == 0:
                assert not self, "only one master public extended key is in the wallet file"
                assert len(key.deterministic_key.chain_code) == 32, "chaincode length is 32 bytes"
                self = cls(loading=True)
                self._chaincode = key.deterministic_key.chain_code
                # Because it's the *master* xpub, it has an empty path
                self._path_indexes = ()

        if not self:
            raise ValueError("No master public extended key was found in this bitcoinj wallet file")
        return self

    # Returns a dummy xpub for performance testing purposes
    @staticmethod
    def _performance_xpub():
        # an xpub at path m/0', as Bitcoin Wallet for Android/BlackBerry would export
        return "xpub67tjk7ug7iNivs1f1pmDswDDbk6kRCe4U1AXSiYLbtp6a2GaodSUovt3kNrDJ2q18TBX65aJZ7VqRBpnVJsaVQaBY2SANYw6kgZf4QLCpPu"


