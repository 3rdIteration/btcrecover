# hd_derived.py -- btcrecover wallet classes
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

"""HD-wallet derived types: Cardano, py_crypto_hd_wallet, Ethereum validator (EIP-2334) and Yoroi (EMIP-3).

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403
from .bip39 import WalletBIP39

# normalize/hmac are lazily (re)imported via `global` in some classes here and
# in btcrpass.WalletBIP39; import them statically so every worker process has
# them regardless of which class was constructed or unpickled.
import hmac
from unicodedata import normalize

############### Cardano ###############

# @register_wallet_class - not a "registered" wallet since there are no wallet files nor extracts
class WalletCardano(WalletBIP39):
    opencl_algo = -1

    def __init__(self, addresses=None, addressdb_filename=None,
                 mnemonic=None, lang=None, path=None, is_performance=False):
        from .. import btcrseed

        btcrseed_cls = btcrecover.btcrseed.WalletCardano

        btcrseed_cls.set_securityWarningsFlag(_engine.disable_security_warnings)
        global normalize, hmac
        from unicodedata import normalize
        import hmac
        load_pbkdf2_library()

        # Create a btcrseed.WalletBIP39 object which will do most of the work;
        # this also interactively prompts the user if not enough command-line options were included
        if addressdb_filename:
            from ..addressset import AddressSet
            print("Loading address database ...")
            hash160s = AddressSet.fromfile(open(addressdb_filename, "rb"))
        else:
            hash160s = None

        self.btcrseed_wallet = btcrseed_cls.create_from_params(addresses=addresses)
            #addresses, hash160s, path, is_performance)

        if is_performance and not mnemonic:
            mnemonic = "certain come keen collect slab gauge photo inside mechanic deny leader drop"
        self.btcrseed_wallet.config_mnemonic(mnemonic, lang)

        # Verify that the entered mnemonic is valid
        if not self.btcrseed_wallet.verify_mnemonic_syntax(btcrseed.mnemonic_ids_guess):
            error_exit("one or more words are missing from the mnemonic")
        skip_checksum = getattr(_engine.args, "skip_mnemonic_checksum", False)
        if not skip_checksum and not self.btcrseed_wallet._verify_checksum(btcrseed.mnemonic_ids_guess):
            error_exit("invalid mnemonic (the checksum is wrong)")
        # Either the checksum was verified or the user chose to skip verification
        self.btcrseed_wallet._checksum_ratio = 1

        self._mnemonic = " ".join(btcrseed.mnemonic_ids_guess)

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        global normalize, hmac
        from unicodedata import normalize
        import hmac
        load_pbkdf2_library(warnings=False)
        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        return self.btcrseed_wallet.passwords_per_seconds(seconds)

    def difficulty_info(self):
        return "4096 PBKDF2-SHA512 iterations (2048 for Ledger)"

    def return_verified_password_or_false(self, mnemonic_ids_list):  # BIP39-Passphrase
        return self._return_verified_password_or_false_opencl(mnemonic_ids_list) if (
                    self.opencl and not isinstance(self.opencl_algo, int)) \
            else self._return_verified_password_or_false_cpu(mnemonic_ids_list)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, arg_passwords):
        # Convert Unicode strings (lazily) to normalized UTF-8 bytestrings
        passwords = map(lambda p: normalize("NFKD", p).encode("utf_8", "ignore"), arg_passwords)

        _derive_seed_list = self.btcrseed_wallet._derive_seed(self._mnemonic.split(" "), passwords)

        for derivation_type, derived_seed, salt in _derive_seed_list:
            if self.btcrseed_wallet._verify_seed(derivation_type, derived_seed, salt):

                return salt.decode(), arg_passwords.index(salt.decode())+1  # found it

        return False, len(arg_passwords)

    def _return_verified_password_or_false_opencl(self, arg_passwords):
        rootKeys = []

        # Materialize the encoded list once and reuse it across all derivation
        # branches (the old code re-encoded the whole batch up to four times).
        passwords = [normalize("NFKD", p).encode("utf_8", "ignore") for p in arg_passwords]

        if self.btcrseed_wallet._check_ledger:
            salt_list = [b"mnemonic" + password for password in passwords]

            clResult = self.opencl_algo.cl_pbkdf2_saltlist(self.opencl_context_pbkdf2_sha512_saltlist, self._mnemonic.encode(),
                                                  salt_list, 2048, 64)

            for password, result in zip(passwords, clResult):
                rootKeys.append((password, "ledger", cardano.generateRootKey_Ledger(result)))

        if self.btcrseed_wallet._check_icarus or self.btcrseed_wallet._check_trezor:
            if self.btcrseed_wallet._check_icarus:
                entropy = cardano.mnemonic_to_entropy(words=self._mnemonic,
                                                           wordlist=self.btcrseed_wallet.current_wordlist,
                                                           langcode=self.btcrseed_wallet._lang,
                                                           trezorDerivation=False)

                clResult = self.opencl_algo.cl_pbkdf2(self.opencl_context_pbkdf2_sha512, passwords,
                                                               entropy, 4096, 96)

                for password, result in zip(passwords, clResult):
                    rootKeys.append((password, "icarus", cardano.generateRootKey_Icarus(result)))

            if self.btcrseed_wallet._check_trezor:
                entropy = cardano.mnemonic_to_entropy(words=self._mnemonic,
                                                      wordlist = self.btcrseed_wallet.current_wordlist,
                                                      langcode = self.btcrseed_wallet._lang,
                                                      trezorDerivation = True)

                clResult = self.opencl_algo.cl_pbkdf2(self.opencl_context_pbkdf2_sha512, passwords,
                                                      entropy, 4096, 96)

                for password, result in zip(passwords, clResult):
                    rootKeys.append((password, "trezor", cardano.generateRootKey_Icarus(result)))

        for (password, derivationType, masterkey) in rootKeys:
            if self.btcrseed_wallet._verify_seed(derivationType, masterkey, password):
                return password.decode(), arg_passwords.index(password.decode()) + 1  # found it

        return False, len(arg_passwords)

############### Py_Crypto_HD_Wallet Based Wallets ####################
class WalletPyCryptoHDWallet(WalletBIP39):
    def __init__(self, mpk = None, addresses = None, address_limit = None, addressdb_filename = None,
                 mnemonic = None, lang = None, path = None, wallet_type = "bip39", is_performance = False):
        from .. import btcrseed

        wallet_type = wallet_type.lower()

        wallet_type_names = []
        for cls, desc in btcrseed.selectable_wallet_classes:
            wallet_type_name = cls.__name__.replace("Wallet", "", 1).lower()
            wallet_type_names.append(cls.__name__.replace("Wallet", "", 1).lower())
            if wallet_type_names[-1] == wallet_type:
                btcrseed_cls = cls
                break
        else:
            wallet_type_names.sort()
            sys.exit("--wallet-type must be one of: " + ", ".join(wallet_type_names))

        btcrseed_cls.set_securityWarningsFlag(_engine.disable_security_warnings)
        global normalize, hmac
        from unicodedata import normalize
        import hmac

        # Create a btcrseed.WalletBIP39 object which will do most of the work;
        # this also interactively prompts the user if not enough command-line options were included
        if addressdb_filename:
            from ..addressset import AddressSet
            print("Loading address database ...")
            hash160s = AddressSet.fromfile(open(addressdb_filename, "rb"))
        else:
            hash160s = None

        self.btcrseed_wallet = btcrseed_cls.create_from_params(
            mpk, addresses, address_limit, hash160s, path, is_performance)

        if is_performance and not mnemonic:
            mnemonic = "certain come keen collect slab gauge photo inside mechanic deny leader drop"
        self.btcrseed_wallet.config_mnemonic(mnemonic, lang)

        # Verify that the entered mnemonic is valid
        if not self.btcrseed_wallet.verify_mnemonic_syntax(btcrseed.mnemonic_ids_guess):
            error_exit("one or more words are missing from the mnemonic")
        skip_checksum = getattr(_engine.args, "skip_mnemonic_checksum", False)
        if not skip_checksum and not self.btcrseed_wallet._verify_checksum(btcrseed.mnemonic_ids_guess):
            error_exit("invalid mnemonic (the checksum is wrong)")
        # Either the checksum was verified or skipping was requested
        self.btcrseed_wallet._checksum_ratio = 1

        self._mnemonic = " ".join(btcrseed.mnemonic_ids_guess)

    def return_verified_password_or_false(self, mnemonic_ids_list): # BIP39-Passphrase
        return self._return_verified_password_or_false_opencl(mnemonic_ids_list) if (self.opencl and not isinstance(self.opencl_algo,int)) \
          else self._return_verified_password_or_false_cpu(mnemonic_ids_list)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords):
        # Convert Unicode strings (lazily) to normalized UTF-8 bytestrings
        passwords = map(lambda p: normalize("NFKD", p).encode("utf_8", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):

            if self.btcrseed_wallet._verify_seed(mnemonic = self._mnemonic.split(" "), passphrase = password):
                return password.decode("utf_8", "replace"), count

        return False, count


############### Py_Crypto_HD_Wallet Based Wallets ####################
class WalletEthereumValidator(WalletBIP39):

    def __init__(self, mpk = None, addresses = None, address_limit = None, addressdb_filename = None,
                 mnemonic = None, lang = None, path = None, wallet_type = "EthereumValidator", is_performance = False):
        from .. import btcrseed

        btcrseed_cls = btcrseed.WalletEthereumValidator

        btcrseed_cls.set_securityWarningsFlag(_engine.disable_security_warnings)
        global normalize, hmac
        from unicodedata import normalize
        import hmac

        # Create a btcrseed.WalletBIP39 object which will do most of the work;
        # this also interactively prompts the user if not enough command-line options were included
        if addressdb_filename:
            from ..addressset import AddressSet
            print("Loading address database ...")
            hash160s = AddressSet.fromfile(open(addressdb_filename, "rb"))
        else:
            hash160s = None

        self.btcrseed_wallet = btcrseed_cls.create_from_params(
            mpk, addresses, address_limit, hash160s, path, is_performance)

        if is_performance and not mnemonic:
            mnemonic = "certain come keen collect slab gauge photo inside mechanic deny leader drop"
        self.btcrseed_wallet.config_mnemonic(mnemonic, lang)

        # Verify that the entered mnemonic is valid
        if not self.btcrseed_wallet.verify_mnemonic_syntax(btcrseed.mnemonic_ids_guess):
            error_exit("one or more words are missing from the mnemonic")
        skip_checksum = getattr(_engine.args, "skip_mnemonic_checksum", False)
        if not skip_checksum and not self.btcrseed_wallet._verify_checksum(btcrseed.mnemonic_ids_guess):
            error_exit("invalid mnemonic (the checksum is wrong)")
        # Either the checksum was verified or verification was skipped
        self.btcrseed_wallet._checksum_ratio = 1

        self._mnemonic = " ".join(btcrseed.mnemonic_ids_guess)

    def difficulty_info(self):
        return "2048 PBKDF2-SHA512 iterations + BLS Derivation"

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def return_verified_password_or_false(self, passwords):
        # Convert Unicode strings (lazily) to normalized UTF-8 bytestrings
        passwords = map(lambda p: normalize("NFKD", p).encode("utf_8", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):

            if self.btcrseed_wallet._verify_seed(mnemonic = self._mnemonic.split(" "), passphrase = password):
                return password.decode("utf_8", "replace"), count

        return False, count

############### Cadano Yoroi Wallet ###############

# @register_wallet_class - not a "registered" wallet since there are no wallet files nor extracts
class WalletYoroi(object):
    opencl_algo = -1
    # ~19k SHA-512 iterations per candidate: a moderate batch keeps the
    # per-launch latency reasonable while amortizing wrapper overhead.
    opencl_default_chunksize = 4096

    def __init__(self, master_password = None, is_performance = False):
        if is_performance:
            # Just use a test master password, a modified version of the one from the unit tests
            master_password = b'AA97F83D70BF83B32F8AC936AC32067653EE899979CCFDA67DFCBD535948C42A77DC' \
                              b'9E719BF4ECE7DEB18BA3CD86F53C5EC75DE2126346A791250EC09E570E8241EE4F84' \
                              b'0902CDFCBABC605ABFF30250BFF4903D0090AD1C645CEE4CDA53EA30BF419F4ECEA7' \
                              b'909306EAE4B671FA7EEE3C2F65BE1235DEA4433F20B97F7BB8933521C657C61BBE6C' \
                              b'031A7F1FEEF48C6978090ED009DD578A5382770A'

        self.master_password = master_password

        self.saltHex = master_password[:64]
        self.nonceHex = master_password[64:88]
        self.tagHex = master_password[88:120]
        self.ciphertextHex = master_password[120:]

        self.salt = binascii.unhexlify(self.saltHex)
        self.nonce = binascii.unhexlify(self.nonceHex)
        self.tag = binascii.unhexlify(self.tagHex)
        self.ciphertext = binascii.unhexlify(self.ciphertextHex)

        global emip3

        try:
            from lib.emip3 import emip3
        except Exception:
            exit(
                "\nERROR: Cannot load EMIP-3 module required for this wallet (Yoroi/Cardano)... Be sure to install all requirements with the command 'pip3 install -r requirements-full.txt', see https://btcrecover.readthedocs.io/en/latest/INSTALL/")

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        global emip3

        try:
            from lib.emip3 import emip3
        except Exception:
            exit(
                "\nERROR: Cannot load EMIP-3 module required for this wallet (Yoroi/Cardano)... Be sure to install all requirements with the command 'pip3 install -r requirements-full.txt', see https://btcrecover.readthedocs.io/en/latest/INSTALL/")

        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        return 260 #This is the approximate performanc on an i7-8750H (The large number of PBKDF2 iterations means this wallet type would get a major boost from GPU acceleration)

    def difficulty_info(self):
        return "19162 PBKDF2-SHA512 iterations + ChaCha20_Poly1305"

    def return_verified_password_or_false(self, mnemonic_ids_list): # Yoroi Cadano Wallet
        return self._return_verified_password_or_false_opencl(mnemonic_ids_list) if (self.opencl and not isinstance(self.opencl_algo,int)) \
          else self._return_verified_password_or_false_cpu(mnemonic_ids_list)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords): # Yoroi Cadano Wallet
        # Convert Unicode strings (lazily) to normalized UTF-8 bytestrings

        for count, password in enumerate(passwords, 1):
            try:
                emip3.decryptWithPassword(password.encode(), self.master_password)
                return password, count
            except ValueError: #ChaCha20_Poly1305 throws a value error if the password is incorrect
                pass

        return False, count

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_opencl(self, arg_passwords): # Yoroi Cardano Wallet

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        clResult = self.opencl_algo.cl_pbkdf2(self.opencl_context_pbkdf2_sha512, passwords, self.salt, 19162, 32)

        # This list is consumed, so recreated it and zip
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        results = zip(passwords, clResult)

        for count, (password, key) in enumerate(results, 1):
            try:
                cipher = chacha20_poly1305_new(key=key, nonce=self.nonce)
                plaintext = cipher.decrypt_and_verify(self.ciphertext, self.tag)
                return password.decode("utf_8", "replace"), count
            except ValueError:  # ChaCha20_Poly1305 throws a value error if the password is incorrect
                pass

        return False, count

