# bitcoinj.py -- btcrecover wallet classes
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

"""bitcoinj-family wallet files (bitcoinj, Coinomi, MultiBit HD, Android Spending PIN) and mSIGNA.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### bitcoinj ###############

# A namedtuple with the same attributes as the protobuf message object from bitcoinj_pb2
# (it's a global so that it's pickleable)
EncryptionParams = collections.namedtuple("EncryptionParams", "salt n r p")

@register_wallet_class
class WalletBitcoinj(object):
    opencl_algo = -1
    cuda_enabled = False
    _dump_privkeys_file = None

    def data_extract_id():
        return "bj"

    def passwords_per_seconds(self, seconds):
        passwords_per_second = self._passwords_per_second
        if hasattr(self, "_scrypt_n"):
            passwords_per_second /= self._scrypt_n / 16384  # scaled by default N
            passwords_per_second /= self._scrypt_r / 8      # scaled by default r
            passwords_per_second /= self._scrypt_p / 1      # scaled by default p
        return max(int(round(passwords_per_second * seconds)), 1)

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        if wallet_file.read(1) == b"\x0a":  # protobuf field number 1 of type length-delimited
            network_identifier_len = ord(wallet_file.read(1))
            if 1 <= network_identifier_len < 128:
                wallet_file.seek(2 + network_identifier_len)
                c = wallet_file.read(1)
                if c and c in b"\x12\x1a":   # field number 2 or 3 of type length-delimited
                    return True
        return False

    # From https://github.com/gurnec/decrypt_bitcoinj_seed
    @staticmethod
    def extract_mnemonic(pb_wallet, password = None):
        from .. import bitcoinj_pb2
        """extract and if necessary decrypt (w/scrypt) a BIP39 mnemonic from a bitcoinj wallet protobuf

        :param pb_wallet: a Wallet protobuf message
        :type pb_wallet: wallet_pb2.Wallet
        :param get_password_fn: a callback returning a password that's called iff one is required
        :type get_password_fn: function
        :return: the first BIP39 mnemonic found in the wallet or None if no password was entered when required
        :rtype: str
        """
        for key in pb_wallet.key:
            if key.type == bitcoinj_pb2.Key.DETERMINISTIC_MNEMONIC:

                if key.HasField('secret_bytes'):  # if not encrypted
                    return key.secret_bytes

                elif key.HasField('encrypted_data'):  # if encrypted (w/scrypt)
                    # Derive the encryption key
                    aes_key = pylibscrypt.scrypt(
                        password,
                        pb_wallet.encryption_parameters.salt,
                        pb_wallet.encryption_parameters.n,
                        pb_wallet.encryption_parameters.r,
                        pb_wallet.encryption_parameters.p,
                        32)

                    # Decrypt the mnemonic
                    ciphertext = key.encrypted_data.encrypted_private_key
                    iv = key.encrypted_data.initialisation_vector
                    return _engine.aes256_cbc_decrypt(aes_key, iv, ciphertext).decode().replace("\\t", "")

        else:  # if the loop exists normally, no mnemonic was found
            raise ValueError('no BIP39 mnemonic found')

    def __init__(self, loading = False):
        assert loading, 'use load_from_* to create a ' + self.__class__.__name__
        global pylibscrypt
        import lib.pylibscrypt as pylibscrypt
        # This is the base estimate for the scrypt N,r,p defaults of 16384,8,1
        if not pylibscrypt._done:
            print("Warning: can't find an scrypt library, performance will be severely degraded", file=sys.stderr)
            self._passwords_per_second = 0.03
        else:
            self._passwords_per_second = 14
        load_aes256_library()

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        global pylibscrypt
        import lib.pylibscrypt as pylibscrypt
        load_aes256_library(warnings=False)
        self.__dict__ = state

    # Load a bitcoinj wallet file (the part of it we need)
    @classmethod
    def load_from_filename(cls, wallet_filename):
        with open(wallet_filename, "rb") as wallet_file:
            filedata = wallet_file.read(MAX_WALLET_FILE_SIZE)  # up to 64M, typical size is a few k
        return cls._load_from_filedata(filedata, filename=wallet_filename)

    @classmethod
    def _load_from_filedata(cls, filedata, filename=None):
        try:
            from .. import bitcoinj_pb2
        except ModuleNotFoundError:
            raise ValueError(
                "Cannot load protobuf module, unable to process this bitcoinj wallet."
                " Install protobuf with: pip3 install protobuf"
                " (see https://btcrecover.readthedocs.io/en/latest/INSTALL/)")

        pb_wallet = bitcoinj_pb2.Wallet()
        pb_wallet.ParseFromString(bytes(filedata))

        if pb_wallet.encryption_type == bitcoinj_pb2.Wallet.UNENCRYPTED:
            if filename:
                print("\nWallet Not Encrypted (File: {})".format(filename))
            else:
                print("\nWallet Not Encrypted")
            print("Contains the following Private Keys:")
            for key in pb_wallet.key:
                from lib.cashaddress import base58
                privkey_wif = base58.b58encode_check(bytes([0x80]) + key.secret_bytes + bytes([0x1]))
                print(privkey_wif)
            print()
            raise ValueError("bitcoinj wallet is not encrypted")
        if pb_wallet.encryption_type != bitcoinj_pb2.Wallet.ENCRYPTED_SCRYPT_AES:
            raise NotImplementedError("Unsupported bitcoinj encryption type "+str(pb_wallet.encryption_type))
        if not pb_wallet.HasField("encryption_parameters"):
            raise ValueError("bitcoinj wallet is missing its scrypt encryption parameters")

        for key in pb_wallet.key:
            if  key.type in (bitcoinj_pb2.Key.ENCRYPTED_SCRYPT_AES, bitcoinj_pb2.Key.DETERMINISTIC_KEY) and key.HasField("encrypted_data"):
                encrypted_len = len(key.encrypted_data.encrypted_private_key)
                if encrypted_len == 48:
                    # only need the final 2 encrypted blocks (half of it padding) plus the scrypt parameters
                    self = cls(loading=True)
                    self._part_encrypted_key = key.encrypted_data.encrypted_private_key[-32:]
                    self._scrypt_salt = pb_wallet.encryption_parameters.salt
                    self._scrypt_n    = pb_wallet.encryption_parameters.n
                    self._scrypt_r    = pb_wallet.encryption_parameters.r
                    self._scrypt_p    = pb_wallet.encryption_parameters.p
                    self.pb_wallet_filedata = filedata
                    return self
                if filename:
                    print("Warning: {} - ignoring encrypted key of unexpected length ({})".format(filename, encrypted_len), file=sys.stderr)
                else:
                    print("Warning: ignoring encrypted key of unexpected length ("+str(encrypted_len)+")", file=sys.stderr)

        raise ValueError("No encrypted keys found in bitcoinj wallet")

    # Import a bitcoinj private key that was extracted by extract-bitcoinj-privkey.py
    @classmethod
    def load_from_data_extract(cls, privkey_data):
        self = cls(loading=True)
        # The final 2 encrypted blocks
        self._part_encrypted_key = privkey_data[:32]
        # The scrypt parameters
        self._scrypt_salt = privkey_data[32:40]
        (self._scrypt_n, self._scrypt_r, self._scrypt_p) = struct.unpack(b"< I H H", privkey_data[40:])
        return self

    def difficulty_info(self):
        return "scrypt N, r, p = {}, {}, {}".format(self._scrypt_n, self._scrypt_r, self._scrypt_p)

    @wallet_dump.reports_errors
    def dump_privkeys(self, derived_key):
        from .. import bitcoinj_pb2
        pb_wallet = bitcoinj_pb2.Wallet()
        pb_wallet.ParseFromString(bytes(self.pb_wallet_filedata))
        
        from lib.cashaddress import base58
        with open(self._dump_privkeys_file, 'a', encoding="utf_8") as logfile:
            for key in pb_wallet.key:
                privkey = _engine.aes256_cbc_decrypt(derived_key, key.encrypted_data.initialisation_vector,
                                               key.encrypted_data.encrypted_private_key)[:32]
                privkey_wif = base58.b58encode_check(bytes([0x80]) + privkey + bytes([0x1]))
                logfile.write(privkey_wif + "\n")

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    @property
    def cuda_cpu_only(self):
        # The CUDA sCrypt kernel (built for BIP38) fixes r=8 and takes N and p
        # as parameters, which fits the usual bitcoinj parameters exactly;
        # wallets with hand-edited protobuf parameters stay on the CPU.
        return getattr(self, "_scrypt_r", 8) != 8

    def cuda_suggest_batch(self):
        # Batch sizing for the CUDA probe/explicit path: the engine default
        # is BIP38's (N=2^14, p=8); bitcoinj wallets carry their own N/p.
        from btcrecover import cuda_scrypt
        return cuda_scrypt.suggest_batch(p=self._scrypt_p, N=self._scrypt_n)

    def return_verified_password_or_false(self, passwords):  # Bitcoinj
        if self.cuda_enabled:
            return self._return_verified_password_or_false_cuda(passwords)
        return self._return_verified_password_or_false_cpu(passwords)

    def _return_verified_password_or_false_cuda(self, arg_passwords):  # Bitcoinj
        from btcrecover import cuda_scrypt

        # Convert strings to UTF-16BE bytestrings (same as the CPU path)
        passwords = [p.encode("utf_16_be", "ignore") for p in arg_passwords]
        try:
            derived_keys = cuda_scrypt.scrypt_batch(
                passwords, self._scrypt_salt, self._scrypt_n, self._scrypt_r,
                self._scrypt_p, 32)
        except Exception as e:
            # CUDA can fail mid-run (VRAM pressure, driver fault, NVRTC
            # issue). Degrade to CPU for this batch instead of crashing a
            # long recovery; after repeated failures, stop using CUDA.
            self._cuda_failures = getattr(self, "_cuda_failures", 0) + 1
            print(f"Warning: CUDA sCrypt failed ({type(e).__name__}: {e}), "
                  "falling back to CPU", file=sys.stderr)
            if self._cuda_failures >= 3:
                print("Warning: too many CUDA failures; disabling CUDA for "
                      "the rest of this run", file=sys.stderr)
                self.cuda_enabled = False
            return self._return_verified_password_or_false_cpu(arg_passwords)

        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        part_encrypted_key   = self._part_encrypted_key
        for count, (password, derived_key) in enumerate(zip(passwords, derived_keys), 1):
            part_key = l_aes256_cbc_decrypt(derived_key, part_encrypted_key[:16],
                                            part_encrypted_key[16:])
            # If the last block (bytes 16-31) of part_encrypted_key is all padding, we've found it
            if part_key == b"\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10":
                password = password.decode("utf_16_be", "replace")
                if self._dump_privkeys_file:
                    self.dump_privkeys(derived_key)

                return password, count

        return False, count

    def _return_verified_password_or_false_cpu(self, passwords): # Bitcoinj
        # Copy a few globals into local for a small speed boost
        l_scrypt             = pylibscrypt.scrypt
        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        part_encrypted_key   = self._part_encrypted_key
        scrypt_salt          = self._scrypt_salt
        scrypt_n             = self._scrypt_n
        scrypt_r             = self._scrypt_r
        scrypt_p             = self._scrypt_p


        # Convert strings (lazily) to UTF-16BE bytestrings
        passwords = map(lambda p: p.encode("utf_16_be", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):
            derived_key = l_scrypt(password, scrypt_salt, scrypt_n, scrypt_r, scrypt_p, 32)
            part_key    = l_aes256_cbc_decrypt(derived_key, part_encrypted_key[:16], part_encrypted_key[16:])
            # If the last block (bytes 16-31) of part_encrypted_key is all padding, we've found it
            if part_key == b"\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10":
                password = password.decode("utf_16_be", "replace")
                if self._dump_privkeys_file:
                    self.dump_privkeys(derived_key)

                return password, count

        return False, count



############### Coinomi ###############

# A namedtuple with the same attributes as the protobuf message object from coinomi_pb2
# (it's a global so that it's pickleable)
EncryptionParams = collections.namedtuple("EncryptionParams", "salt n r p")

@register_wallet_class
class WalletCoinomi(WalletBitcoinj):
    opencl_algo = -1
    _using_extract = False
    _dump_privkeys_file = None

    def data_extract_id():
        return "cn"

    # This just dumps the wallet private keys
    @wallet_dump.reports_errors
    def dump_privkeys(self, derived_key):
        with open(self._dump_privkeys_file, 'a', encoding="utf_8") as logfile:
            logfile.write("Private Keys (BIP39 seed and BIP32 Root Key) are below...\n")
            mnemonic = _engine.aes256_cbc_decrypt(derived_key, self._mnemonic_iv, self._mnemonic)
            mnemonic = mnemonic.decode()[:-1]
            if mnemonic[-2:-1] != b'\x0c':
                mnemonic = mnemonic.replace('\x0c', "") + " (BIP39 Passphrase In Use, if you don't have it use BIP32 root key to recover wallet)"

            logfile.write("BIP39 Mnemonic: " + mnemonic + "\n")
            master_key = _engine.aes256_cbc_decrypt(derived_key, self._masterkey_encrypted_iv, self._masterkey_encrypted)
            from lib.cashaddress import convert, base58
            xprv = base58.b58encode_check(
                b'\x04\x88\xad\xe4\x00\x00\x00\x00\x00\x00\x00\x00\x00' + self._masterkey_chaincode + b'\x00' + master_key[
                                                                                                                :-16])
            logfile.write("\nBIP32 Root Key: " + xprv)

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        if wallet_file.read(1) == b'\x08':  # protobuf field number 1 of type length-delimited
            wallet_file.read(1)
            if wallet_file.read(1) == b'\x12':
                try:
                    from .. import coinomi_pb2
                except ModuleNotFoundError:
                    return False

                try:
                    wallet_file.seek(0)
                    pb_wallet = coinomi_pb2.Wallet()
                    pb_wallet.ParseFromString(bytes(wallet_file.read()))
                    pockets = pb_wallet.pockets  # Pockets is a fairly unique coinomi key... #This will certainly fail on non-coinomi protobuf wallets in Python 3.9+
                    return True
                except:
                    pass

        return False

    @classmethod
    def _load_from_filedata(cls, filedata, filename=None):
        try:
            from .. import coinomi_pb2
        except ModuleNotFoundError:
            raise ValueError(
                "Cannot load protobuf module, unable to process this Coinomi wallet."
                " Install protobuf with: pip3 install protobuf"
                " (see https://btcrecover.readthedocs.io/en/latest/INSTALL/)")

        pb_wallet = coinomi_pb2.Wallet()
        pb_wallet.ParseFromString(bytes(filedata))
        if pb_wallet.encryption_type == coinomi_pb2.Wallet.UNENCRYPTED:
            raise ValueError("Coinomi wallet is not encrypted" + (f" ({filename})" if filename else ""))
        if pb_wallet.encryption_type != coinomi_pb2.Wallet.ENCRYPTED_SCRYPT_AES:
            raise NotImplementedError("Unsupported Coinomi wallet encryption type "+str(pb_wallet.encryption_type))
        if not pb_wallet.HasField("encryption_parameters"):
            raise ValueError("Coinomi wallet is missing its scrypt encryption parameters")

        # only need the final 2 encrypted blocks (half of it padding) plus the scrypt parameters
        self = cls(loading=True)
        self._encrypted_masterkey_part = pb_wallet.master_key.encrypted_data.encrypted_private_key[-32:]
        self._scrypt_salt = pb_wallet.encryption_parameters.salt
        self._scrypt_n    = pb_wallet.encryption_parameters.n
        self._scrypt_r    = pb_wallet.encryption_parameters.r
        self._scrypt_p    = pb_wallet.encryption_parameters.p
        self._mnemonic = pb_wallet.seed.encrypted_data.encrypted_private_key
        self._mnemonic_iv = pb_wallet.seed.encrypted_data.initialisation_vector
        self._masterkey_encrypted = pb_wallet.master_key.encrypted_data.encrypted_private_key
        self._masterkey_encrypted_iv = pb_wallet.master_key.encrypted_data.initialisation_vector
        self._masterkey_chaincode = pb_wallet.master_key.deterministic_key.chain_code
        self._masterkey_pubkey = pb_wallet.master_key.public_key
        return self

    # Import a bitcoinj private key that was extracted by extract-bitcoinj-privkey.py
    @classmethod
    def load_from_data_extract(cls, privkey_data):
        self = cls(loading=True)
        # The final 2 encrypted blocks
        self._encrypted_masterkey_part = privkey_data[:32]
        # The scrypt parameters
        self._scrypt_salt = privkey_data[32:40]
        (self._scrypt_n, self._scrypt_r, self._scrypt_p) = struct.unpack(b"< I H H", privkey_data[40:])
        self._using_extract = True
        return self

    def difficulty_info(self):
        return "scrypt N, r, p = {}, {}, {}".format(self._scrypt_n, self._scrypt_r, self._scrypt_p)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def return_verified_password_or_false(self, passwords):  # Coinomi
        if self.cuda_enabled:
            return self._return_verified_password_or_false_cuda(passwords)
        return self._return_verified_password_or_false_cpu(passwords)

    def _return_verified_password_or_false_cuda(self, arg_passwords):  # Coinomi
        from btcrecover import cuda_scrypt

        # Convert strings to UTF-16BE bytestrings (same as the CPU path)
        passwords = [p.encode("utf_16_be", "ignore") for p in arg_passwords]
        try:
            derived_keys = cuda_scrypt.scrypt_batch(
                passwords, self._scrypt_salt, self._scrypt_n, self._scrypt_r,
                self._scrypt_p, 32)
        except Exception as e:
            # CUDA can fail mid-run (VRAM pressure, driver fault, NVRTC
            # issue). Degrade to CPU for this batch instead of crashing a
            # long recovery; after repeated failures, stop using CUDA.
            self._cuda_failures = getattr(self, "_cuda_failures", 0) + 1
            print(f"Warning: CUDA sCrypt failed ({type(e).__name__}: {e}), "
                  "falling back to CPU", file=sys.stderr)
            if self._cuda_failures >= 3:
                print("Warning: too many CUDA failures; disabling CUDA for "
                      "the rest of this run", file=sys.stderr)
                self.cuda_enabled = False
            return self._return_verified_password_or_false_cpu(arg_passwords)

        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        encrypted_masterkey_part = self._encrypted_masterkey_part
        for count, (password, derived_key) in enumerate(zip(passwords, derived_keys), 1):
            part_key = l_aes256_cbc_decrypt(derived_key, encrypted_masterkey_part[:16],
                                            encrypted_masterkey_part[16:])

            # If the last block (bytes 16-31) of part_encrypted_key is all padding, we've found it
            if part_key == b"\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10":
                if not self._using_extract and self._dump_privkeys_file:
                    self.dump_privkeys(derived_key)

                password = password.decode("utf_16_be", "replace")
                return password, count

        return False, count

    def _return_verified_password_or_false_cpu(self, passwords): # Bitcoinj
        # Copy a few globals into local for a small speed boost
        l_scrypt             = pylibscrypt.scrypt
        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        _encrypted_masterkey_part   = self._encrypted_masterkey_part
        scrypt_salt          = self._scrypt_salt
        scrypt_n             = self._scrypt_n
        scrypt_r             = self._scrypt_r
        scrypt_p             = self._scrypt_p

        # Convert strings (lazily) to UTF-16BE bytestrings
        passwords = map(lambda p: p.encode("utf_16_be", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):
            derived_key = l_scrypt(password, scrypt_salt, scrypt_n, scrypt_r, scrypt_p, 32)
            part_key    = l_aes256_cbc_decrypt(derived_key, _encrypted_masterkey_part[:16], _encrypted_masterkey_part[16:])

            # If the last block (bytes 16-31) of part_encrypted_key is all padding, we've found it
            if part_key == b"\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10":
                if not self._using_extract and self._dump_privkeys_file:
                    self.dump_privkeys(derived_key)

                password = password.decode("utf_16_be", "replace")
                return password, count

        return False, count


############### MultiBit HD ###############

@register_wallet_class
class WalletMultiBitHD(WalletBitcoinj):
    _dump_privkeys_file = None

    def data_extract_id():
        return "m5"
    # id "m2", which *only* supported MultiBit HD prior to v0.5.0 ("m5" supports
    # both before and after), is no longer supported as of btcrecover version 0.15.7

    # This just dumps the wallet private keys
    @wallet_dump.reports_errors
    def dump_privkeys(self, derived_key, password):
        with open(self._dump_privkeys_file, 'a', encoding="utf_8") as logfile:
            decrypted_data = _engine.aes256_cbc_decrypt(derived_key, self._iv, self._encrypted_data)
            padding_len = decrypted_data[-1]

            from .. import bitcoinj_pb2
            pb_wallet = bitcoinj_pb2.Wallet()
            pb_wallet.ParseFromString(bytes(decrypted_data[:-padding_len]))
            mnemonic = WalletBitcoinj.extract_mnemonic(pb_wallet, password)
            logfile.write("BIP39 Seed: " + mnemonic)

    @staticmethod
    def is_wallet_file(wallet_file): return None  # there's no easy way to check this

    # Load a MultiBit HD wallet file (the part of it we need)
    @classmethod
    def load_from_filename(cls, wallet_filename):
        # MultiBit HD wallet files look like completely random bytes, so we
        # require that its name remain unchanged in order to "detect" it
        if os.path.basename(wallet_filename) != "mbhd.wallet.aes":
            raise ValueError("MultiBit HD wallet files must be named mbhd.wallet.aes")

        with open(wallet_filename, "rb") as wallet_file:
            encrypted_data = wallet_file.read()
            if len(encrypted_data) < 32:
                raise ValueError("MultiBit HD wallet files must be at least 32 bytes long")

        # The likelihood of of finding a valid encrypted MultiBit HD wallet whose first 16,384
        # bytes have less than 7.8 bits of entropy per byte is... too small for me to figure out
        entropy_bits = est_entropy_bits(encrypted_data)
        if entropy_bits < 7.8:
            raise ValueError("Doesn't look random enough to be an encrypted MultiBit HD wallet (only {:.1f} bits of entropy per byte)".format(entropy_bits))

        self = cls(loading=True)
        self._iv                   = encrypted_data[:16]    # the AES initialization vector (v0.5.0+)
        self._encrypted_block_iv   = encrypted_data[16:32]  # the first 16-byte encrypted block (v0.5.0+)
        self._encrypted_block_noiv = encrypted_data[:16]    # the first 16-byte encrypted block w/hardcoded IV (< v0.5.0)
        self._encrypted_data = encrypted_data[16:]  # Encrypted Data
        self._encrypted_data_noiv = encrypted_data  # Encrypted Data w/hardcoded IV (< v0.5.0)
        return self

    # Import a MultiBit HD encrypted block that was extracted by extract-multibit-hd-data.py
    @classmethod
    def load_from_data_extract(cls, file_data):
        self = cls(loading=True)
        assert len(file_data) == 32
        self._iv                   = file_data[:16]  # the AES initialization vector (v0.5.0+)
        self._encrypted_block_iv   = file_data[16:]  # the first 16-byte encrypted block (v0.5.0+)
        self._encrypted_block_noiv = file_data[:16]  # the first 16-byte encrypted block w/hardcoded IV (< v0.5.0)
        return self

    def difficulty_info(self):
        return "scrypt N, r, p = 16384, 8, 1"

    def cuda_suggest_batch(self):
        # scrypt parameters are hardcoded here (not read from the wallet)
        from btcrecover import cuda_scrypt
        return cuda_scrypt.suggest_batch(p=1, N=16384)

    def return_verified_password_or_false(self, passwords):  # MultibitHD
        if self.cuda_enabled:
            return self._return_verified_password_or_false_cuda(passwords)
        return self._return_verified_password_or_false_cpu(passwords)

    def _return_verified_password_or_false_cuda(self, arg_passwords):  # MultibitHD
        from btcrecover import cuda_scrypt

        # Convert strings to UTF-16BE bytestrings (same as the CPU path)
        passwords = [p.encode("utf_16_be", "ignore") for p in arg_passwords]
        try:
            derived_keys = cuda_scrypt.scrypt_batch(
                passwords, b'\x35\x51\x03\x80\x75\xa3\xb0\xc5', 16384, 8, 1, 32)
        except Exception as e:
            # CUDA can fail mid-run (VRAM pressure, driver fault, NVRTC
            # issue). Degrade to CPU for this batch instead of crashing a
            # long recovery; after repeated failures, stop using CUDA.
            self._cuda_failures = getattr(self, "_cuda_failures", 0) + 1
            print(f"Warning: CUDA sCrypt failed ({type(e).__name__}: {e}), "
                  "falling back to CPU", file=sys.stderr)
            if self._cuda_failures >= 3:
                print("Warning: too many CUDA failures; disabling CUDA for "
                      "the rest of this run", file=sys.stderr)
                self.cuda_enabled = False
            return self._return_verified_password_or_false_cpu(arg_passwords)

        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        iv                   = self._iv
        encrypted_block_iv   = self._encrypted_block_iv
        encrypted_block_noiv = self._encrypted_block_noiv

        for count, (password, derived_key) in enumerate(zip(passwords, derived_keys), 1):
            block_iv    = l_aes256_cbc_decrypt(derived_key, iv, encrypted_block_iv)         # v0.5.0+
            block_noiv  = l_aes256_cbc_decrypt(                                             # < v0.5.0
                derived_key,
                b'\xa3\x44\x39\x1f\x53\x83\x11\xb3\x29\x54\x86\x16\xc4\x89\x72\x3e',        # the hardcoded iv
                encrypted_block_noiv)
            #
            # Does it look like a bitcoinj protobuf file?
            # (there's a 1 in 2 trillion chance this hits but the password is wrong)
            for block in (block_iv, block_noiv):
                if block[2:6] == b"org." and block[0] == 10 and block[1] < 128:
                    if self._dump_privkeys_file:
                        self.dump_privkeys(derived_key, password)

                    password = password.decode("utf_16_be", "replace")
                    return password, count

        return False, count

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords): # MultibitHD
        # Copy a few globals into local for a small speed boost
        l_scrypt             = pylibscrypt.scrypt
        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        iv                   = self._iv
        encrypted_block_iv   = self._encrypted_block_iv
        encrypted_block_noiv = self._encrypted_block_noiv

        # Convert strings (lazily) to UTF-16BE bytestrings
        passwords = map(lambda p: p.encode("utf_16_be", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):
            derived_key = l_scrypt(password, b'\x35\x51\x03\x80\x75\xa3\xb0\xc5', olen=32)  # w/a hardcoded salt
            block_iv    = l_aes256_cbc_decrypt(derived_key, iv, encrypted_block_iv)         # v0.5.0+
            block_noiv  = l_aes256_cbc_decrypt(                                             # < v0.5.0
                derived_key,
                b'\xa3\x44\x39\x1f\x53\x83\x11\xb3\x29\x54\x86\x16\xc4\x89\x72\x3e',        # the hardcoded iv
                encrypted_block_noiv)
            #
            # Does it look like a bitcoinj protobuf file?
            # (there's a 1 in 2 trillion chance this hits but the password is wrong)
            for block in (block_iv, block_noiv):
                if block[2:6] == b"org." and block[0] == 10 and block[1] < 128:
                    if self._dump_privkeys_file:
                        self.dump_privkeys(derived_key, password)

                    password = password.decode("utf_16_be", "replace")
                    return password, count

        return False, count


############### Android Spending PIN ###############

# don't @register_wallet_class -- it's never auto-detected and never used for a --data-extract
class WalletAndroidSpendingPIN(WalletBitcoinj):

    # Decrypt a Bitcoin Wallet for Android/BlackBerry backup into a standard bitcoinj wallet, and load it
    @classmethod
    def load_from_filename(cls, wallet_filename, password = None, force_purepython = False):
        with open(wallet_filename, "rb") as wallet_file:
            # If we're given an unencrypted backup, just return a WalletBitcoinj
            if WalletBitcoinj.is_wallet_file(wallet_file):
                wallet_file.close()
                return WalletBitcoinj.load_from_filename(wallet_filename)

            wallet_file.seek(0)
            data = wallet_file.read(MAX_WALLET_FILE_SIZE)  # up to 64M, typical size is a few k

        data = data.replace(b"\r", b"").replace(b"\n", b"")
        data = base64.b64decode(data)
        if not data.startswith(b"Salted__"):
            raise ValueError("Not a Bitcoin Wallet for Android/BlackBerry encrypted backup (missing 'Salted__')")
        if len(data) < 32:
            raise EOFError  ("Expected at least 32 bytes of decoded data in the encrypted backup file")
        if len(data) % 16 != 0:
            raise ValueError("Not a valid Bitcoin Wallet for Android/BlackBerry encrypted backup (size not divisible by 16)")
        salt = data[8:16]
        data = data[16:]

        if not password:
            password = prompt_unicode_password(
                "Please enter the password for the Bitcoin Wallet for Android/BlackBerry backup: ",
                "encrypted Bitcoin Wallet for Android/BlackBerry backups must be decrypted before searching for the PIN")
        # Convert Unicode string to a UTF-16 bytestring, truncating each code unit to 8 bits
        password = password.encode("utf_16_le", "ignore")[::2]

        # Decrypt the backup file (OpenSSL style)
        load_aes256_library(force_purepython)
        salted = password + salt
        key1   = hashlib.md5(salted).digest()
        key2   = hashlib.md5(key1 + salted).digest()
        iv     = hashlib.md5(key2 + salted).digest()
        data   = _engine.aes256_cbc_decrypt(key1 + key2, iv, data)
        #from cStringIO import StringIO
        if not WalletBitcoinj.is_wallet_file(io.BytesIO(data[:100])):
            error_exit("can't decrypt wallet (wrong password?)")
        # Validate and remove the PKCS7 padding
        padding_len = data[-1]
        if not (1 <= padding_len <= 16 and data.endswith((chr(padding_len) * padding_len).encode())):
            error_exit("can't decrypt wallet, invalid padding (wrong password?)")

        return cls._load_from_filedata(data[:-padding_len])  # WalletBitcoinj._load_from_filedata() parses the bitcoinj wallet


############### mSIGNA ###############

@register_wallet_class
class WalletMsigna(object):
    opencl_algo = -1

    def data_extract_id():
        return "ms"

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        # returns "maybe yes" or "definitely no" (Bither wallets are also SQLite 3)
        return None if wallet_file.read(16) == b"SQLite format 3\0" else False

    def __init__(self, loading = False):
        assert loading, 'use load_from_* to create a ' + self.__class__.__name__
        aes_library_name = load_aes256_library().__name__
        self._passwords_per_second = 50000 if aes_library_name == "Crypto" else 5000

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        load_aes256_library(warnings=False)
        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        return max(int(round(self._passwords_per_second * seconds)), 1)

    # Load an encrypted privkey and salt from the specified keychain given a filename of an mSIGNA vault
    @classmethod
    def load_from_filename(cls, wallet_filename):
        # Find the one keychain to test passwords against or exit trying
        import sqlite3
        with contextlib.closing(sqlite3.connect(wallet_filename)) as wallet_conn:
            wallet_conn.row_factory = sqlite3.Row
            select = "SELECT * FROM Keychain"
            try:
                # _engine.args may be absent entirely (library use), or present but without
                # msigna_keychain (unit tests, or another wallet type's arg parse).
                msigna_keychain = getattr(getattr(_engine, "args", None), "msigna_keychain", None)
                if msigna_keychain:
                    wallet_cur = wallet_conn.execute(select + " WHERE name LIKE '%' || ? || '%'", (msigna_keychain,))
                else:
                    wallet_cur = wallet_conn.execute(select)
            except sqlite3.OperationalError as e:
                if str(e).startswith("no such table"):
                    raise ValueError("Not an mSIGNA wallet: " + str(e))  # it might be a Bither or Bitcoin Core wallet
                else:
                    raise# unexpected error
            keychain = wallet_cur.fetchone()
            if not keychain:
                error_exit("no such keychain found in the mSIGNA vault")
            keychain_extra = wallet_cur.fetchone()
            if keychain_extra:
                print("Multiple matching keychains found in the mSIGNA vault:", file=sys.stderr)
                print("  ", keychain["name"])
                print("  ", keychain_extra["name"])
                for keychain_extra in wallet_cur:
                    print("  ", keychain_extra["name"])
                error_exit("use --msigna-keychain NAME to specify a specific keychain")

        privkey_ciphertext = keychain["privkey_ciphertext"]
        if len(privkey_ciphertext) == 32:
            error_exit("mSIGNA keychain '"+keychain["name"]+"' is not encrypted")
        if len(privkey_ciphertext) != 48:
            error_exit("mSIGNA keychain '"+keychain["name"]+"' has an unexpected privkey length")

        # only need the final 2 encrypted blocks (half of which is padding) plus the salt
        self = cls(loading=True)
        self._part_encrypted_privkey = privkey_ciphertext[-32:]
        self._salt                   = struct.pack("< q", keychain["privkey_salt"])
        return self

    # Import an encrypted privkey and salt that was extracted by extract-msigna-privkey.py
    @classmethod
    def load_from_data_extract(cls, privkey_data):
        self = cls(loading=True)
        self._part_encrypted_privkey = privkey_data[:32]
        self._salt                   = privkey_data[32:]
        return self

    def difficulty_info(self):
        return "2 SHA-256 iterations"

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def return_verified_password_or_false(self, passwords): #mSIGNA
        # Copy some vars into local for a small speed boost
        l_sha1                 = hashlib.sha1
        l_sha256               = hashlib.sha256
        part_encrypted_privkey = self._part_encrypted_privkey
        salt                   = self._salt

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):
            password_hashed = l_sha256(l_sha256(password).digest()).digest()  # mSIGNA does this first
            #
            # mSIGNA's remaining KDF is OpenSSL's EVP_BytesToKey using SHA1 and an iteration count of
            # 5. The EVP_BytesToKey outer loop is unrolled with two iterations below which produces
            # 320 bits (2x SHA1's output) which is > 32 bytes (what's needed for the AES-256 key)
            derived_part1 = password_hashed + salt
            for i in range(5):  # 5 is mSIGNA's hard coded iteration count
                derived_part1 = l_sha1(derived_part1).digest()
            derived_part2 = derived_part1 + password_hashed + salt
            for i in range(5):
                derived_part2 = l_sha1(derived_part2).digest()
            #
            part_privkey = _engine.aes256_cbc_decrypt(derived_part1 + derived_part2[:12], part_encrypted_privkey[:16], part_encrypted_privkey[16:])
            #
            # If the last block (bytes 16-31) of part_encrypted_privkey is all padding, we've found it
            if part_privkey == b"\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10":
                return password.decode("utf_8", "replace"), count

        return False, count


