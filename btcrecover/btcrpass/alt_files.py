# alt_files.py -- btcrecover wallet classes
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

"""HodlHodl and Bither wallet-file password recovery.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### HodlHodl ###############

@register_wallet_class
class WalletHodlHodl(object):
    opencl_algo = -1

    # The OpenCL PBKDF2 kernel uses one work-item per password, so a launch of
    # only device.max_work_group_size (typically 1024) work items badly
    # under-utilises modern GPUs. Request a larger per-launch batch (global
    # work size may be any multiple of the local work-group size). Measured on
    # an RTX 5090 at 310000 iterations: batch 1024 ~160 p/s vs batch 32768
    # ~8,000-12,000 p/s.
    opencl_batch_size = 32768

    _using_extract = False

    # HodlHodl (https://hodlhodl.com) stores each user's BIP32 seed encrypted with a
    # client-side "payment password" using SJCL. The encrypted blob is a single ASCII
    # string:
    #
    #     ES1:<ciphertext_hex>:<salt_hex>:pbkdf2:<iterations>
    #
    #   * ciphertext_hex = 12-byte AES-GCM IV  ||  AES-128-GCM ciphertext  ||  16-byte GCM tag
    #   * salt_hex       = PBKDF2 salt (HodlHodl also sets it to HMAC-SHA256(password, seed)[:16])
    #
    # Key derivation:  aesKey = PBKDF2-HMAC-SHA256(password, salt, dkLen=16, iterations)
    # The iteration count is read from the blob (the public API docs show 10000, but the
    # current live site uses 310000), so do NOT hard-code it.
    # A wrong password simply fails AES-128-GCM authentication, so the GCM tag is a
    # self-contained password oracle with no false positives (unlike heuristic wallets).
    #
    # NOTE: unlike most btcrecover wallets, this blob is the *entire encrypted seed* -
    # recovering the password yields the actual signing key. It must be treated as
    # sensitive key material and never shared.
    _blob_re = re.compile(r"ES1:([0-9a-fA-F]+):([0-9a-fA-F]+):pbkdf2:([0-9]+)")

    def data_extract_id():
        return "hh"

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            data = wallet_file.read(MAX_WALLET_FILE_SIZE).decode("utf-8", "ignore")
        except Exception:
            return False
        return WalletHodlHodl._blob_re.search(data) is not None

    def __init__(self, iter_count, loading=False):
        assert loading, 'use load_from_* to create a ' + self.__class__.__name__
        pbkdf2_library_name = load_pbkdf2_library().__name__
        aes_library_name    = load_aes256_library().__name__
        if not hasattr(AES, "MODE_GCM"):
            error_exit("HodlHodl recovery requires PyCryptodome (for AES-GCM); the pure-python AES fallback is not supported")
        global normalize
        from unicodedata import normalize
        self._iter_count = iter_count
        self._passwords_per_second = 400000 if pbkdf2_library_name == "hashlib" else 100000
        self._passwords_per_second /= iter_count
        if aes_library_name != "Crypto" and self._passwords_per_second > 2000:
            self._passwords_per_second = 2000
        # Large OpenCL batches amortize the wrapper's per-launch overhead
        # (~20x on an RTX 5090); high-iteration wallets stay GPU-bound at
        # the small default so a found password isn't stuck behind a
        # multi-minute launch.
        if iter_count <= 20000:
            self.opencl_default_chunksize = 32768

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        load_pbkdf2_library(warnings=False)
        load_aes256_library(warnings=False)
        global normalize
        from unicodedata import normalize
        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        return max(int(round(self._passwords_per_second * seconds)), 1)

    # Build a wallet object from an "ES1:...:pbkdf2:<iterations>" blob (found anywhere in text)
    @classmethod
    def _from_blob(cls, blob_text):
        match = cls._blob_re.search(blob_text)
        if not match:
            raise ValueError("not a recognizable HodlHodl 'ES1:...:pbkdf2:<iterations>' encrypted-seed blob")
        ciphertext_field = binascii.unhexlify(match.group(1))
        salt             = binascii.unhexlify(match.group(2))
        iter_count       = int(match.group(3))
        if iter_count < 1:
            raise ValueError("HodlHodl blob has a non-positive PBKDF2 iteration count")
        # ciphertext_field must hold at least the 12-byte IV, >=1 byte of ciphertext, and the 16-byte tag
        if len(ciphertext_field) < 12 + 1 + 16:
            raise ValueError("HodlHodl ciphertext is too short to contain IV + data + GCM tag")
        self = cls(iter_count, loading=True)
        self.iv         = ciphertext_field[:12]
        self.ciphertext = ciphertext_field[12:-16]
        self.auth_tag   = ciphertext_field[-16:]
        self.salt       = salt
        return self

    # Load a HodlHodl encrypted-seed blob from a text file
    @classmethod
    def load_from_filename(cls, wallet_filename):
        with open(wallet_filename, "rb") as wallet_file:
            data = wallet_file.read(MAX_WALLET_FILE_SIZE).decode("utf-8", "ignore")
        return cls._from_blob(data)

    # Import an extracted HodlHodl blob. The extract carries the full encrypted seed
    # (there is no way to make it safe to share, unlike most other extract types); it
    # exists only so the recovery can be moved to another *trusted* machine.
    @classmethod
    def load_from_data_extract(cls, file_data):
        return cls._from_blob(file_data.decode("utf-8", "ignore"))

    def difficulty_info(self):
        return str(self._iter_count) + " PBKDF2-SHA256 iterations, AES-128-GCM"

    def return_verified_password_or_false(self, passwords):  # HodlHodl
        return self._return_verified_password_or_false_opencl(passwords) if (not isinstance(self.opencl_algo, int)) \
            else self._return_verified_password_or_false_cpu(passwords)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple:
    # if a password is correct return it, else return False for item 0; return a count of
    # passwords checked for item 1.
    def _return_verified_password_or_false_cpu(self, arg_passwords):  # HodlHodl
        # HodlHodl's browser client feeds the password to WebCrypto PBKDF2 as raw UTF-8
        # bytes (no Unicode normalization), so match that exactly.
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        for count, password in enumerate(passwords, 1):
            key = hashlib.pbkdf2_hmac("sha256", password, self.salt, self._iter_count, 16)  # 16 bytes => AES-128
            try:
                AES.new(key, AES.MODE_GCM, nonce=self.iv).decrypt_and_verify(self.ciphertext, self.auth_tag)
            except ValueError:
                continue  # GCM tag mismatch => wrong password
            # The GCM tag authenticates the password; return the match.
            return password.decode("utf_8", "replace"), count

        return False, count

    # This is the time-consuming function executed by worker thread(s). It returns a tuple:
    # if a password is correct return it, else return False for item 0; return a count of
    # passwords checked for item 1.
    def _return_verified_password_or_false_opencl(self, arg_passwords):  # HodlHodl
        # HodlHodl's browser client feeds the password to WebCrypto PBKDF2 as raw UTF-8
        # bytes (no Unicode normalization), so match that exactly.
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        # The kernel always computes whole 32-byte PBKDF2 blocks; cl_pbkdf2 truncates
        # the result to 16 bytes, which is an exact prefix of the hashlib output.
        clResult = self.opencl_algo.cl_pbkdf2(self.opencl_context_pbkdf2_sha256, passwords, self.salt, self._iter_count, 16)

        # This iterator is consumed by cl_pbkdf2, so recreate it and zip
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)
        results = zip(passwords, clResult)

        for count, (password, key) in enumerate(results, 1):
            try:
                AES.new(key, AES.MODE_GCM, nonce=self.iv).decrypt_and_verify(self.ciphertext, self.auth_tag)
            except ValueError:
                continue  # GCM tag mismatch => wrong password
            # The GCM tag authenticates the password; return the match.
            return password.decode("utf_8", "replace"), count

        return False, count

############### Bither ###############

@register_wallet_class
class WalletBither(object):
    opencl_algo = -1
    cuda_enabled = False

    def data_extract_id():
        return "bt"

    def passwords_per_seconds(self, seconds):
        return max(int(round(self._passwords_per_second * seconds)), 1)

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        wallet_header = wallet_file.read(16)
        # returns "maybe yes" or "definitely no" (mSIGNA wallets are also SQLite 3)
        if wallet_header[0:-1] == b'SQLite format 3' and wallet_header[-1] == 0:
            return None
        else:
            return False

    def __init__(self, loading = False):
        if not hashlib_ripemd160_available:
            print("Warning: Native RIPEMD160 not available via Hashlib, using Pure-Python (This will significantly reduce performance)")

        assert loading, 'use load_from_* to create a ' + self.__class__.__name__
        # loading crypto libraries is done in load_from_*

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        global pylibscrypt
        from lib import pylibscrypt

        load_aes256_library(warnings=False)
        self.__dict__ = state

    # Load a Bither wallet file (the part of it we need)
    @classmethod
    def load_from_filename(cls, wallet_filename):
        import sqlite3
        is_bitcoinj_compatible  = None
        e1 = None
        with contextlib.closing(sqlite3.connect(wallet_filename)) as wallet_conn:
            # Try to find an encrypted loose key first; they're faster to check
            try:
                wallet_cur = wallet_conn.execute("SELECT encrypt_private_key FROM addresses LIMIT 1")
                key_data   = wallet_cur.fetchone()
                if key_data:
                    key_data = key_data[0]
                    is_bitcoinj_compatible = True  # if found, the KDF & encryption are bitcoinj compatible
                else:
                    e1 = "no encrypted keys present in addresses table"
            except sqlite3.OperationalError as e:
                # Python unbinds an "except ... as" name when the block ends, so the
                # message must be copied out for the ValueError raised further below.
                e1 = str(e)
                if e1.startswith("no such table"):
                    key_data = None
                else: raise  # unexpected error

            if not key_data:
                # Newer wallets w/o loose keys have a password_seed table with a single row
                try:
                    wallet_cur = wallet_conn.execute("SELECT password_seed FROM password_seed LIMIT 1")
                    key_data   = wallet_cur.fetchone()
                except sqlite3.OperationalError as e2:
                    raise ValueError("Not a Bither wallet: {}, {}".format(e1, e2))  # it might be an mSIGNA wallet
                if not key_data:
                    error_exit("can't find an encrypted key or password seed in the Bither wallet")
                key_data = key_data[0]

        # Create a bitcoinj wallet (which loads required libraries); we may or may not actually use it
        from .bitcoinj import WalletBitcoinj  # deferred import; keeps registration order
        bitcoinj_wallet = WalletBitcoinj(loading=True)

        # key_data is forward-slash delimited; it contains an optional pubkey hash, an encrypted key, an IV, a salt
        # old Bither wallets used ":" as the delimiter
        key_data = key_data.split("/" if "/" in key_data else ":")
        pubkey_hash = key_data.pop(0) if len(key_data) == 4 else None
        if len(key_data) != 3:
            error_exit("unrecognized Bither encrypted key format (expected 3-4 slash-delimited elements, found {})"
                       .format(len(key_data)))
        (encrypted_key, iv, salt) = key_data
        encrypted_key = base64.b16decode(encrypted_key, casefold=True)

        # The first salt byte is optionally a flags byte
        salt = base64.b16decode(salt, casefold=True)
        if len(salt) == 9:
            flags = salt[0]
            salt  = salt[1:]
        else:
            flags = 1  # this is the is_compressed flag; if not present it defaults to compressed
            if len(salt) != 8:
                error_exit("unexpected salt length ({}) in Bither wallet".format(len(salt)))

        # Return a WalletBitcoinj object to do the work if it's compatible with one (it's faster)
        if is_bitcoinj_compatible:
            if len(encrypted_key) != 48:
                error_exit("unexpected encrypted key length in Bither wallet (expected 48, found {})"
                           .format(len(encrypted_key)))
            # only need the last 2 encrypted blocks (half of which is padding) plus the salt (don't need the iv)
            bitcoinj_wallet._part_encrypted_key = encrypted_key[-32:]
            bitcoinj_wallet._scrypt_salt = salt
            bitcoinj_wallet._scrypt_n    = 16384  # Bither hardcodes the rest
            bitcoinj_wallet._scrypt_r    = 8
            bitcoinj_wallet._scrypt_p    = 1
            return bitcoinj_wallet

        # Constuct and return a WalletBither object
        else:
            if not pubkey_hash:
                error_exit("pubkey hash160 not present in Bither password_seed")

            self = cls(loading=True)
            self._passwords_per_second = bitcoinj_wallet._passwords_per_second  # they're the same
            self._iv_encrypted_key     = base64.b16decode(iv, casefold=True) + encrypted_key
            self._salt                 = salt  # already hex decoded
            self._pubkey_hash160       = base64.b16decode(pubkey_hash, casefold=True)[1:]  # strip the bitcoin version byte
            self._is_compressed        = bool(flags & 1)  # 1 is the is_compressed flag
            return self

    # Import a Bither private key that was extracted by extract-bither-privkey.py
    @classmethod
    def load_from_data_extract(cls, privkey_data):
        assert len(privkey_data) == 40, "extract-bither-privkey.py only extracts keys from bitcoinj compatible wallets"
        from .bitcoinj import WalletBitcoinj  # deferred import; keeps registration order
        bitcoinj_wallet = WalletBitcoinj(loading=True)
        # The final 2 encrypted blocks
        bitcoinj_wallet._part_encrypted_key = privkey_data[:32]
        # The 8-byte salt and hardcoded scrypt parameters
        bitcoinj_wallet._scrypt_salt = privkey_data[32:]
        bitcoinj_wallet._scrypt_n    = 16384
        bitcoinj_wallet._scrypt_r    = 8
        bitcoinj_wallet._scrypt_p    = 1
        return bitcoinj_wallet

    def difficulty_info(self):
        return "scrypt N, r, p = 16384, 8, 1 + ECC"

    @property
    def cuda_cpu_only(self):
        # The scrypt parameters are hardcoded (N=16384, r=8, p=1), which the
        # CUDA sCrypt kernel (built for BIP38) handles natively.
        return False

    def cuda_suggest_batch(self):
        # Batch sizing for the CUDA probe/explicit path: the engine default
        # is BIP38's (N=2^14, p=8); Bither's scrypt is p=1.
        from btcrecover import cuda_scrypt
        return cuda_scrypt.suggest_batch(p=1, N=16384)

    def return_verified_password_or_false(self, passwords):  # Bither
        if self.cuda_enabled:
            return self._return_verified_password_or_false_cuda(passwords)
        return self._return_verified_password_or_false_cpu(passwords)

    def _return_verified_password_or_false_cuda(self, arg_passwords):  # Bither
        from btcrecover import cuda_scrypt

        # Convert strings to UTF-16BE bytestrings (same as the CPU path)
        passwords = [p.encode("utf_16_be", "ignore") for p in arg_passwords]
        try:
            derived_keys = cuda_scrypt.scrypt_batch(
                passwords, self._salt, 16384, 8, 1, 32)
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
        l_sha256             = hashlib.sha256
        hashlib_new          = hashlib.new
        iv_encrypted_key     = self._iv_encrypted_key  # 16-byte iv + encrypted_key

        for count, (password, derived_aeskey) in enumerate(zip(passwords, derived_keys), 1):
            # Decrypt and check if the last 16-byte block of iv_encrypted_key is valid PKCS7 padding
            privkey_end = l_aes256_cbc_decrypt(derived_aeskey, iv_encrypted_key[-32:-16], iv_encrypted_key[-16:])
            padding_len = privkey_end[-1]
            if not (1 <= padding_len <= 16 and privkey_end.endswith((chr(padding_len) * padding_len).encode())):
                continue
            privkey_end = privkey_end[:-padding_len]  # trim the padding

            # Decrypt the rest of the encrypted_key, derive its pubkey, and compare it to what's expected
            privkey = l_aes256_cbc_decrypt(derived_aeskey, iv_encrypted_key[:16], iv_encrypted_key[16:-16]) + privkey_end
            # privkey can be any size, but libsecp256k1 expects a 256-bit key < the group's order:
            privkey = int_to_bytes_padded( bytes_to_int(privkey) % GROUP_ORDER_INT )
            pubkey  = privkey_to_pubkey(privkey, compressed=self._is_compressed)
            # Compute the hash160 of the public key, and check for a match
            if ripemd160(l_sha256(pubkey).digest()) == self._pubkey_hash160:
                password = password.decode("utf_16_be", "replace")
                return password, count

        return False, count

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords): # Bither
        # pylibscrypt is normally (re)imported via __setstate__ in workers and
        # by the bitcoinj wallet in the parent; import it locally so this
        # method works in either.
        from lib import pylibscrypt
        # Copy a few globals into local for a small speed boost
        l_scrypt             = pylibscrypt.scrypt
        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        l_sha256             = hashlib.sha256
        hashlib_new          = hashlib.new
        iv_encrypted_key     = self._iv_encrypted_key  # 16-byte iv + encrypted_key
        salt                 = self._salt

        # Convert strings (lazily) to UTF-16BE bytestrings
        passwords = map(lambda p: p.encode("utf_16_be", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):
            derived_aeskey = l_scrypt(password, salt, 16384, 8, 1, 32)  # scrypt params are hardcoded except the salt

            # Decrypt and check if the last 16-byte block of iv_encrypted_key is valid PKCS7 padding
            privkey_end = l_aes256_cbc_decrypt(derived_aeskey, iv_encrypted_key[-32:-16], iv_encrypted_key[-16:])
            padding_len = privkey_end[-1]
            if not (1 <= padding_len <= 16 and privkey_end.endswith((chr(padding_len) * padding_len).encode())):
                continue
            privkey_end = privkey_end[:-padding_len]  # trim the padding

            # Decrypt the rest of the encrypted_key, derive its pubkey, and compare it to what's expected
            privkey = l_aes256_cbc_decrypt(derived_aeskey, iv_encrypted_key[:16], iv_encrypted_key[16:-16]) + privkey_end
            # privkey can be any size, but libsecp256k1 expects a 256-bit key < the group's order:
            privkey = int_to_bytes_padded( bytes_to_int(privkey) % GROUP_ORDER_INT )
            pubkey  = privkey_to_pubkey(privkey, compressed=self._is_compressed)
            # Compute the hash160 of the public key, and check for a match
            if ripemd160(l_sha256(pubkey).digest()) == self._pubkey_hash160:
                password = password.decode("utf_16_be", "replace")
                return password, count

        return False, count


