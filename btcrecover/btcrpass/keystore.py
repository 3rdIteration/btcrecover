# keystore.py -- btcrecover wallet classes
#
# This file is part of btcrecover.
#
# btcrecover is free software: you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version
# 8 of the License, or (at your option) any later version.
#
# btcrecover is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see http://www.gnu.org/licenses/

"""Ethereum UTC keystore and Imtoken keystore files.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403
import timeit

############### Ethereum UTC Keystore ###############

@register_wallet_class
class WalletEthKeystore(object):
    opencl_algo = -1
    cuda_enabled = False

    _dump_privkeys_file = None

    # This just dumps the wallet private keys
    @wallet_dump.reports_errors
    def dump_privkeys(self, correct_password):
        with open(self._dump_privkeys_file, 'a', encoding="utf_8") as logfile:
            logfile.write("Private Keys (For copy/paste) are below...\n")
            key = eth_keyfile.decode_keyfile_json(self.wallet_json, correct_password)
            logfile.write("0x" + key.hex())

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            walletdata = wallet_file.read()
        except: return False
        return (b"cipherparams" in walletdata and b"kdfparams" in walletdata and b"imTokenMeta" not in walletdata)  # These are fairly distinctive for Eth UTC v3 files

    def __init__(self, loading=False):
        assert loading, 'use load_from_* to create a ' + self.__class__.__name__

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        self.__dict__ = state
        # Autosaves written before the precomputed verification fields below
        # existed only carry wallet_json; rebuild them so workers (and
        # --restore) don't have to special-case the old format.
        if "_kdf" not in state:
            self._precompute()

    @property
    def opencl_cpu_only(self):
        # Auto backend-selection (available_backends) uses this to skip even
        # probing OpenCL: only the pbkdf2 variant has an OpenCL path (see
        # opencl_helpers.init_opencl_contexts); the OpenCL sCrypt kernel runs
        # one work item per password (128-256 MiB of VRAM each) and measures
        # no faster than the CPU. scrypt keystores can still use CUDA below.
        return not (getattr(self, "_fast", False) and self._kdf == "pbkdf2")

    @property
    def cuda_cpu_only(self):
        # The CUDA sCrypt backend (built for BIP38) fixes r=8 and takes N and
        # p as parameters, so it fits Eth keystore scrypt (r=8, p=1) exactly.
        # The pbkdf2 variant has no CUDA path (OpenCL already covers it).
        # Whether CUDA actually beats the CPU depends on the box (many cores
        # favor the CPU, a big GPU favors CUDA), so auto backend-selection
        # benchmarks both; this flag only excludes wallets the kernel can't
        # handle at all.
        return not (getattr(self, "_fast", False) and self._kdf == "scrypt"
                    and self._r == 8)

    def cuda_suggest_batch(self):
        # Batch sizing for the CUDA probe/explicit path: the engine default
        # is BIP38's (N=2^14, p=8); keystore scrypt needs its own N and p.
        from btcrecover import cuda_scrypt
        return cuda_scrypt.suggest_batch(p=self._p, N=self._n)

    def _return_verified_password_or_false_cuda(self, arg_passwords):  # Eth Keystore, scrypt KDF
        from btcrecover import cuda_scrypt

        passwords = [p.encode("utf_8", "ignore") for p in arg_passwords]
        try:
            cuda_results = cuda_scrypt.scrypt_batch(passwords, self._salt,
                                                    self._n, self._r, self._p,
                                                    self._dklen)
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

        ciphertext, mac = self._ciphertext, self._mac
        for count, (password, dk) in enumerate(zip(passwords, cuda_results), 1):
            if keccak(dk[16:32] + ciphertext) == mac:
                if self._dump_privkeys_file:
                    self.dump_privkeys(password)
                return password.decode("utf_8", "replace"), count

        return False, count

    def _precompute(self):
        # Cache everything the verification loop needs (as bytes/ints) so the
        # per-password path does no JSON dict walking, hex decoding or
        # keyfile re-validation; eth_keyfile.decode_keyfile_json redoes all
        # of that on every call. On success sets _fast (see the verify loops);
        # anything with an unusual shape (e.g. v4 keystores) leaves _fast
        # False and keeps the original eth_keyfile path.
        self._fast = False
        try:
            crypto = self.wallet_json.get("crypto") or self.wallet_json["Crypto"]
            kdf = crypto["kdf"]
            kdfparams = crypto["kdfparams"]
            self._kdf = kdf
            self._salt = binascii.unhexlify(kdfparams["salt"])
            self._ciphertext = binascii.unhexlify(crypto["ciphertext"])
            self._mac = binascii.unhexlify(crypto["mac"])
            self._dklen = kdfparams["dklen"]
            if kdf == "scrypt":
                self._n, self._r, self._p = (kdfparams["n"], kdfparams["r"],
                                             kdfparams["p"])
            elif kdf == "pbkdf2":
                # The v3 spec only defines hmac-sha256; anything else keeps
                # the generic path.
                if kdfparams.get("prf", "hmac-sha256") != "hmac-sha256":
                    return
                self._c = kdfparams["c"]
            else:
                return
            self._fast = True
        except (KeyError, TypeError, ValueError):
            pass

    def passwords_per_seconds(self, seconds):
        # Measure once instead of guessing: real keystores span orders of
        # magnitude (scrypt N=2^18 ~1 pps ... low-c pbkdf2 hundreds).
        if not hasattr(self, "_pps"):
            try:
                started = timeit.default_timer()
                self._return_verified_password_or_false_cpu([u"btcr-pps-probe"])
                self._pps = max(1, int(1.0 / (timeit.default_timer() - started)))
            except Exception:
                self._pps = 8 if getattr(self, "_kdf", "") == "scrypt" else 6
        return self._pps

    # Load a Eth Keystore file
    @classmethod
    def load_from_filename(cls, wallet_filename):
        if not module_eth_keyfile_available:
            print("eth-keyfile module is required for Eth Keystores (it can normally be installed with the command: pip3 install eth-keyfile)")
            exit()
        wallet_json = eth_keyfile.load_keyfile(wallet_filename)
        self = cls(loading=True)
        self.wallet_json = wallet_json
        self._precompute()
        return self

    def difficulty_info(self):
        if self.wallet_json['crypto']['kdf'] == 'scrypt':
            return "Scrypt" + \
                   " N=" + str(int(math.log2(self.wallet_json['crypto']['kdfparams']['n'])))  + \
                   " R=" + str(self.wallet_json['crypto']['kdfparams']['r'])  + \
                   " P=" + str(self.wallet_json['crypto']['kdfparams']['p'])

        if self.wallet_json['crypto']['kdf'] == 'pbkdf2':
            return str(self.wallet_json['crypto']['kdfparams']['c']) + " PBKDF2 Iterations"

    def return_verified_password_or_false(self, arg_passwords):
        if self.cuda_enabled:
            return self._return_verified_password_or_false_cuda(arg_passwords)
        return self._return_verified_password_or_false_opencl(arg_passwords) \
            if not isinstance(self.opencl_algo, int) \
            else self._return_verified_password_or_false_cpu(arg_passwords)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, arg_passwords):  # Ethereum Keystore (UTC) File
        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        if not self._fast:  # unusual keyfile shape; use the generic decoder
            for count, password in enumerate(passwords, 1):
                try:
                    eth_keyfile.decode_keyfile_json(self.wallet_json, password)
                except ValueError:  # Throws a value error if MAC mismatches
                    continue

                if self._dump_privkeys_file:
                    self.dump_privkeys(password)
                return password.decode("utf_8", "replace"), count

            return False, count

        # Verify against the MAC only (keccak over dk[16:32] + ciphertext,
        # exactly as the spec's decode step does before any AES work), so a
        # wrong password never sets up the AES-CTR cipher at all.
        ciphertext, mac = self._ciphertext, self._mac
        if self._kdf == "scrypt":
            from Crypto.Protocol.KDF import scrypt  # bundled with eth-keyfile
            n, r, p, dklen = self._n, self._r, self._p, self._dklen
            salt = self._salt

            def derive(password):  # pycryptodome's scrypt is faster than hashlib.scrypt
                return scrypt(password, salt, key_len=dklen, N=n, r=r, p=p,
                              num_keys=1)
        else:
            c, dklen, salt = self._c, self._dklen, self._salt

            def derive(password):
                return hashlib.pbkdf2_hmac("sha256", password, salt, c, dklen)

        for count, password in enumerate(passwords, 1):
            dk = derive(password)
            if keccak(dk[16:32] + ciphertext) == mac:
                if self._dump_privkeys_file:
                    self.dump_privkeys(password)
                return password.decode("utf_8", "replace"), count

        return False, count

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_opencl(self, arg_passwords):  # Ethereum Keystore (UTC) File
        # init_opencl_contexts() only sets up a context for the pbkdf2
        # variant; anything else arrives here with opencl_algo reset to an
        # int (or with the scrypt KDF) and runs on the CPU instead.
        if isinstance(self.opencl_algo, int) or self._kdf != "pbkdf2":
            return self._return_verified_password_or_false_cpu(arg_passwords)

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        clResult = self.opencl_algo.cl_pbkdf2(self.opencl_context_pbkdf2_sha256,
                                              passwords, self._salt, self._c,
                                              self._dklen)

        # This iterator is consumed by cl_pbkdf2, so recreate it and zip
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)
        ciphertext, mac = self._ciphertext, self._mac

        for count, (password, dk) in enumerate(zip(passwords, clResult), 1):
            if keccak(dk[16:32] + ciphertext) == mac:
                if self._dump_privkeys_file:
                    self.dump_privkeys(password)
                return password.decode("utf_8", "replace"), count

        return False, count

############### Imtoken Keystore ###############

# Imtoken keystores are basically a modified Eth keystore format

@register_wallet_class
class WalletImtokenKeystore(WalletEthKeystore):
    opencl_algo = -1

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            walletdata = wallet_file.read()
        except: return False
        return (b"imTokenMeta" in walletdata)

    @classmethod
    def load_from_filename(cls, wallet_filename):
        if not module_eth_keyfile_available:
            print("eth-keyfile module is required for Eth Keystores (it can normally be installed with the command: pip3 install eth-keyfile)")
            exit()
        wallet_json = eth_keyfile.load_keyfile(wallet_filename)
        wallet_json["version"] = 3
        self = cls(loading=True)
        self.wallet_json = wallet_json
        self._precompute()
        return self

    @wallet_dump.reports_errors
    def dump_privkeys(self, correct_password):
        try:
            key = eth_keyfile.decode_keyfile_json(self.wallet_json, correct_password).decode()
        except Exception as e:
            raise wallet_dump.DumpError("can't decode the wallet's XPRV, try running BTCRecover with"
                                        " identity.json from the imtoken data folder") from e
        with open(self._dump_privkeys_file, 'a', encoding="utf_8") as logfile:
            logfile.write("BIP39 Root Key (For copy/paste) is below...\n")
            logfile.write(key)
