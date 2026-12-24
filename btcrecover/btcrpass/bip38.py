# bip38.py -- btcrecover wallet classes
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

"""BIP38 encrypted private-key decryption (EC and non-EC).

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### BIP-38 ###############

def public_key_to_address(pubkey, network_prefix):
    ripemd160 = hash160(pubkey)
    #print("Prefix:", network_prefix)
    address = base58.b58encode_check(network_prefix + ripemd160)
    #print("Address:", address)
    return address

def compress(pub):
    x = pub[1:33]
    y = pub[33:]
    if int.from_bytes(y, byteorder='big') % 2:
        prefix = bytes([0x03])
    else:
        prefix = bytes([0x02])
    return prefix + x

def private_key_to_public_key(secret, compressed=False):
    """Serialize a BIP38 public key using the selected secp256k1 backend."""
    # Some native backends assume their input is already a valid scalar.
    if len(secret) != 32 or not 0 < int.from_bytes(secret, "big") < GROUP_ORDER_INT:
        raise ValueError("Invalid private key")
    return privkey_to_pubkey(secret, compressed=compressed)

def bip38decrypt_ec(prefactor, encseedb, encpriv, has_compression_flag, has_lotsequence_flag, outputlotsequence=False, network_prefix='00'):
    owner_entropy = encpriv[4:12]
    enchalf1half1 = encpriv[12:20]
    enchalf2 = encpriv[20:]
    if has_lotsequence_flag:
        lotsequence = owner_entropy[4:]
    else:
        lotsequence = False
    if lotsequence is False:
        passfactor = prefactor
    else:
        passfactor = double_sha256(prefactor + owner_entropy)
    passfactor_int = int.from_bytes(passfactor, byteorder='big')
    if passfactor_int == 0 or passfactor_int >= GROUP_ORDER_INT:
        if outputlotsequence:
            return False, False, False
        else:
            return False
    key = encseedb[32:]
    aes = AES.new(key, AES.MODE_ECB)
    tmp = aes.decrypt(enchalf2)
    enchalf1half2_seedblastthird = int.from_bytes(tmp, byteorder='big') ^ int.from_bytes(encseedb[16:32], byteorder='big')
    enchalf1half2_seedblastthird = enchalf1half2_seedblastthird.to_bytes(16, byteorder='big')
    enchalf1half2 = enchalf1half2_seedblastthird[:8]
    enchalf1 = enchalf1half1 + enchalf1half2
    seedb = aes.decrypt(enchalf1)
    seedb = int.from_bytes(seedb, byteorder='big') ^ int.from_bytes(encseedb[:16], byteorder='big')
    seedb = seedb.to_bytes(16, byteorder='big') + enchalf1half2_seedblastthird[8:]
    assert len(seedb) == 24
    try:
        factorb = double_sha256(seedb)
        factorb_int = int.from_bytes(factorb, byteorder='big')
        assert factorb_int != 0
        assert not factorb_int >= GROUP_ORDER_INT
    except:
        if outputlotsequence:
            return False, False, False
        else:
            return False
    priv = ((passfactor_int * factorb_int) % GROUP_ORDER_INT).to_bytes(32, byteorder='big')
    pub = private_key_to_public_key(priv, compressed=has_compression_flag)
    if has_compression_flag:
        privcompress = bytes([0x1])
    else:
        privcompress = bytes([])
    address = public_key_to_address(pub, network_prefix)
    addrhex = bytearray(address, 'ascii')
    addresshash = double_sha256(addrhex)[:4]
    if addresshash == encpriv[0:4]:
        priv = base58.b58encode_check(bytes([0x80]) + priv + privcompress)
        if outputlotsequence:
            if lotsequence is not False:
                lotsequence = int(lotsequence, 16)
                sequence = lotsequence % 4096
                lot = (lotsequence - sequence) // 4096
                return priv, lot, sequence
            else:
                return priv, False, False
        else:
            return priv
    else:
        if outputlotsequence:
            return False, False, False
        else:
            return False

def bip38decrypt_non_ec(scrypthash, encpriv, has_compression_flag, has_lotsequence_flag, outputlotsequence=False, network_prefix='00'):
    key = scrypthash[32:]
    decrypted = AES.new(key, AES.MODE_ECB).decrypt(encpriv[4:36])
    msg1, msg2 = decrypted[:16], decrypted[16:]
    half1 = int.from_bytes(msg1, byteorder='big') ^ int.from_bytes(scrypthash[:16], byteorder='big')
    half2 = int.from_bytes(msg2, byteorder='big') ^ int.from_bytes(scrypthash[16:32], byteorder='big')
    priv = half1.to_bytes(16, byteorder='big') + half2.to_bytes(16, byteorder='big')
    priv_int = int.from_bytes(priv, byteorder='big')
    if priv_int == 0 or priv_int >= GROUP_ORDER_INT:
        if outputlotsequence:
            return False, False, False
        else:
            return False
    pub = private_key_to_public_key(priv, compressed=has_compression_flag)
    if has_compression_flag:
        privcompress = bytes([0x1])
    else:
        privcompress = bytes([])
    address = public_key_to_address(pub, network_prefix)
    addrhex = bytearray(address, 'ascii')
    addresshash = double_sha256(addrhex)[:4]
    if addresshash == encpriv[0:4]:
        priv = base58.b58encode_check(bytes([0x80]) + priv + privcompress)
        if outputlotsequence:
            return priv, False, False
        else:
            return priv
    else:
        if outputlotsequence:
            return False, False, False
        else:
            return False

def prefactor_to_passpoint(prefactor, has_lotsequence_flag, encpriv):
    owner_entropy = encpriv[4:12]
    if has_lotsequence_flag:
        passfactor = double_sha256(prefactor + owner_entropy)
    else:
        passfactor = prefactor
    passpoint = private_key_to_public_key(passfactor, compressed=True)
    return passpoint

# @register_wallet_class - not a "registered" wallet since there are no wallet files nor extracts
class WalletBIP38(object):
    opencl_algo = -1
    cuda_enabled = False

    def __init__(self, enc_privkey, bip38_network = 'bitcoin'):
        global pylibscrypt, double_sha256, hash160, normalize, base58
        from lib import pylibscrypt
        from lib.bitcoinlib.encoding import double_sha256, hash160
        from lib.bitcoinlib import networks
        from unicodedata import normalize
        from lib.cashaddress import base58
        self.enc_privkey = base58.b58decode_check(enc_privkey)
        assert len(self.enc_privkey) == 39

        self.network = networks.Network(bip38_network)

        prefix = int.from_bytes(self.enc_privkey[:2], byteorder='big')
        assert prefix == 0x0142 or prefix == 0x0143
        self.ec_multiplied = prefix == 0x0143

        COMPRESSION_FLAGBYTES = [0x20, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38, 0x3c, 0xe0, 0xe8, 0xf0, 0xf8]
        LOTSEQUENCE_FLAGBYTES = [0x04, 0x0c, 0x14, 0x1c, 0x24, 0x2c, 0x34, 0x3c]
        flagbyte = int.from_bytes(self.enc_privkey[2:3], byteorder='big')
        self.has_compression_flag = flagbyte in COMPRESSION_FLAGBYTES
        self.has_lotsequence_flag = flagbyte in LOTSEQUENCE_FLAGBYTES

        self.enc_privkey = self.enc_privkey[3:]

        if not self.ec_multiplied:
            self.salt = self.enc_privkey[0:4]
        else:
            owner_entropy = self.enc_privkey[4:12]
            self.salt = owner_entropy[:4] if self.has_lotsequence_flag else owner_entropy

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        global pylibscrypt, double_sha256, hash160, normalize, base58
        from lib import pylibscrypt
        from lib.bitcoinlib.encoding import double_sha256, hash160
        from unicodedata import normalize
        from lib.cashaddress import base58
        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        # Rough estimate used before/without the pre-start benchmark. CUDA is far
        # faster than the CPU scrypt, so a per-mode figure keeps the initial ETA sane.
        rate = 375 if self.cuda_enabled else 10
        return max(int(round(rate * seconds)), 1)

    def difficulty_info(self):
        return "sCrypt N=14, r=8, p=8"

    def return_verified_password_or_false(self, passwords): # BIP38 Encrypted Private Keys
        if self.cuda_enabled:
            return self._return_verified_password_or_false_cuda(passwords)
        return self._return_verified_password_or_false_opencl(passwords) if (not isinstance(self.opencl_algo,int)) \
          else self._return_verified_password_or_false_cpu(passwords)

    def _return_verified_password_or_false_cuda(self, arg_passwords): # BIP38 Encrypted Private Keys
        from btcrecover import cuda_scrypt
        l_scrypt = pylibscrypt.scrypt

        passwords = [normalize("NFC", p).encode("utf_8", "ignore") for p in arg_passwords]

        try:
            if not self.ec_multiplied:
                cuda_results = cuda_scrypt.scrypt_batch(passwords, self.salt, 1 << 14, 8, 8, 64)
            else:
                # The expensive first sCrypt runs on the GPU; the small second sCrypt
                # (N=1024) and the EC math stay on the CPU.
                cuda_results = cuda_scrypt.scrypt_batch(passwords, self.salt, 1 << 14, 8, 8, 32)
        except Exception as e:
            # CUDA can fail mid-run (VRAM pressure, driver fault, NVRTC issue).
            # Degrade to CPU for this batch instead of crashing a long recovery;
            # after repeated failures, stop using CUDA for the rest of the run.
            self._cuda_failures = getattr(self, "_cuda_failures", 0) + 1
            print(f"Warning: CUDA sCrypt failed ({type(e).__name__}: {e}), falling back to CPU", file=sys.stderr)
            if self._cuda_failures >= 3:
                print("Warning: too many CUDA failures; disabling CUDA for the rest of this run", file=sys.stderr)
                self.cuda_enabled = False
            return self._return_verified_password_or_false_cpu(arg_passwords)

        if not self.ec_multiplied:
            for count, (password, scrypthash) in enumerate(zip(passwords, cuda_results), 1):
                self.decrypted_privkey = bip38decrypt_non_ec(scrypthash, self.enc_privkey, self.has_compression_flag, self.has_lotsequence_flag, network_prefix = self.network.prefix_address)
                if self.decrypted_privkey:
                    print("Decrypted BIP38 Key:", self.decrypted_privkey)
                    return password.decode("utf_8", "replace"), count
        else:
            for count, (password, prefactor) in enumerate(zip(passwords, cuda_results), 1):
                passpoint = prefactor_to_passpoint(prefactor, self.has_lotsequence_flag, self.enc_privkey)
                encseedb = l_scrypt(passpoint, self.enc_privkey[0:12], 1024, 1, 1, 64)
                self.decrypted_privkey = bip38decrypt_ec(prefactor, encseedb, self.enc_privkey, self.has_compression_flag, self.has_lotsequence_flag, network_prefix = self.network.prefix_address)
                if self.decrypted_privkey:
                    print("Decrypted BIP38 Key:", self.decrypted_privkey)
                    return password.decode("utf_8", "replace"), count

        return False, len(passwords)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_opencl(self, arg_passwords): # BIP38 Encrypted Private Keys
        l_scrypt = pylibscrypt.scrypt

        if not arg_passwords:
            return False, 0

        # Materialize the encoded list once (the old code re-encoded the whole
        # batch after each kernel call just to zip the results back together).
        passwords = [normalize("NFC", p).encode("utf_8", "ignore") for p in arg_passwords]

        if not self.ec_multiplied:
            try:
                clResult = self.opencl_algo.cl_scrypt(self.opencl_context_scrypt, passwords, 14, 3, 3, 64, self.salt)
            except Exception as e:
                # OpenCL buffer allocation can fail under memory pressure (e.g. multiple workers).
                # Fall back to CPU verification for this batch instead of crashing.
                print(f"Warning: OpenCL sCrypt failed ({type(e).__name__}: {e}), falling back to CPU", file=sys.stderr)
                return self._return_verified_password_or_false_cpu(arg_passwords)
            results = zip(passwords, clResult)
            for count, (password, scrypthash) in enumerate(results, 1):
                self.decrypted_privkey = bip38decrypt_non_ec(scrypthash, self.enc_privkey, self.has_compression_flag, self.has_lotsequence_flag, network_prefix = self.network.prefix_address)
                if self.decrypted_privkey:
                    print("Decrypted BIP38 Key:", self.decrypted_privkey)
                    return password.decode("utf_8", "replace"), count
        else:
            try:
                clPrefactors = self.opencl_algo.cl_scrypt(self.opencl_context_scrypt, passwords, 14, 3, 3, 32, self.salt)
            except Exception as e:
                print(f"Warning: OpenCL sCrypt failed ({type(e).__name__}: {e}), falling back to CPU", file=sys.stderr)
                return self._return_verified_password_or_false_cpu(arg_passwords)
            passpoints = map(lambda p: prefactor_to_passpoint(p, self.has_lotsequence_flag, self.enc_privkey), clPrefactors)
            encseedbs = map(lambda p: l_scrypt(p, self.enc_privkey[0:12], 1024, 1, 1, 64), passpoints)
            results = zip(passwords, clPrefactors, encseedbs)
            for count, (password, prefactor, encseedb) in enumerate(results, 1):
                self.decrypted_privkey = bip38decrypt_ec(prefactor, encseedb, self.enc_privkey, self.has_compression_flag, self.has_lotsequence_flag, network_prefix = self.network.prefix_address)
                if self.decrypted_privkey:
                    print("Decrypted BIP38 Key:", self.decrypted_privkey)
                    return password.decode("utf_8", "replace"), count

        return False, count

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords): # BIP38 Encrypted Private Keys
        l_scrypt = pylibscrypt.scrypt

        passwords = map(lambda p: normalize("NFC", p).encode("utf_8", "ignore"), passwords)
        for count, password in enumerate(passwords, 1):
            if not self.ec_multiplied:
                scrypthash = l_scrypt(password, self.salt, 1 << 14, 8, 8, 64)
                self.decrypted_privkey = bip38decrypt_non_ec(scrypthash, self.enc_privkey, self.has_compression_flag, self.has_lotsequence_flag, network_prefix = self.network.prefix_address)
                if self.decrypted_privkey:
                    print("Decrypted BIP38 Key:", self.decrypted_privkey)
                    return password.decode("utf_8", "replace"), count
            else:
                prefactor = l_scrypt(password, self.salt, 1 << 14, 8, 8, 32)
                passpoint = prefactor_to_passpoint(prefactor, self.has_lotsequence_flag, self.enc_privkey)
                encseedb = l_scrypt(passpoint, self.enc_privkey[0:12], 1024, 1, 1, 64)
                self.decrypted_privkey = bip38decrypt_ec(prefactor, encseedb, self.enc_privkey, self.has_compression_flag, self.has_lotsequence_flag, network_prefix = self.network.prefix_address)
                if self.decrypted_privkey:
                    print("Decrypted BIP38 Key:", self.decrypted_privkey)
                    return password.decode("utf_8", "replace"), count

        return False, count


