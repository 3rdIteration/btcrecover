# brainwallet.py -- btcrecover wallet classes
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

"""Brainwallet and raw private-key recovery.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### Brainwallet ###############

# @register_wallet_class - not a "registered" wallet since there are no wallet files nor extracts
class WalletBrainwallet(object):
    opencl_algo = -1
    # Single-hash per candidate: the OpenCL wrapper's per-launch overhead
    # dominates, so use large batches.
    opencl_default_chunksize = 32768

    # Dictionary containing all the hash suffixes for memwallet https://github.com/dvdbng/memwallet
    hash_suffix = dict([
        ('bitcoin', 1),
        ('litecoin', 2),
        ('monero', 3),
        ('ethereum', 4)
    ])

    def __init__(self, addresses = None, addressdb = None, check_compressed = True, check_uncompressed = True,
                 force_check_p2sh = False, isWarpwallet = False, salt = None, crypto = 'bitcoin', is_performance = False):
        global hmac, base58, pylibscrypt
        if not hashlib_ripemd160_available:
            print("Warning: Native RIPEMD160 not available via Hashlib, using Pure-Python (This will significantly reduce performance)")
        import lib.pylibscrypt as pylibscrypt
        from lib.cashaddress import base58
        import hmac

        load_pbkdf2_library()

        if is_performance and not addresses:
            addresses = "1D6asa4hPt9uomZZgwjKsEmdkSYsCkX542"

        self.compression_checks = []
        if check_compressed : self.compression_checks.append(True)
        if check_uncompressed :  self.compression_checks.append(False)

        self.isWarpwallet = isWarpwallet

        if salt:
            self.salt = salt.encode()
        else:
            self.salt = b""

        if crypto is None:
            self.crypto = 'bitcoin'
        else:
            self.crypto = crypto

        from .. import btcrseed
        # Load addresses
        from ..addressset import AddressSet

        input_address_p2sh = False
        input_address_standard = False
        self.address_type_checks = []

        if addresses:
            self.hash160s = btcrseed.WalletBase._addresses_to_hash160s(addresses)
            for address in addresses:
                if address[0] == "3":
                    input_address_p2sh = True
                else:
                    input_address_standard = True
        else:
            print("No Addresses Provided ... ")
            print("Loading address database ...")

            if not addressdb:
                print("No AddressDB specified, trying addresses.db")
                addressdb = "addresses.db"

            self.hash160s = AddressSet.fromfile(open(addressdb, "rb"))
            print("Loaded", len(self.hash160s), "addresses from database ...")
            input_address_p2sh = True
            input_address_standard = True

        if input_address_p2sh or force_check_p2sh: self.address_type_checks.append(True)
        if input_address_standard and not (force_check_p2sh): self.address_type_checks.append(False)

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        global hmac, base58, pylibscrypt
        import lib.pylibscrypt as pylibscrypt
        from lib.cashaddress import base58
        import hmac

        load_pbkdf2_library(warnings=False)
        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        if self.isWarpwallet:
            return 1
        else:
            return 120000 # CPU Processing is going to be in the order if 120,000 kP/s

    def difficulty_info(self):
        if self.isWarpwallet:
            return "sCrypt N=18, r=8, p = 1 + 65536 SHA-256 PBKDF2 Iterations"
        else:
            return "1 SHA-256 iteration"

    def return_verified_password_or_false(self, password_list): # Brainwallet
        return self._return_verified_password_or_false_opencl(password_list) if (self.opencl and not isinstance(self.opencl_algo,int)) \
          else self._return_verified_password_or_false_cpu(password_list)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords): # Brainwallet
        l_sha256 = hashlib.sha256
        l_scrypt = pylibscrypt.scrypt
        hashlib_new = hashlib.new

        for count, password in enumerate(passwords, 1):
            # Generate the initial Keypair
            if self.isWarpwallet:
                #print("S1 Params - Pass: ", password.encode() + (self.hash_suffix[self.crypto]).to_bytes(1, 'big'),
                #" Salt: ", self.salt + (self.hash_suffix[self.crypto]).to_bytes(1, 'big'))

                # s1 = scrypt(key=(passphrase||<hashsuffix>), salt=(salt||<hashsuffix>), N=2^18, r=8, p=1, dkLen=32)
                s1 = l_scrypt(password= password.encode() + (self.hash_suffix[self.crypto]).to_bytes(1, 'big'),
                              salt=self.salt + (self.hash_suffix[self.crypto]).to_bytes(1, 'big'),
                              N=1 << 18, r=8, p=1, olen=32)

                # s2 = pbkdf2(key=(passphrase||<hashsuffix+1>), salt=(salt||<hashsuffix+1>), c=2^16, dkLen=32, prf=HMAC_SHA256)
                s2 = _engine.pbkdf2_hmac("sha256", password.encode() + (self.hash_suffix[self.crypto] + 1).to_bytes(1, 'big'),
                                 salt=self.salt + (self.hash_suffix[self.crypto] + 1).to_bytes(1, 'big'), iterations= 1 << 16, dklen=32)

                #print("S2:", s2)

                # Privkey = s1 ⊕ s2
                privkey = bytes(x ^ y for x, y in zip(s1, s2))

                #print("Privkey:", privkey.hex())

            else:
                privkey = (l_sha256(password.encode()).digest())


            # Convert the private keys to public keys and addresses for verification.
            for isCompressed in self.compression_checks:
                if isCompressed:
                    privcompress = bytes([0x1])
                else:
                    privcompress = bytes([])

                pubkey = privkey_to_pubkey(privkey, compressed = isCompressed)

                pubkey_hash160 = ripemd160(l_sha256(pubkey).digest())

                for input_address_p2sh in self.address_type_checks:
                    if (input_address_p2sh):  # Handle P2SH Segwit Address
                        WITNESS_VERSION = "\x00\x14"
                        witness_program = WITNESS_VERSION.encode() + pubkey_hash160

                        hash160 = ripemd160(l_sha256(witness_program).digest())
                    else:
                        hash160 = pubkey_hash160

                    if hash160 in self.hash160s:
                        privkey_wif = base58.b58encode_check(bytes([0x80]) + privkey + privcompress)
                        print(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ": NOTE Brainwallet Found using ", end="")
                        if isCompressed:
                            print("COMPRESSED address")
                        else:
                            print("UNCOMPRESSED address")

                        #print("Password Found:", password, ", PrivKey:", privkey_wif, ", Compressed: ", isCompressed)
                        return password, count


        return False, count

    def _return_verified_password_or_false_opencl(self, arg_passwords): # Brainwallet
        l_sha256 = hashlib.sha256
        l_scrypt = pylibscrypt.scrypt
        hashlib_new = hashlib.new

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        # Generate the initial Keypair
        if self.isWarpwallet:
            # There are actually issues with OpenCL_Brute sCrypt kernel so it doesn't work with the parameters required
            # (The sCrypt library in opencl_brute is hardcoded at N= 15,
            # the one contributed for the BIP38 fork is hardcoded at 14, but even changing this to 18 doesn't produce the
            # correct results...)
            #
            # Have left the equivalent CPU code in for reference, verification and to help anyone else who wants to fix this...
            # Just be aware that you will also need to uncomment the line in the opencl_helper file that creates the context

            # Prepare passwords with correc suffixes for both s1 and s2
            passwords_s1 = []
            passwords_s2 = []
            for password in passwords:
                passwords_s1.append(password + (self.hash_suffix[self.crypto]).to_bytes(1, 'big'))
                passwords_s2.append(password + (self.hash_suffix[self.crypto] + 1).to_bytes(1, 'big'))

            # s1 = scrypt(key=(passphrase||<hashsuffix>), salt=(salt||<hashsuffix>), N=2^18, r=8, p=1, dkLen=32)

            # CPU code for sCrypt. (Testing & Verification)
            clResult_s1 = []
            for password in passwords_s1:
                s1 = l_scrypt(password=password,
                          salt=self.salt + (self.hash_suffix[self.crypto]).to_bytes(1, 'big'),
                          N=1 << 18, r=8, p=1, olen=32)
                #print("S1:", s1)
                clResult_s1.append(s1)

            #print("ClResult (CPU):", clResult_s1)

            # OpenCL Code
            # clResult_s1 = self.opencl_algo_2.cl_scrypt(ctx=self.opencl_context_scrypt,
            #                                            passwords=passwords_s1,
            #                                         N_value=18, r_value=8, p_value=1, desired_key_length=32,
            #                                         hex_salt=self.salt + (self.hash_suffix[self.crypto]).to_bytes(1, 'big'))
            #
            # print("ClResult (GPU):", clResult_s1)

            # s2 = pbkdf2(key=(passphrase||<hashsuffix+1>), salt=(salt||<hashsuffix+1>), c=2^16, dkLen=32, prf=HMAC_SHA256)

            # Placeholder CPU code for sCrypt. (Testing & Verification)
            # clResult_s2 = []
            # for password in passwords_s2:
            #
            #     s2 = _engine.pbkdf2_hmac("sha256", password,
            #                      salt=self.salt + (self.hash_suffix[self.crypto] + 1).to_bytes(1, 'big'),
            #                      iterations=1 << 16, dklen=32)
            #
            #     clResult_s2.append(s2)
            #
            # print("ClResult (CPU):", clResult_s2)

            # OpenCL Code
            clResult_s2 = self.opencl_algo_3.cl_pbkdf2(ctx=self.opencl_context_pbkdf2_sha256, passwordlist=passwords_s2,
                                                 salt=self.salt + (self.hash_suffix[self.crypto] + 1).to_bytes(1, 'big'),
                                                   iters=1 << 16, dklen=32)

            #print("ClResult (GPU):", clResult_s2)

            # Privkey = s1 ⊕ s2
            clResult_privkeys = []
            for s1, s2 in zip(clResult_s1, clResult_s2):
                clResult_privkeys.append(bytes(x ^ y for x, y in zip(s1, s2)))

        else:
            # Standard Sha256 Passphrase Hash
            clResult_privkeys = self.opencl_algo.cl_sha256(self.opencl_context_sha256, passwords)

        # Convert the private keys to public keys and addresses for verification.
        for isCompressed in self.compression_checks:

            pubkeys = []
            for privkey in clResult_privkeys:

                if isCompressed:
                    privcompress = bytes([0x1])
                else:
                    privcompress = bytes([])

                pubkeys.append(privkey_to_pubkey(privkey, compressed=isCompressed))

            clResult_hashed_pubkey = self.opencl_algo.cl_sha256(self.opencl_context_sha256, pubkeys)

            hash160s_standard = []
            for hashed_pubkey in clResult_hashed_pubkey:
                hash160s_standard.append(ripemd160(hashed_pubkey))

            hash160s = []  # for each password, a list with one hash160 per address type
            for pubkey_hash160 in hash160s_standard:
                password_hash160s = []
                hash160s.append(password_hash160s)
                for input_address_p2sh in self.address_type_checks:
                    if (input_address_p2sh):  # Handle P2SH Segwit Address
                        WITNESS_VERSION = "\x00\x14"
                        witness_program = WITNESS_VERSION.encode() + pubkey_hash160
                        password_hash160s.append(ripemd160(l_sha256(witness_program).digest()))
                    else:
                        password_hash160s.append(pubkey_hash160)

            # This list is consumed, so recreated it and zip
            passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

            results = zip(passwords, clResult_privkeys, hash160s)

            for count, (password, privkey, password_hash160s) in enumerate(results, 1):

                # Check the hash160s of the public key for a match
                if any(hash160 in self.hash160s for hash160 in password_hash160s):
                    privkey_wif = base58.b58encode_check(bytes([0x80]) + privkey + privcompress)
                    print(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ": NOTE Brainwallet Found using ",
                          end="")
                    if isCompressed:
                        print("COMPRESSED address")
                    else:
                        print("UNCOMPRESSED address")

                    #print("Password Found:", password, ", PrivKey:", privkey_wif, ", Compressed: ", isCompressed)
                    return password.decode("utf_8", "replace"), count

        return False, len(arg_passwords)

############### Brainwallet ###############

# @register_wallet_class - not a "registered" wallet since there are no wallet files nor extracts
class WalletRawPrivateKey(object):
    opencl_algo = -1

    # Dictionary containing all the hash suffixes for memwallet https://github.com/dvdbng/memwallet
    hash_suffix = dict([
        ('bitcoin', 1),
        ('litecoin', 2),
        ('monero', 3),
        ('ethereum', 4)
    ])

    def __init__(self, addresses = None, addressdb = None, check_compressed = True, check_uncompressed = True,
                 force_check_p2sh = False, crypto = 'bitcoin', is_performance = False, correct_wallet_password = None):
        global hmac, base58
        if not hashlib_ripemd160_available:
            print("Warning: Native RIPEMD160 not available via Hashlib, using Pure-Python (This will significantly reduce performance)")

        from lib.cashaddress import base58
        import hmac

        load_pbkdf2_library()

        if is_performance and not addresses:
            addresses = "1D6asa4hPt9uomZZgwjKsEmdkSYsCkX542"

        self.compression_checks = []
        if check_compressed : self.compression_checks.append(True)
        if check_uncompressed :  self.compression_checks.append(False)

        if crypto is None:
            self.crypto = 'bitcoin'
        else:
            self.crypto = crypto.lower()

        from .. import btcrseed
        # Load addresses
        from ..addressset import AddressSet

        input_address_p2sh = False
        input_address_standard = False
        self.address_type_checks = []

        self.hash160s = None

        if addresses:
            if self.crypto == 'ethereum':
                self.hash160s = btcrseed.WalletEthereum._addresses_to_hash160s(addresses)
                input_address_standard = True
            else:
                self.hash160s = btcrseed.WalletBase._addresses_to_hash160s(addresses)

                for address in addresses:
                    if address[0] == "3":
                        input_address_p2sh = True
                    else:
                        input_address_standard = True

        if addressdb:
            self.hash160s = AddressSet.fromfile(open(addressdb, "rb"))
            print("Loaded", len(self.hash160s), "addresses from database ...")
            input_address_p2sh = True
            input_address_standard = True

        if input_address_p2sh or force_check_p2sh: self.address_type_checks.append(True)
        if input_address_standard and not (force_check_p2sh): self.address_type_checks.append(False)

        self.correct_wallet_password = correct_wallet_password

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        global hmac, base58, pylibscrypt
        import lib.pylibscrypt as pylibscrypt
        from lib.cashaddress import base58
        import hmac

        load_pbkdf2_library(warnings=False)
        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        return 60000 # CPU Processing is going to be in the order if 120,000 kP/s

    def difficulty_info(self):
        return "1 SHA-256 iteration"

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def return_verified_password_or_false(self, passwords): # Raw Privatekey
        l_sha256 = hashlib.sha256
        hashlib_new = hashlib.new

        for count, password in enumerate(passwords, 1):
            # Generate the initial Keypair
            #print("Key:", password, " Length:", len(password))

            #Just swap a placeholder in for performance measurement
            if ("Measure Performance" in password): password = "9cf68de3a8bec8f4649a5a1eb9340886a68a85c0c3ae722393ef3dd7a6c4da58"

            #Work out what kind of private key we are handling
            WIFPrivKey = False

            if len(password) == 64: # Likely Hex Private Key (Don't need to do anything)
                pass

            elif len(password) == 52 and password[0] in ["L","K"]: #Compressed Private Key
                try:
                    # Check whether we have a valid Base58check first (This will weed out most invalid options)
                    base58.b58decode_check(password)
                    print("***NOTICE*** Found possible Private key (Has valid Base58Checksum):", password, "checking if supplied address matches...")

                    # Convert to Hex for checking against supplied address
                    password = binascii.hexlify(base58.b58decode_check(password)[1:-1])
                    WIFPrivKey = True

                except:
                    continue

            elif len(password) == 51 and password[0] == "5":  # Uncompressed Private Key
                try:
                    # Check whether we have a valid Base58check first (This will weed out most invalid options)
                    base58.b58decode_check(password)
                    print("***NOTICE*** Found possible Private key (Has valid Base58Checksum):", password, "checking if supplied address matches...")

                    # Convert to Hex for checking against supplied address
                    password = binascii.hexlify(base58.b58decode_check(password)[1:])
                    WIFPrivKey = True
                except:
                    continue
            elif len(password) == 58 and password[0:3] == "6Pn": # BIP38 Encrypted Private key
                try:
                    # Check whether we have a valid Base58check first (This will weed out most invalid options)
                    base58.b58decode_check(password)
                    print("***NOTICE*** Found possible BIP38 Private key (Has valid Base58Checksum):", password, "checking if supplied address matches...")

                except:
                    continue

                if self.correct_wallet_password:
                    print("Attempting BIP38 decryption...")
                    from .bip38 import WalletBIP38  # deferred import; keeps registration order
                    test_wallet = WalletBIP38(enc_privkey = password)
                    correct_password, count = test_wallet.return_verified_password_or_false([self.correct_wallet_password])
                    if correct_password:
                        password = binascii.hexlify(base58.b58decode_check(test_wallet.decrypted_privkey)[1:-1])
                    else:
                        print("Incorrect decryption password supplied, unable to check further...")
                        continue

                    WIFPrivKey = True
                else:
                    print("No decryption password supplied, unable to check further...")
                    continue
            else: # Unsupported Private Key
                continue

            # Convert the private key from text to raw private key...
            try:
                privkey = binascii.unhexlify(password)
            except binascii.Error as e:
                message = "\n\nWarning: Invalid Private Key (Length or Characters)" + "\nKey Tried: " + password + "\nDouble check your tokenlist/passwordlist and ensure that only valid characters/wildcards are used..." +  "\nSpecific Issue: " + str(e)
                print(message)
                continue

            if len(privkey) != 32:
                message = "\n\nWarning: Invalid Private Key (Should be 64 Characters long)" + "\nKey Tried: " + password + "\nKey Length: " + str(len(privkey)*2) + "\nDouble check your tokenlist/passwordlist and ensure that only valid characters/wildcards are used..."
                print(message)
                continue

            # Don't spam this at performance measurement step
            if password != "9cf68de3a8bec8f4649a5a1eb9340886a68a85c0c3ae722393ef3dd7a6c4da58":
                if not self.hash160s:
                    if WIFPrivKey:
                        print("Warning: No addresses supplied, unable to check Base58 private key any further.. ")
                    else:
                        print("Warning: No addresses supplied combined with hexidicimal private key, this will never find a result... ")


            # Convert the private keys to public keys and addresses for verification.
            for isCompressed in self.compression_checks:

                if isCompressed:
                    privcompress = bytes([0x1])
                else:
                    privcompress = bytes([])

                # Sometimes it's possible that a privatekey (with a valid checksum) will still be invalid in terms of generating a usable address
                try:
                    pubkey = privkey_to_pubkey(privkey, compressed = isCompressed)
                except Exception as e:
                    print("Exception for Privkey: ", password, " : ", e)
                    continue

                if self.crypto == 'ethereum':
                    pubkey_hash160 = keccak(pubkey[1:])[-20:]
                else:
                    pubkey_hash160 = ripemd160(l_sha256(pubkey).digest())

                for input_address_p2sh in self.address_type_checks:
                    if (input_address_p2sh):  # Handle P2SH Segwit Address
                        WITNESS_VERSION = "\x00\x14"
                        witness_program = WITNESS_VERSION.encode() + pubkey_hash160
                        hash160 = ripemd160(l_sha256(witness_program).digest())
                    else:
                        hash160 = pubkey_hash160

                    if hash160 in self.hash160s:
                        privkey_wif = base58.b58encode_check(bytes([0x80]) + privkey + privcompress)
                        #if self.crypto == 'bitcoin':
                        #    print("\n* * * * *\nPrivkey Found (HEX):", password, ", PrivKey (WIF):", privkey_wif, ", Compressed: ", isCompressed, "\n* * * * *")
                        if WIFPrivKey:
                            return privkey_wif, count
                        else:
                            return password, count


        return False, count

