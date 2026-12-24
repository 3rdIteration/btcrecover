# blockchain.py -- btcrecover wallet classes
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

"""Blockchain.info wallet files (main password and second password).

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### Blockchain ###############

@register_wallet_class
class WalletBlockchain(object):

    #Some of these strings are concatenated to 10 chars, as a the full string may not fit in the single decrypted block
    matchStrings = b"\"guid\"|\"sharedKey\"|\"double_enc|\"dpasswordh|\"metadataHD|\"options\"|\"address_bo|\"tx_notes\"|\"tx_names\"|\"keys\"|\"hd_wallets|\"paidTo\"|\"tag_names\""

    opencl_algo = -1

    _savepossiblematches = True
    _possible_passwords_file = "possible_passwords.log"

    _dump_privkeys_file = None
    _dump_wallet_file = None
    _using_extract = False

    # The PBKDF2 PRF used to stretch the main password into the AES key.
    # v0-v4 wallets use SHA1; v5 wallets ("algorithm":"sha256") use SHA256.
    _crypto_prf = "sha1"

    def data_extract_id():
        return "bk"

    #
    # These are a bit fragile in the interest of simplicity because they assume that certain
    # JSON data will be in the first block of the file
    #

    # Encryption scheme used in newer wallets. prf overrides the wallet's stored
    # PBKDF2 PRF (used when decrypting before an instance's _crypto_prf is set).
    def decrypt_current(self, password, salt_and_iv, iter_count, data, prf=None):
        key = _engine.pbkdf2_hmac(prf or self._crypto_prf, password, salt_and_iv, iter_count, 32)
        decrypted = _engine.aes256_cbc_decrypt(key, salt_and_iv, data)  # CBC mode
        padding = ord(decrypted[-1:])  # ISO 10126 padding length
        # A bit fragile because it assumes the guid is in the first encrypted block,
        # although this has always been the case as of 6/2014 (since 12/2011)
        # As of May 2020, guid no longer appears in the first block, but tx_notes appears there instead
        return decrypted[:-padding] if 1 <= padding <= 16 and re.search(self.matchStrings, decrypted) else None

    #
    # Encryption scheme only used in version 0.0 wallets
    def decrypt_old(self, password, salt_and_iv, data):
        key = _engine.pbkdf2_hmac("sha1", password, salt_and_iv, 1, 32)  # only 1 iteration
        decrypted = _engine.aes256_ofb_decrypt(key, salt_and_iv, data)  # OFB mode
        # The 16-byte last block, reversed, with all but the first byte of ISO 7816-4 padding removed.
        # Note: indexing a bytes object returns an int, so compare to 0 (not b"\0") to drop NULs.
        last_block = tuple(itertools.dropwhile(lambda x: x == 0, decrypted[:15:-1]))
        padding = 17 - len(last_block)  # ISO 7816-4 padding length
        # If padding parsing succeeded, accept; otherwise, also accept if the decrypted bytes look
        # like JSON containing one of our matchStrings (handles wallets where ISO 7816-4 padding
        # detection fails but the plaintext is clearly correct).
        if 1 <= padding <= 16 and decrypted[-padding] == 0x80 and \
                re.search(self.matchStrings, decrypted):
            return decrypted[:-padding]
        if re.search(self.matchStrings, decrypted):
            return decrypted
        return None

    # Wrapper around decrypt_current that returns None instead of raising when the
    # data isn't a multiple of the AES block size (which happens for v0.0 wallets
    # encrypted with OFB mode when we speculatively try CBC).
    def _try_decrypt_current(self, password, iv, iter_count, encrypted):
        try:
            return self.decrypt_current(password, iv, iter_count, encrypted)
        except ValueError:
            return None

    # Wrapper around decrypt_old that returns None instead of raising when the
    # decrypted bytes can't be decoded for the matchStrings check.
    def _try_decrypt_old(self, password, iv, encrypted):
        try:
            return self.decrypt_old(password, iv, encrypted)
        except (ValueError, UnicodeDecodeError):
            return None

    def decrypt_wallet(self,password):
        from lib.cashaddress import base58

        # Can't decrypt or dump an extract in any meaninful way...
        if self._using_extract:
            return

        # If we aren't dumping these files, then just return...
        if not (self._dump_wallet_file or self._dump_privkeys_file):
            return

        #print(self._encrypted_wallet)

        # Convert and split encrypted private key
        #encrypted = base64.b64decode(self._encrypted_wallet)
        iv, encrypted = self._encrypted_wallet[:16], self._encrypted_wallet[16:]

        if self._iter_count:  # v2.0 wallets have a single possible encryption scheme
            data = self._try_decrypt_current(password, iv, self._iter_count, encrypted)
        else:           # v0.0 wallets have three different possible encryption schemes
            data = self._try_decrypt_current(password, iv, 10, encrypted) or \
                   self._try_decrypt_current(password, iv, 1, encrypted) or \
                   self._try_decrypt_old(password, iv, encrypted)

        if not data:
            print("Warning: Failed to decrypt wallet for dumping (unknown encryption scheme)")
            return

        # Load and parse the now-decrypted wallet
        self._wallet_json = json.loads(data)

        # Add these items to the json for their associated address
        for key in self._wallet_json['keys']:
            try:
                # Need to check that the private key is actually 64 characters (32 bytes) long, as some blockchain wallets
                # have a bug where the base58 private keys in wallet files leave off any leading zeros...
                privkey = binascii.hexlify(base58.b58decode(key["priv"]))
                privkey = privkey.zfill(64)
                privkey = binascii.unhexlify(privkey)

                # Some versions of blockchain wallets can be inconsistent in whether they used compressed or uncompressed addresses
                # Rather than do something clever like check the addr key for to check which, just dump both for now...
                key['privkey_compressed'] = base58.b58encode_check(bytes([0x80]) + privkey + bytes([0x1]))
                key['privkey_uncompressed'] = base58.b58encode_check(bytes([0x80]) + privkey)
            except ValueError:
                print("Error: Private Key not correctly decrypted, likey due to second password being present...")

        if self._dump_wallet_file:
            self.dump_wallet()
        if self._dump_privkeys_file:
            self.dump_privkeys()

    # This just dumps the wallet json as-is (regardless of whether the keys have been decrypted
    def dump_wallet(self):
        with open(self._dump_wallet_file, 'a') as logfile:
                logfile.write(json.dumps(self._wallet_json, indent=4))

    # This just dumps the wallet private keys
    def dump_privkeys(self):
        with open(self._dump_privkeys_file, 'a') as logfile:
            logfile.write("Private Keys (For copy/paste in to Electrum) are below...\n")

            for key in self._wallet_json['keys']:
                # Blockchain.com wallets are fairly inconsistent in whether they used
                # compressed or uncompressed keys, so produce both...
                try:
                    logfile.write(key['privkey_compressed'] + "\n")
                    logfile.write(key['privkey_uncompressed'] + "\n")
                except KeyError:
                    print("Error: Private Key not correctly decrypted, likey due to second password being present...")

            # Older wallets don't have any hd_wallets at all, so handle this gracefully
            try:
                for hd_wallets in self._wallet_json['hd_wallets']:
                    for accounts in hd_wallets['accounts']:
                        # Legacy v3 format: xpriv directly on the account
                        if 'xpriv' in accounts:
                            logfile.write(accounts['xpriv'] + "\n")
                        # v4+ format: one xpriv per derivation/script-type
                        for derivation in accounts.get('derivations', []):
                            if 'xpriv' in derivation:
                                logfile.write(derivation['xpriv'] + "\n")
            except:
                pass

    @staticmethod
    def is_wallet_file(wallet_file): return None  # there's no easy way to check this

    def __init__(self, iter_count, loading=False, crypto_prf="sha1"):
        assert loading, 'use load_from_* to create a ' + self.__class__.__name__
        pbkdf2_library_name = load_pbkdf2_library().__name__
        aes_library_name    = load_aes256_library().__name__
        self._crypto_prf           = crypto_prf
        self._iter_count           = iter_count
        self._passwords_per_second = 400000 if pbkdf2_library_name == "hashlib" else 100000
        if iter_count == 0:  # if it's a v0 wallet
            iter_count = 10
        self._passwords_per_second /= iter_count
        if aes_library_name != "Crypto" and self._passwords_per_second > 2000:
            self._passwords_per_second = 2000
        # The OpenCL wrapper's per-batch overhead (buffer rebuild, launch,
        # synchronous readback) dominates for low-iteration wallets; 32k
        # candidates per launch measured ~20x faster than the 1024 device
        # default on an RTX 5090. High-iteration wallets (v5: 300k iters)
        # are GPU-bound and keep the small default so a found password
        # isn't stuck behind a multi-minute launch.
        if iter_count <= 20000:
            self.opencl_default_chunksize = 32768

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        load_pbkdf2_library(warnings=False)
        load_aes256_library(warnings=False)
        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        return max(int(round(self._passwords_per_second * seconds)), 1)

    # Load a Blockchain wallet file (the part of it we need)
    @classmethod
    def load_from_filename(cls, wallet_filename):
        with open(wallet_filename) as wallet_file:
            data, iter_count, crypto_prf, reason = cls._parse_encrypted_blockchain_wallet(wallet_file.read(MAX_WALLET_FILE_SIZE))  # up to 64M, typical size is a few k
        self = cls(iter_count, crypto_prf=crypto_prf, loading=True)
        self.detection_reason = reason
        # v2+ wallets have valid JSON structure (definite); v0 wallets are heuristic (possible)
        self.detection_confidence = "definite" if iter_count else "possible"
        self._salt_and_iv     = data[:16]    # only need the salt_and_iv plus
        self._encrypted_block = data[16:32]  # the first 16-byte encrypted block
        self._encrypted_wallet = data
        return self

    # Parse the contents of an encrypted blockchain wallet (v0 - v5) or config file returning four
    # values in a tuple: (encrypted_data_blob, iter_count, crypto_prf, detection_reason)
    # crypto_prf is the PBKDF2 PRF ("sha1" for v0-v4, "sha256" for v5 wallets).
    # detection_reason explains why the file was matched as a Blockchain wallet
    @staticmethod
    def _parse_encrypted_blockchain_wallet(data):
        iter_count = 0
        crypto_prf = "sha1"
        reason_parts = []

        while True:  # "loops" exactly once; only here so we've something to break out of
            # Most blockchain files (except v0.0 wallets) are JSON encoded; try to parse it as such
            try:
                data = json.loads(data)
                reason_parts.append("valid JSON")
            except ValueError:
                reason_parts.append("not valid JSON, treating as v0 raw data")
                break

            # Config files have no version attribute; they encapsulate the wallet file plus some detrius
            if "version" not in data:
                reason_parts.append("no version field, checking for payload field")
                try:
                    data = data["payload"]  # extract the wallet file from the config
                    reason_parts.append("found payload field")
                except KeyError:
                    raise ValueError("Can't find either version nor payload attributes in Blockchain file")
                try:
                    data = json.loads(data)  # try again to parse a v2.0/v3.0 JSON-encoded wallet file
                    reason_parts.append("payload is valid JSON")
                except ValueError:
                    reason_parts.append("payload is not JSON, treating as v0 raw data")
                    break

            # Extract what's needed from a v2.0/3.0/4/5 wallet file
            if data["version"] > 5:
                raise NotImplementedError("Unsupported Blockchain wallet version " + str(data["version"]))
            reason_parts.append("version: " + str(data["version"]))
            iter_count = data["pbkdf2_iterations"]
            if not isinstance(iter_count, int) or iter_count < 1:
                raise ValueError("Invalid Blockchain pbkdf2_iterations " + str(iter_count))
            reason_parts.append("pbkdf2_iterations: " + str(iter_count))
            # The client defaults to SHA1 when no algorithm is supplied.
            crypto_prf = data.get("algorithm") or "sha1"
            if crypto_prf not in ("sha1", "sha256"):
                raise NotImplementedError(
                    "Unsupported Blockchain PBKDF2 algorithm " + str(crypto_prf))
            reason_parts.append("algorithm: " + crypto_prf)
            data = data["payload"]

            break

        # Either the encrypted data was extracted from the "payload" field above, or
        # this is a v0.0 wallet file whose entire contents consist of the encrypted data

        # For v0 wallets, verify the raw content is valid base64 (with optional
        # backslash escaping present in some exported wallets). This rules out
        # non-wallet files (Python source, docs, etc.) that happen to contain
        # base64-decodable substrings but are not actual blockchain wallets.
        if not iter_count:  # v0 path - data is raw file content or config payload
            b64_alphabet = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
            ws_chars = set(' \t\n\r\x0b\x0c')
            bad = [c for c in data if c not in b64_alphabet and c not in ws_chars]
            if bad and not all(c == '\\' for c in bad):
                raise ValueError("Doesn't look like an encrypted Blockchain wallet (contains non-base64 characters: " +
                                 ''.join(sorted(set(bad))[:10]) + ")")
            if bad:
                reason_parts.append("backslash chars stripped")

        try:
            data = base64.b64decode(data)
            reason_parts.append("base64 decoded")
        except TypeError as e:
            raise ValueError("Can't base64-decode Blockchain wallet: "+str(e))
        if len(data) < 32:
            raise ValueError("Encrypted Blockchain data is too short")
        reason_parts.append("decoded length: " + str(len(data)) + " bytes")

        # If this is (possibly) a v0.0 (a.k.a. v1) wallet file, check that the encrypted data
        # looks random, otherwise this could be some other type of base64-encoded file such
        # as a MultiBit key file (it should be safe to skip this test for v2.0+ wallets)
        if not iter_count:  # if this is a v0.0 wallet
            # The likelihood of of finding a valid encrypted blockchain wallet (even at its minimum length
            # of about 500 bytes) with less than 7.4 bits of entropy per byte is less than 1 in 10^4
            # (decreased test below to 7.0 after being shown a wallet with 7.0 entropy bits)
            entropy_bits = est_entropy_bits(data)
            if entropy_bits < 7.0:
                raise ValueError("Doesn't look random enough to be an encrypted Blockchain wallet (only {:.1f} bits of entropy per byte)".format(entropy_bits))
            reason_parts.append("entropy: {:.1f} bits/byte".format(entropy_bits))
            reason_parts.append("wallet type: v0")

        reason = ", ".join(reason_parts)
        return data, iter_count, crypto_prf, reason  # iter_count == 0 for v0 wallets

    # Import extracted Blockchain file data necessary for main password checking
    @classmethod
    def load_from_data_extract(cls, file_data):
        # Legacy extracts are 36 bytes (16s 16s I) and imply the SHA1 PRF; v5 extracts
        # append a trailing algorithm byte (1 == SHA256) so the PRF survives extraction.
        crypto_prf = "sha1"
        if len(file_data) == 37:
            file_data, algo_flag = file_data[:36], file_data[36]
            if algo_flag != 1:
                raise ValueError("Unsupported Blockchain extract algorithm " + str(algo_flag))
            crypto_prf = "sha256"
        # These are the same first encrypted block, salt_and_iv, iteration count retrieved above
        encrypted_block, salt_and_iv, iter_count = struct.unpack(b"< 16s 16s I", file_data)
        self = cls(iter_count, crypto_prf=crypto_prf, loading=True)
        self._encrypted_block = encrypted_block
        self._salt_and_iv     = salt_and_iv
        self._using_extract   = True
        return self

    def difficulty_info(self):
        return "{:,} PBKDF2-{} iterations".format(self._iter_count or 10, self._crypto_prf.upper())

    def init_logfile(self):
        with open(self._possible_passwords_file, 'a') as logfile:
            logfile.write(
        "\n\n" +
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") + " New Recovery Started...\n" +
        "This file contains passwords and blocks from passwords which `may` not exactly match those that "
        "BTCRecover searches for by default. \n\n"
        "Examples of successfully decrypted blocks will not just be random characters, "
        "some examples of what correctly decryped blocks logs look like are:\n\n"
        "Possible Password ==>btcr-test-password<== in Decrypted Block ==>{\n\"guid\" : \"9bb<==\n"
        "Possible Password ==>testblockchain<== in Decrypted Block ==>{\"address_book\":<==\n"
        "Possible Password ==>btcr-test-password<== in Decrypted Block ==>{\"tx_notes\":{},\"\n"
        "Possible Password ==>Testing123!<== in Decrypted Block ==>{\"double_encrypt<==\n"
        "\n"
        "Note: The markers ==> and <== are not part of either your password or the decrypted block...\n\n"
        "If the password works and was not correctly found, or your wallet detects a false positive, please report the decrypted block data at "
        "https://github.com/3rdIteration/btcrecover/issues/\n\n")
        print("* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *")
        print("*                     Note for Blockchain.com Wallets...                *")
        print("*                                                                       *")
        print("*   Writing all `possibly matched` and fully matched Passwords &        *")
        print("*   Decrypted blocks to ", self._possible_passwords_file)
        print("*   This can be disabled with the --disablesavepossiblematches argument *")
        print("* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *")
        print()

    # A bit fragile because it assumes that some specific text is in the first encrypted block,
    # This was "guid" as of 6/2014 (since 12/2011)
    # As of May 2020, guid no longer appears in the first block, but 'tx_notes' appears there instead
    # Also check to see if the first block starts with 'address_book'
    # first as was apparently the case with some wallets created around Jan 2014
    # (see https://github.com/gurnec/btcrecover/issues/ that start with "double_encryption"
    # as per this issue here: https://github.com/3rdIteration/btcrecover/issues/96
    def check_blockchain_decrypted_block(self, unencrypted_block, password):
        # Return True if
        if re.search(self.matchStrings, unencrypted_block):
            try:
                unencrypted_block.decode("ascii")
                return True
            except UnicodeDecodeError:  # Likely a false positive if we can't...
                if self._savepossiblematches:
                    with open(self._possible_passwords_file, 'a', encoding="utf_8") as logfile:
                        logfile.write(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") +
                                      " Found Likely False Positive Password (with non-Ascii characters in decrypted block) ==>" +
                                      password.decode("utf_8") +
                                      "<== in Decrypted Block ==>" +
                                      unencrypted_block.decode("utf-8", "ignore") +
                                      "<==\n")
                        print(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                              "**NOTICE** Possible (Unlikely) Match Found, recorded in possible_passwords.log")

        elif unencrypted_block[0] == ord("{"):
            if b'"' in unencrypted_block[:4]: # If it really is a json wallet fragment, there will be a double quote in there within the first few characters...
                try:
                    # Try to decode the decrypted block to ascii, this will pretty much always fail on anything other
                    # than the correct password
                    unencrypted_block.decode("ascii")
                    if self._savepossiblematches:
                        with open(self._possible_passwords_file, 'a', encoding="utf_8") as logfile:
                            logfile.write(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") +
                                          " Possible Password ==>" +
                                          password.decode("utf_8") +
                                          "<== in Decrypted Block ==>" +
                                          unencrypted_block.decode("ascii") +
                                          "<==\n")
                            print(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                  "**NOTICE** Possible (Unlikely) Match Found, recorded in possible_passwords.log")
                except UnicodeDecodeError:
                    pass

                            

        return False

    def return_verified_password_or_false(self, passwords): # Blockchain.com Main Password
        return self._return_verified_password_or_false_opencl(passwords) if (not isinstance(self.opencl_algo,int)) \
          else self._return_verified_password_or_false_cpu(passwords)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, arg_passwords): # Blockchain.com Main Password
        # Copy a few globals into local for a small speed boost
        l_pbkdf2_hmac        = _engine.pbkdf2_hmac
        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        l_aes256_ofb_decrypt = _engine.aes256_ofb_decrypt
        encrypted_block      = self._encrypted_block
        salt_and_iv          = self._salt_and_iv
        iter_count           = self._iter_count

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        prf = self._crypto_prf  # "sha1" for v0-v4 wallets, "sha256" for v5

        v0 = not iter_count     # version 0.0 wallets don't specify an iter_count
        if v0: iter_count = 10  # the default iter_count for version 0.0 wallets

        for count, password in enumerate(passwords, 1):
            key = l_pbkdf2_hmac(prf, password, salt_and_iv, iter_count, 32)              # iter_count iterations
            unencrypted_block = l_aes256_cbc_decrypt(key, salt_and_iv, encrypted_block)  # CBC mode

            if self.check_blockchain_decrypted_block(unencrypted_block, password):
                # Decrypt and dump the wallet if required
                self.decrypt_wallet(password)
                return password.decode("utf_8", "replace"), count

        if v0:
            # Convert Unicode strings (lazily) to UTF-8 bytestrings
            passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

            # Try the older encryption schemes possibly used in v0.0 wallets
            for count, password in enumerate(passwords, 1):
                key = l_pbkdf2_hmac("sha1", password, salt_and_iv, 1, 32)                   # only 1 iteration
                unencrypted_block = l_aes256_cbc_decrypt(key, salt_and_iv, encrypted_block)  # CBC mode
                # print("CBC:", unencrypted_block)
                if self.check_blockchain_decrypted_block(unencrypted_block, password):
                    # Decrypt and dump the wallet if required
                    self.decrypt_wallet(password)
                    return password.decode("utf_8", "replace"), count

                unencrypted_block = l_aes256_ofb_decrypt(key, salt_and_iv, encrypted_block)  # OFB mode
                # print("OBF:", unencrypted_block)
                if self.check_blockchain_decrypted_block(unencrypted_block, password):
                    # Decrypt and dump the wallet if required
                    self.decrypt_wallet(password)
                    return password.decode("utf_8", "replace"), count

        return False, count

    def _return_verified_password_or_false_opencl(self, arg_passwords): # Blockchain.com Main Password
        # Copy a few globals into local for a small speed boost
        l_aes256_cbc_decrypt = _engine.aes256_cbc_decrypt
        l_aes256_ofb_decrypt = _engine.aes256_ofb_decrypt
        encrypted_block      = self._encrypted_block
        salt_and_iv          = self._salt_and_iv
        iter_count           = self._iter_count

        # Convert Unicode strings to UTF-8 bytestrings. Materialize the list
        # once (the old code re-encoded the whole batch after the kernel call
        # just to zip the results back together).
        passwords = [p.encode("utf_8", "ignore") for p in arg_passwords]

        # v5 wallets stretch with SHA256; v0-v4 with SHA1 (contexts set in opencl_helpers)
        if self._crypto_prf == "sha256":
            pbkdf2_context = self.opencl_context_pbkdf2_sha256
        else:
            pbkdf2_context = self.opencl_context_pbkdf2_sha1
        clResult = self.opencl_algo.cl_pbkdf2(pbkdf2_context, passwords, salt_and_iv, iter_count, 32)

        results = zip(passwords, clResult)

        for count, (password,key) in enumerate(results, 1):
            unencrypted_block = l_aes256_cbc_decrypt(key, salt_and_iv, encrypted_block)  # CBC mode
            if self.check_blockchain_decrypted_block(unencrypted_block, password):
                # Decrypt and dump the wallet if required
                self.decrypt_wallet(password)
                return password.decode("utf_8", "replace"), count

        return False, count


@register_wallet_class
class WalletBlockchainSecondpass(WalletBlockchain):

    _dump_privkeys_file = None
    _dump_wallet_file = None
    _using_extract = False

    def data_extract_id():
        return "bs"

    def decrypt_secondpass_privkey(self, encrypted, password, iterations, legacy_decrypt):
        # Convert and split encrypted private key
        encrypted = base64.b64decode(encrypted)
        iv, encrypted = encrypted[:16], encrypted[16:]

        # Create the decryption key and decrypt the private key
        aeshash = _engine.pbkdf2_hmac("sha1", password, iv, iterations, 32)
        if not legacy_decrypt:
            clear = _engine.aes256_cbc_decrypt(aeshash, iv, encrypted)
        else:
            clear = _engine.aes256_ofb_decrypt(aeshash, iv, encrypted)

        # Remove ISO 10126 Padding
        pad_len = clear[-1]
        decrypted = clear[:-pad_len]
        return decrypted

    def decrypt_wallet(self, password, iter_count, legacy_decrypt = False):
        from lib.cashaddress import base58

        # Can't decrypt or dump an extract in any meaninful way...
        if self._using_extract:
            return

        # If we aren't dumping these files, then just return...
        if not (self._dump_wallet_file or self._dump_privkeys_file):
            return

        # Decrypt the keys and add these items to the json for their associated address
        for key in self._wallet_json['keys']:
            privkey = self.decrypt_secondpass_privkey(key["priv"],
                                                    self._wallet_json['sharedKey'].encode('ascii') + password,
                                                    iter_count, legacy_decrypt)

            key['priv_decrypted'] = base58.b58encode(base58.b58decode(privkey))

            # Need to check that the private key is actually 64 characters (32 bytes) long, as some blockchain wallets
            # have a bug where the base58 private keys in wallet files leave off any leading zeros...
            privkey = binascii.hexlify(base58.b58decode(privkey))
            privkey = privkey.zfill(64)
            privkey = binascii.unhexlify(privkey)

            # Some versions of blockchain wallets can be inconsistent in whether they used compressed or uncompressed addresses
            # Rather than do something clever like check the addr key for to check which, just dump both for now...
            key['privkey_compressed'] = base58.b58encode_check(bytes([0x80]) + privkey + bytes([0x1]))
            key['privkey_uncompressed'] = base58.b58encode_check(bytes([0x80]) + privkey)

        # Older wallets don't have any hd_wallets at all, so handle this gracefully
        try:
            for hd_wallets in self._wallet_json['hd_wallets']:
                for accounts in hd_wallets['accounts']:
                    # Legacy v3 format: xpriv directly on the account
                    if 'xpriv' in accounts:
                        accounts['xpriv_decrypted'] = self.decrypt_secondpass_privkey(accounts["xpriv"],
                                                                  self._wallet_json['sharedKey'].encode('ascii') + password,
                                                                  iter_count, legacy_decrypt).decode()
                    # v4+ format: one xpriv per derivation/script-type
                    for derivation in accounts.get('derivations', []):
                        if 'xpriv' in derivation:
                            derivation['xpriv_decrypted'] = self.decrypt_secondpass_privkey(derivation["xpriv"],
                                                                  self._wallet_json['sharedKey'].encode('ascii') + password,
                                                                  iter_count, legacy_decrypt).decode()
        except:
            pass

        if self._dump_wallet_file:
            self.dump_wallet()

        if self._dump_privkeys_file:
            self.dump_privkeys()

    # This just dumps the wallet json as-is (regardless of whether the keys have been decrypted
    def dump_wallet(self):
        with open(self._dump_wallet_file, 'a') as logfile:
                logfile.write(json.dumps(self._wallet_json, indent=4))

    # This just dumps the wallet private keys
    def dump_privkeys(self):
        with open(self._dump_privkeys_file, 'a') as logfile:
            logfile.write("Private Keys (For copy/paste in to Electrum) are below...\n")

            for key in self._wallet_json['keys']:
                # Blockchain.com wallets are fairly inconsistent in whether they used
                # compressed or uncompressed keys, so produce both...
                logfile.write(key['privkey_compressed'] + "\n")
                logfile.write(key['privkey_uncompressed'] + "\n")

            try:
                for hd_wallets in self._wallet_json['hd_wallets']:
                    for accounts in hd_wallets['accounts']:
                        # Legacy v3 format: xpriv directly on the account
                        if 'xpriv_decrypted' in accounts:
                            logfile.write(accounts['xpriv_decrypted']+ "\n")
                        # v4+ format: one xpriv per derivation/script-type
                        for derivation in accounts.get('derivations', []):
                            if 'xpriv_decrypted' in derivation:
                                logfile.write(derivation['xpriv_decrypted']+ "\n")
            except:
                pass


    @staticmethod
    def is_wallet_file(wallet_file): return False  # never auto-detected as this wallet type

    # Load a Blockchain wallet file to get the "Second Password" hash,
    # decrypting the wallet if necessary
    @classmethod
    def load_from_filename(cls, wallet_filename, password = None, force_purepython = False):
        from uuid import UUID

        with open(wallet_filename) as wallet_file:
            data = wallet_file.read(MAX_WALLET_FILE_SIZE)  # up to 64M, typical size is a few k

        crypto_prf = "sha1"
        try:
            # Assuming the wallet is encrypted, get the encrypted data
            data, iter_count, crypto_prf, _ = cls._parse_encrypted_blockchain_wallet(data)
        except ValueError as e:
            # This is the one error to expect and ignore which occurs when the wallet isn't encrypted
            if e.args[0] == "Can't find either version nor payload attributes in Blockchain file":
                pass
            else:
                raise
        except Exception as e:
            error_exit(str(e))
        else:
            # If there were no problems getting the encrypted data, decrypt it
            if not password:
                password = prompt_unicode_password(
                    "Please enter the Blockchain wallet's main password: ",
                    "encrypted Blockchain files must be decrypted before searching for the second password")
            password = password.encode("utf_8")
            data, salt_and_iv = data[16:], data[:16]
            load_pbkdf2_library(force_purepython)
            load_aes256_library(force_purepython)

            if iter_count:  # v2.0+ wallets have a single possible encryption scheme
                data = cls.decrypt_current(cls, password, salt_and_iv, iter_count, data, prf=crypto_prf)
            else:           # v0.0 wallets have three different possible encryption schemes
                data = cls.decrypt_current(cls, password, salt_and_iv, 10, data) or \
                       cls.decrypt_current(cls, password, salt_and_iv, 1, data) or \
                       cls.decrypt_old(cls, password, salt_and_iv, data)
            if not data:
                error_exit("can't decrypt wallet (wrong main password?)")

        # Load and parse the now-decrypted wallet
        data = json.loads(data)
        if not data.get("double_encryption"):
            error_exit("double encryption with a second password is not enabled for this wallet")

        # Extract and save what we need to perform checking on the second password
        try:
            iter_count = data["options"]["pbkdf2_iterations"]
            if not isinstance(iter_count, int) or iter_count < 1:
                raise ValueError("Invalid Blockchain second password pbkdf2_iterations " + str(iter_count))
        except KeyError:
            iter_count = 0
        self = cls(iter_count, loading=True)
        #
        self._password_hash = base64.b16decode(data["dpasswordhash"], casefold=True)
        if len(self._password_hash) != 32:
            raise ValueError("Blockchain second password hash is not 32 bytes long")
        #

        self._salt = data["sharedKey"].encode("ascii")

        if str(UUID(self._salt.decode().replace("-",""))).encode() != self._salt:
            raise ValueError("Unrecognized Blockchain salt format")

        self._wallet_json = data

        return self

    # Import extracted Blockchain file data necessary for second password checking
    @classmethod
    def load_from_data_extract(cls, file_data):
        from uuid import UUID
        # These are the same second password hash, salt, iteration count retrieved above
        password_hash, uuid_salt, iter_count = struct.unpack(b"< 32s 16s I", file_data)
        self = cls(iter_count, loading=True)
        self._salt          = str(UUID(bytes=uuid_salt))
        self._password_hash = password_hash
        self._using_extract = True
        return self

    def difficulty_info(self):
        return ("{:,}".format(self._iter_count) if self._iter_count else "1-10") + " SHA-256 iterations"

    def return_verified_password_or_false(self, passwords): # Blockchain.com second Password
        return self._return_verified_password_or_false_opencl(passwords) if (not isinstance(self.opencl_algo,int)) \
          else self._return_verified_password_or_false_cpu(passwords)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, arg_passwords): # Blockchain.com Secondpassword
        # Copy vars into locals for a small speed boost
        l_sha256 = hashlib.sha256
        password_hash = self._password_hash
        salt          = self._salt
        iter_count    = self._iter_count

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        for count, password in enumerate(passwords, 1):

            # Newer wallets specify an iter_count and use something similar to PBKDF1 with SHA-256
            if iter_count:
                if isinstance(salt,str): running_hash = salt.encode() + password
                if isinstance(salt,bytes): running_hash = salt + password
                for i in range(iter_count):
                    running_hash = l_sha256(running_hash).digest()
                if running_hash == password_hash:
                    #print("Debug: Matched Second pass (Iter-Count present)")
                    # Decrypt wallet and dump if required
                    self.decrypt_wallet(password, iter_count)
                    return password.decode("utf_8", "replace"), count

            # Older wallets used one of three password hashing schemes
            # 2022-03 Update - It also seems that some newer (v3) wallets use these older hashing schemes too...
            if isinstance(salt,str): running_hash = l_sha256(salt.encode() + password).digest()
            if isinstance(salt, bytes): running_hash = l_sha256(salt + password).digest()
            # Just a single SHA-256 hash
            if running_hash == password_hash:
                #print("Debug: Matched Second pass (Single Hash)")
                # Decrypt wallet and dump if required
                self.decrypt_wallet(password, 1)
                return password.decode("utf_8", "replace"), count
            # Exactly 10 hashes (the first of which was done above)
            for i in range(9):
                running_hash = l_sha256(running_hash).digest()
            if running_hash == password_hash:
                #print("Debug: Matched Second pass (Exactly 10 hashes)")
                # Decrypt wallet and dump if required
                self.decrypt_wallet(password, 10)
                return password.decode("utf_8", "replace"), count
            # A single unsalted hash
            if l_sha256(password).digest() == password_hash:
                #print("Debug: Matched Second pass (Single Unsalted Hash)")
                # Decrypt wallet and dump if required
                self.decrypt_wallet(password, 1, True)
                return password.decode("utf_8", "replace"), count

        return False, count

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_opencl(self, arg_passwords): # Blockchain.com Secondpassword
        # Copy vars into locals for a small speed boost
        l_sha256 = hashlib.sha256
        password_hash = self._password_hash
        salt          = self._salt
        iter_count    = self._iter_count

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        hashed_keys = []
        for password in passwords:
            if isinstance(salt, str): derived_key = salt.encode() + password
            if isinstance(salt, bytes): derived_key = salt + password
            hashed_keys.append(l_sha256(derived_key).digest())

        if iter_count:
            clResult = self.opencl_algo.cl_hash_iterations(self.opencl_context_hash_iterations_sha256, hashed_keys, self._iter_count-1, 8)

            # This list is consumed, so recreated it and zip
            passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

            results = zip(passwords, clResult)

        # Newer wallets specify an iter_count and use something similar to PBKDF1 with SHA-256
            for count, (password, derived_key) in enumerate(results, 1):
                if derived_key == password_hash:
                    self.decrypt_wallet(password, iter_count)
                    return password.decode("utf_8", "replace"), count

        # Older wallets used one of three password hashing schemes
        # 2022-03 Update - It also seems that some newer (v3) wallets use these older hashing schemes too...
        # (These older encryption schemes aren't worth running on the GPU, too few iterations)

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        for count, password in enumerate(passwords, 1):
            if isinstance(salt, str): running_hash = l_sha256(salt.encode() + password).digest()
            if isinstance(salt, bytes): running_hash = l_sha256(salt + password).digest()
            # Just a single SHA-256 hash
            if running_hash == password_hash:
                # print("Debug: Matched Second pass (Single Hash)")
                # Decrypt wallet and dump if required
                self.decrypt_wallet(password, 1)
                return password.decode("utf_8", "replace"), count
            # Exactly 10 hashes (the first of which was done above)
            for i in range(9):
                running_hash = l_sha256(running_hash).digest()
            if running_hash == password_hash:
                # print("Debug: Matched Second pass (Exactly 10 hashes)")
                # Decrypt wallet and dump if required
                self.decrypt_wallet(password, 10)
                return password.decode("utf_8", "replace"), count
            # A single unsalted hash
            if l_sha256(password).digest() == password_hash:
                # print("Debug: Matched Second pass (Single Unsalted Hash)")
                # Decrypt wallet and dump if required
                self.decrypt_wallet(password, 1, True)
                return password.decode("utf_8", "replace"), count


        return False, count

