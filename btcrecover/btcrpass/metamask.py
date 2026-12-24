# metamask.py -- btcrecover wallet classes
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

"""Metamask browser-extension wallet-file password recovery.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### Metamask ###############

@register_wallet_class
class WalletMetamask(object):
    opencl_algo = -1

    _savepossiblematches = True
    _possible_passwords_file = "possible_passwords.log"

    _dump_privkeys_file = None
    _dump_wallet_file = None

    _using_extract = False

    _mobileWallet = False

    def data_extract_id():
        return "mt"

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            walletdata = wallet_file.read().decode("utf-8","ignore").replace("\\","")
        except: return False
        return ("\"data\"" in walletdata and "\"iv\"" in walletdata and "\"salt\"" in walletdata)  or ("\"lib\":\"original\"" in walletdata) # Metamask wallets have these three keys in the json (Other supported wallet times have one or the other, but not all three), metamask mobile has a lib:original string

    def __init__(self, iter_count, loading=False):
        assert loading, 'use load_from_* to create a ' + self.__class__.__name__
        pbkdf2_library_name = load_pbkdf2_library().__name__
        aes_library_name = load_aes256_library().__name__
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

    # Load a metamask wallet file
    @classmethod
    def load_from_filename(cls, wallet_filename):
        tryLoadJSONFile = False
        try:
            leveldb_records = ccl_leveldb.RawLevelDb(wallet_filename)
            walletdata_list = []
            for record in leveldb_records.iterate_records_raw():
                # print(record)
                # For LDB files and Ronin wallet log files
                if b"vault" in record.key or b"encryptedVault" in record.key:
                    data = record.value.decode("utf-8", "ignore").replace("\\", "")
                    if "\"salt\"" in data:
                        if data in walletdata_list:
                            continue

                        wallet_data = data[1:-1]

                if b"data" in record.key:
                    data = record.value.decode("utf-8", "ignore").replace("\\", "")
                    if "\"salt\"" in data:
                        walletStartText = "\"vault\""

                        wallet_data_start = data.lower().find(walletStartText)

                        wallet_data_trimmed = data[wallet_data_start:]

                        wallet_data_start = wallet_data_trimmed.find("\"data\"")
                        wallet_data_trimmed = wallet_data_trimmed[wallet_data_start - 1:]

                        wallet_data_end = wallet_data_trimmed.find("}\"}")
                        wallet_data = wallet_data_trimmed[:wallet_data_end + 1]

                        if wallet_data in walletdata_list:
                            continue

                        walletdata_list.append(wallet_data)

        except ValueError:
            tryLoadJSONFile = True

        except NameError:
            print("\n********************************************************************************")
            print("WARNING: Unable to load LevelDB module, likely due to it needing Python 3.8+")
            print("********************************************************************************\n")

            tryLoadJSONFile = True


        if tryLoadJSONFile:
            # Try loading the wallet as a JSON file (If it has been copy/pasted from a browser)
            with open(wallet_filename, "rb") as wallet_file:
                wallet_data = wallet_file.read().decode("utf-8","ignore").replace("\\","")

        try:
            wallet_json = json.loads(wallet_data)

        # The JSON data might be from a Metamask mobile wallet
        except json.decoder.JSONDecodeError:
            walletStartText = "vault"
            wallet_data_start = wallet_data.lower().find(walletStartText)
            wallet_data_trimmed = wallet_data[wallet_data_start:]
            wallet_data_start = wallet_data_trimmed.find("cipher")
            wallet_data_trimmed = wallet_data_trimmed[wallet_data_start - 2:]
            wallet_data_end = wallet_data_trimmed.find("}")
            wallet_data = wallet_data_trimmed[:wallet_data_end + 1]
            wallet_json = json.loads(wallet_data)

        if "\"lib\":\"original\"" in wallet_data:
            self = cls(5000, loading=True)
            self.salt = wallet_json["salt"].encode()
            self.encrypted_vault = base64.b64decode(wallet_json["cipher"])
            self.encrypted_block = base64.b64decode(wallet_json["cipher"])[:16]
            self.iv = binascii.unhexlify(wallet_json["iv"])
            self._mobileWallet = True
        elif "keyMetadata" in wallet_data:
            hash_iterations = wallet_json["keyMetadata"]["params"]["iterations"]
            self = cls(hash_iterations, loading=True)
            self.salt = base64.b64decode(wallet_json["salt"])
            self.encrypted_vault = base64.b64decode(wallet_json["data"])
            self.encrypted_block = base64.b64decode(wallet_json["data"])[:16]
            self.iv = base64.b64decode(wallet_json["iv"])
        else:
            self = cls(10000, loading=True)
            self.salt = base64.b64decode(wallet_json["salt"])
            self.encrypted_vault = base64.b64decode(wallet_json["data"])
            self.encrypted_block = base64.b64decode(wallet_json["data"])[:16]
            self.iv = base64.b64decode(wallet_json["iv"])
        return self

    # Import extracted Metamask vault data necessary for password checking
    @classmethod
    def load_from_data_extract(cls, file_data):
        # These are the same first encrypted block, iv and salt count retrieved above
        extract_with_iterations = struct.calcsize("< 16s 16s 32s I 1?")
        extract_without_iterations = struct.calcsize("< 16s 16s 32s 1?")

        if len(file_data) == extract_with_iterations:
            encrypted_block, iv, salt, hash_iterations, isMobileWallet = struct.unpack(b"< 16s 16s 32s I 1?", file_data)
        elif len(file_data) == extract_without_iterations:
            encrypted_block, iv, salt, isMobileWallet = struct.unpack(b"< 16s 16s 32s 1?", file_data)
            hash_iterations = 5000 if isMobileWallet else 10000
        else:
            raise ValueError("unrecognized metamask extract format")

        self = cls(hash_iterations, loading=True)
        if isMobileWallet:
            self.salt = salt[:-8]
        else:
            self.salt = salt
        self.encrypted_block = encrypted_block
        self.iv = iv
        self._mobileWallet = isMobileWallet
        self.encrypted_vault = ""
        self._using_extract   = True
        return self

    def difficulty_info(self):
        if not self._mobileWallet:
            return str(self._iter_count) + " PBKDF2-SHA256 iterations"
        else:
            return format(self._iter_count, ",") + " PBKDF2-SHA512 iterations"

    def init_logfile(self):
        with open(self._possible_passwords_file, 'a') as logfile:
            logfile.write(
        "\n\n" +
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") + " New Recovery Started...\n" +
        "This file contains passwords and blocks from passwords which `may` not exactly match those that "
        "BTCRecover searches for by default. \n\n"
        "Examples of successfully decrypted blocks will not just be random characters, "
        "some examples of what correctly decryped blocks logs look like are:\n\n"
        "Possible Password ==>btcr-test-password<== in Decrypted Block ==>[{\"type\":\"HD Key<==\n"
        "Possible Password ==>btcr-test-password<== in Decrypted Block ==>\"{\\\"mnemonic\\\":<==\n"
        "Possible Password ==>BTCR-test-passw0rd<== in Decrypted Block ==>{\"version\":\"v2\",<==\n"
        "Note: The markers ==> and <== are not part of either your password or the decrypted block...\n\n"
        "If the password works and was not correctly found, or your wallet detects a false positive, please report the decrypted block data at "
        "https://github.com/3rdIteration/btcrecover/issues/\n\n")
        print("* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *")
        print("*               Note for Metamask (And related) Wallets...              *")
        print("*                                                                       *")
        print("*   Writing all `possibly matched` and fully matched Passwords &        *")
        print("*   Decrypted blocks to ", self._possible_passwords_file)
        print("*   This can be disabled with the --disablesavepossiblematches argument *")
        print("* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *")
        print()

    # A bit fragile because it assumes that some specific text is in the first encrypted block,
    def check_decrypted_block(self, unencrypted_block, password):
        if unencrypted_block[0] == ord("{") or unencrypted_block[0] == ord("[") or unencrypted_block[0] == ord('"'):
            if b'"' in unencrypted_block[:4]:  # If it really is a json wallet fragment, there will be a double quote in there within the first few characters...
                try:
                    # Try to decode the decrypted block to ascii, this will pretty much always fail on anything other
                    # than the correct password
                    unencrypted_block.decode("ascii")
                    if self._savepossiblematches:
                        with open(self._possible_passwords_file, 'a') as logfile:
                            logfile.write(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") +
                                          " Possible Password ==>" +
                                          password.decode("utf_8") +
                                          "<== in Decrypted Block ==>" +
                                          unencrypted_block.decode("ascii") +
                                          "<==\n")
                except UnicodeDecodeError:
                    pass

            # Return True if
            if re.search(b"\"type\"|version|mnemonic", unencrypted_block):
                if not self._savepossiblematches:
                    return unencrypted_block.isascii()
                else:
                    try:
                        with open('possible_passwords.log', 'a') as logfile:
                            logfile.write(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") +
                                          " Found Password ==>" +
                                          password.decode("utf_8") +
                                          "<== in Decrypted Block ==>" +
                                          unencrypted_block.decode("ascii") +
                                          "<==\n")
                            return True  # Only return true if we can successfully decode the block in to ascii

                    except UnicodeDecodeError:  # Likely a false positive if we can't...
                        with open('possible_passwords.log', 'a') as logfile:
                            logfile.write(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") +
                                          " Found Likely False Positive Password (with non-Ascii characters in decrypted block) ==>" +
                                          password.decode("utf_8") +
                                          "<== in Decrypted Block ==>" +
                                          unencrypted_block.decode("utf-8", "ignore") +
                                          "<==\n")

        return False

    def dump_wallet(self,key):
        # If the dump wallet argument was used, just copy that path to dump-privkeys
        if self._dump_wallet_file:
            self._dump_privkeys_file = self._dump_wallet_file

        if self._dump_privkeys_file and not self._using_extract:
            # Decrypt vault
            if not self._mobileWallet:
                decrypted_vault = AES.new(key, AES.MODE_GCM, nonce=self.iv).decrypt(self.encrypted_vault).decode("utf-8", "ignore")
            else:
                decrypted_vault = AES.new(key, AES.MODE_CBC, self.iv).decrypt(self.encrypted_vault).decode("utf-8", "ignore")

            # Parse to JSON
            decoder = json.JSONDecoder()
            decrypted_vault_json, extrachars = decoder.raw_decode(decrypted_vault)

            try:
                # Convert ascii list to string (Needed for some environments)
                mnemonic = decrypted_vault_json[0]['data']['mnemonic']
                mnemonic = ''.join(map(chr, mnemonic))
                decrypted_vault_json[0]['data']['mnemonic'] = mnemonic
            except TypeError:
                pass # The conversion will fail if mnemonic is stored as a normal string
            except KeyError:
                pass  # The conversion will fail if there are extra items in the wallet and it's a normal string (like with Binance Chain wallet)

            #Dump to file
            with open(self._dump_privkeys_file, 'a') as logfile:
                logfile.write(json.dumps(decrypted_vault_json))

    def return_verified_password_or_false(self, passwords):  # Metamask
        return self._return_verified_password_or_false_opencl(passwords) if (not isinstance(self.opencl_algo, int)) \
            else self._return_verified_password_or_false_cpu(passwords)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, arg_passwords):  # Metamask
        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        for count, password in enumerate(passwords, 1):
            if not self._mobileWallet:
                key = hashlib.pbkdf2_hmac('sha256', password, self.salt, self._iter_count, 32)
                decrypted_block = AES.new(key, AES.MODE_GCM, nonce=self.iv).decrypt(self.encrypted_block)
            else:
                key = hashlib.pbkdf2_hmac('sha512', password, self.salt, self._iter_count, 32)
                decrypted_block = AES.new(key, AES.MODE_CBC, self.iv).decrypt(self.encrypted_block)


            if self.check_decrypted_block(decrypted_block, password):
                # This just dumps the wallet private keys (if required)
                self.dump_wallet(key)

                return password.decode("utf_8", "replace"), count

        return False, count

    def _return_verified_password_or_false_opencl(self, arg_passwords):
        # Convert Unicode strings to UTF-8 bytestrings. Deliberately no NFKD
        # normalization: this must match the CPU path exactly, so that a given
        # password list verifies identically on either backend. Materialize the
        # list once (the old code re-encoded the whole batch after the kernel
        # call just to zip the results back together).
        passwords = [p.encode("utf_8", "ignore") for p in arg_passwords]

        if not self._mobileWallet:
            clResult = self.opencl_algo.cl_pbkdf2(self.opencl_context_pbkdf2_sha256, passwords, self.salt, self._iter_count, 32)
        else:
            clResult = self.opencl_algo.cl_pbkdf2(self.opencl_context_pbkdf2_sha512, passwords, self.salt, self._iter_count, 32)

        results = zip(passwords, clResult)

        for count, (password, result) in enumerate(results, 1):
            if not self._mobileWallet:
                decrypted_block = AES.new(result, AES.MODE_GCM, nonce=self.iv).decrypt(self.encrypted_block)
            else:
                decrypted_block = AES.new(result, AES.MODE_CBC, self.iv).decrypt(self.encrypted_block)

            if self.check_decrypted_block(decrypted_block, password):
                # This just dumps the wallet private keys
                self.dump_wallet(result)

                return password.decode("utf_8", "replace"), count

        return False, count

