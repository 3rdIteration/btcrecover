# blockio.py -- btcrecover wallet classes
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

"""Block.io and BitGo API-credential recovery.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### Block.io ###############

@register_wallet_class
class WalletBlockIO(object):
    opencl_algo = -1
    _savepossiblematches = False

    _dump_privkeys_file = None
    _dump_wallet_file = None
    _using_extract = False

    def __init__(self):
        try:
            import ecdsa
        except ModuleNotFoundError:
            exit(
                "\nERROR: Cannot load ecdsa module which is required for block.io wallets... You can install it with the command 'pip3 install ecdsa")

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            walletdata = wallet_file.read()
        except: return False
        return (b"user_key" in walletdata and b"encrypted_passphrase" in walletdata)  # Block.io wallets have a user_key field and emcrypted passphrase fields which are quite unique

    def passwords_per_seconds(self, seconds):
        try:
            if self.user_key['algorithm']['pbkdf2_iterations'] == 2048:
                return 5000
            else:
                return 150 # Newer wallets use over 100,000 PBKDF2 iterations
        except KeyError: # Older Legacy wallets don't have a algorithm key at all...
            return 5000

    # Load a Dogechain wallet file
    @classmethod
    def load_from_filename(cls, wallet_filename):
        self = cls()
        with open(wallet_filename, "rb") as wallet_file:
                wallet_data = wallet_file.read()

        json_data = json.loads(wallet_data)
        # There are two ways that the JSON from block.io can be formatted, depending on which backup the user retrieves
        try:
            self.user_key = json_data['data']['current_user_keys'][0]['user_key']
        except KeyError:
            self.user_key = json_data['data']['user_key']
        return self

    def difficulty_info(self):
        try:
            iter_count = self.user_key['algorithm']['pbkdf2_iterations']
            hash_function = self.user_key['algorithm']['pbkdf2_hash_function']
        except KeyError:
            iter_count = 2048
            hash_function = "SHA256"
        return str(iter_count) + " " + hash_function + " Iterations"

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def return_verified_password_or_false(self, arg_passwords):  # block.io Main Password

        for count, password in enumerate(arg_passwords, 1):
            try:
                pubkey_hex = _block_io_extract_pubkey(self.user_key, password)
                if self.user_key['public_key'].encode() == pubkey_hex:
                    return password, count

            except _BlockIODecryptionError:
                pass
            except binascii.Error:
                pass

        return False, count

############### Bitgo User Key ###############

@register_wallet_class
class WalletBitGo(object):
    opencl_algo = -1
    _savepossiblematches = False

    _dump_privkeys_file = None
    _dump_wallet_file = None
    _using_extract = False

    def __init__(self):
        if not sjcl_available:
            exit(
                "\nERROR: Cannot load SJCL module which is required for BitGo wallets... You can install it with the command 'pip3 install sjcl")

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            walletdata = wallet_file.read()
            json.loads(walletdata) # Check if it's a valid JSON
        except: return False

        # Require the quoted SJCL field names rather than bare substrings: "adata" as a bare
        # substring matches inside "metadata", which made ordinary application JSON files
        # (telemetry, i18n, catalogs) detect as BitGo wallets.
        return (b'"adata"' in walletdata and b'"iv"' in walletdata
                and b'"salt"' in walletdata and b'"ct"' in walletdata)

    def passwords_per_seconds(self, seconds):
        return 5

    # Load a Dogechain wallet file
    @classmethod
    def load_from_filename(cls, wallet_filename):
        self = cls()
        with open(wallet_filename, "rb") as wallet_file:
                wallet_data = wallet_file.read()

        self.user_key = json.loads(wallet_data)

        return self

    def difficulty_info(self):
        iter_count = self.user_key['iter']
        hash_function = str(self.user_key['ks'])
        return str(iter_count) + " SHA" + hash_function + " Iterations"

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def return_verified_password_or_false(self, arg_passwords):  # block.io Main Password

        for count, password in enumerate(arg_passwords, 1):
            try:
                # As in JavaScript; given a str, the Python version would use Latin-1
                SJCL().decrypt(self.user_key, password.encode("utf_8", "ignore"))
                return password, count

            except ValueError:
                pass

        return False, count

