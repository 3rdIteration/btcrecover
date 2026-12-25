# web_misc.py -- btcrecover wallet classes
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

"""Web-service wallets (btc.com/blocktrail, ToastWallet) and the null wallet.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### btc.com Wallet (blocktrail wallet) ###############
# Used to recover the wallet password to enable recovery from the btc.com recovery PDF.
# The logic and variable names here follow the code/logic from https://github.com/blocktrail/wallet-recovery-tool/
# as closely as possible

@register_wallet_class
class Walletbtc_com(object):
    opencl_algo = -1

    def decode(self, mnemonic):
        paddingDummy = 129  # Because salts with length > 128 should be forbidden
        mnemo = Mnemonic("english")
        decoded_data = mnemo.to_entropy(mnemonic)

        padFinish = 0
        while True:
            if decoded_data[padFinish] == paddingDummy:
                padFinish = padFinish + 1
            else:
                break

        return decoded_data[padFinish:]

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            walletdata = wallet_file.read()
        except: return False
        return (b"passwordEncryptedSecretMnemonic" in walletdata) # A pretty unique tag in

    @classmethod
    def load_from_filename(cls, wallet_filename):
        self = cls()

        # Open a JSON file containing the wallet data, as parsed by the browser based btc.com wallet recovery tool
        # (You can manually create this file, all BTCRecover uses is the password encrypted secret mnemonic,
        # you can leave the rest out to avoid exposing the actal wallet private keys to the system running BTCRecover)
        with open(wallet_filename) as wallet_file:
            wallet_json = json.load(wallet_file)

        PasswordEncryptedSecret = wallet_json['passwordEncryptedSecretMnemonic'].strip()
        passwordEncryptedSecretMnemonic = self.decode(PasswordEncryptedSecret)

        # Save the salt length
        self.saltLen = passwordEncryptedSecretMnemonic[0]
        passwordEncryptedSecretMnemonic = passwordEncryptedSecretMnemonic[1:]

        # Save the salt
        self.salt = passwordEncryptedSecretMnemonic[:self.saltLen]
        passwordEncryptedSecretMnemonic = passwordEncryptedSecretMnemonic[self.saltLen:]

        # Save the iterations #
        self.iterations = int.from_bytes(passwordEncryptedSecretMnemonic[:4], 'little')
        passwordEncryptedSecretMnemonic = passwordEncryptedSecretMnemonic[4:]

        # Construct and save the header
        self.header = self.decode(PasswordEncryptedSecret)[:1 + self.saltLen + 4]

        # Save the IV
        self.iv = passwordEncryptedSecretMnemonic[:16]
        passwordEncryptedSecretMnemonic = passwordEncryptedSecretMnemonic[16:]

        # Save the cyphertext and tag
        self.ct_t = passwordEncryptedSecretMnemonic
        return self

    def passwords_per_seconds(self, seconds):
        # Haven't worked this out, but this is a ballpark figure
        return 200

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def return_verified_password_or_false(self, arg_passwords):  # btc.com wallet password
        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        for count, password in enumerate(passwords, 1):
            key = hashlib.pbkdf2_hmac('sha512', password, self.salt, self.iterations, 32)
            cipher = AES.new(key, AES.MODE_GCM, self.iv)
            cipher.update(self.header)
            try:
                decrypted_data = cipher.decrypt_and_verify(self.ct_t[:32], self.ct_t[32:])
            except ValueError: # Throws a value error if MAC mismatches
                continue

            return password.decode("utf_8", "replace"), count

        return False, count


############### ToastWallet  ###############
@register_wallet_class
class Wallettoastwallet(object):
    opencl_algo = -1
    _dump_privkeys_file = None

    def __init__(self, loading = False):
        if not nacl_available:
            exit("Toastwallet Requires the nacl module, this can be installed via pip3 install pynacl")

    @wallet_dump.reports_errors
    def dump_privkeys(self, hash1):
        with open(self._dump_privkeys_file, 'a', encoding="utf_8") as logfile:
            logfile.write("Below are all of the accounts in the wallet, these private keys can be imported into XRP wallets like Xaman\nNickname      Address      Privkey\n")
            for account in self.wallet_json['accounts'].keys():
                addr_salt = binascii.unhexlify(
                    self.wallet_json['accounts'][account]['ppsalt'].encode())[4:]
                addr_secret = binascii.unhexlify(
                    self.wallet_json['accounts'][account]['ppsecret'].encode())[4:]

                ppsecretk32key = nacl.pwhash.scrypt.kdf(size=32, password=hash1, salt=addr_salt, opslimit=4,
                                                        memlimit=33554432)

                box = nacl.secret.SecretBox(ppsecretk32key)

                secret_clear = box.decrypt(addr_secret)

                logfile.write(self.wallet_json['accounts'][account]['nickname'] + " " + account + " " + bytes.fromhex(secret_clear.hex()).decode() + "\n")

    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            walletdata = wallet_file.read()
        except: return False
        return (b"ppdata" in walletdata) and (b"rpdata" in walletdata)

    @classmethod
    def load_from_filename(cls, wallet_filename):
        self = cls()

        # Open a JSON file containing the wallet data, as parsed by the browser based btc.com wallet recovery tool
        # (You can manually create this file, all BTCRecover uses is the password encrypted secret mnemonic,
        # you can leave the rest out to avoid exposing the actal wallet private keys to the system running BTCRecover)
        with open(wallet_filename) as wallet_file:
            wallet_file.seek(8)  # Skip over the wallet fingerprint at the start
            wallet_json = json.load(wallet_file)

        self.salt1 = binascii.unhexlify(wallet_json['ppdata']['salt1'].encode())[4:]
        self.salt2 = binascii.unhexlify(wallet_json['ppdata']['salt2'].encode())[4:]
        self.target_hash = binascii.unhexlify(wallet_json['ppdata']['hash'].encode())[4:]
        self.wallet_json = wallet_json

        return self

    def passwords_per_seconds(self, seconds):
        # Haven't worked this out, but this is a ballpark figure
        return 2000

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def return_verified_password_or_false(self, arg_passwords):  # toastwallet wallet password
        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        for count, password in enumerate(passwords, 1):
            hash1 = nacl.pwhash.scrypt.kdf(size=16, password=password, salt=self.salt1, opslimit=4, memlimit=33554432)
            hash2 = nacl.pwhash.scrypt.kdf(size=16, password=hash1, salt=self.salt2, opslimit=4, memlimit=33554432)

            if self.target_hash == hash2:
                # If we aren't dumping these files, then just return...
                if self._dump_privkeys_file:
                    # This just dumps the wallet private keys (if required)
                    self.dump_privkeys(hash1)

                return password.decode("utf_8", "replace"), count

        return False, count


############### NULL ###############
# A fake wallet which has no correct password;
# used for testing password generation performance

class WalletNull(object):

    def passwords_per_seconds(self, seconds):
        return max(int(round(500000 * seconds)), 1)

    def return_verified_password_or_false(self, passwords):
        return False, len(passwords)


