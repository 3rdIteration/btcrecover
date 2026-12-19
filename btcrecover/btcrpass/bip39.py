# bip39.py -- btcrecover wallet classes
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

"""BIP39 mnemonic and SLIP39 share-set password recovery.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### BIP-39 ###############

# @register_wallet_class - not a "registered" wallet since there are no wallet files nor extracts
class WalletBIP39(object):
    opencl_algo = -1
    # The saltlist PBKDF2 kernel wrapper rebuilds its input buffers and does
    # synchronous copies once per batch, so the device max work-group size
    # (typically 1024) is far too small a batch to keep the GPU busy; ~32k
    # candidates per launch measured best on an RTX 5090 (12x faster than
    # 1024). Overridable with --opencl-workgroup-size.
    opencl_default_chunksize = 32768

    # Unlike sCrypt (~2 GB VRAM per worker), the saltlist PBKDF2 kernel only
    # needs a few tens of MB of buffers per worker even at the 32k batch
    # size, so allow many more workers before VRAM (not the GPU) becomes the
    # limit; the CPU-side seed verification is what needs the parallelism.
    opencl_memory_per_thread_bytes = 512 * 1024 ** 2  # ~0.5 GiB per worker

    def __init__(
        self,
        mpk=None,
        addresses=None,
        address_limit=None,
        addressdb_filename=None,
        mnemonic=None,
        lang=None,
        path=None,
        wallet_type="bip39",
        is_performance=False,
        force_p2sh=False,
        checksinglexpubaddress=False,
        force_p2tr=False,
        force_bip44=False,
        force_bip84=False,
        disable_p2sh=False,
        disable_p2tr=False,
        disable_bip44=False,
        disable_bip84=False,
    ):
        from .. import btcrseed

        wallet_type = wallet_type.lower()

        wallet_type_names = []
        for cls, desc in btcrseed.selectable_wallet_classes:
            wallet_type_name = cls.__name__.replace("Wallet", "", 1).lower()
            if wallet_type_name == "electrum1": # Don't include Electrum 1 seeds in the list of options for passphrase recovery
                continue
            else:
                wallet_type_names.append(cls.__name__.replace("Wallet", "", 1).lower())
            if wallet_type_names[-1] == wallet_type:
                btcrseed_cls = cls
                if wallet_type_name == "electrum2": # Need to spell out that "extra words" are required and let the btcrseed class know... (This removes ambiguity around the seed length)
                    btcrseed_cls._passphrase_recovery = True
                break
        else:
            wallet_type_names.sort()
            sys.exit("--wallet-type must be one of: " + ", ".join(wallet_type_names))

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

        self.btcrseed_wallet = btcrseed_cls.create_from_params(
            mpk,
            addresses,
            address_limit,
            hash160s,
            path,
            is_performance,
            force_p2sh=force_p2sh,
            checksinglexpubaddress=checksinglexpubaddress,
            force_p2tr=force_p2tr,
            force_bip44=force_bip44,
            force_bip84=force_bip84,
            disable_p2sh=disable_p2sh,
            disable_p2tr=disable_p2tr,
            disable_bip44=disable_bip44,
            disable_bip84=disable_bip84,
        )

        if is_performance and not mnemonic:
            mnemonic = "certain come keen collect slab gauge photo inside mechanic deny leader drop"
        self.btcrseed_wallet.config_mnemonic(mnemonic, lang)

        # Verify that the entered mnemonic is valid
        if not self.btcrseed_wallet.verify_mnemonic_syntax(btcrseed.mnemonic_ids_guess):
            error_exit("one or more words are missing from the mnemonic")
        skip_checksum = getattr(_engine.args, "skip_mnemonic_checksum", False)
        if not skip_checksum and not self.btcrseed_wallet._verify_checksum(btcrseed.mnemonic_ids_guess):
            error_exit("invalid mnemonic (the checksum is wrong)")
        # Either the checksum was verified or the user chose to skip verification, so
        # assume all mnemonic guesses will be processed:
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
        return "2048 PBKDF2-SHA512 iterations + ECC"

    def return_verified_password_or_false(self, mnemonic_ids_list): # BIP39-Passphrase
        return self._return_verified_password_or_false_opencl(mnemonic_ids_list) if (self.opencl and not isinstance(self.opencl_algo,int)) \
          else self._return_verified_password_or_false_cpu(mnemonic_ids_list)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords):
        # Convert Unicode strings (lazily) to normalized UTF-8 bytestrings
        passwords = map(lambda p: normalize("NFKD", p).encode("utf_8", "ignore"), passwords)

        # Hoist loop-invariant checks out of the per-candidate loop
        l_is_electrum = type(self.btcrseed_wallet) is btcrecover.btcrseed.WalletElectrum2
        l_is_xlm      = type(self.btcrseed_wallet) is btcrecover.btcrseed.WalletXLM
        l_salt_prefix = b"electrum" if l_is_electrum else b"mnemonic"
        l_mnemonic    = self._mnemonic.encode()
        l_verify_seed = self.btcrseed_wallet._verify_seed

        for count, password in enumerate(passwords, 1):
            seed_bytes = _engine.pbkdf2_hmac("sha512", l_mnemonic, l_salt_prefix + password, 2048)

            if not l_is_xlm:
                seed_bytes = hmac.new(b"Bitcoin seed", seed_bytes, hashlib.sha512).digest()

            if l_verify_seed(seed_bytes):
                return password.decode("utf_8", "replace"), count

        return False, count

    def _return_verified_password_or_false_opencl(self, arg_passwords):
        # Materialize the encoded list once (the old code re-encoded the whole
        # batch after the kernel call just to zip the results back together).
        passwords = [normalize("NFKD", p).encode("utf_8", "ignore") for p in arg_passwords]

        # Hoist loop-invariant checks out of the per-candidate loop
        l_is_electrum = type(self.btcrseed_wallet) is btcrecover.btcrseed.WalletElectrum2
        l_is_xlm      = type(self.btcrseed_wallet) is btcrecover.btcrseed.WalletXLM
        l_salt_prefix = b"electrum" if l_is_electrum else b"mnemonic"
        salt_list     = [l_salt_prefix + password for password in passwords]

        clResult = self.opencl_algo.cl_pbkdf2_saltlist(self.opencl_context_pbkdf2_sha512, self._mnemonic.encode(), salt_list, 2048, 64)

        #Placeholder until OpenCL kernel can be patched to support this...
        #clResult = []
        #for salt in salt_list:
        #    clResult.append(_engine.pbkdf2_hmac("sha512", self._mnemonic.encode(), salt, 2048))

        results = zip(passwords, clResult)

        l_verify_seed = self.btcrseed_wallet._verify_seed
        for count, (password, result) in enumerate(results, 1):
            if not l_is_xlm:
                seed_bytes = hmac.new(b"Bitcoin seed", result, hashlib.sha512).digest()
            else:
                seed_bytes = result

            if l_verify_seed(seed_bytes):
                return password.decode("utf_8", "replace"), count

        return False, count

############### SLIP-39 ###############

# @register_wallet_class - not a "registered" wallet since there are no wallet files nor extracts
class WalletSLIP39(object):
    opencl_algo = -1
    # Each SLIP-39 candidate is ~40k SHA-256 compressions, so a smaller
    # batch than the BIP39 saltlist default keeps GPU launch latency
    # (and found-password delay) low while still saturating the device.
    opencl_default_chunksize = 4096

    def __init__(self, mpk = None, addresses = None, address_limit = None, addressdb_filename = None,
                 slip39_shares = None, lang = None, path = None, wallet_type = "bip39", is_performance = False):

        if not shamir_mnemonic_available:
            print()
            print("ERROR: Cannot import shamir-mnemonic which is required for SLIP39 wallets, install it via 'pip3 install shamir-mnemonic[cli]'")
            exit()

        from .. import btcrseed

        wallet_type = wallet_type.lower()

        wallet_type_names = []
        for cls, desc in btcrseed.selectable_wallet_classes:
            wallet_type_name = cls.__name__.replace("Wallet", "", 1).lower()
            if wallet_type_name not in ["ethereum", "bip39", "litecoin", "dogecoin", "bch", "dash", "ripple", "digibyte", "vertcoin"]: # SLIP39 implementation only supports common coins for now (Covers most of Trezor T)
                continue
            else:
                wallet_type_names.append(cls.__name__.replace("Wallet", "", 1).lower())
            if wallet_type_names[-1] == wallet_type:
                btcrseed_cls = cls
                break
        else:
            wallet_type_names.sort()
            sys.exit("For SLIP39, --wallet-type must be one of: " + ", ".join(wallet_type_names))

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

        self.btcrseed_wallet = btcrseed_cls.create_from_params(
            mpk, addresses, address_limit, hash160s, path, is_performance)

        self.btcrseed_wallet._derivation_salts = [""]

        if is_performance and not slip39_shares:
            slip39_shares = ["duckling enlarge academic academic agency result length solution fridge kidney coal piece deal husband erode duke ajar critical decision keyboard"]

        print("\nLoading SLIP39 Shares")

        # Gather the SLIP39 Shares
        # Implementation is a lightly modified version of the recover function from cli.py in the shamir-mnemonic repository
        # https://github.com/trezor/python-shamir-mnemonic/blob/master/shamir_mnemonic/cli.py
        # Licence in the Licences folder...

        recovery_state = shamir_mnemonic.recovery.RecoveryState()

        def print_group_status(idx: int) -> None:
            group_size, group_threshold = recovery_state.group_status(idx)
            group_prefix = style(recovery_state.group_prefix(idx), bold=True)
            bi = style(str(group_size), bold=True)
            if not group_size:
                click.echo(f"{EMPTY} {bi} shares from group {group_prefix}")
            else:
                prefix = FINISHED if group_size >= group_threshold else INPROGRESS
                bt = style(str(group_threshold), bold=True)
                click.echo(f"{prefix} {bi} of {bt} shares needed from group {group_prefix}")

        def print_status() -> None:
            bn = style(str(recovery_state.groups_complete()), bold=True)
            bt = style(str(recovery_state.parameters.group_threshold), bold=True)
            click.echo()
            if recovery_state.parameters.group_count > 1:
                click.echo(f"Completed {bn} of {bt} groups needed:")
            for i in range(recovery_state.parameters.group_count):
                print_group_status(i)

        while not recovery_state.is_complete():
            try:
                if slip39_shares is not None and len(slip39_shares) > 0:
                    mnemonic_str = slip39_shares.pop()
                else:
                    mnemonic_str = click.prompt("Enter a recovery share")
                share = shamir_mnemonic.share.Share.from_mnemonic(mnemonic_str)
                if not recovery_state.matches(share):
                    error("This mnemonic is not part of the current set. Please try again.")
                    continue
                if share in recovery_state:
                    error("Share already entered.")
                    continue

                recovery_state.add_share(share)
                print_status()

            except click.Abort:
                return
            except Exception as e:
                error(str(e))

        print("\nSLIP39 Shares Successfully Loaded\n")

        self.recovery_state = recovery_state

        # The Shamir interpolation (recover_ems) does not depend on the
        # passphrase, so run it once here instead of once per candidate via
        # recovery_state.recover(); per candidate we only need the (much
        # cheaper) passphrase-dependent decryption of the master secret.
        reduced_groups = {}
        for group_index, group in recovery_state.groups.items():
            if group.is_complete():
                reduced_groups[group_index] = group.get_minimal_group()
            if len(reduced_groups) >= recovery_state.parameters.group_threshold:
                break
        self._ems = shamir_mnemonic.shamir.recover_ems(reduced_groups)

        self.btcrseed_wallet._checksum_ratio = 1

        # OpenCL feasibility for the slip39.cl kernel: it pre-filters
        # candidates with the SLIP-39 master-secret checksum, which
        # requires non-extendable shares whose decrypted master secret
        # follows the spec layout (secret || checksum || e || uuid, with
        # secret >= 16 bytes, so ciphertext >= 22).
        self._slip39_opencl_ok = False
        ciphertext = self._ems.ciphertext
        if (not self._ems.extendable and len(ciphertext) % 2 == 0
                and 22 <= len(ciphertext) <= 64):
            from shamir_mnemonic.constants import (
                BASE_ITERATION_COUNT,
                CUSTOMIZATION_STRING_ORIG,
                ID_LENGTH_BITS,
                ROUND_COUNT,
            )
            from shamir_mnemonic.utils import bits_to_bytes

            salt0 = CUSTOMIZATION_STRING_ORIG + self._ems.identifier.to_bytes(
                bits_to_bytes(ID_LENGTH_BITS), "big"
            )
            self._opencl_salt = salt0 + ciphertext
            self._opencl_iters = (
                BASE_ITERATION_COUNT << self._ems.iteration_exponent
            ) // ROUND_COUNT
            self._opencl_half = len(ciphertext) // 2
            self._slip39_opencl_ok = True

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        global normalize, hmac
        from unicodedata import normalize
        import hmac
        load_pbkdf2_library(warnings=False)
        self.__dict__ = state

    def passwords_per_seconds(self, seconds):
        return 500

    def difficulty_info(self):
        return "40,000 PBKDF2-SHA256 iterations + ECC"

    def return_verified_password_or_false(self, mnemonic_ids_list): # BIP39-Passphrase
        return self._return_verified_password_or_false_opencl(mnemonic_ids_list) if (self.opencl and not isinstance(self.opencl_algo,int)) \
          else self._return_verified_password_or_false_cpu(mnemonic_ids_list)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords):
        # Convert Unicode strings (lazily) to normalized UTF-8 bytestrings
        passwords = map(lambda p: normalize("NFKD", p).encode("utf_8", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):
            master_secret = self._ems.decrypt(password)

            seed_bytes = hmac.new(b"Bitcoin seed", master_secret, hashlib.sha512).digest()

            if self.btcrseed_wallet._verify_seed(seed_bytes):
                return password.decode("utf_8", "replace"), count

        return False, count

    # The OpenCL path runs the passphrase-dependent SLIP-39 KDF (4 Feistel
    # rounds of PBKDF2-SHA256) on the GPU via the slip39.cl kernel, which
    # pre-filters candidates with the master-secret checksum; only the
    # ~1-in-65536 survivors are re-derived and verified on the CPU.
    def _return_verified_password_or_false_opencl(self, arg_passwords):
        if isinstance(self.opencl_algo, int):
            # opencl_helpers rejected this share set (extendable workspace
            # or non-spec master-secret layout); fall back to CPU.
            return self._return_verified_password_or_false_cpu(arg_passwords)

        # Convert Unicode strings to normalized UTF-8 bytestrings once;
        # the kernel's password buffer holds at most 128 bytes.
        passwords = [
            normalize("NFKD", p).encode("utf_8", "ignore")
            for p in arg_passwords
        ]
        if any(len(p) > 128 for p in passwords):
            return self._return_verified_password_or_false_cpu(arg_passwords)

        hits = self.opencl_algo.cl_slip39(
            self.opencl_context_slip39,
            passwords,
            self._opencl_salt,
            self._opencl_iters,
            self._opencl_half,
        )
        for count in hits:
            master_secret = self._ems.decrypt(passwords[count])
            seed_bytes = hmac.new(
                b"Bitcoin seed", master_secret, hashlib.sha512
            ).digest()
            if self.btcrseed_wallet._verify_seed(seed_bytes):
                return arg_passwords[count], count + 1

        return False, len(arg_passwords)


