# bip32.py -- BIP32 hierarchical-deterministic wallet core (key derivation and address matching) for the btcrseed (seed/mnemonic recovery) engine
# Copyright (C) 2014-2017 Christopher Gurnee
#               2019-2021 Stephen Rothery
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

"""BIP32 hierarchical-deterministic wallet core (key derivation and address matching).

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class
from ._base import WalletBase

_HMAC_IPAD_TABLE = bytes(value ^ 0x36 for value in range(256))
_HMAC_OPAD_TABLE = bytes(value ^ 0x5C for value in range(256))

############### BIP32 ###############

class WalletBIP32(WalletBase):

    # Whether this wallet type uses "change" addresses (internal chain /1)
    # in addition to "receive" addresses (external chain /0). True for
    # UTXO-style wallets (BTC, LTC, BCH, DASH, DGB, DOGE, GRS, MONA, VTC,
    # Electrum, Bitcoinj, Aezeed, etc.); overridden to False on account-model
    # wallets (ETH, XRP, Cosmos, Solana, etc.) where a change chain is not
    # meaningful.
    _has_change_addresses = True

    # BIP39 derives the binary seed with PBKDF2 using this salt prefix and
    # then HMACs the result with "Bitcoin seed" (see the worker loops);
    # WalletElectrum2 overrides the prefix ("electrum") and WalletXLM skips
    # the HMAC entirely (ed25519 uses the derived seed directly).
    _pbkdf2_salt_prefix = b"mnemonic"
    _skip_bitcoin_seed_hmac = False

    # Script-type/path selection options; normally assigned by
    # create_from_params(), but defaulted here so wallet-file loading flows
    # (e.g. bitcoinj's load_from_filename) can run _verify_seed safely.
    checksinglexpubaddress = False
    force_p2sh = False
    force_p2tr = False
    force_bip44 = False
    force_bip84 = False
    disable_p2sh = False
    disable_p2tr = False
    disable_bip44 = False
    disable_bip84 = False

    # Lazily built caches for the address hot loop (see _build_path_plan and
    # _verify_seed); reset whenever the path or script-type configuration
    # changes (see _apply_script_type_filters).
    _path_plan = None
    _addr_index_packs = None

    def __init__(self, arg_derivationpath = None, loading = False):
        super(WalletBIP32, self).__init__(loading)
        self._chaincode            = None
        self._passwords_per_second = None
        # Whether to also try /1 (change) paths in addition to /0 (receive) paths;
        # actually set by create_from_params() before _expand_paths_for_change_addresses().
        self.check_change_addresses = True

        derivation_paths = []
        self._append_last_index = False
        # Split the BIP32 key derivation path into its constituent indexes
        if not arg_derivationpath:  # Defaults to testing BIP44, BIP49 and BIP84 for Bitcoin
            derivation_paths = ["m/44'/0'/0'/", "m/49'/0'/0'/", "m/84'/0'/0'/"]
            # Append the internal/external (change) index to the path in create_from_params()
            self._append_last_index = True
        else:
            for arg_path in arg_derivationpath:
                derivation_paths.append(arg_path)

        self._path_indexes = []
        self._path_script_types = []
        self._path_strings = []
        self._script_type_labels = {
            "p2pkh": "BIP44 (P2PKH)",
            "p2wpkh": "BIP84 (P2WPKH)",
            "p2sh": "BIP49 (P2SH wrapped Segwit)",
            "p2tr": "BIP86 (P2TR Taproot)",
        }
        for path in derivation_paths:
            path_indexes = path.split("/")
            if path_indexes[0] == "m" or path_indexes[0] == "":
                del path_indexes[0]   # the optional leading "m/"
            if path_indexes[-1] == "":
                del path_indexes[-1]  # the optional trailing "/"
            current_path_indexes = []
            for path_index in path_indexes:
                if path_index.endswith("'"):
                    current_path_indexes += int(path_index[:-1]) + 2**31,
                else:
                    current_path_indexes += int(path_index),

            self._path_indexes.append(current_path_indexes)
            purpose_index = current_path_indexes[0] if current_path_indexes else None
            if purpose_index is not None and purpose_index >= 2 ** 31:
                purpose_index -= 2 ** 31
            script_type_map = {0: "p2pkh", 44: "p2pkh", 49: "p2sh", 84: "p2wpkh", 86: "p2tr"}
            self._path_script_types.append(script_type_map.get(purpose_index))
            self._path_strings.append(self._format_path(current_path_indexes))

    def passwords_per_seconds(self, seconds):
        if not self._passwords_per_second:
            scalar_multiplies = 0
            for i in self._path_indexes[0]: # Just use the first derivation path for this...
                if i < 2147483648:          # if it's a normal child key
                    scalar_multiplies += 1  # then it requires a scalar multiply
            if not self._chaincode:
                scalar_multiplies += self._addrs_to_generate + 1  # each addr. to generate req. a scalar multiply
            self._passwords_per_second = \
                calc_passwords_per_second(self._checksum_ratio, self._kdf_overhead, scalar_multiplies)
        passwords_per_second = max(int(round(self._passwords_per_second * seconds)), 1)
        # Divide the speed by however many passphrases we are testing for each seed (Otherwise the benchmarking step takes ages)
        return  passwords_per_second / len(self._derivation_salts)


    @staticmethod
    def _format_path(path_indexes):
        if not path_indexes:
            return "m"
        path_parts = []
        for index in path_indexes:
            if index >= 2 ** 31:
                path_parts.append(f"{index - 2 ** 31}'")
            else:
                path_parts.append(str(index))
        return "m/" + "/".join(path_parts)

    def _script_type_label(self, script_type):
        if not script_type:
            return ""
        return self._script_type_labels.get(script_type, script_type)

    def _classify_address_script_type(self, address):
        try:
            if isinstance(address, bytes):
                address = address.decode()
            address = address.strip()
        except Exception:
            return None
        if not address:
            return None
        try:
            base58_bytes = encoding.change_base(address, 58, 256, 25)
            if len(base58_bytes) == 25:
                version = base58_bytes[0]
                if version in (0x00, 0x6f):  # Bitcoin mainnet/testnet P2PKH
                    return "p2pkh"
                if version in (0x05, 0xc4):  # Bitcoin mainnet/testnet P2SH
                    return "p2sh"
        except Exception:
            pass
        try:
            decoded = encoding.addr_bech32_to_pubkeyhash(address, include_witver=True)
            witness_tag = decoded[0]
            data_length = decoded[1]
            witness_version = 0 if witness_tag == 0 else witness_tag - 0x50
            if witness_version == 0 and data_length == 20:
                return "p2wpkh"
            if witness_version == 1 and data_length == 32:
                return "p2tr"
        except Exception:
            pass
        return None

    def _detect_address_types(self, addresses):
        detected_types = set()
        unknown_found = False
        for address in addresses:
            script_type = self._classify_address_script_type(address)
            if script_type:
                detected_types.add(script_type)
            else:
                unknown_found = True
        if unknown_found or not detected_types:
            return None
        return detected_types

    def _detect_mpk_script_types(self, mpk):
        if not mpk:
            return None
        if isinstance(mpk, bytes):
            try:
                mpk = mpk.decode()
            except Exception:
                return None
        mpk = mpk.strip()
        if not mpk:
            return None

        prefix = mpk[:4]
        prefix_map = {
            "xpub": "p2pkh",
            "xprv": "p2pkh",
            "tpub": "p2pkh",
            "tprv": "p2pkh",
            "ypub": "p2sh",
            "yprv": "p2sh",
            "upub": "p2sh",
            "uprv": "p2sh",
            "zpub": "p2wpkh",
            "zprv": "p2wpkh",
            "vpub": "p2wpkh",
            "vprv": "p2wpkh",
        }
        script_type = prefix_map.get(prefix)
        if script_type:
            return {script_type}

        version_bytes = None
        for decoder in (getattr(base58, "b58decode_check", None), getattr(base58, "b58grsdecode_check", None)):
            if not decoder:
                continue
            try:
                decoded = decoder(mpk)
                if len(decoded) >= 4:
                    version_bytes = decoded[:4]
                    break
            except Exception:
                continue

        if not version_bytes:
            return None

        version_map = {
            b"\x04\x88\xb2\x1e": "p2pkh",  # xpub
            b"\x04\x35\x87\xcf": "p2pkh",  # tpub
            b"\x04\x9d\x7c\xb2": "p2sh",  # ypub
            b"\x04\x4a\x52\x62": "p2sh",  # upub
            b"\x04\xb2\x47\x46": "p2wpkh",  # zpub
            b"\x04\x5f\x1c\xf6": "p2wpkh",  # vpub
        }

        script_type = version_map.get(version_bytes)
        if script_type:
            return {script_type}
        return None

    def _apply_script_type_filters(self):
        detected_types = getattr(self, "_auto_detected_script_types", None)
        if getattr(self, "checksinglexpubaddress", False):
            detected_types = None
        detection_used = detected_types is not None

        forced_types = set()
        if getattr(self, "force_bip44", False):
            forced_types.add("p2pkh")
        if getattr(self, "force_bip84", False):
            forced_types.add("p2wpkh")
        if getattr(self, "force_p2sh", False):
            forced_types.update({"p2sh", "p2pkh", "p2wpkh"})
        if getattr(self, "force_p2tr", False):
            forced_types.update({"p2tr", "p2pkh", "p2wpkh", "p2sh"})

        disabled_types = set()
        if getattr(self, "disable_bip44", False):
            disabled_types.add("p2pkh")
        if getattr(self, "disable_bip84", False):
            disabled_types.add("p2wpkh")
        if getattr(self, "disable_p2sh", False):
            disabled_types.add("p2sh")
        if getattr(self, "disable_p2tr", False):
            disabled_types.add("p2tr")

        if detection_used:
            allowed_types = set(detected_types)
        else:
            allowed_types = {"p2pkh", "p2wpkh", "p2sh", "p2tr"}

        allowed_types |= forced_types
        allowed_types -= disabled_types
        self._enabled_script_types = allowed_types

        filtered_indexes = []
        filtered_scripts = []
        filtered_strings = []
        skipped_paths = []

        for idx, current_path in enumerate(self._path_indexes):
            script_type = self._path_script_types[idx] if idx < len(self._path_script_types) else None
            display_path = self._path_strings[idx] if idx < len(self._path_strings) else self._format_path(current_path)
            skip_reason = None

            if script_type in disabled_types:
                skip_reason = "disabled via command line"
            elif detection_used and script_type and script_type not in allowed_types:
                skip_reason = "it does not match the supplied address types"

            if skip_reason:
                skipped_paths.append((display_path, script_type, skip_reason))
                continue

            filtered_indexes.append(current_path)
            filtered_scripts.append(script_type)
            filtered_strings.append(display_path)

        if not filtered_indexes:
            raise ValueError("No derivation paths remain after applying address and script type filters. Use the force options to override.")

        self._path_indexes = filtered_indexes
        self._path_script_types = filtered_scripts
        self._path_strings = filtered_strings
        self._path_plan = None  # invalidate the hot-loop path/pack caches
        self._addr_index_packs = None

        if "p2sh" not in self._enabled_script_types:
            self.force_p2sh = False
        if "p2tr" not in self._enabled_script_types:
            self.force_p2tr = False

        if detection_used and detected_types:
            detected_labels = sorted(filter(None, (self._script_type_label(t) for t in detected_types)))
            if detected_labels:
                print("Detected supplied address types:", ", ".join(detected_labels))

        if skipped_paths:
            for path_str, script_type, reason in skipped_paths:
                label = self._script_type_label(script_type)
                if label:
                    print(f"Skipping derivation path {path_str} ({label}) because {reason}.")
                else:
                    print(f"Skipping derivation path {path_str} because {reason}.")
        elif detection_used and detected_types:
            print("All configured derivation paths match the supplied address types.")

    def _should_check_path_for_script(self, script_type):
        if not script_type:
            return True
        return script_type in getattr(self, "_enabled_script_types", {"p2pkh", "p2wpkh", "p2sh", "p2tr"})

    def _is_script_type_enabled(self, script_type):
        if not script_type:
            return True
        enabled = getattr(self, "_enabled_script_types", {"p2pkh", "p2wpkh", "p2sh", "p2tr"})
        return script_type in enabled

    def _expand_paths_for_change_addresses(self):
        """For UTXO-style wallets, mirror each derivation path that ends
        on an external (receive) chain index of 0 by adding a matching
        path that ends on the internal (change) chain index of 1.

        The expansion is a no-op when:
          * the wallet type does not use change addresses
            (``_has_change_addresses`` is False), or
          * ``check_change_addresses`` has been disabled, or
          * no existing path's final index is the non-hardened value 0.
        Existing duplicate paths are preserved unchanged.
        """
        if not getattr(self, "_has_change_addresses", False):
            return
        if not getattr(self, "check_change_addresses", True):
            return
        if not self._path_indexes:
            return

        existing = {tuple(p) for p in self._path_indexes}
        new_indexes = []
        new_scripts = []
        new_strings = []
        for idx, current_path in enumerate(self._path_indexes):
            if not current_path:
                continue
            last_index = current_path[-1]
            # Only mirror when the final index is the non-hardened external
            # chain value 0; hardened indexes are account numbers rather
            # than chain selectors and must not be rewritten.
            if last_index != 0:
                continue
            change_path = list(current_path[:-1]) + [1]
            change_tuple = tuple(change_path)
            if change_tuple in existing:
                continue
            existing.add(change_tuple)
            new_indexes.append(change_path)
            script_type = self._path_script_types[idx] if idx < len(self._path_script_types) else None
            new_scripts.append(script_type)
            new_strings.append(self._format_path(change_path))

        if new_indexes:
            self._path_indexes.extend(new_indexes)
            self._path_script_types.extend(new_scripts)
            self._path_strings.extend(new_strings)

    

    # Creates a wallet instance from either an mpk, an addresses container and address_limit,
    # or a hash160s container. If none of these were supplied, prompts the user for each.
    # (the BIP32 key derivation path is by default BIP44's account 0)
    @classmethod
    def create_from_params(cls, mpk = None, addresses = None, address_limit = None, hash160s = None, path = None, is_performance = False, address_start_index =  None, force_p2sh = False, checksinglexpubaddress = False, force_p2tr = False, force_bip44 = False, force_bip84 = False, disable_p2sh = False, disable_p2tr = False, disable_bip44 = False, disable_bip84 = False, check_change_addresses = True):
        self = cls(path, loading=True)
        self.check_change_addresses = check_change_addresses

        auto_detected_types = None

        # Process the mpk (master public key) argument
        if mpk:
            mpk_script_types = self._detect_mpk_script_types(mpk)
            if mpk_script_types:
                auto_detected_types = mpk_script_types
            mpk = convert_to_xpub(mpk)
            if not mpk.startswith("xpub"):
                raise ValueError("the BIP32 extended public key must begin with 'xpub, ypub or zpub'" + " " + mpk)
            mpk = base58check_to_bip32(mpk)
            # (it's processed more later)

        # Process the hash160s argument
        if hash160s:
            if mpk:
                print("warning: addressdb is ignored when an mpk is provided", file=sys.stderr)
                hash160s = None
            else:
                self._known_hash160s = hash160s

        # Process the addresses argument
        if addresses:
            if mpk or hash160s:
                print("warning: addresses are ignored when an mpk or addressdb is provided", file=sys.stderr)
                addresses = None
            else:
                detected_types = self._detect_address_types(addresses)
                auto_detected_types = detected_types
                self._known_hash160s = self._addresses_to_hash160s(addresses)

        self._auto_detected_script_types = auto_detected_types

        # Process the address_limit argument
        if address_limit:
            if mpk:
                print("warning: address limit is ignored when an mpk is provided", file=sys.stderr)
                address_limit = None
            else:
                address_limit = int(address_limit)
                if address_limit <= 0:
                    raise ValueError("the address limit must be > 0")
                # (it's assigned to self._addrs_to_generate later)

        if address_start_index:
            self._address_start_index = address_start_index
            if address_limit is not None and address_limit < 0:
                raise ValueError("the address limit must zero or positive")
        else:
            self._address_start_index = 0

        # Set other wallet parameters
        self.force_p2sh = force_p2sh
        self.checksinglexpubaddress = checksinglexpubaddress
        self.force_p2tr = force_p2tr
        self.force_bip44 = force_bip44
        self.force_bip84 = force_bip84
        self.disable_p2sh = disable_p2sh
        self.disable_p2tr = disable_p2tr
        self.disable_bip44 = disable_bip44
        self.disable_bip84 = disable_bip84

        self._apply_script_type_filters()

        # If mpk, addresses, and hash160s arguments were all not provided, prompt the user for an mpk first
        if not mpk and not addresses and not hash160s:
            init_gui()
            while True:
                if _engine.tk_root:  # Skip if TK is not available...
                    mpk = _engine.tk.simpledialog.askstring("Master extended public key",
                        "Please enter your account extended public key (xpub, ypub or zpub) if you "
                        "have it, or click Cancel to search by an address instead:",
                        initialvalue=self._performance_xpub() if is_performance else None)
                else:
                    print("Error: No MPK or addresses specified... Exiting...")
                    exit()

                if not mpk:
                    break  # if they pressed Cancel, stop prompting for an mpk
                mpk = mpk.strip()
                try:
                    mpk = convert_to_xpub(mpk)
                    if not mpk.startswith("xpub"):
                        raise ValueError("not a BIP32 extended public key (doesn't start with 'xpub', 'ypub' or 'zpub')")
                    mpk = base58check_to_bip32(mpk)
                    break
                except ValueError as e:
                    _engine.tk.messagebox.showerror("Master extended public key", "The entered key is invalid ({})".format(e))

        # If an mpk has been provided (in the function call or from a user), extract the
        # required chaincode and adjust the path to match the mpk's depth and child number
        if mpk:
            if mpk.depth == 0:
                print("xpub depth: 0")
                assert mpk.child_number == 0, "child_number == 0 when depth == 0"
            else:
                if mpk.child_number < 2**31:
                    child_num = mpk.child_number
                else:
                    child_num = str(mpk.child_number - 2**31) + "'"
                print("xpub depth:       {}\n"
                      "xpub parent fingerprint: {}\n"
                      "xpub child #:     {}"
                      .format(mpk.depth, base64.b16encode(mpk.fingerprint), child_num))
            self._chaincode = mpk.chaincode
            for i in range(0, len(self._path_indexes)):
                if mpk.depth <= len(self._path_indexes[i]):                  # if this, ensure the path
                    self._path_indexes[i] = self._path_indexes[i][:mpk.depth]   # length matches the depth
                    if self._path_indexes[i] and self._path_indexes[i][-1] != mpk.child_number:
                        if len(self._path_indexes) > 1: #If multiple derivation paths have been specified
                            #Just throw a warning
                            print("WARNING: Derivaton path: " + str(i+1) + " does not match the xpub you have provided.")
                        else:
                            raise ValueError("the extended public key's child # doesn't match "
                                             "the corresponding index of this wallet's path")
                elif mpk.depth == 1 + len(self._path_indexes[i]) and self._append_last_index:
                    self._path_indexes[i] += mpk.child_number,
                else:
                    if len(self._path_indexes) > 1:  # If multiple derivation paths have been specified
                        # Just throw a warning
                        print("WARNING: Derivaton path: " + str(i+1) + " does not match the xpub you have provided.")
                    else:
                        raise ValueError(
                            "the extended public key's depth exceeds the length of this wallet's path ({})"
                            .format(len(self._path_indexes[i])))

        else:  # else if not mpk

            # If we don't have an mpk but need to append the last
            # index, assume it's the external (non-change) chain
            if self._append_last_index:
                for idx, current_path_indexes in enumerate(self._path_indexes):
                    current_path_indexes += 0,
                    if idx < len(self._path_strings):
                        self._path_strings[idx] = self._format_path(current_path_indexes)

            # For UTXO-style wallets also check the matching internal
            # (change) chain path for each external receive path.
            self._expand_paths_for_change_addresses()

            # If an mpk Testing Mnemonic:'t provided (at all), and addresses and hash160s arguments also
            # weren't provided (in the original function call), prompt the user for addresses.
            if not addresses and not hash160s:
                # init_gui() was already called above
                self._known_hash160s = None
                while True:
                    addresses = _engine.tk.simpledialog.askstring("Addresses",
                        "Please enter at least one address from the first account in your wallet, "
                        "preferably some created early in the account's lifetime:",
                        initialvalue="1Hp6UXuJjzt9eSBa9LhtW97KPb44bq4CAQ" if is_performance else None)
                    if not addresses: break
                    addresses = addresses.replace(",", " ").replace(";", " ")
                    addresses = addresses.split()
                    if not addresses: break
                    try:
                        # (raises ValueError or TypeError on failure):
                        self._known_hash160s = self._addresses_to_hash160s(addresses)
                        break
                    except (ValueError, TypeError) as e:
                        _engine.tk.messagebox.showerror("Addresses", "An entered address is invalid ({})".format(e))

                # If there are still no hash160s available (and no mpk), check for an address database before giving up
                if not self._known_hash160s:
                    if os.path.isfile(ADDRESSDB_DEF_FILENAME):
                        print("Using address database file '"+ADDRESSDB_DEF_FILENAME+"' the in current directory.")
                    else:
                        print("notice: address database file '"+ADDRESSDB_DEF_FILENAME+"' does not exist in current directory", file=sys.stderr)
                        sys.exit("canceled")

            # There are some wallets where address generation limit doesn't apply at all...
            if type(self) in [btcrecover.btcrseed.WalletPolkadotSubstrate]:
                address_limit = 1

            if not address_limit:
                init_gui()  # might not have been called yet
                before_the = "one(s) you just entered" if addresses else "first one in actual use"

                suggested_addr_limit = 10
                # There are some wallets where account Generation limit isn't generally relevant, so suggest to set it as 1
                if type(self) in [btcrecover.btcrseed.WalletTron, btcrecover.btcrseed.WalletEthereum, btcrecover.btcrseed.WalletSolana,
                                  btcrecover.btcrseed.WalletCosmos, btcrecover.btcrseed.WalletStellar]:
                    suggested_addr_limit = 1

                if _engine.tk_root:  # Skip if TK is not available...
                    address_limit = _engine.tk.simpledialog.askinteger("Address limit",
                        "Please enter the address generation limit. Smaller will\n"
                        "be faster, but it must be equal to at least the number\n"
                        "of addresses created before the "+before_the+":\n"
                        "(If unsure, the number below is a sensible default...)", minvalue=1, initialvalue=suggested_addr_limit)
                else:
                    print("No address generation limit specified... Exiting...")
                    exit()

                if not address_limit:
                    sys.exit("canceled")
            self._addrs_to_generate = address_limit

            if not self._known_hash160s:
                print("Loading address database ...")
                self._known_hash160s = AddressSet.fromfile(open(ADDRESSDB_DEF_FILENAME, "rb"))
                print("Loaded", len(self._known_hash160s), "addresses from database ...")

        return self

    #def convert_to_xpub(self, mpk):
    #    convert_to_xpub(mpk)

    # Performs basic checks so that clearly invalid mnemonic_ids can be completely skipped
    @staticmethod
    def verify_mnemonic_syntax(mnemonic_ids):
        # Length must be divisible by 3 and all ids must be present
        return len(mnemonic_ids) % 3 == 0 and None not in mnemonic_ids

    def return_verified_password_or_false(self, mnemonic_ids_list):
        return self._return_verified_password_or_false_opencl(mnemonic_ids_list) if not isinstance(self.opencl_algo,int) \
          else self._return_verified_password_or_false_cpu(mnemonic_ids_list)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a mnemonic
    # is correct return it, else return False for item 0; return a count of mnemonics checked for item 1
    def _return_verified_password_or_false_cpu(self, mnemonic_ids_list):
        # Cache the hmac key and type check outside the loop
        l_hmac_new = hmac.new
        l_hashlib_sha512 = hashlib.sha512
        bitcoin_seed_key = b"Bitcoin seed"
        l_skip_hmac = self._skip_bitcoin_seed_hmac

        for count, mnemonic_ids in enumerate(mnemonic_ids_list, 1):

            if self.pre_start_benchmark or (not self._checksum_in_generator and not self._skip_worker_checksum):
                # Check the (BIP39 or Electrum2) checksum; most guesses will fail this test (Only required at the benchmark step, this is handled in the password generator now)
                if not self._verify_checksum(mnemonic_ids):
                    continue

            # If we are writing out the checksummed seeds, add them to the queue
            if self._savevalidseeds and not self.pre_start_benchmark:
                self.worker_out_queue.put(mnemonic_ids)
                continue

            # Convert the mnemonic sentence to seed bytes (according to BIP39 or Electrum2)
            _derive_seed_list = self._derive_seed(mnemonic_ids)

            for derived_seed, salt in _derive_seed_list:
                if not l_skip_hmac:
                    seed_bytes = l_hmac_new(bitcoin_seed_key, derived_seed, l_hashlib_sha512).digest()
                else:
                    seed_bytes = derived_seed

                if self._verify_seed(seed_bytes, salt):
                    return mnemonic_ids, count  # found it

        return False, len(mnemonic_ids_list)

    def _return_verified_password_or_false_opencl(self, mnemonic_ids_list):
        cleaned_mnemonic_ids_list = []
        l_joiner = getattr(self, "_space", " ")  # "" for Electrum2 CJK wordlists
        l_skip_hmac = self._skip_bitcoin_seed_hmac
        l_hmac_new = hmac.new
        l_hashlib_sha512 = hashlib.sha512
        bitcoin_seed_key = b"Bitcoin seed"

        for mnemonic in mnemonic_ids_list:
            if not self._checksum_in_generator and not self._skip_worker_checksum:
                if self._verify_checksum(mnemonic):
                    cleaned_mnemonic_ids_list.append(l_joiner.join(mnemonic).encode())

            else:
                cleaned_mnemonic_ids_list.append(l_joiner.join(mnemonic).encode())

        salt_prefix = self._pbkdf2_salt_prefix
        for i, salt in enumerate(self._derivation_salts,0):
            salt = salt_prefix + salt

            clResult = self.opencl_algo.cl_pbkdf2(self.opencl_context_pbkdf2_sha512[i], cleaned_mnemonic_ids_list,
                                                      salt, 2048, 64)

            results = zip(cleaned_mnemonic_ids_list,clResult)

            for cleaned_mnemonic, derived_seed in results:
                if not l_skip_hmac:
                    seed_bytes = l_hmac_new(bitcoin_seed_key, derived_seed, l_hashlib_sha512).digest()
                else:
                    seed_bytes = derived_seed

                if self._verify_seed(seed_bytes, salt):
                    if isinstance(mnemonic_ids_list[0], list):
                        found_mnemonic = cleaned_mnemonic.decode().split(" ")
                    else:
                        found_mnemonic = tuple(cleaned_mnemonic.decode().split(" "))
                    return found_mnemonic, mnemonic_ids_list.index(found_mnemonic) + 1 # found it

        return False, len(mnemonic_ids_list)

    def _build_path_plan(self):
        """Precompute the per-path script-type decisions used by _verify_seed.
        They depend only on configuration and the derivation path, not on the
        candidate seed or the address index, so they are computed once per
        wallet instead of once per candidate per path."""
        plan = []
        # A wallet loaded from a root xpub (e.g. bitcoinj) has an empty path
        # list; still run one iteration with the empty path so the master
        # chaincode check (and any m/i address derivation) can succeed.
        for path_idx, current_path_index in enumerate(self._path_indexes or [()]):
            path_script_type = self._path_script_types[path_idx] if path_idx < len(self._path_script_types) else None
            if not self._should_check_path_for_script(path_script_type):
                continue
            try_p2tr = self._is_script_type_enabled("p2tr") and (
                (current_path_index and (current_path_index[0] - 2 ** 31) == 86) or getattr(self, "force_p2tr", False))
            try_p2pkh = self._is_script_type_enabled("p2pkh") and (
                path_script_type in (None, "p2pkh") or getattr(self, "force_bip44", False))
            try_p2wpkh = self._is_script_type_enabled("p2wpkh") and (
                path_script_type in (None, "p2wpkh") or getattr(self, "force_bip84", False))
            try_p2sh = self._is_script_type_enabled("p2sh") and (
                (current_path_index and (current_path_index[0] - 2 ** 31) == 49) or getattr(self, "force_p2sh", False))
            plan.append((current_path_index, try_p2tr, try_p2pkh, try_p2wpkh, try_p2sh))
        return plan

    def _verify_seed(self, arg_seed_bytes, salt = None):
        if salt is None:
            salt = self._derivation_salts[0]
        # Derive the chain of private keys for the specified path as per BIP32
        
        if self.checksinglexpubaddress: #Atomic (Eth), MyBitcoinWallet, PT.BTC Wallet Single Address (Does things in a very non-standard way)
            seed_bytes = arg_seed_bytes
            privkey_bytes = seed_bytes[:32] # These wallets basically use the xprv a single private key...
            pubkey = privkey_to_pubkey(privkey_bytes, compressed = False)
            pubkey_hash160 = self.pubkey_to_hash160(pubkey)
            if pubkey_hash160 in self._known_hash160s:
                privkey_wif = base58.b58encode_check(bytes([0x80]) + privkey_bytes + bytes([0x1]))
                print("Match found on Non-Standard Single Address, Privkey (Bitcoin Base58): ", privkey_wif)
                print("Match found on Non-Standard Single Address, Privkey (Generic Hex): ", privkey_bytes.hex())
                return True

        # Copy globals into locals for a small speed boost in the hot loops
        l_sha512            = hashlib.sha512
        l_sha256            = hashlib.sha256
        l_hmac_new          = hmac.new
        l_pack              = struct.pack
        l_bytes_to_int      = bytes_to_int
        l_int_to_bytes      = int_to_bytes
        l_privkey_to_pubkey = privkey_to_pubkey
        l_pubkey_to_bytes   = pubkey_to_bytes
        l_ripemd160         = ripemd160
        l_gen_order         = GENERATOR_ORDER
        # Not set in mpk/xpub mode (the chaincode check is used instead), so
        # fetch it defensively; the original code only touched it in the
        # address loop.
        l_known_hash160s    = getattr(self, "_known_hash160s", None)
        l_needs_uncompressed = self._hash160_needs_uncompressed

        # The per-path script-type decisions depend only on configuration;
        # build them once and reuse (see _build_path_plan).
        plan = self._path_plan
        if plan is None:
            plan = self._path_plan = self._build_path_plan()

        # Change-mirror paths (e.g. m/44'/0'/0'/0 and .../1) share the same
        # parent chain; remember each derived prefix for this seed so shared
        # steps are derived once per candidate instead of once per path.
        derived_cache = {(): (arg_seed_bytes[:32], arg_seed_bytes[32:])}

        for current_path_index, try_p2tr, try_p2pkh, try_p2wpkh, try_p2sh in plan:
            steps = current_path_index
            k = len(steps)
            while k and tuple(steps[:k]) not in derived_cache:
                k -= 1
            privkey_bytes, chaincode_bytes = derived_cache[tuple(steps[:k])]

            for j in range(k, len(steps)):
                i = steps[j]
                if i < 2147483648:  # if it's a normal child key, derive the compressed public key
                    try: data_to_hmac = l_privkey_to_pubkey(privkey_bytes, compressed=True)
                    except ValueError: break
                else:               # else it's a hardened child key
                    data_to_hmac = b"\0" + privkey_bytes  # prepended "\0" as per BIP32
                data_to_hmac += l_pack(">I", i)  # append the index (big-endian) as per BIP32

                seed_bytes = l_hmac_new(chaincode_bytes, data_to_hmac, l_sha512).digest()

                # The child private key is the parent one + the first half of the seed_bytes (mod n)
                privkey_bytes   = l_int_to_bytes((l_bytes_to_int(seed_bytes[:32]) +
                                                  l_bytes_to_int(privkey_bytes)) % l_gen_order, 32)
                chaincode_bytes = seed_bytes[32:]
                derived_cache[tuple(steps[:j+1])] = (privkey_bytes, chaincode_bytes)

            # If an extended public key was provided, check the derived chain code against it
            if self._chaincode:
                if chaincode_bytes == self._chaincode:
                    return True  # found it

            else:
                # (note: the rest assumes the address index isn't hardened)

                # The packed address indexes depend only on configuration;
                # build them once and reuse. (Built here rather than up front
                # because mpk/xpub mode never reaches the address loop and
                # may not have these attributes set at all.)
                addr_packs = self._addr_index_packs
                if addr_packs is None:
                    addr_packs = self._addr_index_packs = [
                        (i, l_pack(">I", i))
                        for i in range(self._address_start_index,
                                       self._address_start_index + self._addrs_to_generate)]

                # Derive the final public keys, searching for a match with known_hash160s
                # (these first steps below are loop invariants)
                try: data_to_hmac = l_privkey_to_pubkey(privkey_bytes, compressed=True)
                except ValueError: break
                privkey_int = l_bytes_to_int(privkey_bytes)
                any_script_type = try_p2tr or try_p2pkh or try_p2wpkh or try_p2sh

                # BIP32 chain codes are 32 bytes, shorter than SHA512's
                # 128-byte block. Translate the padded key in C, then reuse
                # both HMAC states and the constant public-key prefix.
                # Python byte-by-byte pad construction costs more than the
                # saved hashing when checking only a few addresses.
                padded_key = chaincode_bytes.ljust(128, b"\0")
                inner_pre = l_sha512(
                    padded_key.translate(_HMAC_IPAD_TABLE) + data_to_hmac)
                outer_pre = l_sha512(padded_key.translate(_HMAC_OPAD_TABLE))

                for i, packed_idx in addr_packs:
                    h = inner_pre.copy()
                    h.update(packed_idx)
                    outer = outer_pre.copy()
                    outer.update(h.digest())
                    seed_bytes = outer.digest()

                    # The final derived private key is the parent one + the first half of the seed_bytes
                    d_privkey_bytes = l_int_to_bytes((l_bytes_to_int(seed_bytes[:32]) +
                                                     privkey_int) % l_gen_order, 32)

                    script_candidates = []
                    if any_script_type:
                        base_pubkey = l_privkey_to_pubkey(d_privkey_bytes, compressed=True)
                    else:
                        base_pubkey = None

                    if try_p2tr and base_pubkey is not None:
                        tweaked = P2TR_tools._P2TRUtils.TweakPublicKey(base_pubkey)
                        if len(tweaked) != 32:
                            return False
                        script_candidates.append(("p2tr", tweaked))

                    if base_pubkey is not None and (try_p2pkh or try_p2wpkh or try_p2sh):
                        if l_needs_uncompressed:
                            pubkey_hash160 = self.pubkey_to_hash160(
                                l_pubkey_to_bytes(base_pubkey, compressed=False))
                        else:
                            # hash160 is defined over the compressed key, so
                            # hash it directly instead of decompressing the
                            # freshly derived key just to re-compress it.
                            pubkey_hash160 = l_ripemd160(l_sha256(base_pubkey).digest())

                        if try_p2pkh:
                            script_candidates.append(("p2pkh", pubkey_hash160))
                        if try_p2wpkh:
                            script_candidates.append(("p2wpkh", pubkey_hash160))
                        if try_p2sh:
                            witness_program = b"\x00\x14" + pubkey_hash160
                            script_candidates.append(("p2sh", l_ripemd160(l_sha256(witness_program).digest())))

                    seen_hashes = set()
                    for candidate_type, test_hash160 in script_candidates:
                        if test_hash160 in seen_hashes:
                            continue
                        seen_hashes.add(test_hash160)

                        if test_hash160 in l_known_hash160s: #Check if this hash160 is in our list of known hash160s
                            _engine.seedfoundpath = "m/"
                            for index in current_path_index:
                                if index >= 2147483648:
                                    index -= 2 ** 31
                                    _engine.seedfoundpath += str(index) + "'"
                                else:
                                    _engine.seedfoundpath += str(index)

                                _engine.seedfoundpath += "/"

                            _engine.seedfoundpath += str(i)

                            print(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ": ***MATCHING SEED FOUND***, Matched on Address at derivation path:", _engine.seedfoundpath)
                            #print("Found match with Hash160: ", binascii.hexlify(test_hash160))

                            if(len(self._derivation_salts) > 1):
                                print(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ": ***MATCHING SEED FOUND***, Matched with BIP39 Passphrase:", salt.decode())

                            return True
        return False

    # Returns a dummy xpub for performance testing purposes
    @staticmethod
    def _performance_xpub():
        # an xpub at path m/44'/0'/0', as Mycelium for Android would export
        return "xpub6BgCDhMefYxRS1gbVbxyokYzQji65v1eGJXGEiGdoobvFBShcNeJt97zoJBkNtbASLyTPYXJHRvkb3ahxaVVGEtC1AD4LyuBXULZcfCjBZx"


