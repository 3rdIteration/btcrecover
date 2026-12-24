# hedera.py -- Hedera (ed25519) wallets for the btcrseed (seed/mnemonic recovery) engine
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

"""Hedera (ed25519) wallets.

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class
from .bip39 import WalletBIP39

############### Hedera (Ed25519) ###############

@register_selectable_wallet_class('Hedera BIP39/44 (ed25519)')
class WalletHederaEd25519(WalletBIP39):

    _has_change_addresses = False

    _HEDERA_LEDGER_ID = b"\x00"
    _ACCOUNT_RE = re.compile(r"^(\d+)\.(\d+)\.([0-9a-fA-F]+)(?:-([a-z]{5}))?$")

    def __init__(self, path=None, loading=False):
        if not bip_utils_available:
            exit("Hedera Ed25519 wallet support requires the bip_utils package. Install it via 'pip3 install bip_utils'.")
        if not path:
            path = load_pathlist("./derivationpath-lists/HEDERA.txt")
        super(WalletHederaEd25519, self).__init__(path, loading)
        self._hedera_shard = 0
        self._hedera_realm = 0

    @staticmethod
    def _alias_bytes_to_account_string(alias_bytes: bytes) -> str:
        shard = int.from_bytes(alias_bytes[:4], "big")
        realm = int.from_bytes(alias_bytes[4:12], "big")
        num = int.from_bytes(alias_bytes[12:], "big")
        return f"{shard}.{realm}.{num}"

    @staticmethod
    def _parse_account_string(account: str) -> Tuple[int, int, Union[int, bytes], Optional[str], bool]:
        match = WalletHederaEd25519._ACCOUNT_RE.fullmatch(account)
        if not match:
            raise ValueError("Hedera account IDs must be in 'shard.realm.num' format")

        shard = int(match.group(1))
        realm = int(match.group(2))
        num_or_hex = match.group(3)
        checksum = match.group(4)

        if shard < 0 or realm < 0:
            raise ValueError("Hedera account components must be non-negative")

        if re.fullmatch(r"\d+", num_or_hex):
            num = int(num_or_hex)
            if num < 0:
                raise ValueError("Hedera account components must be non-negative")
            return shard, realm, num, checksum.lower() if checksum else None, False

        if len(num_or_hex) % 2:
            raise ValueError("hex-encoded Hedera identifiers must have an even length")

        try:
            alias_bytes = bytes.fromhex(num_or_hex)
        except ValueError as exc:
            raise ValueError("invalid hex characters in Hedera identifier") from exc

        return shard, realm, alias_bytes, checksum.lower() if checksum else None, True

    @staticmethod
    def _account_string_to_alias_bytes(account: str) -> bytes:
        shard, realm, payload, _checksum, is_alias = WalletHederaEd25519._parse_account_string(account)
        if is_alias:
            raise ValueError("hex alias accounts cannot be converted to solidity addresses")
        return (
            shard.to_bytes(4, "big")
            + realm.to_bytes(8, "big")
            + int(payload).to_bytes(8, "big")
        )

    @staticmethod
    def _hedera_checksum(shard: int, realm: int, num: int) -> str:
        addr = f"{shard}.{realm}.{num}"
        digits = []
        s0 = 0
        s1 = 0
        s = 0
        sh = 0
        p3 = 26 ** 3
        p5 = 26 ** 5
        ascii_a = ord("a")
        m = 1000003
        w = 31

        ledger_bytes = bytearray(WalletHederaEd25519._HEDERA_LEDGER_ID)
        ledger_bytes.extend(b"\x00" * 6)

        for ch in addr:
            digits.append(10 if ch == "." else int(ch, 10))

        for idx, value in enumerate(digits):
            s = (w * s + value) % p3
            if idx % 2 == 0:
                s0 = (s0 + value) % 11
            else:
                s1 = (s1 + value) % 11

        for value in ledger_bytes:
            sh = (w * sh + value) % p5

        c = ((((len(addr) % 5) * 11 + s0) * 11 + s1) * p3 + s + sh) % p5
        c = (c * m) % p5

        answer = []
        for _ in range(5):
            answer.append(chr(ascii_a + (c % 26)))
            c //= 26

        return "".join(reversed(answer))

    def _addresses_to_hash160s(self, addresses):
        hash160s = set()
        inferred_index = None
        detected_shard = None
        detected_realm = None
        deterministic_addr_hexes = set()
        deterministic_account_strings = set()
        key_bound_target_present = False
        for address in addresses:
            if isinstance(address, bytes):
                address = address.decode()
            cleaned = address.strip()
            if not cleaned:
                continue

            lowered = cleaned.lower()

            if lowered.startswith("0x"):
                hex_part = lowered[2:]
                if not re.fullmatch(r"[0-9a-f]+", hex_part):
                    raise ValueError("invalid hex characters in Hedera identifier")
                if len(hex_part) == 40:
                    hash160s.add(("addr", hex_part))
                    key_bound_target_present = True
                elif len(hex_part) == 64:
                    hash160s.add(("priv", hex_part))
                    hash160s.add(("pub", hex_part))
                    key_bound_target_present = True
                else:
                    raise ValueError("hex-encoded Hedera identifiers must be 20 or 32 bytes long")
                continue

            if "." in cleaned:
                shard, realm, payload, checksum, is_alias = WalletHederaEd25519._parse_account_string(cleaned)

                if detected_shard is None:
                    detected_shard = shard
                    detected_realm = realm
                elif shard != detected_shard or realm != detected_realm:
                    detected_shard = None
                    detected_realm = None

                if is_alias:
                    alias_hex = payload.hex()
                    alias_string = f"{shard}.{realm}.{alias_hex}"
                    hash160s.add(("alias_der", alias_hex))
                    hash160s.add(("acc", alias_string))
                    if checksum:
                        hash160s.add(("acc", f"{alias_string}-{checksum}"))
                    key_bound_target_present = True
                    continue

                num = int(payload)
                if num < 0:
                    raise ValueError("Hedera account components must be non-negative")

                alias_bytes = (
                    shard.to_bytes(4, "big")
                    + realm.to_bytes(8, "big")
                    + num.to_bytes(8, "big")
                )
                base_account = f"{shard}.{realm}.{num}"
                hash160s.add(("addr", alias_bytes.hex()))
                hash160s.add(("acc", base_account))
                checksum = checksum or WalletHederaEd25519._hedera_checksum(shard, realm, num)
                hash160s.add(("acc", f"{base_account}-{checksum}"))
                deterministic_addr_hexes.add(alias_bytes.hex())
                deterministic_account_strings.add(base_account)
                deterministic_account_strings.add(f"{base_account}-{checksum}")
                if inferred_index is None or num < inferred_index:
                    inferred_index = num
                continue

            if not re.fullmatch(r"[0-9a-f]+", lowered):
                raise ValueError("unsupported Hedera identifier format")

            if len(lowered) == 40:
                hash160s.add(("addr", lowered))
                key_bound_target_present = True
            elif len(lowered) == 64:
                hash160s.add(("priv", lowered))
                hash160s.add(("pub", lowered))
                key_bound_target_present = True
            else:
                raise ValueError("hex-encoded Hedera identifiers must be 20 or 32 bytes long")

        if detected_shard is not None and detected_realm is not None:
            self._hedera_shard = detected_shard
            self._hedera_realm = detected_realm
        self._inferred_address_start_index = inferred_index
        self._hedera_deterministic_addr_hexes = deterministic_addr_hexes
        self._hedera_deterministic_account_strings = deterministic_account_strings
        self._hedera_require_key_bound_match = key_bound_target_present
        return hash160s

    @classmethod
    def create_from_params(cls, *args, **kwargs):
        provided_start_index = kwargs.get("address_start_index")
        self = super(WalletHederaEd25519, cls).create_from_params(*args, **kwargs)
        if provided_start_index is None:
            inferred_index = getattr(self, "_inferred_address_start_index", None)
            if inferred_index is not None:
                self._address_start_index = inferred_index
        return self

    def return_verified_password_or_false(self, mnemonic_ids_list):
        return self._return_verified_password_or_false_cpu(mnemonic_ids_list)

    def _return_verified_password_or_false_cpu(self, mnemonic_ids_list):
        for count, mnemonic_ids in enumerate(mnemonic_ids_list, 1):

            if self.pre_start_benchmark or (not self._checksum_in_generator and not self._skip_worker_checksum):
                if not self._verify_checksum(mnemonic_ids):
                    continue

            if self._savevalidseeds and not self.pre_start_benchmark:
                self.worker_out_queue.put(mnemonic_ids)
                continue

            mnemonic_phrase = " ".join(mnemonic_ids)

            for salt in self._derivation_salts:
                salt_str = salt.decode() if isinstance(salt, bytes) else salt
                seed_bytes = Bip39SeedGenerator(mnemonic_phrase).Generate(salt_str)

                if self._verify_seed(seed_bytes, salt):
                    return mnemonic_ids, count

        return False, len(mnemonic_ids_list)

    def _verify_seed(self, seed_bytes, salt=None):
        deterministic_addr_hexes = getattr(self, "_hedera_deterministic_addr_hexes", set())
        deterministic_account_strings = getattr(self, "_hedera_deterministic_account_strings", set())
        require_key_bound = getattr(self, "_hedera_require_key_bound_match", False)

        for path_str in getattr(self, "_path_strings", ["m"]):
            base_ctx = Bip32Slip10Ed25519.FromSeedAndPath(seed_bytes, path_str)

            for account_index in range(self._address_start_index,
                                        self._address_start_index + self._addrs_to_generate):
                relative_index = account_index - self._address_start_index
                if relative_index < 0:
                    continue
                child_ctx = base_ctx.ChildKey(0x80000000 + relative_index)

                priv_hex = child_ctx.PrivateKey().Raw().ToHex().lower()
                if ("priv", priv_hex) in self._known_hash160s:
                    return True

                pub_bytes = child_ctx.PublicKey().RawCompressed().ToBytes()
                pub_key_bytes = pub_bytes[1:] if len(pub_bytes) == 33 and pub_bytes[0] == 0 else pub_bytes
                pub_hex = pub_key_bytes.hex().lower()
                if ("pub", pub_hex) in self._known_hash160s:
                    return True

                der_prefix = bytes.fromhex("302a300506032b6570032100")
                alias_der = der_prefix + pub_key_bytes
                alias_der_hex = alias_der.hex()
                if ("alias_der", alias_der_hex) in self._known_hash160s:
                    return True

                proto_key = bytes.fromhex("1220") + pub_key_bytes
                alias_bytes = keccak(proto_key)[-20:]
                alias_hex = alias_bytes.hex()
                alias_match = False
                if ("addr", alias_hex) in self._known_hash160s:
                    if alias_hex not in deterministic_addr_hexes:
                        return True
                    alias_match = True

                shard = getattr(self, "_hedera_shard", 0)
                realm = getattr(self, "_hedera_realm", 0)
                solidity_bytes = (
                    shard.to_bytes(4, "big")
                    + realm.to_bytes(8, "big")
                    + account_index.to_bytes(8, "big")
                )
                solidity_hex = solidity_bytes.hex()
                solidity_match = ("addr", solidity_hex) in self._known_hash160s

                base_account = f"{shard}.{realm}.{account_index}"
                base_account_match = ("acc", base_account) in self._known_hash160s

                checksum = WalletHederaEd25519._hedera_checksum(shard, realm, account_index)
                base_account_checksum = f"{base_account}-{checksum}"
                checksum_match = ("acc", base_account_checksum) in self._known_hash160s

                alias_account_string = f"{shard}.{realm}.{alias_der_hex}"
                if ("acc", alias_account_string) in self._known_hash160s:
                    return True

                weak_match_found = False
                if alias_match:
                    weak_match_found = True
                if solidity_match and solidity_hex in deterministic_addr_hexes:
                    weak_match_found = True
                if base_account_match and base_account in deterministic_account_strings:
                    weak_match_found = True
                if checksum_match and base_account_checksum in deterministic_account_strings:
                    weak_match_found = True

                if weak_match_found and not require_key_bound:
                    return True

        return False

