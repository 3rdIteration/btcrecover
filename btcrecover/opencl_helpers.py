# A collection of OpenCL helper functions that are common across both btcrpass and btcrseed (to avoid duplciation)
# btcrpass.py -- btcrecover main library
# Copyright (C) 2019-2021 Stephen Rothery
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

try:
    from lib.opencl_brute import opencl
    from lib.opencl_brute.opencl_information import opencl_information
    import pyopencl
except:
    pyopencl = None

import btcrecover.btcrpass


def _get_devices(platform):
    """Return the devices of a platform, or an empty list if its driver doesn't work"""
    try:
        return platform.get_devices()
    except pyopencl.Error:
        return []


def find_problem(platform_num=None):
    """Explain why OpenCL can't be used

    platform_num -- a platform chosen by the user, or None if any of them will do
    Returns None if there are OpenCL devices.
    """
    if pyopencl is None:
        return ("PyOpenCL can't be loaded, see the installation guide at "
                "https://btcrecover.readthedocs.io/en/latest/GPU_Acceleration/")
    try:
        platforms = [(platform.name, _get_devices(platform)) for platform in pyopencl.get_platforms()]
    except pyopencl.Error as e:  # (without any drivers, this is an error instead of an empty list)
        platforms = []
        reason = " ({})".format(e)
    else:
        reason = ""
    if not any(devices for _, devices in platforms):
        return "no OpenCL devices were found{}. Is the driver of the graphics card installed?".format(reason)
    if platform_num is not None:
        if not 0 <= platform_num < len(platforms):
            return "there is no OpenCL platform {}, only: {}".format(
                platform_num, ", ".join("{} ({})".format(i, name) for i, (name, _) in enumerate(platforms)))
        name, devices = platforms[platform_num]
        if not devices:
            return "the OpenCL platform {} ({}) has no devices".format(platform_num, name)
    return None


START_ERROR_ADVICE = """
This is usually a problem with the driver of the graphics card, or with its memory. You could:
 - restart the computer, or update the driver
 - close other programs which use the graphics card
 - choose another device with --opencl-platform and --opencl-devices (--opencl-info lists them)
 - leave out --enable-opencl, so that the CPU can be used instead"""


def _has_amd_unified_memory_gpu(platform_num):
    # AMD APUs with unified memory report system RAM as VRAM but can't run some
    # kernels correctly (sCrypt hangs). No discrete AMD GPU exceeds 32GB VRAM,
    # so anything above that is unified memory.
    try:
        devices = pyopencl.get_platforms()[platform_num].get_devices()
        return any(
            ("amd" in d.vendor.lower() or "advanced micro devices" in d.vendor.lower())
            and d.global_mem_size > 32 * (1 << 30)
            for d in devices
        )
    except Exception:
        return False


def auto_select_opencl_platform(loaded_wallet):
    best_device_worksize = 0
    best_score_sofar = -1
    best_platform = None
    for i, platformNum in enumerate(pyopencl.get_platforms()):
        for device in _get_devices(platformNum):
            cur_score = 0
            if device.type & pyopencl.device_type.ACCELERATOR:  # always best
                if (
                    "oclgrind" not in device.name.lower()
                ):  # Some simulators present as an accelerator...
                    cur_score += 8
            elif device.type & pyopencl.device_type.GPU:  # better than CPU
                cur_score += 4
            if "nvidia" in device.vendor.lower():  # is never an IGP: very good
                cur_score += 2
            elif "amd" in device.vendor.lower():  # sometimes an IGP: good
                cur_score += 1
            elif "apple" in device.vendor.lower():  # Apple Silicon GPU: good
                cur_score += 2
            if cur_score >= best_score_sofar:  # (intel is always an IGP)
                if cur_score > best_score_sofar:
                    best_score_sofar = cur_score
                    best_device = device.name
                    best_platform = i
                    if device.max_work_group_size > best_device_worksize:
                        best_device_worksize = device.max_work_group_size

    if best_platform is None:
        raise ValueError("no usable OpenCL platforms or devices found "
                         "(run --opencl-info to diagnose)")
    loaded_wallet.opencl_platform = best_platform
    loaded_wallet.opencl_device_worksize = best_device_worksize
    print("OpenCL: Auto Selecting Best Platform")


def init_opencl_contexts(loaded_wallet, openclDevice=0):
    dklen = 64
    platform = loaded_wallet.opencl_platform
    debug = 0
    write_combined_file = False

    # Create the main opencl_algos object. Additional ones are only created
    # when a wallet needs multiple concurrent contexts using different algos
    # (warpwallet); creating three for every wallet would triple worker
    # startup time for no reason.
    wg = getattr(loaded_wallet, "chunksize", None)

    def new_algo():
        return opencl.opencl_algos(
            platform,
            debug,
            write_combined_file,
            inv_memory_density=1,
            openclDevice=openclDevice,
            workgroupsize=wg,
        )

    loaded_wallet.opencl_algo = new_algo()

    # Password recovery for blockchain.com wallet
    if type(loaded_wallet) is btcrecover.btcrpass.WalletBlockchain:
        # v5 wallets stretch the password with SHA256; v0-v4 with SHA1
        if getattr(loaded_wallet, "_crypto_prf", "sha1") == "sha256":
            loaded_wallet.opencl_context_pbkdf2_sha256 = (
                loaded_wallet.opencl_algo.cl_pbkdf2_init(
                    "sha256", len(loaded_wallet._salt_and_iv), 32
                )
            )
        else:
            loaded_wallet.opencl_context_pbkdf2_sha1 = (
                loaded_wallet.opencl_algo.cl_pbkdf2_init(
                    "sha1", len(loaded_wallet._salt_and_iv), 32
                )
            )
        return

    # Password Recovery for MultiBit Wallets
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletMultiBit:
        loaded_wallet.opencl_context_multibit_md5 = loaded_wallet.opencl_algo.cl_multibit_md5_init(
            len(loaded_wallet._salt))
        return

    # Password recovery for blockchain.com wallet second password
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletBlockchainSecondpass:
        loaded_wallet.opencl_context_hash_iterations_sha256 = (
            loaded_wallet.opencl_algo.cl_hash_iterations_init("sha256")
        )
        return

    # Password recovery for dogechain.info wallet
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletDogechain:
        loaded_wallet.opencl_context_pbkdf2_sha256 = (
            loaded_wallet.opencl_algo.cl_pbkdf2_init(
                "sha256", len(loaded_wallet.salt), 32
            )
        )
        return

    # Password recovery for Yoroi Cardano wallet
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletYoroi:
        loaded_wallet.opencl_context_pbkdf2_sha512 = (
            loaded_wallet.opencl_algo.cl_pbkdf2_init("sha512", 32, 32)
        )
        return

    # Password recovery for Bitcoin core wallet (or clones)
    elif isinstance(loaded_wallet, btcrecover.btcrpass.WalletBitcoinCore):
        loaded_wallet.opencl_context_hash_iterations_sha512 = (
            loaded_wallet.opencl_algo.cl_hash_iterations_init("sha512")
        )
        return

    # Password recovery for BIP38 wallet, load sCrypt context with a custom kernel
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletBIP38 or type(loaded_wallet).__name__ == "WalletBIP38":
        loaded_wallet.opencl_context_scrypt = loaded_wallet.opencl_algo.cl_scrypt_init(
            14, "sCrypt_Bip38fork.cl"
        )
        return

    # SLIP39 Passphrase recovery: the slip39.cl kernel runs the 4 Feistel
    # rounds of the SLIP-39 cipher per candidate (the Shamir interpolation
    # is passphrase-independent and done on the host). Master secrets that
    # are too long for the kernel fall back to CPU.
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletSLIP39:
        if not getattr(loaded_wallet, "_slip39_opencl_ok", False):
            loaded_wallet.opencl_algo = -1
            return
        loaded_wallet.opencl_context_slip39 = (
            loaded_wallet.opencl_algo.cl_slip39_init(
                128, len(loaded_wallet._opencl_salt), 2 * loaded_wallet._opencl_half
            )
        )
        return

    # Password recovery for Electrum28 Wallet files
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletElectrum28:
        loaded_wallet.opencl_context_pbkdf2_sha512 = (
            loaded_wallet.opencl_algo.cl_pbkdf2_init("sha512", len(b""), dklen)
        )
        return

    # Password recovery for BIP39 Passphrase or Electrum "Extra Words"
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletBIP39:
        loaded_wallet.opencl_context_pbkdf2_sha512 = (
            loaded_wallet.opencl_algo.cl_pbkdf2_saltlist_init(
                "sha512", len(loaded_wallet._mnemonic.encode()), dklen,
                fast=True,
            )
        )
        return

    # Password recovery for brainwallets
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletBrainwallet:
        loaded_wallet.opencl_context_sha256 = loaded_wallet.opencl_algo.cl_sha256_init()
        if loaded_wallet.isWarpwallet:
            # Warpwallet needs a second algo object: a single opencl_algo
            # object cannot be re-used for multiple contexts of different
            # algorithms (see above).
            # loaded_wallet.opencl_context_scrypt = loaded_wallet.opencl_algo_2.cl_scrypt_init(18, "sCrypt_Bip38forkN18.cl")
            loaded_wallet.opencl_algo_3 = new_algo()
            loaded_wallet.opencl_context_pbkdf2_sha256 = (
                loaded_wallet.opencl_algo_3.cl_pbkdf2_init(
                    rtype="sha256", saltlen=len(loaded_wallet.salt) + 1, dklen=32
                )
            )
        return

    # Password recovery for Metamask wallets
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletMetamask:
        if not loaded_wallet._mobileWallet:
            # Use the salt-aware pbkdf2 init (which selects the optimised
            # pbkdf2_sha256_32.cl kernel). The generic sha256 + pbkdf2.cl kernel
            # miscompiles on AMD RDNA integrated GPUs (returns all-zero digests),
            # whereas the optimised kernel is correct everywhere. Matches the
            # approach used by WalletDogechain above.
            loaded_wallet.opencl_context_pbkdf2_sha256 = (
                loaded_wallet.opencl_algo.cl_pbkdf2_init(
                    "sha256", len(loaded_wallet.salt), 32
                )
            )
        else:
            # Mobile wallets run PBKDF2-HMAC-SHA512 over the candidate
            # passwords (fixed salt), so use the per-password init; with
            # dklen 32 this selects the state-precomputed fast kernel.
            loaded_wallet.opencl_context_pbkdf2_sha512 = (
                loaded_wallet.opencl_algo.cl_pbkdf2_init(
                    "sha512", len(loaded_wallet.salt), 32
                )
            )
        return

    # Password recovery for HodlHodl encrypted seeds (PBKDF2-HMAC-SHA256,
    # dkLen=16 for AES-128-GCM). Uses the same optimised pbkdf2_sha256_32.cl
    # kernel as WalletMetamask/WalletDogechain above; the kernel computes a
    # full 32-byte PBKDF2 block and cl_pbkdf2 truncates it to 16 bytes (a valid
    # PBKDF2 output prefix). Note this kernel's salt buffer is fixed at 32
    # bytes; real HodlHodl blobs always carry a 16-byte salt, but fall back to
    # CPU for anything longer rather than silently truncate the salt.
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletHodlHodl:
        if len(loaded_wallet.salt) > 32:
            print("OpenCL: HodlHodl blob has a", len(loaded_wallet.salt),
                  "byte salt (unusually long); falling back to CPU")
            loaded_wallet.opencl_algo = -1
            return
        loaded_wallet.opencl_context_pbkdf2_sha256 = (
            loaded_wallet.opencl_algo.cl_pbkdf2_init(
                "sha256", len(loaded_wallet.salt), 16
            )
        )
        return

    # Password recovery for Ethereum UTC / Imtoken keystores. The pbkdf2
    # variant (HMAC-SHA256, fixed salt, dkLen 32) maps exactly onto the
    # optimised pbkdf2_sha256_32.cl kernel used by WalletMetamask above;
    # the keccak MAC check runs on the host (microseconds vs the KDF's
    # milliseconds). The scrypt variant deliberately stays on the CPU:
    # memory-hard scrypt at keystore work factors (N=2^17/2^18, r=8 =>
    # 128-256 MiB of VRAM per candidate) runs no faster than a multicore
    # CPU — the same finding as BIP38/Warpwallet scrypt — so don't offer
    # it. Same salt-buffer limit as HodlHodl.
    elif (type(loaded_wallet) is btcrecover.btcrpass.WalletEthKeystore
          or type(loaded_wallet) is btcrecover.btcrpass.WalletImtokenKeystore):
        if (getattr(loaded_wallet, "_fast", False)
                and loaded_wallet._kdf == "pbkdf2"
                and loaded_wallet._dklen == 32
                and len(loaded_wallet._salt) <= 32):
            loaded_wallet.opencl_context_pbkdf2_sha256 = (
                loaded_wallet.opencl_algo.cl_pbkdf2_init(
                    "sha256", len(loaded_wallet._salt), 32
                )
            )
            return
        print("OpenCL: this Eth keystore (kdf:",
              getattr(loaded_wallet, "_kdf", "unrecognized") +
              ") is not GPU-accelerable; using CPU instead")
        loaded_wallet.opencl_algo = -1
        return

    # Seed Recovery for Cardano Wallets
    elif type(loaded_wallet) is btcrecover.btcrseed.WalletCardano:
        # The seed passphrase is the password here, and can have any length
        longest_passphrase = max(map(len, loaded_wallet._derivation_salts))
        loaded_wallet.opencl_context_pbkdf2_sha512_saltlist = (
            loaded_wallet.opencl_algo.cl_pbkdf2_saltlist_init(
                "sha512", max(longest_passphrase, 64), dklen=96
            )
        )
        loaded_wallet.opencl_context_pbkdf2_sha512 = []
        for salt in loaded_wallet._derivation_salts:
            loaded_wallet.opencl_context_pbkdf2_sha512.append(
                loaded_wallet.opencl_algo.cl_pbkdf2_init(
                    "sha512", len(b"mnemonic" + salt), dklen
                )
            )
        return

    # Passphrase Recovery for Cardano Wallets
    elif type(loaded_wallet) is btcrecover.btcrpass.WalletCardano:
        loaded_wallet.opencl_context_pbkdf2_sha512_saltlist = (
            loaded_wallet.opencl_algo.cl_pbkdf2_saltlist_init(
                "sha512", len(loaded_wallet._mnemonic.encode()), dklen=64,
                fast=True,
            )
        )
        loaded_wallet.opencl_context_pbkdf2_sha512 = (
            loaded_wallet.opencl_algo.cl_pbkdf2_init("sha512", 33, dklen=96)
        )
        return

    else:  # Must a btcrseed.WalletBIP39 (Seed recovery for BIP39 or Electrum)
        loaded_wallet.opencl_context_pbkdf2_sha512 = []
        for salt in loaded_wallet._derivation_salts:
            loaded_wallet.opencl_context_pbkdf2_sha512.append(
                loaded_wallet.opencl_algo.cl_pbkdf2_init(
                    "sha512", len(b"mnemonic" + salt), dklen
                )
            )
        return
