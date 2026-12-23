# bitcoin_core.py -- btcrecover wallet classes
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

"""Bitcoin Core, pywallet and MultiBit classic wallet-file password recovery.

Wallet classes split out of :mod:`btcrecover.btcrpass.wallets` (now a
re-export shim); see that module's docstring for the pickle-compatibility
and registration-order notes that apply to all of these modules. Shared
imports (stdlib, stable _engine helpers, optional libraries) come from
:mod:`btcrecover.btcrpass._wallet_common`; _engine globals that are
reassigned at runtime are always read as ``_engine.<name>``.
"""

from ._wallet_common import *  # noqa: F401,F403

############### Bitcoin Core ###############

@register_wallet_class
class WalletBitcoinCore(object):
    opencl_algo = -1
    opencl_context_hash_iterations_sha512 = -1
    # The hash_iterations wrapper's per-batch overhead dominates at the
    # 1024 device default (measured 16x on an RTX 5090).
    opencl_default_chunksize = 32768

    def data_extract_id():
        return "bc"

    @staticmethod
    def passwords_per_seconds(seconds):
        return max(int(round(10 * seconds)), 1)

    @staticmethod
    def is_wallet_file(wallet_file):
        # Check if it's a legacy (Berkeley DB)
        wallet_file.seek(12)
        if wallet_file.read(8) == b"\x62\x31\x05\x00\x09\x00\x00\x00":  # BDB magic, Btree v9
            return True

        wallet_file.seek(0)
        # returns "maybe yes" or "definitely no" (Bither and Msigna wallets are also SQLite 3)
        return None if wallet_file.read(16) == b"SQLite format 3\0" else False

    def __init__(self, loading = False):
        assert loading, 'use load_from_* to create a ' + self.__class__.__name__
        load_aes256_library()

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        load_aes256_library(warnings=False)
        self.__dict__ = state

    # Load a Bitcoin Core BDB wallet file given the filename and extract part of the first encrypted master key
    @classmethod
    def load_from_filename(cls, wallet_filename, force_purepython = False):
        mkey = None

        try:
            if not force_purepython:
                try:
                    import bsddb3.db
                except ImportError:
                    force_purepython = True

            if not force_purepython:
                db_env = bsddb3.db.DBEnv()
                wallet_filename = os.path.abspath(wallet_filename)
                try:
                    db_env.open(os.path.dirname(wallet_filename), bsddb3.db.DB_CREATE | bsddb3.db.DB_INIT_MPOOL)
                    db = bsddb3.db.DB(db_env)
                    db.open(wallet_filename, "main", bsddb3.db.DB_BTREE, bsddb3.db.DB_RDONLY)
                except UnicodeEncodeError:
                    error_exit("the entire path and filename of Bitcoin Core wallets must be entirely ASCII")

                mkey = db.get(b"\x04mkey\x01\x00\x00\x00")
                db.close()
                db_env.close()

            else:
                def align_32bits(i):  # if not already at one, return the next 32-bit boundry
                    m = i % 4
                    return i if m == 0 else i + 4 - m

                with open(wallet_filename, "rb") as wallet_file:
                    wallet_file.seek(12)
                    assert wallet_file.read(8) == b"\x62\x31\x05\x00\x09\x00\x00\x00", "is a Btree v9 file"

                    # Don't actually try walking the btree, just look through every btree leaf page
                    # for the value/key pair (yes they are in that order...) we're searching for
                    wallet_file.seek(20)
                    page_size        = struct.unpack(b"<I", wallet_file.read(4))[0]
                    wallet_file_size = os.path.getsize(wallet_filename)
                    for page_base in range(page_size, wallet_file_size, page_size):  # skip the header page
                        wallet_file.seek(page_base + 20)
                        (item_count, first_item_pos, btree_level, page_type) = struct.unpack(b"< H H B B", wallet_file.read(6))
                        if page_type != 5 or btree_level != 1:
                            continue  # skip non-btree and non-leaf pages
                        pos = align_32bits(page_base + first_item_pos)  # position of the first item
                        wallet_file.seek(pos)
                        for i in range(item_count):    # for each item in the current page
                            (item_len, item_type) = struct.unpack(b"< H B", wallet_file.read(3))
                            if item_type & ~0x80 == 1:  # if it's a variable-length key or value
                                if item_type == 1:      # if it's not marked as deleted
                                    if i % 2 == 0:      # if it's a value, save it's position
                                        value_pos = pos + 3
                                        value_len = item_len
                                    # else it's a key, check if it's the key we're looking for
                                    elif item_len == 9 and wallet_file.read(item_len) == b"\x04mkey\x01\x00\x00\x00":
                                        wallet_file.seek(value_pos)
                                        mkey = wallet_file.read(value_len)  # found it!
                                        break
                                pos = align_32bits(pos + 3 + item_len)  # calc the position of the next item
                            else:
                                pos += 12  # the two other item types have a fixed length
                            if i + 1 < item_count:  # don't need to seek if this is the last item in the page
                                assert pos < page_base + page_size, "next item is located in current page"
                                wallet_file.seek(pos)
                        else: continue  # if not found on this page, continue to next page
                        break           # if we broke out of inner loop, break out of this one too

        except Exception:
            pass


        # If we still haven't got a valid mkey, try it as SQLite
        if not mkey:
            #It may be a more modern wallet file
            import sqlite3
            with contextlib.closing(sqlite3.connect(wallet_filename)) as wallet_conn:
                try:
                    for key, value in wallet_conn.execute('SELECT * FROM main'):
                        if b"\x04mkey\x01\x00\x00\x00" in key:
                            mkey = value
                except sqlite3.OperationalError as e:
                    if str(e).startswith("no such table"):
                        raise ValueError("Not an Bitcoin Core wallet: " + str(e))  # it might be a Bither or Msigna Core wallet
                    else:
                        raise  # unexpected error

        if not mkey:
            if force_purepython:
                print("Warning: bsddb (Berkeley DB) module not found; try installing it to resolve key-not-found errors (see INSTALL.md)", file=sys.stderr)
            raise ValueError("Encrypted master key #1 not found in the Bitcoin Core wallet file.\n"+
                             "(is this wallet encrypted? is this a standard Bitcoin Core wallet?)")
        # This is a little fragile because it assumes the encrypted key and salt sizes are
        # 48 and 8 bytes long respectively, which although currently true may not always be
        # (it will loudly fail if this isn't the case; if smarter it could gracefully succeed):
        self = cls(loading=True)
        encrypted_master_key, self._salt, method, self._iter_count = struct.unpack_from(b"< 49p 9p I I", mkey)
        if method != 0: raise NotImplementedError("Unsupported Bitcoin Core key derivation method " + str(method))

        # only need the final 2 encrypted blocks (half of it padding) plus the salt and iter_count saved above
        self._part_encrypted_master_key = encrypted_master_key[-32:]
        return self

    # Import a Bitcoin Core encrypted master key that was extracted by extract-mkey.py
    @classmethod
    def load_from_data_extract(cls, mkey_data):
        # These are the same partial encrypted_master_key, salt, iter_count retrieved by load_from_filename()
        self = cls(loading=True)
        self._part_encrypted_master_key, self._salt, self._iter_count = struct.unpack(b"< 32s 8s I", mkey_data)
        return self

    def difficulty_info(self):
        return "{:,} SHA-512 iterations".format(self._iter_count)

    # Defer to either the cpu or OpenCL implementation
    def return_verified_password_or_false(self, passwords): # Bitcoin Core
        if hasattr(self, "_cl_devices"):
            return self._return_verified_password_or_false_gpu(passwords)
        elif not isinstance(self.opencl_algo,int):
            return self._return_verified_password_or_false_opencl(passwords)
        else:
            return self._return_verified_password_or_false_cpu(passwords)

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    def _return_verified_password_or_false_cpu(self, passwords): # Bitcoin Core
        # Copy a global into local for a small speed boost
        l_sha512 = hashlib.sha512

        # Convert Unicode strings (lazily) to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), passwords)

        for count, password in enumerate(passwords, 1):
            derived_key = password + self._salt
            for i in range(self._iter_count):
                derived_key = l_sha512(derived_key).digest()
            part_master_key = _engine.aes256_cbc_decrypt(derived_key[:32], self._part_encrypted_master_key[:16], self._part_encrypted_master_key[16:])
            #
            # If the last block (bytes 16-31) of part_encrypted_master_key is all padding, we've found it
            if part_master_key == b"\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10":
                return password.decode("utf_8", "replace"), count

        return False, count

    def _return_verified_password_or_false_opencl(self, arg_passwords): # Bitcoin Core
        # Copy a global into local for a small speed boost
        l_sha512 = hashlib.sha512

        # Convert Unicode strings to UTF-8 bytestrings. Materialize the list
        # once (the old code re-encoded the whole batch after the kernel call
        # just to zip the results back together).
        passwords = [p.encode("utf_8", "ignore") for p in arg_passwords]

        hashed_keys = []
        for password in passwords:
            derived_key = password + self._salt
            hashed_keys.append(l_sha512(derived_key).digest())

        clResult = self.opencl_algo.cl_hash_iterations(self.opencl_context_hash_iterations_sha512, hashed_keys, self._iter_count-1, 8)

        results = zip(passwords, clResult)

        for count, (password,derived_key) in enumerate(results, 1):
            part_master_key = _engine.aes256_cbc_decrypt(derived_key[:32], self._part_encrypted_master_key[:16], self._part_encrypted_master_key[16:])
            #
            # If the last block (bytes 16-31) of part_encrypted_master_key is all padding, we've found it
            if part_master_key == b"\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10":
                return password.decode("utf_8", "replace"), count

        return False, count

    # Load and initialize the OpenCL kernel for Bitcoin Core, given:
    #   devices - a list of one or more of the devices returned by get_opencl_devices()
    #   global_ws - a list of global work sizes, exactly one per device
    #   local_ws  - a list of local work sizes (or Nones), exactly one per device
    #   int_rate  - number of times to interrupt calculations to prevent hanging
    #               the GPU driver per call to return_verified_password_or_false()
    def init_opencl_kernel(self, devices, global_ws, local_ws, int_rate):
        # Need to save these for return_verified_password_or_false_opencl()
        assert devices, "WalletBitcoinCore.init_opencl_kernel: at least one device is selected"
        assert len(devices) == len(global_ws) == len(local_ws), "WalletBitcoinCore.init_opencl_kernel: one global_ws and one local_ws specified for each device"
        self._cl_devices   = devices
        self._cl_global_ws = global_ws
        self._cl_local_ws  = local_ws

        self._cl_kernel = self._cl_queues = self._cl_hashes_buffers = None  # clear any previously loaded
        cl_context = _engine.pyopencl.Context(devices)
        #
        # Load and compile the OpenCL program
        # Detect Apple Silicon GPU and pass appropriate build flags.
        # Apple's Metal-based OpenCL translation layer has bugs with 64-bit
        # rotate() and bitselect() built-ins, so the kernel must use
        # portable shift-based fallbacks.
        build_options = "-w"
        for device in devices:
            if "apple" in device.vendor.lower():
                build_options += " -DAPPLE_GPU"
                break
        # The kernel lives in btcrecover/opencl/; this module is
        # btcrecover/btcrpass/wallets.py, so go up two levels to btcrecover/.
        kernel_file = open(os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "opencl","sha512-bc-kernel.cl"), encoding="ascii", errors="ignore")
        cl_program = _engine.pyopencl.Program(cl_context, kernel_file.read()).build(build_options)
        kernel_file.close()

        #
        # Configure and store for later the OpenCL kernel (the entrance function)
        self._cl_kernel = cl_program.kernel_sha512_bc
        self._cl_kernel.set_scalar_arg_dtypes([None, _engine.numpy.uint32])
        #
        # Check the local_ws sizes
        for i, device in enumerate(devices):
            if local_ws[i] is None: continue
            max_local_ws = self._cl_kernel.get_work_group_info(_engine.pyopencl.kernel_work_group_info.WORK_GROUP_SIZE, device)
            if local_ws[i] > max_local_ws:
                error_exit("--local-ws of", local_ws[i], "exceeds max of", max_local_ws, "for GPU '"+device.name.strip()+"' with Bitcoin Core wallets")

        # Create one command queue and one I/O buffer per device
        self._cl_queues         = []
        self._cl_hashes_buffers = []
        for i, device in enumerate(devices):
            self._cl_queues.append(_engine.pyopencl.CommandQueue(cl_context, device))
            # Each buffer is of len --global-ws * (size-of-sha512-hash-in-bytes == 512 bits / 8 == 64)
            self._cl_hashes_buffers.append(_engine.pyopencl.Buffer(cl_context, _engine.pyopencl.mem_flags.READ_WRITE, global_ws[i] * 64))

        # Doing all iter_count iterations at once will hang the GPU, so instead calculate how
        # many iterations should be done at a time based on iter_count and the requested int_rate,
        # rounding up to maximize the number of iterations done in the last set to optimize performance
        assert hasattr(self, "_iter_count") and self._iter_count, "WalletBitcoinCore.init_opencl_kernel: bitcoin core wallet or mkey has been loaded"
        self._iter_count_chunksize = self._iter_count // int_rate or 1
        if self._iter_count_chunksize % int_rate != 0:  # if not evenly divisible,
            self._iter_count_chunksize += 1             # then round up

    def _return_verified_password_or_false_gpu(self, arg_passwords): # Bitcoin Core (Legacy GPU)
        assert len(arg_passwords) <= sum(self._cl_global_ws), "WalletBitcoinCore.return_verified_password_or_false_opencl: at most --global-ws passwords"

        # Convert Unicode strings to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        # The first iter_count iteration is done by the CPU
        hashes = _engine.numpy.empty([sum(self._cl_global_ws), 64], _engine.numpy.uint8)
        for i, password in enumerate(passwords):
            hashes[i] = _engine.numpy.frombuffer(hashlib.sha512(password + self._salt).digest(), _engine.numpy.uint8)

        # Divide up and copy the starting hashes into the OpenCL buffer(s) (one per device) in parallel
        done   = []  # a list of OpenCL event objects
        offset = 0
        for devnum, ws in enumerate(self._cl_global_ws):
            done.append(_engine.pyopencl.enqueue_copy(self._cl_queues[devnum], self._cl_hashes_buffers[devnum],
                                              hashes[offset : offset + ws], is_blocking=False))
            self._cl_queues[devnum].flush()  # Starts the copy operation
            offset += ws
        _engine.pyopencl.wait_for_events(done)

        # Doing all iter_count iterations at once will hang the GPU, so instead do iter_count_chunksize
        # iterations at a time, pausing briefly while waiting for them to complete, and then continuing.
        # Because iter_count is probably not evenly divisible by iter_count_chunksize, the loop below
        # performs all but the last of these iter_count_chunksize sets of iterations.

        i = 1 - self._iter_count_chunksize  # used if the loop below doesn't run (when --int-rate == 1)
        for i in range(1, self._iter_count - self._iter_count_chunksize, self._iter_count_chunksize):
            done = []  # a list of OpenCL event objects
            # Start up a kernel for each device to do one set of iter_count_chunksize iterations
            for devnum in range(len(self._cl_devices)):
                done.append(self._cl_kernel(self._cl_queues[devnum], (self._cl_global_ws[devnum],),
                                            None if self._cl_local_ws[devnum] is None else (self._cl_local_ws[devnum],),
                                            self._cl_hashes_buffers[devnum], self._iter_count_chunksize))
                self._cl_queues[devnum].flush()  # Starts the kernel
            _engine.pyopencl.wait_for_events(done)

        # Perform the last remaining set of iterations (usually fewer then iter_count_chunksize)
        done = []  # a list of OpenCL event objects
        for devnum in range(len(self._cl_devices)):
            done.append(self._cl_kernel(self._cl_queues[devnum], (self._cl_global_ws[devnum],),
                                        None if self._cl_local_ws[devnum] is None else (self._cl_local_ws[devnum],),
                                        self._cl_hashes_buffers[devnum], self._iter_count - self._iter_count_chunksize - i))
            self._cl_queues[devnum].flush()  # Starts the kernel
        _engine.pyopencl.wait_for_events(done)

        # Copy the resulting fully computed hashes back to RAM in parallel
        done   = []  # a list of OpenCL event objects
        offset = 0
        for devnum, ws in enumerate(self._cl_global_ws):
            done.append(_engine.pyopencl.enqueue_copy(self._cl_queues[devnum], hashes[offset : offset + ws],
                                              self._cl_hashes_buffers[devnum], is_blocking=False))
            offset += ws
            self._cl_queues[devnum].flush()  # Starts the copy operation
        _engine.pyopencl.wait_for_events(done)

        # Convert Unicode strings to UTF-8 bytestrings
        passwords = map(lambda p: p.encode("utf_8", "ignore"), arg_passwords)

        # Using the computed hashes, try to decrypt the master key (in CPU)
        for i, password in enumerate(passwords):
            derived_key = hashes[i].tobytes()
            part_master_key = _engine.aes256_cbc_decrypt(derived_key[:32], self._part_encrypted_master_key[:16], self._part_encrypted_master_key[16:])
            # If the last block (bytes 16-31) of part_encrypted_master_key is all padding, we've found it
            if part_master_key == b"\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10":
                return password.decode("utf_8", "replace"), i + 1
        return False, i + 1


@register_wallet_class
class WalletPywallet(WalletBitcoinCore):

    def data_extract_id():
        return False  # there is none

    @staticmethod
    def is_wallet_file(wallet_file): return None   # there's no easy way to check this

    # Load a Bitcoin Core encrypted master key from a file created by pywallet.py --dumpwallet
    @classmethod
    def load_from_filename(cls, wallet_filename):
        # pywallet dump files are largish json files often preceded by a bunch of error messages;
        # search through the file in 16k blocks looking for a particular string which occurs twice
        # inside the mkey object we need (because it appears twice, we're guaranteed one copy
        # will appear whole in at least one block even if the other is split across blocks).
        #
        # For the first block, give up if this doesn't look like a text file
        with open(wallet_filename) as wallet_file:
            last_block = ""
            cur_block  = wallet_file.read(16384)
            if sum(1 for c in cur_block if ord(c)>126 or ord(c)==0) > 512: # about 3%
                raise ValueError("Unrecognized pywallet format (does not look like ASCII text)")
            while cur_block:
                found_at = cur_block.find('"nDerivation')
                if found_at >= 0: break
                last_block = cur_block
                cur_block  = wallet_file.read(16384)
            else:
                raise ValueError("Unrecognized pywallet format (can't find mkey)")

            cur_block = last_block + cur_block + wallet_file.read(4096)
        found_at = cur_block.rfind("{", 0, found_at + len(last_block))
        if found_at < 0:
            raise ValueError("Unrecognized pywallet format (can't find mkey opening brace)")
        wallet = json.JSONDecoder().raw_decode(cur_block[found_at:])[0]

        if not all(name in wallet for name in ("nDerivationIterations", "nDerivationMethod", "nID", "salt")):
            raise ValueError("Unrecognized pywallet format (can't find all mkey attributes)")

        if wallet["nID"] != 1:
            raise NotImplementedError("Unsupported Bitcoin Core wallet ID " + wallet["nID"])
        if wallet["nDerivationMethod"] != 0:
            raise NotImplementedError("Unsupported Bitcoin Core key derivation method " + wallet["nDerivationMethod"])

        if "encrypted_key" in wallet:
            encrypted_master_key = wallet["encrypted_key"]
        elif "crypted_key" in wallet:
            encrypted_master_key = wallet["crypted_key"]
        else:
            raise ValueError("Unrecognized pywallet format (can't find [en]crypted_key attribute)")

        # These are the same as retrieved and saved by load_bitcoincore_wallet()
        self = cls(loading=True)
        encrypted_master_key = base64.b16decode(encrypted_master_key, casefold=True)
        self._salt           = base64.b16decode(wallet["salt"], True)
        self._iter_count     = int(wallet["nDerivationIterations"])

        if len(encrypted_master_key) != 48: raise NotImplementedError("Unsupported encrypted master key length")
        if len(self._salt)           != 8:  raise NotImplementedError("Unsupported salt length")
        if self._iter_count          <= 0:  raise NotImplementedError("Unsupported iteration count")

        # only need the final 2 encrypted blocks (half of it padding) plus the salt and iter_count saved above
        self._part_encrypted_master_key = encrypted_master_key[-32:]
        return self


############### MultiBit ###############
# - MultiBit .key backup files
# - MultiDoge .key backup files
# - Bitcoin Wallet for Android/BlackBerry v3.47+ wallet backup files
# - Bitcoin Wallet for Android/BlackBerry v2.24 and older key backup files
# - Bitcoin Wallet for Android/BlackBerry v2.3 - v3.46 key backup files
# - KnC for Android key backup files (same as the above)

@register_wallet_class
class WalletMultiBit(object):
    opencl_algo = -1
    # The md5 wrapper's per-batch overhead dominates at the 1024 device
    # default.
    opencl_default_chunksize = 32768
    _dump_privkeys_file = None

    def data_extract_id():
        return "mb"

    # MultiBit private key backup file (not the wallet file)
    @staticmethod
    def is_wallet_file(wallet_file):
        wallet_file.seek(0)
        try:
            base64EncodedData = wallet_file.read(20).lstrip()[:12]
            data = base64.b64decode(base64EncodedData)
        except binascii.Error: return False
        return data.startswith(b"Salted__")

    def __init__(self, loading = False):
        assert loading, 'use load_from_* to create a ' + self.__class__.__name__
        aes_library_name = load_aes256_library().__name__
        self._passwords_per_second = 100000 if aes_library_name == "Crypto" else 5000

    def __setstate__(self, state):
        # (re-)load the required libraries after being unpickled
        load_aes256_library(warnings=False)
        self.__dict__ = state

    # This just dumps the wallet private keys for Android Wallets
    def dump_privkeys(self, wallet_data):
        with open(self._dump_privkeys_file, 'a') as logfile:
            from .. import bitcoinj_pb2
            global pylibscrypt
            import lib.pylibscrypt as pylibscrypt
            pad_len = wallet_data[-1]
            if isinstance(pad_len, str):
                pad_len = ord(pad_len)

            # Attempt to dump the menemonic from the wallet (standard BitcoinJ file)
            from .bitcoinj import WalletBitcoinj  # deferred import; keeps registration order
            pbdata = wallet_data[:-pad_len]
            pb_wallet = bitcoinj_pb2.Wallet()
            pb_wallet.ParseFromString(bytes(pbdata))
            mnemonic = WalletBitcoinj.extract_mnemonic(pb_wallet)
            logfile.write("Android Wallet Mnemonic: '" + mnemonic.decode() + "' derivation path: m/0'")

    # This just dumps the wallet private keys for Multibit Classic, Multidoge Wallets
    def dump_privkeys_keybackup(self, key1, key2, iv):
        with open(self._dump_privkeys_file, 'a') as logfile:
            decrypted_wallet = _engine.aes256_cbc_decrypt(key1 + key2, iv, self._encrypted_wallet).decode().splitlines()
            for line in decrypted_wallet:
                try:
                    key, date = line.split(" ")
                    logfile.write(key + "\n")
                except:
                    pass

    def passwords_per_seconds(self, seconds):
        return max(int(round(self._passwords_per_second * seconds)), 1)

    # Load a Multibit private key backup file (the part of it we need)
    @classmethod
    def load_from_filename(cls, privkey_filename):
        with open(privkey_filename) as privkey_file:
            # Multibit privkey files contain base64 text split into multiple lines;
            # we need the first 48 bytes after decoding, which translates to 64 before.
            data = "".join(privkey_file.read().split())  # join multiple lines into one

        if len(data) < 64: raise EOFError("Expected at least 64 bytes of text in the MultiBit private key file")
        data = base64.b64decode(data)
        assert data.startswith(b"Salted__"), "WalletBitcoinCore.load_from_filename: file starts with base64 'Salted__'"
        if len(data) < 48:  raise EOFError("Expected at least 48 bytes of decoded data in the MultiBit private key file")
        self = cls(loading=True)
        self._encrypted_block = data[16:48]  # the first two 16-byte AES blocks
        self._encrypted_wallet = data[16:]
        self._salt            = data[8:16]
        return self

    # Import a MultiBit private key that was extracted by extract-multibit-privkey.py
    @classmethod
    def load_from_data_extract(cls, privkey_data):
        assert len(privkey_data) == 24
        print("WARNING: read the Usage for MultiBit Classic section of Extract_Scripts.md before proceeding", file=sys.stderr)
        self = cls(loading=True)
        self._encrypted_block = privkey_data[8:]  # a single 16-byte AES block
        self._salt            = privkey_data[:8]
        return self

    def difficulty_info(self):
        return "3 MD5 iterations"

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a password
    # is correct return it, else return False for item 0; return a count of passwords checked for item 1
    assert b"1" < b"9" < b"A" < b"Z" < b"a" < b"z"  # the b58 check below assumes ASCII ordering in the interest of speed
    def return_verified_password_or_false(self, orig_passwords): # Multibit
        # Add OpenCL dispatch like other wallet types
        if not isinstance(self.opencl_algo, int):
            return self._return_verified_password_or_false_opencl(orig_passwords)
        else:
            return self._return_verified_password_or_false_cpu(orig_passwords)

    def _return_verified_password_or_false_cpu(self, orig_passwords): # Multibit
        # Copy a few globals into local for a small speed boost
        l_md5                 = hashlib.md5
        l_aes256_cbc_decrypt  = _engine.aes256_cbc_decrypt
        encrypted_block       = self._encrypted_block
        salt                  = self._salt

        # Convert Unicode strings (lazily) to UTF-16 bytestrings, truncating each code unit to 8 bits
        passwords = map(lambda p: p.encode("utf_16_le", "ignore")[::2], orig_passwords)

        for count, password in enumerate(passwords, 1):
            salted = password + salt
            key1   = l_md5(salted).digest()
            key2   = l_md5(key1 + salted).digest()
            iv     = l_md5(key2 + salted).digest()
            b58_privkey = l_aes256_cbc_decrypt(key1 + key2, iv, encrypted_block[:16])

            # (all this may be fragile, e.g. what if comments or whitespace precede what's expected in future versions?)
            if type(b58_privkey) == str:
                b58_privkey = b58_privkey.encode()
            if chr(b58_privkey[0]) in "LK5Q\x0a#":
                #
                # Does it look like a base58 private key (MultiBit, MultiDoge, or oldest-format Android key backup)?
                if b58_privkey[0] in "LK5Q".encode():  # private keys always start with L, K, or 5, or for MultiDoge Q
                    if all(c in _base58_bytes for c in b58_privkey[1:]):
                        # If another AES block is available, decrypt and check it as well to avoid false positives
                        if len(encrypted_block) >= 32:
                            b58_privkey = l_aes256_cbc_decrypt(key1 + key2, encrypted_block[:16], encrypted_block[16:32])
                            if all(c in _base58_bytes for c in b58_privkey):
                                if self._dump_privkeys_file:
                                    self.dump_privkeys_keybackup(key1, key2, iv)
                                return orig_passwords[count-1], count
                        else:
                            # (when no second block is available, there's a 1 in 300 billion false positive rate here)
                            if self._dump_privkeys_file:
                                self.dump_privkeys_keybackup(key1, key2, iv)
                            return orig_passwords[count - 1], count
                #
                # Does it look like a bitcoinj protobuf (newest Bitcoin for Android backup)
                elif b58_privkey[2:6] == b"org." and b58_privkey[0] == 10 and b58_privkey[1] < 128:
                    for c in b58_privkey[6:14]:
                        # If it doesn't look like a lower alpha domain name of len >= 8 (e.g. 'bitcoin.'), break
                        if c > ord("z") or (c < ord("a") and c != ord(".")):
                            break
                    # If the loop above doesn't break, it looks like a domain name; we've found it
                    else:
                        print("Notice: Found Bitcoin for Android Wallet Password")
                        if self._dump_privkeys_file:
                            #try:
                            if True:
                                wallet_data = l_aes256_cbc_decrypt(key1 + key2, iv, self._encrypted_wallet)
                                self.dump_privkeys(wallet_data)
                            #except:
                            #    print("Unable to decode wallet mnemonic (common for very old wallets)")

                        return orig_passwords[count - 1], count
                #
                #  Does it look like a KnC for Android key backup?
                elif b58_privkey == b"# KEEP YOUR PRIV":
                    if isinstance(orig_passwords[count-1],str):
                        return orig_passwords[count-1], count
                    if isinstance(orig_passwords[count - 1], bytes):
                        return orig_passwords[count-1].decode(), count

        return False, count
    
    def _return_verified_password_or_false_opencl(self, arg_passwords):
        # Copy a few globals into local for a small speed boost
        l_aes256_cbc_decrypt  = _engine.aes256_cbc_decrypt
        encrypted_block       = self._encrypted_block

        # Convert Unicode strings to UTF-16 bytestrings, truncating each code unit to 8 bits
        passwords = map(lambda p: p.encode("utf_16_le", "ignore")[::2], arg_passwords)

        # Use OpenCL for MD5 computation and AES decryption of first block
        # Returns: match flag (4B) + decrypted block (16B) + key1 (16B) + key2 (16B) + iv (16B) = 68 bytes
        clResult = self.opencl_algo.cl_multibit_md5(self.opencl_context_multibit_md5,
                                                    passwords, self._salt,
                                                    self._encrypted_block[:16])
        # Process results on CPU (further validation of decrypted data)
        for count, derived in enumerate(clResult, 1):
            match_flag = derived[0]
            if not match_flag:
                continue  # skip non-matching results immediately
            # Extract results from OpenCL output
            b58_privkey = derived[4:20]
            key1        = derived[20:36]
            key2        = derived[36:52]
            iv          = derived[52:68]

            # (all this may be fragile, e.g. what if comments or whitespace precede what's expected in future versions?)
            if isinstance(b58_privkey, str):
                b58_privkey = b58_privkey.encode()

            if chr(b58_privkey[0]) in "LK5Q\x0a#":
                #
                # Does it look like a base58 private key (MultiBit, MultiDoge, or oldest-format Android key backup)?
                if b58_privkey[0] in "LK5Q".encode():  # private keys always start with L, K, or 5, or for MultiDoge Q
                    if all(c in _base58_bytes for c in b58_privkey[1:]):
                        # If another AES block is available, decrypt and check it as well to avoid false positives
                        if len(encrypted_block) >= 32:
                            b58_privkey = l_aes256_cbc_decrypt(key1 + key2, encrypted_block[:16], encrypted_block[16:32])
                            if all(c in _base58_bytes for c in b58_privkey):
                                if self._dump_privkeys_file:
                                    self.dump_privkeys_keybackup(key1, key2, iv)
                                return arg_passwords[count - 1], count
                        else:
                            # (when no second block is available, there's a 1 in 300 billion false positive rate here)
                            if self._dump_privkeys_file:
                                self.dump_privkeys_keybackup(key1, key2, iv)
                            return arg_passwords[count - 1], count
                #
                # Does it look like a bitcoinj protobuf (newest Bitcoin for Android backup)
                elif b58_privkey[2:6] == b"org." and b58_privkey[0] == 10 and b58_privkey[1] < 128:
                    for c in b58_privkey[6:14]:
                        # If it doesn't look like a lower alpha domain name of len >= 8 (e.g. 'bitcoin.'), break
                        if c > ord("z") or (c < ord("a") and c != ord(".")):
                            break
                    # If the loop above doesn't break, it looks like a domain name; we've found it
                    else:
                        print("Notice: Found Bitcoin for Android Wallet Password")
                        if self._dump_privkeys_file:
                            #try:
                            if True:
                                wallet_data = l_aes256_cbc_decrypt(key1 + key2, iv, self._encrypted_wallet)
                                self.dump_privkeys(wallet_data)
                            #except:
                            #    print("Unable to decode wallet mnemonic (common for very old wallets)")

                        return arg_passwords[count - 1], count
                #
                #  Does it look like a KnC for Android key backup?
                elif b58_privkey == b"# KEEP YOUR PRIV":
                    if isinstance(arg_passwords[count - 1], str):
                        return arg_passwords[count - 1], count
                    if isinstance(arg_passwords[count - 1], bytes):
                        return arg_passwords[count - 1].decode(), count

        return False, count

