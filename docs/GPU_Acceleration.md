## BTCRecover GPU Acceleration Guide ##

### Performance Notes

BTCRecover includes support for using one or more graphics cards or dedicated accelerator cards to increase search performance. 

### Automatic Backend Selection (default)

Which accelerator is fastest depends on both the wallet type and the hardware: CUDA wins
by a wide margin for BIP38, OpenCL is a large win for BIP39 and Electrum seeds and for
BIP39/SLIP39 passphrase recovery and for PBKDF2-based Ethereum keystores (UTC files),
and for some wallets the CPU is simply quicker than the GPU. Rather than requiring you to know
this in advance, BTCRecover defaults to `--backend auto`: it detects which backends your
wallet type and machine actually support, benchmarks each of them for a fraction of a
second, prints the rates, and then selects a backend. CPU throughput is estimated
by multiplying its measured single-worker rate by the requested worker count
(capped at the logical CPU count); GPU rates are measured for one device batch.
CPU scaling and multi-GPU throughput can differ from these estimates, so compare
explicit backends with `--performance` when tuning a long recovery:

```
Backend: benchmarking CPU, CUDA, OpenCL to pick the fastest (override with --backend)
  CPU              83.2 passwords/s (estimated across 8 CPU workers)
  CUDA            376.2 passwords/s
  OpenCL           40.1 passwords/s
Backend: using CUDA (376.2 passwords/s)
```

If only the CPU is offered for a wallet type, the automatic backend comparison is skipped.
The separate pre-start benchmark used for ETA estimates still runs unless skipped.

Warpwallet (including Memwallet) stays on the CPU in auto mode. Its OpenCL path still
runs the expensive sCrypt work serially on the CPU, so probing a GPU-sized batch would
add a long startup delay. Explicit `--enable-opencl` remains available for these wallets.

Ethereum keystores that use the sCrypt KDF are accelerated through the CUDA backend
(the same one built for BIP38): the CUDA kernel handles the keystore's parameters
(r=8, p=1, N=2^17/2^18) directly and reaches ~70 passwords/s on an RTX 5090. Whether
CUDA actually beats the CPU depends on the machine — a 32-core CPU is quicker, a
GPU in a small-core laptop usually wins — so auto mode benchmarks both and picks the
winner. The OpenCL sCrypt kernel is not offered for keystores: it runs one work item
per password (128-256 MiB of VRAM each) and measures no faster than the CPU; passing
`--enable-opencl` with an sCrypt keystore simply prints a notice and runs on the CPU.
Keystores using the PBKDF2 KDF are OpenCL-accelerated (typically a 10-100x speedup).

To force a particular backend, use `--backend cpu|opencl|cuda`; the older `--enable-opencl`,
`--enable-cuda` and `--enable-gpu` flags still work and also override auto-selection.
`--backend-benchmark-seconds` controls how long each candidate is timed (default 0.5).
Conflicting backend flags are rejected. The timing budget excludes setup and
warm-up; a single slow verification batch can exceed it. Backend probes suppress
wallet dumps and release CUDA scratch memory before testing OpenCL.

If an OpenCL worker fails to initialize after a backend has been selected, recovery
stops with an error and shuts down the workers, including any seed-file writer.
Check the selected devices, GPU drivers and available GPU memory, or choose
`--backend cpu` to run on the CPU.

Automatic selection can also be disabled entirely by setting the environment variable
`BTCRECOVER_AUTO_BACKEND=0`, which is what the test suite does so that its many short
runs don't each probe the GPU.
Set `BTCRECOVER_SKIP_GPU_TESTS=1` to skip GPU tests when the card is occupied.
Add `--every-length` (or set `BTCRECOVER_TEST_EVERY_LENGTH=1`) to test every type of
wallet with every password length up to 257 bytes, e.g. on a new type of GPU. This takes
much longer, as slow wallets are normally only tested with the most error-prone lengths:
the full run took 2 hours 13 minutes on an Apple M1 and 2 hours 34 minutes on an AMD
Radeon 8060S.
On a free GPU, unset `BTCRECOVER_SKIP_GPU_TESTS` and run `python run-all-tests.py --no-pause`; the new
Blockchain.com v5 test can also be run alone with
`python -m unittest btcrecover.test.test_passwords.TestBlockchainV5 -v`.

### CUDA Acceleration for BIP38 (NVIDIA)

BIP38 encrypted private keys use a very heavy, memory-hard sCrypt (N=2^14, r=8, p=8).
The generic OpenCL path is memory-bound and does not scale well for this. On NVIDIA
GPUs there is a purpose-built **CUDA** path. Earlier measurements on an RTX 5090
recorded roughly **375 passwords/s**, versus ~40/s for OpenCL and ~75/s for a fully
loaded high-end CPU (about a **9× speedup over OpenCL**). These are reference figures;
measure your own recovery configuration to compare current performance.

Install the optional CUDA dependency (CuPy) and enable it with `--enable-cuda`:

```
pip install btcrecover[cuda]
python btcrecover.py --bip38-enc-privkey <key> --enable-cuda --passwordlist passwords.txt
```

Notes:

* Requires an NVIDIA GPU and a recent driver. If CuPy or a CUDA device is not present,
  `--enable-cuda` reports an error; use OpenCL (`--enable-opencl`) or plain CPU instead.
* CUDA acceleration currently applies to **BIP38**, **scrypt-based Ethereum
  keystores**, and the **scrypt-based bitcoinj family** (bitcoinj, Coinomi,
  MultiBit HD, Android spending-PIN backups) and **Bither**. It runs
  single-process (the GPU is the parallelism), so it ignores `--threads`.
* The default batch size is based on available GPU memory; override it with
  `--cuda-batch`. Batches that exceed the available capacity run in waves, reusing
  GPU buffers between batches. Increasing the batch size is not always faster.
* BIP38's public-key derivation and AES verification use the selected
  [secp256k1 backend](INSTALL.md#secp256k1-backends)
  and [PyCryptoDome](INSTALL.md#pycryptodome), with bundled Python fallbacks when
  native libraries are unavailable. These CPU operations still matter when sCrypt
  runs on CUDA. Speedups in this verification step do not translate directly into
  the same speedup for the complete recovery.

#### Benchmarking and testing CUDA

`benchmark.py` has CPU, legacy GPU, OpenCL and CUDA modes. The CUDA mode runs the
BIP38 benchmark with `--enable-cuda` whenever CuPy and an NVIDIA GPU are available
(skip it with `--no-cuda`; set the batch size with `--cuda-batch`). CPU-mode runs pass
`--backend cpu` and every run disables automatic backend selection, so a result
labelled CPU is never silently measured on a GPU. Note that `benchmark.py --backend`
selects the secp256k1 library (`coincurve`, `wallycore` or `purepython`), not the
recovery accelerator.

```
python benchmark.py --wallet-type password --no-gpu --no-opencl
```

For a direct CUDA throughput measurement, replace `<key>` with a BIP38 encrypted key:

```
python btcrecover.py --bip38-enc-privkey <key> --backend cuda --performance --performance-duration 30 --no-dupchecks --dsw
```

Repeat with `--backend cpu` or `--backend opencl` for a controlled comparison.
Leave the pre-start benchmark enabled when comparing sustained throughput so
CUDA kernel compilation and buffer setup happen before the timed search.

The full test suite includes CUDA sCrypt comparisons against `hashlib.scrypt`
for both BIP38 derived-key lengths, plus buffer-reuse tests. Run them directly with:

```
python -m unittest btcrecover.test.test_passwords.TestCudaScrypt btcrecover.test.test_cuda_buffer_reuse
```

The sCrypt comparison requires CuPy and a CUDA GPU, and is skipped when
`BTCRECOVER_SKIP_GPU_TESTS=1`. The buffer-reuse tests require NumPy but no GPU.


The performance increase that this offers depends on the type of wallet you are trying to recover, your CPU and your GPU.

For the sake of comparison, the CPU vs GPU performance for an i7-8750 vs an NVidia 1660ti, for a variety of wallets is generally:

| Recovery Type  | CPU Performance (kp/s)  | GPU Performance (kp/s)  | GPU speed boost vs CPU |
|---|---|---|---|
| Bitcoin Core (JTR Kernel)         | 0.07  | 6.75  | 96x |
| Bitcoin Core (OpenCL_Brute)       | 0.07  | 0.95  | 14x |
| Blockchain.com Main Password      | 1  | 10  | 10x |
| Blockchain.com Second Password    | 0.39  | 15.5  | 40x |
| Dogechain.info                    | 1.3     | 11.3   | 10x |
| Electrum 2 Wallet Password        | 4.5  | 21  | 4.5x |
| BIP39 Passphrase (Or Electrum 'Extra Words'  | 2.3 | 10.4 | 4.5 |
| BIP39 12 Word Seed                | 33  | 134  | 4.3x |
| BIP39 12 Word Seed (Tokenlist)    | 33  | 130  | 4x |
| BIP39 24 Word Seed                | 160  | 180  | 1.15x |
| BIP39 24 Word Seed (Tokenlist)    | 140  | 160  | 1.15x |
| Electrum Seed                     | 200  | 366  | 1.8x |
| BIP38 Encrypted Key               | 0.02 | 0.02 | 1x (But scales well with Multiple GPUs) |

**Don't simply assume that enabling GPU/OpenCL will give a speed boost at this point, especially if you have a very high end CPU and low end GPU... Test your command both with and without OpenCL/GPU and use the --no-eta and --performance arguments to evaluate performance**

_This drastic performance difference is mostly due to different parts of the process being CPU bound to varying degrees, particularly for BIP39 and Electrum seed recovery. As such shifting more processing in to the OpenCL and creating a more efficient seed generator will be future areas of work._

Measured on an NVidia RTX 5090 + AMD Ryzen 9 9950X with current BTCRecover (December 2026),
after the PBKDF2 kernel and OpenCL batch-size work:

| Recovery Type         | CPU Performance (kp/s) | GPU Performance (kp/s) | GPU speed boost vs CPU |
|---|---|---|---|
| Blockchain.com v2     | 2.4    | 142    | 60x  |
| Blockchain.com v3     | 4.7    | 330    | 71x  |
| Blockchain.com v5     | 0.19   | 0.03 † | ~CPU † |
| Electrum 2.8+ Password| 30.8   | 415    | 13x  |
| Dogechain.info        | 8.8    | 1,085  | 124x |
| MetaMask (desktop)    | 4.5    | 433    | 97x  |
| MetaMask (mobile)     | 5.6    | 380    | 68x  |
| Bitcoin Core (Brute)  | 0.41   | 4.2    | 10x  |
| MultiBit Classic      | 1,492  | 1,939  | 1.3x |
| HodlHodl seed         | 0.15   | 0.04 † | ~CPU † |
| BIP39 Passphrase      | 16.7   | 440    | 26x  |
| SLIP39 Passphrase     | 2.3    | 51.5   | 22x  |
| BIP39 12-Word Seed    | —      | 1,154  | —    |
| Cardano Seed          | 30.2   | 78.4   | 2.6x |
| Eth Keystore (PBKDF2) | 0.0035 | 0.259  | 74x  |
| Eth Keystore (scrypt) | 0.097  | 0.071 † | ~CPU † |
| bitcoinj family / Bither (scrypt) | 0.80 | 4.3 | 5.4x |

The last three rows use the CUDA backend for scrypt (the OpenCL sCrypt kernel
runs one work item per password and is not offered). Eth keystore scrypt is
machine-dependent — a 32-thread CPU edges the GPU here, while a big GPU in a
small-core laptop usually wins — so auto mode benchmarks both; bitcoinj-family
scrypt (N=2^14) is fast enough on GPU to win even against 32 cores.

The Cardano seed numbers are candidate mnemonics per second (the BIP39
checksum filters out ~15/16 of them before any key derivation happens).
Cardano derivation (BIP32-Ed25519) now runs its Ed25519 point arithmetic
through libsodium (via PyNaCl) when installed instead of the bundled pure
Python ecpy library — ~70x faster per scalar multiply — which sped up the
CPU-only path 3.5x (8.7 → 30.2 kp/s) and the OpenCL path 174x (0.45 →
78.4 kp/s, where the slow pure-Python derivation had been stalling the
GPU pipeline). BTCRecover falls back to ecpy automatically when PyNaCl
is not installed.

† For the very high-iteration wallets (Blockchain v5: 300k PBKDF2 iterations,
HodlHodl: 310k), `--performance` only counts fully completed GPU batches, and
one batch of these takes seconds, so the reported rate badly undercounts the
real throughput (a direct kernel benchmark measures ~6x the CPU rate for
HodlHodl). The CPU is genuinely competitive for these anyway.

The BIP39/SLIP39 PBKDF2 kernels now pre-compute the HMAC ipad/opad key states
once per candidate (two hash compressions per PBKDF2 iteration — the theoretical
minimum — instead of the generic kernel's four plus per-iteration key
rehashing), and the OpenCL wrappers batch ~32k candidates per launch instead of
the 1024 device work-group default, which was the dominant overhead for the
lower-iteration wallets.

SLIP39 passphrase recovery runs the four Feistel rounds of the SLIP-39 cipher
(PBKDF2-HMAC-SHA256) entirely on the GPU. Every passphrase gives a valid master
secret (SLIP-39 has no way to tell a wrong one), so the CPU then checks the
addresses of each candidate. Both extendable and non-extendable share sets are
supported. Batches with a passphrase over 128 bytes run on the CPU.

[You can also find performance information for a wide variety of GPUs, particularly multi-gpu situations, in this article here](Example_Multi-GPU_with_vastai.md)

## PyOpenCL Installation

GPU/OpenCL acceleration depends on your having a working install of PyOpenCL for OpenCL 1.2.

In order to use this feature, you must have a card and drivers which support OpenCL (most AMD and NVIDIA cards and drivers already support OpenCL on Windows), and you must install the required Python libraries as described below. 

## PyOpenCL Installation for Windows or MacOS
As of June 2023, PyOpenCL can now be simply installed via PIP and will work fine as long as you have the required GPU drivers installed on your system.

 1. Install the driver package for your GPU... Nothing else will work without this... (MacOS already ships with drivers installed)
 2. Open a command prompt window, and type this to install PyOpenCL and its dependencies: 

        pip3 install pyopencl

## PyOpenCL Installation for Linux

**Usage with Ubuntu 20.04**
1. For NVidia GPUs, install the Nvidia binary driver for your system. (In Ubuntu this is straight forward and explained here: https://help.ubuntu.com/community/BinaryDriverHowto/Nvidia#NVIDIA_driver_from_the_Ubuntu_repositories the 440 version of the driver metapack was tested and works fine) - I don't have a current AMD system to test with, but this should work fine as long as you have the AMD drivers installed...
2. Install the pyOpenCL library for your system.


        sudo apt install python3-pyopencl
        
Depending on your Linux environment, the Python libraries that are availale via APT may be very out of date and may not work correctly. In this case, you may need to install and build PyOpenCL via Pip. (And whether a particular version of PyOpenCL will build on your system may vary, so trying an older PyOpenCL package version may help, eg: pyopencl==2019.1.1) 

**Beyond this, no additional support will be provided for any distribution other than the most recent Ubuntu LTS release.**
Generally speaking, instructions for installing and configuring an environment for Hashcat will cover what you need to get your environment set up and working...
    
## Testing your System
To check if your PyOpenCL installation is working correctly, you can run the unit tests relating to the type of GPU accelerated recovery you want to run:


**Bitcoin Core John-The-Ripper Kernel (JTR)**

    python3 -m btcrecover.test.test_passwords -v GPUTests

Assuming the tests do not fail, GPU support can be enabled by adding the `--enable-gpu` option to the command line. There are other additional options, specifically `--global-ws` and `--local-ws`, which should also be provided along with particular values to improve the search performance. Unfortunately, the exact values for these options can only be determined by trial and error, as detailed below.

**Blockchain.com, Electrum Wallets & BIP39 Passphrases (Or Electrum 'Extra words') via OpenCL_Brute Kernel (Supports Bitcoin core too, but slower than JTR)**

    python3 -m btcrecover.test.test_passwords -v OpenCL_Tests
    
If all tests pass, then you can simply add --enable-opencl to the command line argument. The default for OpenCL platform selection and work group size should give a good result.

**BIP39 or Electrum Seed Recovery**

    python3 -m btcrecover.test.test_seeds -v OpenCL_Tests

If all tests pass, then you can simply add --enable-opencl to the command line argument. The default for OpenCL platform selection and work group size should give a good result.

**SLIP39 Passphrase Recovery**

    python3 -m unittest -v btcrecover.test.test_slip39_opencl

SLIP39 passphrase recovery is GPU accelerated via a dedicated kernel; just add --enable-opencl as usual.

**All Wallet Types, with Passwords of Many Lengths**

    python3 -m unittest -v btcrecover.test.test_opencl_hashes btcrecover.test.test_generated_wallets.TestOpenCL btcrecover.test.test_generated_wallets.TestSeedRecovery

These make new wallets with known passwords and check that your GPU finds them. If one of them fails, don't rely on OpenCL for that type of wallet on this system, as it could miss the right password.

### Performance Tuning: Background
The key thing to understand when it comes ot OpenCL performance tuning is that there is a fundamental difference between the way that a CPU processes instructions and a GPU.

CPU's can process commands very quickly, but can basically only perform once task at a time per CPU core. GPU's on the other hand can actually be slower at performing the same task, but the difference is that they might be able to perform a batch of 1000 tasks at the same time in parallel, rather than one after the other as occurs on a CPU.

What this means is that there can be significant perfomance differences for GPU processing depending on how large the batch of work that you are loading in to the GPU is. (And doing things like only half-filling the potential batch size will cut your performance in half)

As such, setting the Global and Local work-size arguments can make a massive difference for the JTR kernel, while using the workgroup-size command can make a big difference when using the OpenCL_Brute kernel (Though the defaults for the OpenCL_Brute kernel should automatically work out something close to optimal for your system)

This also means that performance bottleknecks that aren't an issue in CPU processing become a problem when using GPU processing. (This is precisely why a tokenlist for a 24 word seed doesn't get nearly as much of a performance boost solving as standard recovery with a BIP39 12 word seed)

This is also why you may find that there is some benefit to creating a checksummed seed list on one PC and loading that into another using the --savevalidseeds, --savevalidseeds-filesize, --multi-file-seedlist and --skip-worker-checksum arguments.

### Multi-GPU Systems
By default, both OpenCL kernels will use all GPUs that are available in a system, but they will utilise them a bit dfferently.

**JohnTheRipper Kernel (used by Bitcoin Core when the --enable-gpu argument is used)** 

Will just use a single CPU thread and use all GPUs, though it really needs the GPUs to be identical in terms of performance.

**The OpenCL_Brute kernel (enabled via the --enable-opencl argument)** 

Will allocate GPUs to threads in a round-robin. (Eg if you had 3 GPUs and 3 CPU cores, it would allocate a GPU1->CPU1, GPU2->CPU2, GPU3->CPU3, etc...) Given this, you will generally want to have at least as many threads as you have GPUs. (Though I haven't seen any systems other than ex-crypto mining rigs where you have more GPUs than CPUS) BTCRecover will default to using as many threads as there are logical CPU cores, but if your system has fewer cores than GPUs, you can always just manually specify the thread count with the --threads argument. **_Generally speaking, I would suggest that 2 threads per GPU is probably your best starting point performance wise..._**

You can also manually specify which OpenCL devices you want to use through the --opencl-devices argument. You can also list a GPU twice here, something that may be useful if one GPU is twice as powerful as the others, so you want it to be allocated a larger share. (eg: specifying GPUs 0 0 1 will allocate GPU0 to twice as many threads as GPU1) Like mentioned above, these GPUs are allocated in a round robin fashion, so you can basically specify as many devices as you have threads. 

### GPU performance tuning for Bitcoin Core and derived altcoin wallets with the JTR kernel###

A good starting point for these wallets is:

    python btcrecover.py --wallet ./btcrecover/test/test-wallets/bitcoincore-wallet.dat --performance --enable-gpu --global-ws 4096 --local-ws 256

The `--performance` option tells *btcrecover* to simply measure the performance until Ctrl-C is pressed, and not to try testing any particular passwords. You will still need a wallet file (or an `--extract-data` option) for performance testing. After you you have a baseline from this initial test, you can try different values for `--global-ws` and `--local-ws` to see if they improve or worsen performance.

Finding the right values for `--global-ws` and `--local-ws` can make a 10x improvement, so it's usually worth the effort.

Generally when testing, you should increase or decrease these two values by powers of 2, for example you should increase or decrease them by 128 or 256 at a time. It's important to note that `--global-ws` must always be evenly divisible by `--local-ws`, otherwise *btcrecover* will exit with an error message.

Although this procedure can be tedious, with larger tokenlists or passwordlists it can make a significant difference.

### OpenCL performance tuning for other wallets ###

#### Limiting Derivation Paths Searched for Seed Based Wallets
By default, BTCRecover will now automatically search all common derivation paths for a given cryptocurrency. (eg: Bitcoin BIP44, 49 and 84) 

For CPU based recovery, this doesn't present a major decrease in performance, but depending on your CPU, this could **halve** your OpenCL performance. As such, if you know the derivation path that you are searching for, you should manually specify it via the --bip32-path command.

#### Address Generation Limit for Seed Based Wallets
Cryptocurrencies like Bitcoin will generally generate a new address each time you choose to "receive". The address generation limit (--addr-limit argument) tells BTCRecover how many addresses it should generate and search within for each seed. (This is why you want to use the earliest possible address from your wallet)

For CPU based recovery, setting the address generation limit to something like 10 doesn't make a huge impact on performance, whereas for OpenCL based recovery, an address generation limit as long as 10 can **halve** your search performance.

That said, if you are doing a recovery on something like an Ethereum or Ripple wallet, you can generally just leave your address generation limit at 1, as these account based cryptos tend to use a fixed receiving address. 

It should also be noted that if you are using an Address Database, you can generally just leave the address generation limit at 1...

#### Work Group Size

If you use the --opencl-info command, you will be presented with a list of OpenCL devices and their corresponding max work-group size. 

You can then use the --opencl-workgroup-size command to try setting the workgroup size manually.

**For Password Recovery:** You should try to set the workgroup command to be an exact multiple of the max workgroup size.

**For Seed Recovery** You will notice that seed recovery will automatically set the workgroup size to a much larger value.

This is because the majority of seeds generated are only checksummed, never fully hashed. The ratio of seeds generated:hashed varies for different wallet types and seed lenghts.

Generally speaking it is:
* BIP39 12 Word: 16:1
* BIP39 18 Word: 64:1
* BIP39 24 Word: 256:1
* Electrum   : 125:1

What this means is that in order to fill the maximum workgroup size for the GPU, the seedgenerator needs to pass it a chunk of possible seeds that is many times larger than the max workgroup size. (Eg: for a work group size of 1024, a BIP39 24 word seed will need 262,144 potential seeds)
