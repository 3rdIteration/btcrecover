#!/usr/bin/env python3

# benchmark.py -- BTCRecover benchmarking tool
# Copyright (C) 2024 Stephen Rothery
#
# This file is part of btcrecover.
#
# btcrecover is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 2 of the License, or
# (at your option) any later version.
#
# btcrecover is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with btcrecover.  If not, see <http://www.gnu.org/licenses/>.

"""BTCRecover Benchmarking Tool

Runs performance benchmarks for various wallet types and seed recovery modes.
Tests CPU, GPU, OpenCL and CUDA acceleration. Results are saved as JSON files
in the benchmark-results/ directory for easy comparison across systems.

CPU-mode runs pass ``--backend cpu`` and disable btcrecover's automatic backend
selection, so a result labelled CPU really was measured on the CPU.

Usage:
    python benchmark.py                    # Run all benchmarks (CPU + GPU + OpenCL + CUDA)
    python benchmark.py --no-gpu           # Skip GPU benchmarks
    python benchmark.py --no-opencl        # Skip OpenCL benchmarks
    python benchmark.py --no-cuda          # Skip CUDA benchmarks
    python benchmark.py --duration 60      # Run each test for 60 seconds
    python benchmark.py --wallet-type all  # Test all wallet types (default)
    python benchmark.py --wallet-type seed # Test only seed recovery
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WALLET_DIR = os.path.join(SCRIPT_DIR, "btcrecover", "test", "test-wallets")
RESULTS_DIR = os.path.join(SCRIPT_DIR, "benchmark-results")

# The secp256k1 backends btcrecover.crypto_backends can select between.
BACKENDS = ("coincurve", "wallycore", "purepython")

# Extra seconds (on top of the test duration) allowed for a subprocess to
# reach and finish its measured run. This covers slow one-off setup such as
# first-time OpenCL kernel compilation, which can take a while on integrated
# GPUs / APUs. Overridable with --startup-timeout.
SEARCH_PHASE_TIMEOUT = 120


def _get_system_id():
    """Generate a privacy-preserving hashed system identifier.

    Combines several machine-specific values (hostname, CPU model, OS,
    architecture) and returns a truncated SHA-256 hex digest.  The same
    physical machine will always produce the same hash, making it possible
    to link benchmark runs from the same system without revealing the
    actual hostname or other identifiable information.
    """
    raw_parts = [
        platform.node(),          # hostname
        _get_cpu_model(),         # CPU brand string
        platform.machine(),       # architecture
        platform.system(),        # OS family
    ]
    # Try to include a hardware serial/UUID for even stronger uniqueness
    try:
        if platform.system() == "Linux":
            with open("/etc/machine-id", "r") as f:
                raw_parts.append(f.read().strip())
        elif platform.system() == "Windows":
            result = subprocess.run(
                ["wmic", "csproduct", "get", "UUID"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                lines = [l.strip() for l in result.stdout.strip().split("\n")
                         if l.strip() and l.strip() != "UUID"]
                if lines:
                    raw_parts.append(lines[0])
        elif platform.system() == "Darwin":
            result = subprocess.run(
                ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                for line in result.stdout.split("\n"):
                    if "IOPlatformUUID" in line:
                        raw_parts.append(line.split("=", 1)[-1].strip().strip('"'))
                        break
    except Exception:
        pass

    raw = "|".join(raw_parts)
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


def _get_windows_release():
    """Get the correct Windows release string.

    On systems upgraded from Windows 10 to Windows 11, platform.release()
    may still return '10' because the registry value it reads is stale.
    Use sys.getwindowsversion() to check the build number: builds >= 22000
    are Windows 11.
    """
    release = platform.release()
    try:
        ver = sys.getwindowsversion()
        if ver.build >= 22000 and release == "10":
            return "11"
    except Exception:
        pass
    return release


def get_system_info():
    """Collect system information for the benchmark results."""
    os_release = platform.release()
    if platform.system() == "Windows":
        os_release = _get_windows_release()

    info = {
        "system_id": _get_system_id(),
        "os": platform.system(),
        "os_version": platform.version(),
        "os_release": os_release,
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_model": _get_cpu_model(),
        "cpu_cores_physical": _get_physical_cores(),
        "cpu_cores_logical": os.cpu_count(),
    }

    # Try to get GPU info
    gpu_info = _get_gpu_info()
    if gpu_info:
        info["gpu"] = gpu_info

    # Try to get OpenCL info
    opencl_info = _get_opencl_info()
    if opencl_info:
        info["opencl_devices"] = opencl_info

    # Record the CUDA device, if btcrecover can use one
    cuda_info = _get_cuda_info()
    if cuda_info.get("available"):
        info["cuda_device"] = cuda_info

    return info


def _get_cpu_model():
    """Get the CPU model string.

    On Windows the most reliable source is the registry key
    ``HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0\\ProcessorNameString``
    which always contains the full human-readable brand string (e.g.
    "AMD Ryzen 9 7950X 16-Core Processor").  The older ``wmic`` approach and
    ``platform.processor()`` often return raw CPUID identifiers such as
    "AMD64 Family 25 Model 17 Stepping 1, AuthenticAMD" on AMD systems.
    """
    try:
        if platform.system() == "Linux":
            with open("/proc/cpuinfo", "r") as f:
                for line in f:
                    if line.strip().startswith("model name"):
                        return line.split(":", 1)[1].strip()
        elif platform.system() == "Darwin":
            result = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                return result.stdout.strip()
        elif platform.system() == "Windows":
            # Prefer the registry – it always has the full brand string and
            # does not depend on deprecated tools like wmic.
            try:
                import winreg
                key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
                )
                try:
                    value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                    if value and value.strip():
                        return value.strip()
                finally:
                    winreg.CloseKey(key)
            except Exception:
                pass
            # Fallback: wmic (deprecated but still present on many systems)
            try:
                result = subprocess.run(
                    ["wmic", "cpu", "get", "name"],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0:
                    lines = [l.strip() for l in result.stdout.strip().split("\n")
                             if l.strip() and l.strip() != "Name"]
                    if lines:
                        return lines[0]
            except Exception:
                pass
    except Exception:
        pass
    return platform.processor() or "Unknown"


def _get_physical_cores():
    """Get the number of physical CPU cores."""
    try:
        import multiprocessing
        # Try psutil first if available
        try:
            import psutil
            return psutil.cpu_count(logical=False)
        except ImportError:
            pass

        if platform.system() == "Linux":
            result = subprocess.run(
                ["lscpu"], capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                cores_per_socket = None
                sockets = None
                for line in result.stdout.split("\n"):
                    if "Core(s) per socket" in line:
                        cores_per_socket = int(line.split(":")[1].strip())
                    if "Socket(s)" in line:
                        sockets = int(line.split(":")[1].strip())
                if cores_per_socket is not None and sockets is not None:
                    return cores_per_socket * sockets
        elif platform.system() == "Darwin":
            result = subprocess.run(
                ["sysctl", "-n", "hw.physicalcpu"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                return int(result.stdout.strip())
        elif platform.system() == "Windows":
            result = subprocess.run(
                ["wmic", "cpu", "get", "NumberOfCores"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                total = 0
                for line in result.stdout.strip().split("\n"):
                    line = line.strip()
                    if line and line != "NumberOfCores":
                        try:
                            total += int(line)
                        except ValueError:
                            pass
                if total > 0:
                    return total
    except Exception:
        pass
    return os.cpu_count()


def _get_gpu_info():
    """Try to detect GPU information."""
    gpus = []
    # Try nvidia-smi
    try:
        result = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.total,driver_version",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            for line in result.stdout.strip().split("\n"):
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 3:
                    gpus.append({
                        "name": parts[0],
                        "memory_mb": parts[1],
                        "driver_version": parts[2],
                        "type": "NVIDIA"
                    })
    except FileNotFoundError:
        pass

    # Try lspci for other GPUs
    if not gpus:
        try:
            result = subprocess.run(
                ["lspci"], capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                for line in result.stdout.split("\n"):
                    if "VGA" in line or "3D controller" in line:
                        gpus.append({
                            "name": line.split(":", 2)[-1].strip() if ":" in line else line.strip(),
                            "type": "detected"
                        })
        except FileNotFoundError:
            pass

    return gpus if gpus else None


def _get_opencl_info():
    """Try to detect OpenCL devices and return structured info.

    Returns a list of dicts, one per device, with keys like name, type,
    driver_version, global_memory_mb, max_clock_mhz, compute_units, and
    max_work_group_size.  Falls back to a plain-text string if pyopencl
    is not available.
    """
    # Try the repo's own opencl_information helper first (plain text fallback)
    try:
        result = subprocess.run(
            [sys.executable, "-c",
             "import json, sys; "
             "import pyopencl as cl; "
             "devices = []; "
             "[devices.append({"
             "'platform_name': p.name, "
             "'platform_vendor': p.vendor, "
             "'platform_version': p.version, "
             "'name': d.name, "
             "'type': cl.device_type.to_string(d.type), "
             "'driver_version': d.driver_version, "
             "'global_memory_mb': round(d.global_mem_size / 1048576), "
             "'local_memory_kb': round(d.local_mem_size / 1024), "
             "'max_clock_mhz': d.max_clock_frequency, "
             "'compute_units': d.max_compute_units, "
             "'max_work_group_size': d.max_work_group_size, "
             "}) "
             "for p in cl.get_platforms() for d in p.get_devices()]; "
             "json.dump(devices, sys.stdout)"],
            capture_output=True, text=True, timeout=10,
            cwd=SCRIPT_DIR
        )
        if result.returncode == 0 and result.stdout.strip():
            devices = json.loads(result.stdout)
            if devices:
                return devices
    except Exception:
        pass

    return None


_CUDA_INFO_CACHE = None


def _get_cuda_info():
    """Report whether btcrecover's CUDA backend is usable on this machine.

    Probed in a subprocess (like the secp256k1 backend check) so that the
    benchmark process itself never creates a CUDA context, and cached because
    importing CuPy is slow. Returns a dict with ``available`` (bool) and, when
    available, the device ``name`` and ``memory_mb``; otherwise a ``reason``.
    """
    global _CUDA_INFO_CACHE
    if _CUDA_INFO_CACHE is not None:
        return _CUDA_INFO_CACHE
    probe = (
        "import json, warnings\n"
        "warnings.simplefilter('ignore')\n"
        "from btcrecover import cuda_scrypt\n"
        "info = {'available': bool(cuda_scrypt.is_available())}\n"
        "if info['available']:\n"
        "    import cupy\n"
        "    props = cupy.cuda.runtime.getDeviceProperties(0)\n"
        "    name = props['name']\n"
        "    info['name'] = name.decode() if isinstance(name, bytes) else str(name)\n"
        "    info['memory_mb'] = int(props['totalGlobalMem'] // (1024 * 1024))\n"
        "print('CUDA_INFO=' + json.dumps(info))\n"
    )
    info = {"available": False, "reason": "CuPy or a CUDA-capable GPU not found"}
    try:
        result = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True, text=True, timeout=120, cwd=SCRIPT_DIR,
        )
        for line in result.stdout.splitlines():
            if line.startswith("CUDA_INFO="):
                info = json.loads(line[len("CUDA_INFO="):])
                break
    except Exception:
        pass
    _CUDA_INFO_CACHE = info
    return info


def _has_amd_unified_memory_gpu():
    """Detect AMD APU with unified memory (>32GB reported VRAM)."""
    try:
        result = subprocess.run(
            [sys.executable, "-c",
             "import sys; "
             "import pyopencl as cl; "
             "found = any("
             "('amd' in d.vendor.lower() or 'advanced micro devices' in d.vendor.lower()) and d.global_mem_size > 32 * (1 << 30) "
             "for p in cl.get_platforms() for d in p.get_devices()); "
             "sys.stdout.write('yes' if found else 'no')"],
            capture_output=True, text=True, timeout=10,
        )
        return result.stdout.strip() == "yes"
    except Exception:
        return False


def _thread_args():
    """Return the ``--threads`` argument list for a benchmark command.

    By default we pass *nothing*, so btcrecover applies its own auto-detected
    default worker count for each mode/wallet -- which is the behaviour we want
    to measure (e.g. all logical cores on CPU, but only 2 workers for a Bitcoin
    Core OpenCL run, and a VRAM-limited count for OpenCL seed recovery).  A
    thread count is only forced when the user explicitly asks for one via
    ``benchmark.py --threads`` (surfaced through BTCR_BENCHMARK_THREADS).
    """
    override = os.environ.get("BTCR_BENCHMARK_THREADS")
    if override:
        return ["--threads", override]
    return []


def _kill_process_tree(proc):
    """Forcibly terminate *proc* and all of its descendants.

    ``Popen.kill()`` only terminates the direct child on Windows, orphaning
    the multiprocessing worker processes btcrecover spawns.  Those orphans
    keep their OpenCL contexts (and GPU memory) alive, which then hangs every
    subsequent OpenCL benchmark.  Kill the whole tree so a single hung test
    cannot poison the ones that follow.
    """
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True, timeout=15,
            )
        else:
            try:
                os.killpg(os.getpgid(proc.pid), 9)
            except Exception:
                proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run_benchmark(cmd, duration, label, cwd=None):
    """Run a single benchmark command and return the results.

    The command is expected to include ``--performance-duration`` so that the
    subprocess stops itself gracefully after the desired time.  This avoids
    the need to send SIGINT/CTRL_C_EVENT which causes BrokenPipeError on
    Windows.

    A background thread reads stdout line-by-line so that the approach
    works on every platform (the previous ``selectors`` strategy fails on
    Windows where pipes are not sockets).

    Args:
        cmd: Command to run as a list of strings.
        duration: Nominal duration for display/timeout purposes.
        label: Human-readable label for this benchmark.
        cwd: Working directory for the subprocess.

    Returns:
        dict with benchmark results, or None if the test failed.
    """
    if cwd is None:
        cwd = SCRIPT_DIR

    print(f"  Running: {label}...", end="", flush=True)

    try:
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        # Every benchmark names its backend explicitly (see _configure_mode),
        # so never let btcrecover's automatic selection substitute another.
        env["BTCRECOVER_AUTO_BACKEND"] = "0"

        popen_kwargs = {}
        if os.name != "nt":
            # Start the child in its own process group so _kill_process_tree
            # can reap all of its multiprocessing workers via killpg.
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            cwd=cwd,
            env=env,
            **popen_kwargs,
        )

        # -- Reader thread: pumps stdout lines into a shared list ----------
        output_lines = []
        output_lock = threading.Lock()
        eof_event = threading.Event()

        def _reader():
            try:
                for line in proc.stdout:
                    with output_lock:
                        output_lines.append(line)
            except ValueError:
                pass
            finally:
                eof_event.set()

        reader = threading.Thread(target=_reader, daemon=True)
        reader.start()

        # Wait for the process to finish.  Allow generous extra time beyond
        # the nominal duration for the pre-start benchmark phase and setup.
        total_timeout = duration + SEARCH_PHASE_TIMEOUT
        try:
            proc.wait(timeout=total_timeout)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc)
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                pass

        reader.join(timeout=10)

        with output_lock:
            output = "".join(output_lines)

        # Parse results -- prefer the summary line from --performance-duration
        perf_rate = _parse_performance_summary(output)
        progress_rate = _parse_progress_rate(output)
        passwords_tried = _parse_passwords_tried(output)
        wallet_difficulty = _parse_wallet_difficulty(output)

        actual_rate = perf_rate or progress_rate
        if actual_rate:
            source = "from summary" if perf_rate else "from progress output"
            print(f" {_format_rate(actual_rate)} ({source})")
        elif passwords_tried and duration > 0:
            actual_rate = passwords_tried / duration
            print(f" {_format_rate(actual_rate)} ({passwords_tried:,} in ~{duration}s)")
        else:
            print(f" FAILED (could not parse results)")
            meaningful = [l.strip() for l in output.split("\n") if l.strip()]
            for line in meaningful[-3:]:
                print(f"    {line}")
            return None

        return {
            "label": label,
            "passwords_per_second": round(actual_rate, 2),
            "passwords_tried": passwords_tried,
            "duration_seconds": duration,
            "wallet_difficulty": wallet_difficulty,
            "status": "ok",
        }

    except Exception as e:
        print(f" ERROR: {e}")
        try:
            _kill_process_tree(proc)
            proc.wait(timeout=15)
        except Exception:
            pass
        return None


def _parse_passwords_tried(output):
    """Extract the number of passwords tried from the output."""
    # Try the --performance-duration summary line first
    match = re.search(
        r'Performance test completed:\s*([\d,]+)\s+passwords\s+in',
        output,
    )
    if match:
        return int(match.group(1).replace(",", ""))
    # Fall back to the interrupt message
    match = re.search(r"Interrupted after finishing password #\s*([\d,]+)", output)
    if match:
        return int(match.group(1).replace(",", ""))
    return None


def _parse_progress_rate(output):
    """Extract the last reported rate from the progress bar output.

    The progressbar widget outputs updates like:
        / 426510  elapsed: 0:00:11  rate:  37.28 kP/s

    Each update overwrites the previous one via carriage-return (\\r).
    We find ALL rate values in the captured output and return the last
    one, which is the most stabilised reading.
    """
    # Match "rate:" followed by a number and an optional SI prefix before P/s
    matches = re.findall(r'rate:\s*([\d.]+)\s*([kMGT]?)\s*P/s', output, re.IGNORECASE)
    if not matches:
        return None
    value_str, prefix = matches[-1]
    value = float(value_str)
    multipliers = {
        '': 1, 'k': 1_000, 'K': 1_000,
        'M': 1_000_000, 'G': 1_000_000_000, 'T': 1_000_000_000_000,
    }
    return value * multipliers.get(prefix, 1)


def _parse_performance_summary(output):
    """Extract rate from the --performance-duration summary line.

    The line looks like:
        Performance test completed: 1,234,567 passwords in 30.0s (41152.23 passwords/s)

    Returns the passwords/s rate as a float, or None if not found.
    """
    match = re.search(
        r'Performance test completed:\s*([\d,]+)\s+passwords\s+in\s+([\d.]+)s\s+'
        r'\(([\d.]+)\s+passwords/s\)',
        output,
    )
    if match:
        return float(match.group(3))
    return None


def _parse_wallet_difficulty(output):
    """Extract wallet difficulty information from the output."""
    match = re.search(r"Wallet difficulty:\s*(.+)", output)
    if match:
        return match.group(1).strip()
    return None


def _format_rate(rate):
    """Format a rate value for display."""
    if rate >= 1_000_000:
        return f"{rate / 1_000_000:.2f} Mp/s"
    elif rate >= 1_000:
        return f"{rate / 1_000:.2f} Kp/s"
    else:
        return f"{rate:.2f} p/s"


# ──────────────────────────────────────────────────────────────────────
# Benchmark definitions
# ──────────────────────────────────────────────────────────────────────

def get_password_benchmarks():
    """Define password-recovery benchmarks using test wallet files."""
    benchmarks = []
    wallet_dir = WALLET_DIR

    # Each entry: (label, wallet_file, extra_args, supports_gpu, supports_opencl).
    # supports_cuda defaults to False; only BIP38 has a CUDA path so far.
    wallet_tests = [
        ("Bitcoin Core (BDB)", "bitcoincore-wallet.dat", [], True, True),
        ("Bitcoin Core (SQLite)", "bitcoincore-0.21.1-wallet.dat", [], True, True),
        ("Electrum 2.8+ Passphrase", "electrum28-wallet", [], False, True),
        ("Blockchain.com (v0)", "blockchain-v0.0-wallet.aes.json", [], False, False),  # v0 doesn't support OpenCL
        ("Blockchain.com (v2)", "blockchain-v2.0-wallet.aes.json", [], False, True),
        ("Blockchain.com (v3)", "blockchain-v3.0-MAY2020-wallet.aes.json", [], False, True),
        ("Blockchain.com (v5)", "blockchain-v5.0-official-wallet.aes.json", [], False, True),
        ("MultiBit Classic", "multibit-wallet.key", [], False, True),
        ("MultiBit HD", "mbhd.wallet.aes", [], False, False),  # WalletMultiBitHD doesn't support OpenCL
        ("MetaMask (Chrome)", "metamask/nkbihfbeogaeaoehlefnkodbefgpgknn", [], False, True),
        ("Coinomi (Android)", "coinomi.wallet.android", [], False, False),
        ("Ethereum Keystore (scrypt)", "utc-keystore-v3-scrypt-myetherwallet.json", [], False, False),
    ]

    for label, wallet_file, extra_args, supports_gpu, supports_opencl in wallet_tests:
        wallet_path = os.path.join(wallet_dir, wallet_file)
        if os.path.exists(wallet_path):
            benchmarks.append({
                "label": label,
                "category": "password",
                "supports_gpu": supports_gpu,
                "supports_opencl": supports_opencl,
                "cmd_builder": lambda wp=wallet_path, ea=extra_args: _build_password_cmd(wp, ea),
            })

    # BIP39 Passphrase (searching for the BIP39 passphrase given a known mnemonic)
    benchmarks.append({
        "label": "BIP39 Passphrase",
        "category": "password",
        "supports_gpu": False,
        "supports_opencl": True,
        "cmd_builder": lambda: _build_bip39_passphrase_cmd(),
    })

    # SLIP39 Passphrase (searching for the SLIP39 passphrase given known shares)
    benchmarks.append({
        "label": "SLIP39 Passphrase",
        "category": "password",
        "supports_gpu": False,
        "supports_opencl": True,  # slip39.cl runs the Feistel KDF on the GPU
        "cmd_builder": lambda: _build_slip39_passphrase_cmd(),
    })

    # BIP38 Encrypted Private Key
    benchmarks.append({
        "label": "BIP38 Encrypted Key",
        "category": "password",
        "supports_gpu": False,
        "supports_opencl": True,
        "supports_cuda": True,
        "cmd_builder": lambda: _build_bip38_cmd(),
    })

    # Raw Private Key (brute-force search for a private key given an address)
    benchmarks.append({
        "label": "Raw Private Key",
        "category": "password",
        "supports_gpu": False,
        "cmd_builder": lambda: _build_rawprivatekey_cmd(),
    })

    return benchmarks


def _build_password_cmd(wallet_path, extra_args):
    """Build the command for a password recovery benchmark."""
    cmd = [
        sys.executable, "btcrecover.py",
        "--performance",
        "--wallet", wallet_path,
        "--no-eta",
        "--no-dupchecks",
        "--dsw",
        *_thread_args(),
    ]
    cmd.extend(extra_args)
    return cmd


def _build_bip39_passphrase_cmd():
    """Build the command for a BIP39 passphrase recovery benchmark."""
    return [
        sys.executable, "btcrecover.py",
        "--performance",
        "--bip39",
        "--mpk", "xpub6D3uXJmdUg4xVnCUkNXJPCkk18gZAB8exGdQeb2rDwC5UJtraHHARSCc2Nz7rQ14godicjXiKxhUn39gbAw6Xb5eWb5srcbkhqPgAqoTMEY",
        "--mnemonic", "certain come keen collect slab gauge photo inside mechanic deny leader drop",
        "--no-eta",
        "--no-dupchecks",
        "--dsw",
        *_thread_args(),
    ]


def _build_slip39_passphrase_cmd():
    """Build the command for a SLIP39 passphrase recovery benchmark."""
    return [
        sys.executable, "btcrecover.py",
        "--performance",
        "--slip39",
        "--slip39-shares",
        "class hush academic acid aide pitch debut usher ticket elephant robin execute genius axle stilt join capacity juice amazing magazine ting shame width pipeline herd",
        "class hush academic agency already express costume pecan tendency ocean kernel username armed breathe level staff saver kitchen sympathy raisin slice fluff wolf document sweater",
        "--addrs", "bc1q2p593snsx59qlndenfkst5tvql08tsgl8e4qpg",
        "--addr-limit", "2",
        "--no-eta",
        "--no-dupchecks",
        "--dsw",
        *_thread_args(),
    ]


def _build_bip38_cmd():
    """Build the command for a BIP38 encrypted private key benchmark."""
    return [
        sys.executable, "btcrecover.py",
        "--performance",
        "--bip38-enc-privkey", "6PnM7h9sBC9EMZxLVsKzpafvBN8zjKp8MZj6h9mfvYEQRMkKBTPTyWZHHx",
        "--no-eta",
        "--no-dupchecks",
        "--dsw",
        *_thread_args(),
    ]


def _build_rawprivatekey_cmd():
    """Build the command for a raw private key recovery benchmark."""
    return [
        sys.executable, "btcrecover.py",
        "--performance",
        "--rawprivatekey",
        "--addrs", "1EDrqbJMVwjQ2K5avN3627NcAXyWbkpGBL",
        "--no-eta",
        "--no-dupchecks",
        "--dsw",
        *_thread_args(),
    ]


def get_seed_benchmarks():
    """Define seed-recovery benchmarks for BIP39 and Electrum."""
    benchmarks = []

    # BIP39 12-word seed
    benchmarks.append({
        "label": "BIP39 12-word Seed",
        "category": "seed",
        "cmd_builder": lambda: _build_seed_cmd(
            wallet_type="bip39",
            mnemonic_length=12,
            bip32_path="m/44'/0'/0'",
            address="17GR7xWtWrfYm6y3xoZy8cXioVqBbSYcpU",
        ),
    })

    # BIP39 24-word seed
    benchmarks.append({
        "label": "BIP39 24-word Seed",
        "category": "seed",
        "cmd_builder": lambda: _build_seed_cmd(
            wallet_type="bip39",
            mnemonic_length=24,
            bip32_path="m/44'/0'/0'",
            address="17GR7xWtWrfYm6y3xoZy8cXioVqBbSYcpU",
        ),
    })

    # Electrum 2 seed recovery
    benchmarks.append({
        "label": "Electrum Seed",
        "category": "seed",
        "cmd_builder": lambda: _build_seed_cmd(
            wallet_type="electrum2",
            mnemonic_length=12,
            bip32_path="m/0'",
            address="17GR7xWtWrfYm6y3xoZy8cXioVqBbSYcpU",
        ),
    })

    # Cardano seed recovery (BIP32-Ed25519: Icarus/Ledger/Trezor)
    benchmarks.append({
        "label": "Cardano Seed",
        "category": "seed",
        "cmd_builder": lambda: _build_seed_cmd(
            wallet_type="cardano",
            mnemonic_length=15,
            address="addr1q9pv008mvhh22rney454j4z07nyyj9ygal57juv9xct4kayyk6y9htlyut67pks8j3s0jjs3f5z40rd9afd35ehwny4s4va2du",
        ),
    })

    # Aezeed (LND) seed recovery
    benchmarks.append({
        "label": "Aezeed (LND) Seed",
        "category": "seed",
        "cmd_builder": lambda: _build_seed_cmd(
            wallet_type="aezeed",
            mnemonic_length=24,
            address="1Hp6UXuJjzt9eSBa9LhtW97KPb44bq4CAQ",
        ),
    })

    # SLIP39 Seed Share recovery (uses Shamir + custom KDF, not PBKDF2)
    benchmarks.append({
        "label": "SLIP39 Seed Share",
        "category": "seed",
        "supports_opencl": False,
        "cmd_builder": lambda: _build_slip39_seed_cmd(),
    })

    return benchmarks


def _build_seed_cmd(wallet_type, mnemonic_length, bip32_path=None, address=None):
    """Build the command for a seed recovery benchmark."""
    cmd = [
        sys.executable, "seedrecover.py",
        "--performance",
        "--wallet-type", wallet_type,
        "--mnemonic-length", str(mnemonic_length),
        "--language", "en",
        "--dsw",
        "--no-eta",
        "--no-dupchecks",
        *_thread_args(),
    ]
    if address:
        cmd.extend(["--addr-limit", "1", "--addrs", address])
    if bip32_path:
        cmd.extend(["--bip32-path", bip32_path])
    return cmd


def _build_slip39_seed_cmd():
    """Build the command for a SLIP39 seed share recovery benchmark."""
    return [
        sys.executable, "seedrecover.py",
        "--performance",
        "--wallet-type", "slip39seed",
        "--mnemonic-length", "20",
        "--dsw",
        "--no-eta",
        "--no-dupchecks",
        *_thread_args(),
    ]


def _append_gpu_args(cmd, gpu_args):
    """Append GPU acceleration arguments to a command list."""
    if gpu_args.get("global_ws"):
        cmd.extend(["--global-ws", str(gpu_args["global_ws"])])
    if gpu_args.get("local_ws"):
        cmd.extend(["--local-ws", str(gpu_args["local_ws"])])
    if gpu_args.get("gpu_names"):
        cmd.extend(["--gpu-names"] + gpu_args["gpu_names"])


def _append_opencl_args(cmd, opencl_args):
    """Append OpenCL acceleration arguments to a command list."""
    if opencl_args.get("workgroup_size"):
        cmd.extend(["--opencl-workgroup-size", str(opencl_args["workgroup_size"])])
    if opencl_args.get("platform"):
        cmd.extend(["--opencl-platform", str(opencl_args["platform"])])
    if opencl_args.get("devices"):
        cmd.extend(["--opencl-devices"] + [str(d) for d in opencl_args["devices"]])


def _append_cuda_args(cmd, cuda_args):
    """Append CUDA acceleration arguments to a command list."""
    if cuda_args.get("batch"):
        cmd.extend(["--cuda-batch", str(cuda_args["batch"])])


def _configure_mode(cmd, bench, mode, gpu_args=None, opencl_args=None, cuda_args=None):
    """Add the arguments that select *mode*'s backend to *cmd*.

    Returns None when the command is ready to run, or a reason string when
    the benchmark doesn't apply to this mode and should be skipped.

    --enable-gpu is only for password recovery (Bitcoin Core only).
    --enable-opencl is for seed recovery AND some password types
      (BIP39 Passphrase, BIP38, wallet files that support OpenCL).
    --enable-cuda is password recovery for BIP38 only.
    CPU password runs pass --backend cpu: btcrecover otherwise defaults to
    --backend auto, which may silently pick a GPU for a "CPU" result.
    """
    category = bench["category"]
    if mode == "cpu":
        if category == "password":
            cmd.extend(["--backend", "cpu"])
        return None
    if mode == "gpu":
        if category != "password":
            return "not applicable for GPU"
        if not bench.get("supports_gpu"):
            return "GPU not supported for this wallet type"
        cmd.append("--enable-gpu")
        _append_gpu_args(cmd, gpu_args or {})
        return None
    if mode == "opencl":
        default = category == "seed"  # seed recovery supports OpenCL unless told otherwise
        if not bench.get("supports_opencl", default):
            return "OpenCL not supported for this wallet type"
        cmd.append("--enable-opencl")
        _append_opencl_args(cmd, opencl_args or {})
        return None
    if mode == "cuda":
        if category != "password" or not bench.get("supports_cuda"):
            return "CUDA not supported for this wallet type"
        cmd.append("--enable-cuda")
        _append_cuda_args(cmd, cuda_args or {})
        return None
    return f"unknown mode {mode!r}"


# ──────────────────────────────────────────────────────────────────────
# Main benchmark runner
# ──────────────────────────────────────────────────────────────────────

def run_all_benchmarks(args):
    """Run all configured benchmarks and return results."""
    # BTCR_BACKEND is exported by _configure_backend() before we get here, so
    # subprocesses inherit the requested backend.

    # Build GPU/OpenCL argument dicts from CLI args
    gpu_args = {}
    opencl_args = {}
    cuda_args = {}

    if args.global_ws is not None:
        gpu_args["global_ws"] = args.global_ws
    if args.local_ws is not None:
        gpu_args["local_ws"] = args.local_ws
    if args.gpu_names:
        gpu_args["gpu_names"] = args.gpu_names

    if args.opencl_workgroup_size is not None:
        opencl_args["workgroup_size"] = args.opencl_workgroup_size
    if args.opencl_platform is not None:
        opencl_args["platform"] = args.opencl_platform
    if args.opencl_devices:
        opencl_args["devices"] = args.opencl_devices

    if args.cuda_batch is not None:
        cuda_args["batch"] = args.cuda_batch

    # When the user doesn't force a thread count we let btcrecover auto-detect
    # its own per-mode/per-wallet default, so record "auto" rather than a made-up
    # number that wouldn't reflect what actually ran (e.g. OpenCL runs use far
    # fewer workers than CPU cores).
    threads = args.threads if args.threads else "auto"

    results = {
        "metadata": {
            "benchmark_version": "1.0",
            "btcrecover_version": _get_btcrecover_version(),
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "duration_per_test_seconds": args.duration,
            "threads": threads,
            "backend": args.backend or "auto",
            # What actually loaded, which is not necessarily what was requested.
            "backend_actual": getattr(args, "backend_actual", None) or _get_active_backend(),
            "comment": args.comment,
            "gpu_args": gpu_args if gpu_args else None,
            "opencl_args": opencl_args if opencl_args else None,
            "cuda_args": cuda_args if cuda_args else None,
        },
        "system_info": get_system_info(),
        "benchmarks": [],
    }

    benchmarks = []

    if args.wallet_type in ("all", "password"):
        benchmarks.extend(get_password_benchmarks())
    if args.wallet_type in ("all", "seed"):
        benchmarks.extend(get_seed_benchmarks())

    if not benchmarks:
        print("No benchmarks to run.")
        return results

    total = len(benchmarks)
    modes = ["cpu"]
    if args.gpu:
        modes.append("gpu")
    if args.opencl:
        modes.append("opencl")
    if args.cuda:
        cuda_info = _get_cuda_info()
        if cuda_info.get("available"):
            modes.append("cuda")
        else:
            print(f"\nSkipping CUDA benchmarks ({cuda_info.get('reason', 'CUDA unavailable')}; "
                  "install with 'pip install btcrecover[cuda]')")

    for mode in modes:
        mode_label = mode.upper()
        print(f"\n{'=' * 60}")
        print(f" {mode_label} Benchmarks")
        print(f"{'=' * 60}")

        for i, bench in enumerate(benchmarks, 1):
            label = f"{bench['label']} ({mode_label})"
            print(f"\n[{i}/{total}] {label}")

            try:
                cmd = bench["cmd_builder"]()
            except Exception:
                print(f"  Skipping (failed to build command)")
                continue

            # Tell the subprocess to stop itself after the desired duration.
            cmd.extend(["--performance-duration", str(args.duration)])

            # Skip the pre-start verification benchmark: it adds up to 30s per
            # test and is pointless here (--performance already measures raw
            # throughput). It can also stall for a long time on slow OpenCL
            # devices while the first kernel compiles.
            cmd.append("--skip-pre-start")

            skip_reason = _configure_mode(cmd, bench, mode, gpu_args, opencl_args, cuda_args)
            if skip_reason:
                print(f"  Skipping ({skip_reason})")
                continue

            result = run_benchmark(cmd, args.duration, label)
            if result:
                result["mode"] = mode
                result["category"] = bench["category"]
                results["benchmarks"].append(result)

    return results


def _get_active_backend():
    """Get the secp256k1 backend btcrecover actually selected.

    Queried in a subprocess rather than by importing crypto_backends here, so
    that the answer reflects what the benchmark's own worker subprocesses will
    select: same interpreter, same working directory, same BTCR_BACKEND.
    Returns "unknown" if the backend could not be determined.
    """
    try:
        result = subprocess.run(
            [sys.executable, "-c",
             "from btcrecover import crypto_backends; print(crypto_backends.BACKEND_NAME)"],
            capture_output=True, text=True, timeout=60,
            cwd=SCRIPT_DIR,
        )
        for line in result.stdout.splitlines():
            if line.strip() in BACKENDS:
                return line.strip()
    except Exception:
        pass
    return "unknown"


def _configure_backend(args):
    """Force the requested backend, then confirm which one really loaded.

    crypto_backends falls back to the next available backend when a forced one
    cannot be imported, so a requested backend is not proof of what ran. Returns
    the active backend name, or None if it did not match what was requested.
    """
    if args.backend:
        os.environ["BTCR_BACKEND"] = args.backend

    active = _get_active_backend()

    if args.backend and active != args.backend:
        print(f"ERROR: --backend {args.backend} was requested, but btcrecover selected "
              f"'{active}' instead.")
        print("       btcrecover falls back to the next available backend when a forced one")
        print("       cannot be imported, so continuing would benchmark the wrong library and")
        print(f"       label the results as '{args.backend}'. Install {args.backend}, or re-run")
        print(f"       with --backend {active}.")
        return None

    return active


def _get_btcrecover_version():
    """Get the btcrecover version string."""
    try:
        result = subprocess.run(
            [sys.executable, "btcrecover.py", "--version"],
            capture_output=True, text=True, timeout=10,
            cwd=SCRIPT_DIR,
        )
        version_match = re.search(r"btcrecover\s+([\d.]+\S*)", result.stdout + result.stderr)
        if version_match:
            return version_match.group(1)
    except Exception:
        pass
    return "unknown"


def save_results(results, output_file=None):
    """Save benchmark results to a JSON file."""
    os.makedirs(RESULTS_DIR, exist_ok=True)

    if output_file is None:
        # Generate filename from hashed system ID and timestamp
        system_id = results.get("system_info", {}).get("system_id", "unknown")
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = os.path.join(RESULTS_DIR, f"benchmark_{system_id}_{timestamp}.json")

    with open(output_file, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\nResults saved to: {output_file}")
    return output_file


def print_summary(results):
    """Print a summary table of benchmark results."""
    benchmarks = results.get("benchmarks", [])
    if not benchmarks:
        print("\nNo benchmark results to display.")
        return

    print(f"\n{'=' * 70}")
    print(" Benchmark Summary")
    print(f"{'=' * 70}")
    print(f" System: {results['system_info'].get('cpu_model', 'Unknown CPU')}")
    print(f" Cores:  {results['system_info'].get('cpu_cores_physical', '?')} physical, "
          f"{results['system_info'].get('cpu_cores_logical', '?')} logical")
    gpu_info = results['system_info'].get('gpu')
    if gpu_info:
        for gpu in gpu_info:
            print(f" GPU:    {gpu.get('name', 'Unknown')}")
    opencl_devs = results['system_info'].get('opencl_devices')
    if opencl_devs and isinstance(opencl_devs, list):
        for dev in opencl_devs:
            mem = dev.get("global_memory_mb", "?")
            print(f" OpenCL: {dev.get('name', 'Unknown')} "
                  f"({dev.get('type', '?')}, {mem} MB, "
                  f"driver {dev.get('driver_version', '?')})")
    print(f"{'=' * 70}")

    print(f"\n{'Test':<45} {'Mode':<8} {'Rate':<15} {'Difficulty'}")
    print(f"{'-' * 45} {'-' * 8} {'-' * 15} {'-' * 30}")

    for bench in benchmarks:
        rate = bench.get("passwords_per_second", 0)
        difficulty = bench.get("wallet_difficulty", "not reported")
        print(f"{bench['label']:<45} {bench.get('mode', 'cpu'):<8} {_format_rate(rate):<15} {difficulty}")


def main():
    global SEARCH_PHASE_TIMEOUT
    parser = argparse.ArgumentParser(
        description="BTCRecover Benchmarking Tool - Test recovery speed for various wallet types",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                         Run all benchmarks (CPU + GPU + OpenCL + CUDA)
  %(prog)s --no-gpu                Skip GPU benchmarks
  %(prog)s --no-opencl             Skip OpenCL benchmarks
  %(prog)s --no-cuda               Skip CUDA benchmarks
  %(prog)s --no-gpu --no-opencl --wallet-type password  CPU vs CUDA only
  %(prog)s --duration 60           Run each test for 60 seconds
  %(prog)s --wallet-type seed      Only test seed recovery
  %(prog)s --wallet-type password  Only test password recovery
  %(prog)s --global-ws 8192        GPU benchmarks with custom work size
  %(prog)s --opencl-workgroup-size 1024  OpenCL with custom workgroup
   %(prog)s --comment "GitHub actions run"  Add a free-form comment in metadata
   %(prog)s --output results.json   Save results to a specific file
   %(prog)s --backend coincurve     Force a specific secp256k1 backend
   %(prog)s --backend purepython    Test with pure-Python secp256k1
   %(prog)s --backend wallycore     Test with wallycore secp256k1
        """
    )

    parser.add_argument(
        "--duration", type=int, default=30,
        help="Duration in seconds for each benchmark test (default: 30)"
    )
    parser.add_argument(
        "--gpu", action="store_true", default=True,
        help="Run GPU-accelerated benchmarks (default: enabled)"
    )
    parser.add_argument(
        "--no-gpu", action="store_false", dest="gpu",
        help="Skip GPU-accelerated benchmarks"
    )
    parser.add_argument(
        "--opencl", action="store_true", default=True,
        help="Run OpenCL-accelerated benchmarks (default: enabled)"
    )
    parser.add_argument(
        "--no-opencl", action="store_false", dest="opencl",
        help="Skip OpenCL-accelerated benchmarks"
    )
    parser.add_argument(
        "--cuda", action="store_true", default=True,
        help="Run CUDA-accelerated benchmarks when CuPy and an NVIDIA GPU are "
             "available (default: enabled; currently BIP38 only)"
    )
    parser.add_argument(
        "--no-cuda", action="store_false", dest="cuda",
        help="Skip CUDA-accelerated benchmarks"
    )
    parser.add_argument(
        "--wallet-type", choices=["all", "password", "seed"], default="all",
        help="Which wallet types to benchmark (default: all)"
    )
    parser.add_argument(
        "--output", metavar="FILE",
        help="Output file path for results (default: auto-generated in benchmark-results/)"
    )
    parser.add_argument(
        "--threads", type=int, default=None,
        help="Force a worker thread count for every test. By default this is "
             "left unset so btcrecover auto-detects its own per-mode/per-wallet "
             "default (which is what the benchmark is meant to measure)."
    )
    parser.add_argument(
        "--comment", type=str, default=None,
        help="Optional free-form note to include in benchmark metadata"
    )
    parser.add_argument(
        "--backend", choices=list(BACKENDS), default=None,
        help="Force a specific secp256k1 backend. Sets the BTCR_BACKEND environment "
             "variable for all subprocesses (default: let btcrecover auto-select). "
             "The run aborts if the requested backend is not the one that actually loads."
    )
    parser.add_argument(
        "--startup-timeout", type=int, default=SEARCH_PHASE_TIMEOUT, metavar="SECONDS",
        help="Extra seconds beyond --duration to allow for subprocess startup / "
             "first-time OpenCL kernel compilation before a test is killed "
             f"(default: {SEARCH_PHASE_TIMEOUT}). Raise this on slow GPUs/APUs."
    )

    # GPU acceleration arguments (password recovery)
    gpu_group = parser.add_argument_group("GPU acceleration (password recovery)")
    gpu_group.add_argument(
        "--global-ws", type=int, default=None, metavar="SIZE",
        help="OpenCL global work size for password recovery GPU mode (btcrecover default: 4096)"
    )
    gpu_group.add_argument(
        "--local-ws", type=int, default=None, metavar="SIZE",
        help="OpenCL local work size for password recovery GPU mode (btcrecover default: auto)"
    )
    gpu_group.add_argument(
        "--gpu-names", nargs="+", metavar="NAME",
        help="Choose GPU(s) on multi-GPU systems for password recovery"
    )

    # OpenCL acceleration arguments (seed recovery)
    opencl_group = parser.add_argument_group("OpenCL acceleration (seed recovery)")
    opencl_group.add_argument(
        "--opencl-workgroup-size", type=int, default=None, metavar="SIZE",
        help="OpenCL global work size / batch size for seed recovery"
    )
    opencl_group.add_argument(
        "--opencl-platform", type=int, default=None, metavar="ID",
        help="OpenCL platform ID to use (btcrecover default: auto)"
    )
    opencl_group.add_argument(
        "--opencl-devices", type=int, nargs="+", metavar="ID",
        help="OpenCL device IDs to use (btcrecover default: all)"
    )

    # CUDA acceleration arguments (BIP38 password recovery)
    cuda_group = parser.add_argument_group("CUDA acceleration (BIP38 password recovery)")
    cuda_group.add_argument(
        "--cuda-batch", type=int, default=None, metavar="COUNT",
        help="Passwords per CUDA batch (btcrecover default: auto, sized to fit GPU memory)"
    )

    args = parser.parse_args()
    if args.cuda_batch is not None and args.cuda_batch < 1:
        parser.error("--cuda-batch must be positive")

    # Override thread count globally if specified
    if args.threads:
        os.environ["BTCR_BENCHMARK_THREADS"] = str(args.threads)

    # Apply the (possibly overridden) startup timeout used by run_benchmark
    SEARCH_PHASE_TIMEOUT = args.startup_timeout

    # Export BTCR_BACKEND and confirm it took effect before spending time on a run
    # whose results would be mislabeled.
    args.backend_actual = _configure_backend(args)
    if args.backend_actual is None:
        return 1

    print("BTCRecover Benchmarking Tool")
    print(f"{'=' * 60}")
    print(f"Duration per test: {args.duration} seconds")
    print(f"Wallet types:      {args.wallet_type}")
    print(f"Threads:           {args.threads if args.threads else 'auto (btcrecover default)'}")
    print(f"Backend:           {args.backend_actual}"
          f"{' (forced via --backend)' if args.backend else ' (auto-selected)'}")
    print(f"GPU benchmarks:    {'Yes' if args.gpu else 'No'}")
    print(f"OpenCL benchmarks: {'Yes' if args.opencl else 'No'}")
    print(f"CUDA benchmarks:   {'Yes (if available)' if args.cuda else 'No'}")
    if args.comment:
        print(f"Comment:           {args.comment}")
    if args.gpu or args.opencl:
        if args.global_ws is not None:
            print(f"  Global work size:          {args.global_ws}")
        if args.local_ws is not None:
            print(f"  Local work size:           {args.local_ws}")
        if args.gpu_names:
            print(f"  GPU names:                 {', '.join(args.gpu_names)}")
        if args.opencl_workgroup_size is not None:
            print(f"  OpenCL workgroup size:     {args.opencl_workgroup_size}")
        if args.opencl_platform is not None:
            print(f"  OpenCL platform:           {args.opencl_platform}")
        if args.opencl_devices:
            print(f"  OpenCL devices:            {', '.join(str(d) for d in args.opencl_devices)}")
    if args.cuda and args.cuda_batch is not None:
        print(f"  CUDA batch size:           {args.cuda_batch}")

    # Collect system info
    print(f"\nCollecting system information...")
    sys_info = get_system_info()
    print(f"  CPU:    {sys_info.get('cpu_model', 'Unknown')}")
    print(f"  Cores:  {sys_info.get('cpu_cores_physical', '?')} physical, "
          f"{sys_info.get('cpu_cores_logical', '?')} logical")
    if sys_info.get("gpu"):
        for gpu in sys_info["gpu"]:
            print(f"  GPU:    {gpu.get('name', 'Unknown')}")
    if sys_info.get("opencl_devices"):
        opencl_devs = sys_info["opencl_devices"]
        if isinstance(opencl_devs, list):
            for dev in opencl_devs:
                mem = dev.get("global_memory_mb", "?")
                print(f"  OpenCL: {dev.get('name', 'Unknown')} "
                      f"({dev.get('type', '?')}, {mem} MB, "
                      f"driver {dev.get('driver_version', '?')})")
        else:
            print(f"  OpenCL: {str(opencl_devs)[:100]}")
    if sys_info.get("cuda_device"):
        cuda_dev = sys_info["cuda_device"]
        print(f"  CUDA:   {cuda_dev.get('name', 'Unknown')} "
              f"({cuda_dev.get('memory_mb', '?')} MB)")

    # Run benchmarks
    results = run_all_benchmarks(args)

    # Print summary
    print_summary(results)

    # Save results
    output_file = save_results(results, args.output)

    print(f"\nBenchmark complete! Results saved to: {output_file}")
    print("To contribute your results, submit a PR adding the results file to the benchmark-results/ directory.")

    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
