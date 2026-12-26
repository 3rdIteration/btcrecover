# batch_check.py -- checks a batch of passwords, in spite of errors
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

"""Checks a batch of passwords; an error doesn't end the search.

Wallet classes check a whole batch at once, so if there is an error, it isn't
known which password caused it. Then smaller parts of the batch are checked:

* With a GPU, the batch is halved until it works. This finds the password which
  the GPU can't handle, or a size for which there's enough memory. What the GPU
  can't do is done by the CPU.
* With a CPU, the passwords are checked one at a time.

Only those passwords which cause an error on their own are skipped. They are part
of the result, because the user has to know that they haven't been checked. If
all of them fail, there's something else wrong, and the search has to end.
"""

import contextlib
import sys
import time
import typing

from . import wallet_dump

MAX_FAILURES = 10000  # if this many passwords in a row fail, it's not because of the passwords
MAX_FAILURES_AT_START = 1000  # the same, if none at all have been checked successfully
MAX_GPU_FAILURES = 12     # in a row while halving a batch (32768 / 2**11 == 16 passwords)
MIN_GPU_BATCH = 16
MAX_GPU_FAILED_BATCHES = 3  # stop using the GPU once it didn't work at all for this many batches
MEMORY_ERROR_DELAYS = (1, 5, 10)  # seconds to wait before trying again, there might be more memory later


class CheckingError(RuntimeError):
    """The search can't continue; the message is the reason why"""


class Unchecked(typing.NamedTuple):
    """A password which couldn't be checked"""

    position: int  # its index in the batch
    password: typing.Any
    reason: str
    is_invalid: bool = False  # if True, it can't be correct, e.g. a seed with a word which doesn't exist


class BatchResult(typing.NamedTuple):
    """What checking a batch of passwords has found out"""

    found: typing.Any  # the correct password, or False
    count: int         # how many passwords have been checked (up to the correct one)
    unchecked: tuple = ()    # those of them which couldn't be checked
    dump_errors: tuple = ()  # explains why --dump-wallet or --dump-privkeys failed
    valid_seeds: tuple = ()  # for --savevalidseeds


def describe(error):
    text = " ".join(str(error).split())
    if len(text) > 300:  # it might contain a long password, or all of the source code of an OpenCL program
        text = text[:150] + " ... " + text[-140:]
    return "{}: {}".format(type(error).__name__, text) if text else type(error).__name__


# What wallet classes have reported while a batch is being checked
_invalid = None
_valid_seeds = None


def skip_invalid(count, password, reason):
    """Wallet classes call this if they skip something which can't be correct because it's invalid

    count -- its number (starting at 1) in the list of passwords which is being verified
    """
    if _invalid is not None:
        _invalid.append(Unchecked(count - 1, password, reason, True))


def save_valid_seed(seed):
    """Wallet classes call this for each seed with a valid checksum if they should just be saved"""
    if _valid_seeds is not None:
        _valid_seeds.append(seed)


def check(wallet, passwords):
    """Check a list of passwords and return a BatchResult, or raise a CheckingError if all of them fail"""
    global _invalid, _valid_seeds, _gpu_failed_batches
    _invalid = []
    _valid_seeds = []
    try:
        found, count = wallet.return_verified_password_or_false(passwords)
        unchecked = _invalid
        valid_seeds = _valid_seeds
        _gpu_failed_batches = 0
    except Exception as e:
        checker = _CarefulChecker(wallet, passwords)
        checker.check(e)
        found, count, unchecked, valid_seeds = checker.found, checker.count, checker.unchecked, checker.valid_seeds
    except SystemExit as e:  # the wallet class has decided that it can't continue
        raise CheckingError(str(e.code)) from e
    finally:
        _invalid = _valid_seeds = None
    return BatchResult(found, count, tuple(unchecked), wallet_dump.take_errors(), tuple(valid_seeds))


def check_by_steps(wallet, passwords, positions_to_skip, report_position):
    """Like check(), but this is used if a password (or an error of the GPU) has crashed the whole process

    positions_to_skip -- of those passwords which are known to do that
    report_position   -- a function which is called with the position of each password before it's checked
    """
    unchecked = []
    valid_seeds = []
    with _without_gpu(wallet):
        for i, password in enumerate(passwords):
            if i in positions_to_skip:
                continue
            report_position(i)
            result = check(wallet, [password])
            unchecked.extend(item._replace(position=i) for item in result.unchecked)
            valid_seeds.extend(result.valid_seeds)
            if result.found is not False:
                return BatchResult(result.found, i + 1, tuple(unchecked), result.dump_errors, tuple(valid_seeds))
    return BatchResult(False, len(passwords), tuple(unchecked), (), tuple(valid_seeds))


def use_cpu_instead(wallet, reason):
    """Don't use the GPU any longer, because it can't be initialized"""
    _warn("the GPU can't be used any longer, so the search continues without it, which can be a lot slower ({})"
          .format(reason))
    _disable_gpu(wallet)


class _CarefulChecker:
    """Checks the parts of a batch which has caused an error"""

    def __init__(self, wallet, passwords):
        self.wallet = wallet
        self.passwords = passwords
        self.found = False
        self.count = len(passwords)
        self.unchecked = []
        self.valid_seeds = []

    def check(self, error):
        if _uses_gpu(self.wallet):
            self._check_with_gpu(error)
        else:
            self._check_each(0, len(self.passwords))

    def _verify(self, start, stop):
        """Verify a part of the batch at once, and return True if this has found the password"""
        _invalid.clear()
        _valid_seeds.clear()
        found, count = self.wallet.return_verified_password_or_false(self.passwords[start:stop])
        self.unchecked.extend(item._replace(position=start + item.position) for item in _invalid)
        self.valid_seeds.extend(_valid_seeds)
        if found is False:
            return False
        self.found = found
        self.count = start + count
        return True

    def _verify_one(self, i, can_wait):
        for delay in MEMORY_ERROR_DELAYS if can_wait else ():
            try:
                return self._verify(i, i + 1)
            except MemoryError:
                time.sleep(delay)
        return self._verify(i, i + 1)

    def _check_each(self, start, stop):
        failures = 0
        for i in range(start, stop):
            try:
                if self._verify_one(i, can_wait=failures == 0):
                    return True
                failures = 0
            except Exception as e:
                failures += 1
                if failures >= MAX_FAILURES:
                    raise CheckingError("{:,} passwords in a row couldn't be checked. The last error was {}".format(
                        failures, describe(e))) from e
                self.unchecked.append(Unchecked(i, self.passwords[i], describe(e)))
        return False

    def _check_with_gpu(self, error):
        _warn("the GPU has reported an error, so it's going to check smaller batches, or else the CPU does it ({})"
              .format(describe(error)))
        parts = _halves(0, len(self.passwords))
        failures = 1
        success = False
        while parts:
            start, stop = parts.pop(0)
            if failures < MAX_GPU_FAILURES:
                try:
                    if self._verify(start, stop):
                        return
                    failures = 0
                    success = True
                    continue
                except Exception:
                    failures += 1
                if failures < MAX_GPU_FAILURES and stop - start > MIN_GPU_BATCH:
                    parts[:0] = _halves(start, stop)
                    continue
                # From now on, give the GPU just one attempt for each part, unless it works again
                failures = MAX_GPU_FAILURES - 1
            with _without_gpu(self.wallet):
                try:
                    if self._verify(start, stop):
                        return
                except Exception:
                    if self._check_each(start, stop):
                        return
        _gpu_batch_finished(self.wallet, success)


################################### GPUs ###################################

_gpu_failed_batches = 0  # in a row
_warned_about = set()


def _warn(message):
    if message not in _warned_about and len(_warned_about) < 10:
        _warned_about.add(message)
        print("\nWarning:", message, file=sys.stderr)


def _halves(start, stop):
    middle = (start + stop + 1) // 2
    return [part for part in ((start, middle), (middle, stop)) if part[0] < part[1]]


def _uses_gpu(wallet):
    return (hasattr(wallet, "_cl_devices") or getattr(wallet, "cuda_enabled", False) or
            not isinstance(getattr(wallet, "opencl_algo", -1), int))


def _disable_gpu(wallet):
    wallet.__dict__.pop("_cl_devices", None)  # (for --enable-gpu)
    wallet.opencl_algo = -1
    wallet.cuda_enabled = False


@contextlib.contextmanager
def _without_gpu(wallet):
    """Let the wallet use the CPU"""
    names = ("_cl_devices", "opencl_algo", "cuda_enabled")
    attributes = {name: wallet.__dict__[name] for name in names if name in wallet.__dict__}
    _disable_gpu(wallet)
    try:
        yield
    finally:
        for name in names:
            wallet.__dict__.pop(name, None)
        wallet.__dict__.update(attributes)


def _gpu_batch_finished(wallet, success):
    """Restart OpenCL if the GPU didn't work at all for a batch, or stop using it if this didn't help"""
    global _gpu_failed_batches
    if success:
        _gpu_failed_batches = 0
        return
    _gpu_failed_batches += 1
    if _gpu_failed_batches >= MAX_GPU_FAILED_BATCHES:
        _warn("the GPU doesn't work any longer. The search continues without it, which can be a lot slower. "
              "If you'd like to restart it, press Ctrl-C and use --skip or --restore.")
        _disable_gpu(wallet)
    elif not isinstance(getattr(wallet, "opencl_algo", -1), int):
        from .. import opencl_helpers
        try:
            opencl_helpers.init_opencl_contexts(wallet, openclDevice=getattr(wallet, "_opencl_device_number", 0))
        except Exception as e:
            _warn("restarting OpenCL failed: " + describe(e))
