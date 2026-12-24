# system_memory.py -- finds out how much memory is available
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

"""Finds out how much memory is available, using only the standard library."""

import sys


def get_memory():
    """Return (available bytes, total bytes), or None if this can't be determined."""
    try:
        if sys.platform == "win32":
            return _get_memory_windows()
        if sys.platform == "darwin":
            return _get_memory_macos()
        return _get_memory_linux()
    except Exception:
        return None


def _get_memory_windows():
    import ctypes
    import ctypes.wintypes

    class MemoryStatusEx(ctypes.Structure):
        _fields_ = [("dwLength",     ctypes.wintypes.DWORD),
                    ("dwMemoryLoad", ctypes.wintypes.DWORD)] + [
                    (name, ctypes.c_ulonglong) for name in (
                        "ullTotalPhys", "ullAvailPhys", "ullTotalPageFile", "ullAvailPageFile",
                        "ullTotalVirtual", "ullAvailVirtual", "ullAvailExtendedVirtual")]

    status = MemoryStatusEx(dwLength = ctypes.sizeof(MemoryStatusEx))
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    # ("PageFile" is the limit for the sum of physical memory and page files)
    return min(status.ullAvailPhys, status.ullAvailPageFile, status.ullAvailVirtual), status.ullTotalPhys


def _get_memory_macos():
    import ctypes
    libc = ctypes.CDLL(None)

    def sysctl(name, value):
        size = ctypes.c_size_t(ctypes.sizeof(value))
        if libc.sysctlbyname(name, ctypes.byref(value), ctypes.byref(size), None, ctypes.c_size_t(0)):
            raise OSError("sysctlbyname failed")
        return value.value

    total = sysctl(b"hw.memsize", ctypes.c_uint64())
    percent_available = sysctl(b"kern.memorystatus_level", ctypes.c_int())
    return total * percent_available // 100, total


def _get_memory_linux():
    memory = {}
    with open("/proc/meminfo") as meminfo:
        for line in meminfo:
            name, _, value = line.partition(":")
            memory[name] = int(value.split()[0]) * 1024
    available, total = memory["MemAvailable"], memory["MemTotal"]

    # Containers often have a lower limit
    for limit_file, usage_file, stat_file, cache_name in (
            ("memory.max", "memory.current", "memory.stat", "inactive_file"),  # cgroup v2
            ("memory/memory.limit_in_bytes", "memory/memory.usage_in_bytes",
             "memory/memory.stat", "total_inactive_file")):                    # cgroup v1
        try:
            limit = int(_read_cgroup(limit_file))  # (it's "max" if there is no limit)
            usage = int(_read_cgroup(usage_file))
            cache = dict(line.split() for line in _read_cgroup(stat_file).splitlines())
        except (OSError, ValueError):
            continue
        if limit < total:
            total     = limit
            available = min(available, max(limit - usage + int(cache.get(cache_name, 0)), 0))
    return available, total


def _read_cgroup(filename):
    with open("/sys/fs/cgroup/" + filename) as cgroup_file:
        return cgroup_file.read()
