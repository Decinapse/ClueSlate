"""Select SQLite page-cache targets without an extra runtime dependency."""
import os
import sys

def memory_gib():
    try:
        if sys.platform == "win32":
            import ctypes as c
            class Memory(c.Structure):
                _fields_ = [("length", c.c_uint32), ("load", c.c_uint32),
                            ("physical", c.c_uint64), ("rest", c.c_uint64 * 6)]
            info = Memory()
            info.length = c.sizeof(info)
            if c.windll.kernel32.GlobalMemoryStatusEx(c.byref(info)):
                return info.physical / (1<<30)
            return 0
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / (1<<30)
    except (OSError, AttributeError, ValueError):
        return 0

def cache_mib(gib):
    return 2 if gib < 9 else 8 if gib < 20 else 16
