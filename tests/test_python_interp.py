# SPDX-License-Identifier: GPL-2.0-only
import ctypes
import sys
from pathlib import Path

if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
    sys.exit("This test requires CPython 3.12")

capture = ctypes.PyDLL(str(Path(__file__).with_name("libcuwpy.so"))).python_capture
capture.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint]
capture.restype = ctypes.c_int


def level5():
    frame = sys._getframe()
    codes = []
    while frame:
        codes.append(id(frame.f_code))
        frame = frame.f_back
    assert codes[:5] == [id(fn.__code__) for fn in (level5, level4, level3, level2, level1)]
    return capture((ctypes.c_void_p * len(codes))(*codes), len(codes))


def level4():
    return level5()


def level3(_):
    return level4()


def level2():
    # A C-to-Python call puts a shim between two of the expected frames.
    return next(map(level3, [None]))


def level1():
    return level2()


rc = level1()
if not rc:
    print("PASS CPython 3.12 code objects and shim traversal")
sys.exit(rc)
