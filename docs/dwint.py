# -*- coding: utf-8 -*-
"""通用 data 区 int 读写：自动定位原版 EA 的 data 基址（不写死，每轮会变）。

用法:
    python dwint.py <pid> <off_hex> [val|-1]
off 相对 data 基址；val >= 0 则写入。
"""
import ctypes, struct, sys

k32 = ctypes.windll.kernel32
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.ReadProcessMemory.restype = ctypes.c_int
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.restype = ctypes.c_int
k32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]


class MBI(ctypes.Structure):
    _fields_ = [("base", ctypes.c_ulonglong), ("ab", ctypes.c_ulonglong), ("prot", ctypes.c_ulong),
                ("sz", ctypes.c_ulonglong), ("st", ctypes.c_ulong), ("pt", ctypes.c_ulong), ("ty", ctypes.c_ulong)]


def find_data(h):
    """data 区 = sz 0xc000 且包含 授权无效 的原版数据区。"""
    needle = "授权无效".encode("utf-16le")
    a = 0
    while a < 0x7FFFFFFF0000:
        m = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
            break
        if m.st == 0x1000 and m.sz == 0xc000 and m.prot in (0x04, 0x20, 0x40, 0x02):
            buf = ctypes.create_string_buffer(m.sz)
            g = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h, ctypes.c_void_p(m.base), buf, m.sz, ctypes.byref(g)):
                if needle in buf.raw:
                    return m.base
        a = m.base + m.sz
    return None


def main():
    pid = int(sys.argv[1])
    off = int(sys.argv[2], 16)
    val = int(sys.argv[3]) if len(sys.argv) > 3 else -1
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    D = find_data(h)
    if not D:
        print("data region not found")
        return
    a = D + off
    b = ctypes.create_string_buffer(4)
    g = ctypes.c_size_t(0)
    k32.ReadProcessMemory(h, ctypes.c_void_p(a), b, 4, ctypes.byref(g))
    before = struct.unpack("<i", b.raw)[0]
    print("data=0x%x off=0x%x before=%d" % (D, off, before))
    if val >= 0:
        k32.WriteProcessMemory(h, ctypes.c_void_p(a), struct.pack("<i", val), 4, ctypes.byref(g))
        k32.ReadProcessMemory(h, ctypes.c_void_p(a), b, 4, ctypes.byref(g))
        print("after=%d" % struct.unpack("<i", b.raw)[0])


if __name__ == "__main__":
    main()
