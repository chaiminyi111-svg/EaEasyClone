# -*- coding: utf-8 -*-
"""读原版 EA 数据区里的授权状态字节，确认补丁是否生效。
用法: python pairflags.py <pid>
"""
import ctypes, sys, struct

k32 = ctypes.windll.kernel32
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.ReadProcessMemory.restype = ctypes.c_int
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]


class MBI(ctypes.Structure):
    _fields_ = [("base", ctypes.c_ulonglong), ("ab", ctypes.c_ulonglong), ("prot", ctypes.c_ulong),
                ("sz", ctypes.c_ulonglong), ("st", ctypes.c_ulong), ("pt", ctypes.c_ulong), ("ty", ctypes.c_ulong)]


def regions(h):
    addr, out = 0, []
    while addr < 0x7FFFFFFF0000:
        m = MBI()
        if not k32.VirtualQueryEx(h, addr, ctypes.byref(m), ctypes.sizeof(m)):
            break
        out.append((m.base, m.sz, m.prot, m.st, m.ty))
        addr = m.base + m.sz
    return out


def rd(h, base, size):
    buf = ctypes.create_string_buffer(size)
    g = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, base, buf, size, ctypes.byref(g)):
        return b""
    return buf.raw[:g.value]


def main():
    h = k32.OpenProcess(0x1F0FFF, False, int(sys.argv[1]))
    pat = "启动 %d 档".encode("utf-16le")
    for base, sz, prot, st, ty in regions(h):
        if st != 0x1000 or sz > 0x400000:
            continue
        d = rd(h, base, sz)
        if pat not in d:
            continue
        print("DATA %016x sz=%x" % (base, sz))
        # 授权状态字节（之前记忆的偏移）：b3d0 flag / b3a8 allow / b3a9 expired
        for off, nm in ((0xb3d0, "auth_flag"), (0xb3a8, "allow_trade"), (0xb3a9, "expired"),
                        (0xb3d8, "expiry"), (0xb3e0, "days")):
            if off + 8 <= len(d):
                if off in (0xb3d8,):
                    print("   %s +%x = %d" % (nm, off, struct.unpack_from("<q", d, off)[0]))
                elif off == 0xb3e0:
                    print("   %s +%x = %d" % (nm, off, struct.unpack_from("<i", d, off)[0]))
                else:
                    print("   %s +%x = %d" % (nm, off, d[off]))
        # 也扫一下 0xb300..0xb500 里的字节
        print("   b3a0..b3f0:", d[0xb3a0:0xb3f0].hex())


if __name__ == "__main__":
    main()
