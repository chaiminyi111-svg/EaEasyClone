# -*- coding: utf-8 -*-
"""从原版 EA 的内存区里找「启动档 / 触发金额 / 保护单手数」三个常量。
先把 data 区整块 dump 下来，再在附近找浮点候选。
用法: python pairdump.py <pid>
"""
import ctypes, sys, struct, os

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
    pid = int(sys.argv[1])
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    regs = [r for r in regions(h) if r[3] == 0x1000]

    # 找到含 "启动 %d 档 · 触发 %.2f 美元 · 已配对 %d 次" 的 data 区
    pat = "启动 %d 档".encode("utf-16le")
    for base, sz, prot, st, ty in regs:
        if sz > 0x2000000:
            continue
        d = rd(h, base, min(sz, 0x40000))
        if pat in d:
            print("DATA region: %016x sz=%x prot=%x" % (base, sz, prot))
            out = os.path.join(os.environ.get("TEMP", "."), "pair_data_%x.bin" % base)
            full = rd(h, base, sz)
            open(out, "wb").write(full)
            print("saved", out, len(full))
            # 找 UTF-16 字符串，打印"启动/还差/触发"附近的字节偏移
            for kw in ("启动 %d 档", "还差", "保护 %.2f手", "同向配对"):
                i = full.find(kw.encode("utf-16le"))
                if i >= 0:
                    print("  %-12s @ +%x" % (kw, i))


if __name__ == "__main__":
    main()
