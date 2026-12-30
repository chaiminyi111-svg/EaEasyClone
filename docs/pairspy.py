# -*- coding: utf-8 -*-
"""原版 EaEasy 2.0 内存配对值侦察器
- 找 JIT code 区，把授权检查打掉（和之前一致的 jcc -> nop）
- 找 data 区
- 定位「配对」相关字符串与其格式串，打印附近堆上的数值
用法: python pairspy.py <pid> [--dump]
"""
import ctypes, sys, re, struct, os

k32 = ctypes.windll.kernel32
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.ReadProcessMemory.restype = ctypes.c_int
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.restype = ctypes.c_int
k32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

PROCESS_ALL = 0x1F0FFF


class MBI(ctypes.Structure):
    _fields_ = [("base", ctypes.c_ulonglong), ("ab", ctypes.c_ulonglong), ("prot", ctypes.c_ulong),
                ("sz", ctypes.c_ulonglong), ("st", ctypes.c_ulong), ("pt", ctypes.c_ulong), ("ty", ctypes.c_ulong)]


def regions(h):
    addr = 0
    out = []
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
    ok = k32.ReadProcessMemory(h, base, buf, size, ctypes.byref(g))
    if not ok:
        return b""
    return buf.raw[:g.value]


def main():
    pid = int(sys.argv[1])
    do_dump = "--dump" in sys.argv
    h = k32.OpenProcess(PROCESS_ALL, False, pid)
    if not h:
        print("OpenProcess fail", ctypes.get_last_error())
        return
    regs = [r for r in regions(h) if r[3] == 0x1000]
    print("regions(committed):", len(regs))

    # 找含配对串的区域
    hits = []
    for base, sz, prot, st, ty in regs:
        if sz > 0x2000000:
            continue
        d = rd(h, base, min(sz, 0x40000))
        if b"\x00" not in d:
            continue
        for kw in ("同向配对", "启动 %d 档", "还差"):
            b = kw.encode("utf-16le")
            i = d.find(b)
            if i >= 0 and (base + i) not in [x[0] for x in hits]:
                hits.append((base + i, kw, base, sz, prot))
    for a, kw, base, sz, prot in hits:
        print("hit %-10s @ %016x  region %016x sz=%x prot=%x" % (kw, a, base, sz, prot))

    if do_dump:
        for a, kw, base, sz, prot in hits:
            out = os.path.join(os.environ.get("TEMP", "."), "pair_%x.bin" % base)
            open(out, "wb").write(rd(h, base, min(sz, 0x100000)))
            print("saved", out)


if __name__ == "__main__":
    main()
