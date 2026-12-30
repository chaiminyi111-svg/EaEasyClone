# -*- coding: utf-8 -*-
"""原版 EaEasy 2.0 授权解锁 + 配对阈值扫描

用法:
  python pairwatch.py <pid>            # 找 JIT code 区，打掉授权跳转，然后扫配对常量
  python pairwatch.py <pid> --noscan   # 只打补丁

原理: 原版 EX5 是加密的，但 JIT 后的代码在内存里是明文。
授权检查是一个条件跳转 (0f 84 xx xx xx xx)，把 6 字节 nop 掉即可放行。
（之前手工做过同一件事：SIG 488d8c2400010000ffd64084ff0f849300000048be，0f84 在偏移 13。）
"""
import ctypes, sys, struct

k32 = ctypes.windll.kernel32
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.ReadProcessMemory.restype = ctypes.c_int
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.restype = ctypes.c_int
k32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

SIG = bytes.fromhex("488d8c2400010000ffd64084ff0f849300000048be")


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


def wr(h, addr, data):
    g = ctypes.c_size_t(0)
    return bool(k32.WriteProcessMemory(h, addr, data, len(data), ctypes.byref(g)))


def main():
    pid = int(sys.argv[1])
    noscan = "--noscan" in sys.argv
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        print("OpenProcess fail")
        return
    regs = regions(h)

    # 1) 找 SIG 命中（授权跳转）
    hit = 0
    for base, sz, prot, st, ty in regs:
        if st != 0x1000 or sz > 0x400000:
            continue
        d = rd(h, base, sz)
        i = 0
        while True:
            i = d.find(SIG, i)
            if i < 0:
                break
            off = i + 13                      # 0f 84 的位置
            if d[off:off + 2] == b"\x0f\x84":
                ok = wr(h, base + off, b"\x90" * 6)
                print("patch %016x  %s" % (base + off, "OK" if ok else "FAIL"))
                hit += 1
            i += 1
    print("patches:", hit)

    if noscan:
        return

    # 2) 找配对字符串所在的 data 区，打印附近的 double/int 候选
    pats = {"启动档": "启动 %d 档".encode("utf-16le"), "保护手": "保护 %.2f手".encode("utf-16le")}
    for base, sz, prot, st, ty in regs:
        if st != 0x1000 or sz > 0x400000:
            continue
        d = rd(h, base, sz)
        if pats["启动档"] not in d:
            continue
        print("DATA %016x sz=%x" % (base, sz))
        for i in range(0, len(d) - 4, 4):
            v = struct.unpack_from("<i", d, i)[0]
            if v in (2, 3, 4):
                for j in range(max(0, i - 48), min(len(d) - 8, i + 48), 8):
                    f = struct.unpack_from("<d", d, j)[0]
                    if abs(f - 5.0) < 1e-9 or abs(f - 0.01) < 1e-12:
                        print("   int %d @+%x  dbl %.4f @+%x" % (v, i, f, j))


if __name__ == "__main__":
    main()
