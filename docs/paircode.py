# -*- coding: utf-8 -*-
"""在原版 EA 的 JIT 代码区里找「配对」相关的立即数：
在 code 区里搜 3 / 5.0 / 0.01 附近的指令，并检查是否靠近取字符串的 lea。
用法: python paircode.py <pid>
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
        if not k32.VirtualQueryEx(h, addr, ctypes.byref(m), ctypes.sizeof(m)): break
        out.append((m.base, m.sz, m.prot, m.st, m.ty)); addr = m.base + m.sz
    return out

def rd(h, base, size):
    buf = ctypes.create_string_buffer(size); g = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, base, buf, size, ctypes.byref(g)): return b""
    return buf.raw[:g.value]

def main():
    h = k32.OpenProcess(0x1F0FFF, False, int(sys.argv[1]))
    regs = [r for r in regions(h) if r[3] == 0x1000]
    # code 区 = 可执行且 RW
    news, execs = [], []
    for base, sz, prot, st, ty in regs:
        if prot == 0x40 or (prot & 0xF0) == 0x40:
            execs.append((base, sz, prot))
    print("exec regions:", len(execs))
    # 找 lea reg,[rip+disp] 引用 data 区里「启动 %d 档」地址
    targets = {}
    pat = "启动 %d 档".encode("utf-16le")
    for base, sz, prot, st, ty in regs:
        if sz > 0x2000000: continue
        d = rd(h, base, min(sz, 0x40000))
        i = d.find(pat)
        if i >= 0:
            targets[base + i] = "启动档"
            j = d.find("保护 %.2f手".encode("utf-16le"))
            if j >= 0: targets[base + j] = "保护手"
    print("string targets:", {hex(k): v for k, v in targets.items()})
    for base, sz, prot in execs:
        if sz > 0x400000: continue
        code = rd(h, base, sz)
        for k, nm in targets.items():
            # 找 48 8d ?? ?? ?? ?? ??  (lea rax,[rip+disp32]) 目标=k
            for i in range(len(code) - 7):
                if code[i] == 0x48 and code[i+1] == 0x8d and (code[i+2] & 0xC7) == 0x05:
                    disp = struct.unpack_from("<i", code, i+3)[0]
                    if base + i + 7 + disp == k:
                        print("  ref %s at %016x : %s" % (nm, base+i, code[i:i+12].hex()))

if __name__ == "__main__":
    main()
