# -*- coding: utf-8 -*-
"""定位并置位原版 EA 的授权全局变量。

授权变量在 data 区里的偏移每轮会变（初始化顺序不同），
但设置它们的代码是固定的字节序列：

    48 b8 <g_expire_ts>   49 b8 <g_days>   48 b9 <g_authorized>
    31 ff                 4c 89 30        41 89 10        c6 01 01
    xor edi,edi           mov [rax],r14   mov [r8],edx   mov byte [rcx],1

扫 code 区拿这三个绝对地址，再按相对关系推出：
    g_allow_trade = g_authorized - 0x28
    g_expired     = g_authorized - 0x27
    g_expire_ts   = g_authorized + 0x08
    g_days        = g_authorized + 0x10

用法: python licfix.py <pid> [days]
"""
import ctypes, struct, sys, time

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


TAIL = bytes.fromhex("31ff4c8930418910c60101")
TLEN = len(TAIL)
PREFIX = bytes.fromhex("48b8")
MID1 = bytes.fromhex("49b8")
MID2 = bytes.fromhex("48b9")


def scan(h, days=30):
    """返回 [(g_authorized, g_expire_ts, g_days), ...]"""
    found = []
    a = 0
    while a < 0x7FFFFFFF0000:
        m = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
            break
        if m.st == 0x1000 and m.sz <= 0x20000 and m.prot in (0x20, 0x40, 0x04, 0x02):
            buf = ctypes.create_string_buffer(m.sz)
            g = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h, ctypes.c_void_p(m.base), buf, m.sz, ctypes.byref(g)):
                data = buf.raw
                i = 0
                while True:
                    i = data.find(PREFIX, i)
                    if i < 0:
                        break
                    # 48 b8 X(8) 49 b8 Y(8) 48 b9 Z(8) TAIL
                    if i + 30 + TLEN <= len(data) and data[i + 10:i + 12] == MID1 and data[i + 20:i + 22] == MID2 \
                            and data[i + 30:i + 30 + TLEN] == TAIL:
                        exp = struct.unpack_from("<Q", data, i + 2)[0]
                        dys = struct.unpack_from("<Q", data, i + 12)[0]
                        auth = struct.unpack_from("<Q", data, i + 22)[0]
                        found.append((auth, exp, dys))
                    i += 2
        a = m.base + m.sz
    return found


def main():
    pid = int(sys.argv[1])
    days = int(sys.argv[2]) if len(sys.argv) > 2 else 30
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        print("OpenProcess failed")
        return
    sites = scan(h)
    if not sites:
        print("pattern not found (EA not loaded yet?)")
        return
    exp_ts = int(time.time()) + days * 86400
    seen = set()
    for auth, exp, dys in sites:
        if auth in seen:
            continue
        seen.add(auth)
        writes = [
            (auth, b"\x01", "g_authorized=1"),
            (exp, struct.pack("<q", exp_ts), "g_expire_ts=%d" % exp_ts),
            (dys, struct.pack("<I", days), "g_days=%d" % days),
            (auth - 0x28, b"\x01", "g_allow_trade=1"),
            (auth - 0x27, b"\x00", "g_expired=0"),
        ]
        print("site auth=%x exp=%x days=%x" % (auth, exp, dys))
        for addr, data, tag in writes:
            g = ctypes.c_size_t(0)
            ok = k32.WriteProcessMemory(h, ctypes.c_void_p(addr), data, len(data), ctypes.byref(g))
            print("   %-24s @%x -> %s" % (tag, addr, ok))


if __name__ == "__main__":
    main()
