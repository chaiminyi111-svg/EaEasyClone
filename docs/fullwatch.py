# -*- coding: utf-8 -*-
"""MT5 重启后，抢在原版 EA 的 OnInit 授权判定之前：
  1) 打 JIT 授权跳转补丁（SIG 488d8c2400010000ffd64084ff0f849300000048be 的 0f84 -> NOP）
  2) 把 data 区授权账号 114895 -> 20063314（len 6 -> 8）
  3) 授权有效 flag(0xb3d0) / 允许交易(0xb3a8) 置 1

用法: python fullwatch.py [timeout_s]
用 Toolhelp32 轮询，30ms 一次。
"""
import ctypes, sys, time, struct


def ts():
    return time.strftime("%H:%M:%S") + (".%03d" % (int(time.time() * 1000) % 1000))

k32 = ctypes.windll.kernel32
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.ReadProcessMemory.restype = ctypes.c_int
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.restype = ctypes.c_int
k32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CloseHandle.argtypes = [ctypes.c_void_p]

SIG = bytes.fromhex("488d8c2400010000ffd64084ff0f849300000048be")
NEW = "20063314"
OLD_B = "114895".encode("utf-16le")
NEEDLE = "授权无效".encode("utf-16le")


class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong), ("th32ProcessID", ctypes.c_ulong),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", ctypes.c_ulong),
                ("cntThreads", ctypes.c_ulong), ("th32ParentProcessID", ctypes.c_ulong),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", ctypes.c_ulong),
                ("szExeFile", ctypes.c_char * 260)]


def find_pid():
    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
    if snap == -1:
        return 0
    try:
        pe = PROCESSENTRY32()
        pe.dwSize = ctypes.sizeof(pe)
        if k32.Process32First(snap, ctypes.byref(pe)):
            while True:
                if pe.szExeFile.lower() == b"terminal64.exe":
                    return pe.th32ProcessID
                if not k32.Process32Next(snap, ctypes.byref(pe)):
                    break
        return 0
    finally:
        k32.CloseHandle(ctypes.c_void_p(snap))


class MBI(ctypes.Structure):
    _fields_ = [("base", ctypes.c_ulonglong), ("ab", ctypes.c_ulonglong), ("prot", ctypes.c_ulong),
                ("sz", ctypes.c_ulonglong), ("st", ctypes.c_ulong), ("pt", ctypes.c_ulong), ("ty", ctypes.c_ulong)]


def regions(h):
    a, out = 0, []
    while a < 0x7FFFFFFF0000:
        m = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
            break
        out.append((m.base, m.sz, m.prot, m.st))
        a = m.base + m.sz
    return out


def rd(h, base, size):
    buf = ctypes.create_string_buffer(size)
    g = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(g)):
        return b""
    return buf.raw[:g.value]


def wr(h, base, data):
    g = ctypes.c_size_t(0)
    return bool(k32.WriteProcessMemory(h, ctypes.c_void_p(base), data, len(data), ctypes.byref(g)))


def do_patch(pid):
    """扫 SIG 打补丁 + 改账号 + 写 flag"""
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        return 0, 0
    npatch = 0
    nacct = 0
    try:
        for base, sz, prot, st in regions(h):
            if st != 0x1000 or sz > 0x400000:
                continue
            d = rd(h, base, sz)
            if not d:
                continue
            # 1) JIT 补丁
            i = 0
            while True:
                i = d.find(SIG, i)
                if i < 0:
                    break
                off = i + 13
                if d[off:off + 2] == b"\x0f\x84":
                    if wr(h, base + off, b"\x90" * 6):
                        npatch += 1
                i += 1
            # 2) 改授权账号（只在含「授权无效」的 data 区）
            if NEEDLE in d and len(d) > 0xb40 and d[0xb2c:0xb2c + 12] == OLD_B:
                wr(h, base + 0xb28, struct.pack("<I", len(NEW)))
                wr(h, base + 0xb2c, NEW.encode("utf-16le"))
                wr(h, base + 0xb3d0, b"\x01")
                wr(h, base + 0xb3a8, b"\x01")
                nacct += 1
                print("%s [acct] %x -> %s" % (ts(), base, NEW), flush=True)
            if npatch and not nacct:
                pass
        if npatch:
            print("%s [patch] %d" % (ts(), npatch), flush=True)
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))
    return npatch, nacct


def main():
    timeout = int(sys.argv[1]) if len(sys.argv) > 1 else 120
    t0 = time.time()
    last = 0
    seen_patch = 0
    seen_acct = 0
    while time.time() - t0 < timeout:
        pid = find_pid()
        if pid and pid != last:
            last = pid
            seen_patch = 0
            seen_acct = 0
            print("%s pid %d" % (ts(), pid), flush=True)
        if pid and (seen_patch < 2 or seen_acct < 1):
            np, na = do_patch(pid)
            seen_patch = max(seen_patch, np)
            seen_acct = max(seen_acct, na)
        time.sleep(0.03)
    print("done", flush=True)


if __name__ == "__main__":
    main()
