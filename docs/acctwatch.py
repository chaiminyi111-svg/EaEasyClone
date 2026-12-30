# -*- coding: utf-8 -*-
"""MT5 重启后，赶在原版 EA 的 OnInit 授权判定前，把授权账号串 114895 改成当前账号 20063314。

用法: python acctwatch.py [timeout_s]

原理：原版 data 区（含「授权无效」串、sz=c000）偏移 0xb24 是字符串对象：
  0xb24 type=2 / 0xb28 len / 0xb2c UTF-16 "114895"
改成长度 8 的 "20063314"，授权判定 AccountLogin == 授权账号 即可通过。
同时把授权有效 flag（0xb3d0）、允许交易（0xb3a8）置 1 作为保险。

用 Toolhelp32 快照轮询进程，30ms 一次，尽量抢在 OnInit 之前。
"""
import ctypes, sys, time, struct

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

NEW = "20063314"
OLD = "114895"
NEEDLE = "授权无效".encode("utf-16le")
OLD_B = OLD.encode("utf-16le")


class PROCESSENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong), ("th32ProcessID", ctypes.c_ulong),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", ctypes.c_ulong),
                ("cntThreads", ctypes.c_ulong), ("th32ParentProcessID", ctypes.c_ulong),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", ctypes.c_ulong),
                ("szExeFile", ctypes.c_char * 260)]


def find_pid():
    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
    if snap == ctypes.c_void_p(-1).value or snap == -1:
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


def try_patch(pid):
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        return False
    try:
        for base, sz, prot, st in regions(h):
            if st != 0x1000 or sz > 0x200000 or sz < 0x8000:
                continue
            d = rd(h, base, sz)
            if not d or NEEDLE not in d:
                continue
            if len(d) < 0xb40:
                continue
            if d[0xb2c:0xb2c + 12] != OLD_B:
                continue
            ok1 = wr(h, base + 0xb28, struct.pack("<I", len(NEW)))
            ok2 = wr(h, base + 0xb2c, NEW.encode("utf-16le"))
            ok3 = wr(h, base + 0xb3d0, b"\x01")
            ok4 = wr(h, base + 0xb3a8, b"\x01")
            print("[acct] %x -> %s len=%d %s %s %s %s" % (base, NEW, len(NEW), ok1, ok2, ok3, ok4), flush=True)
            return True
        return False
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))


def main():
    timeout = int(sys.argv[1]) if len(sys.argv) > 1 else 120
    t0 = time.time()
    last = 0
    done = False
    while time.time() - t0 < timeout:
        pid = find_pid()
        if pid and pid != last:
            last = pid
            done = False
            print("pid %d" % pid, flush=True)
        if pid and not done:
            if try_patch(pid):
                done = True
        time.sleep(0.03)
    print("done", flush=True)


if __name__ == "__main__":
    main()
