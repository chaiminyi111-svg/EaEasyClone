# -*- coding: utf-8 -*-
"""极速补丁 watcher：只做 SIG 补丁，不碰 acct。

每轮：对每个 st==0x1000 且 sz<=0x400000 的 region 读整块，find SIG，把 0f84 改 NOP。
实测一轮 ~0.3s（677MB）。3 秒窗口够 10 轮。
"""
import ctypes, sys, time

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
        if m.st == 0x1000 and m.sz <= 0x400000:
            out.append((m.base, m.sz))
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


def tick(pid):
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        return 0
    n = 0
    try:
        for base, sz in regions(h):
            d = rd(h, base, sz)
            if not d:
                continue
            i = 0
            while True:
                i = d.find(SIG, i)
                if i < 0:
                    break
                off = i + 13
                if d[off:off + 2] == b"\x0f\x84":
                    if wr(h, base + off, b"\x90" * 6):
                        n += 1
                        print("%s [patch] %x" % (time.strftime("%H:%M:%S") + (".%03d" % (int(time.time() * 1000) % 1000)), base + off), flush=True)
                i += 1
        return n
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))


def main():
    timeout = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    t0 = time.time()
    last = 0
    total = 0
    while time.time() - t0 < timeout:
        pid = find_pid()
        if pid and pid != last:
            last = pid
            total = 0
            print("%s pid %d" % (time.strftime("%H:%M:%S") + (".%03d" % (int(time.time() * 1000) % 1000)), pid), flush=True)
        if pid and total < 2:
            n = tick(pid)
            total += n
        time.sleep(0.005)
    print("done total=%d" % total, flush=True)


if __name__ == "__main__":
    main()
