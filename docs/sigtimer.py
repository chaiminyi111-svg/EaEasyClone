# -*- coding: utf-8 -*-
"""时序探测：记录 SIG 第一次出现的时间（只扫 <=0x20000 的 region，快）。"""
import ctypes, sys, time

k32 = ctypes.windll.kernel32
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.ReadProcessMemory.restype = ctypes.c_int
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CloseHandle.argtypes = [ctypes.c_void_p]

SIG = bytes.fromhex("488d8c2400010000ffd64084ff0f849300000048be")


class PE32(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong), ("th32ProcessID", ctypes.c_ulong),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", ctypes.c_ulong),
                ("cntThreads", ctypes.c_ulong), ("th32ParentProcessID", ctypes.c_ulong),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", ctypes.c_ulong),
                ("szExeFile", ctypes.c_char * 260)]


def find_pid():
    s = k32.CreateToolhelp32Snapshot(2, 0)
    if s == -1:
        return 0
    try:
        p = PE32(); p.dwSize = ctypes.sizeof(p)
        if k32.Process32First(s, ctypes.byref(p)):
            while True:
                if p.szExeFile.lower() == b"terminal64.exe":
                    return p.th32ProcessID
                if not k32.Process32Next(s, ctypes.byref(p)):
                    break
    finally:
        k32.CloseHandle(ctypes.c_void_p(s))
    return 0


class MBI(ctypes.Structure):
    _fields_ = [("base", ctypes.c_ulonglong), ("ab", ctypes.c_ulonglong), ("prot", ctypes.c_ulong),
                ("sz", ctypes.c_ulonglong), ("st", ctypes.c_ulong), ("pt", ctypes.c_ulong), ("ty", ctypes.c_ulong)]


def now():
    return time.strftime("%H:%M:%S") + (".%03d" % (int(time.time() * 1000) % 1000))


def scan(pid):
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        return []
    hits = []
    try:
        a = 0
        while a < 0x7FFFFFFF0000:
            m = MBI()
            if not k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
                break
            if m.st == 0x1000 and m.sz <= 0x20000:
                buf = ctypes.create_string_buffer(m.sz)
                g = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(m.base), buf, m.sz, ctypes.byref(g)):
                    i = buf.raw.find(SIG)
                    if i >= 0:
                        hits.append(m.base + i)
            a = m.base + m.sz
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))
    return hits


def main():
    timeout = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    t0 = time.time()
    seen = set()
    while time.time() - t0 < timeout:
        pid = find_pid()
        if pid:
            for h in scan(pid):
                if h not in seen:
                    seen.add(h)
                    print("%s FIRST SIG at %x" % (now(), h), flush=True)
        time.sleep(0.02)
    print("end", flush=True)


if __name__ == "__main__":
    main()
