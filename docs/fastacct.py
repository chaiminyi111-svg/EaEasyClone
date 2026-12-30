# -*- coding: utf-8 -*-
"""极速版 2：不读整个 region，只在每个 region 的 0x1180 处读 16 字节看是不是「授权无效」。

原版 data 区特征：sz≈c000，+0x1180 = 「★ 授权无效｜...」串开头。
一旦命中：改 0xb28 len=8、0xb2c "20063314"、0xb3d0=1、0xb3a8=1。

每轮只做 N 次小读（1878 个 region * 16B），实测 <30ms。
轮询 5ms，抢在 EA OnInit 的授权判定（loaded 后 ~5.6 秒）之前。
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


def candidates(h):
    a, out = 0, []
    while a < 0x7FFFFFFF0000:
        m = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
            break
        if m.st == 0x1000 and 0x8000 <= m.sz <= 0x20000:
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
        return False
    try:
        for base, sz in candidates(h):
            head = rd(h, base + 0x1180, 16)
            if not head.startswith(NEEDLE):
                continue
            acct = rd(h, base + 0xb2c, 12)
            if acct != OLD_B:
                continue
            wr(h, base + 0xb28, struct.pack("<I", len(NEW)))
            wr(h, base + 0xb2c, NEW.encode("utf-16le"))
            wr(h, base + 0xb3d0, b"\x01")
            wr(h, base + 0xb3a8, b"\x01")
            print("%s [acct] %x" % (time.strftime("%H:%M:%S") + (".%03d" % (int(time.time() * 1000) % 1000)), base), flush=True)
            return True
        return False
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))


def main():
    timeout = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    t0 = time.time()
    last = 0
    done = False
    while time.time() - t0 < timeout:
        pid = find_pid()
        if pid and pid != last:
            last = pid
            done = False
            print("%s pid %d" % (time.strftime("%H:%M:%S") + (".%03d" % (int(time.time() * 1000) % 1000)), pid), flush=True)
        if pid and not done:
            if tick(pid):
                done = True
        time.sleep(0.005)
    print("done", flush=True)


if __name__ == "__main__":
    main()
