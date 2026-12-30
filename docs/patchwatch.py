# -*- coding: utf-8 -*-
"""等 MT5 起来，立刻打掉的授权跳转 + 解锁授权标志字节。

用法: python patchwatch.py [timeout_s]

轮询 80ms 找 terminal64.exe 进程；一旦发现新 pid，立刻扫 JIT 区打补丁（0f85 跳转改 NOP）。
然后扫 data 区，把 auth_flag / allow_trade 置 1（如果存在）。
每打一次记录 pid/地址并继续盯着，直到超时（默认 180s）。
"""
import ctypes, sys, time, struct, subprocess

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


class MBI(ctypes.Structure):
    _fields_ = [("base", ctypes.c_ulonglong), ("ab", ctypes.c_ulonglong), ("prot", ctypes.c_ulong),
                ("sz", ctypes.c_ulonglong), ("st", ctypes.c_ulong), ("pt", ctypes.c_ulong), ("ty", ctypes.c_ulong)]


def regions(h):
    addr, out = 0, []
    while addr < 0x7FFFFFFF0000:
        m = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(m), ctypes.sizeof(m)):
            break
        out.append((m.base, m.sz, m.prot, m.st, m.ty))
        addr = m.base + m.sz
    return out


def rd(h, base, size):
    buf = ctypes.create_string_buffer(size)
    g = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(g)):
        return b""
    return buf.raw[:g.value]


def wr(h, addr, data):
    g = ctypes.c_size_t(0)
    return bool(k32.WriteProcessMemory(h, ctypes.c_void_p(addr), data, len(data), ctypes.byref(g)))


def patch(pid):
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        return 0
    try:
        hits = 0
        regs = regions(h)
        for base, sz, prot, st, ty in regs:
            if st != 0x1000 or sz > 0x400000:
                continue
            d = rd(h, base, sz)
            i = 0
            while True:
                i = d.find(SIG, i)
                if i < 0:
                    break
                off = i + 13
                if d[off:off + 2] == b"\x0f\x84":
                    if wr(h, base + off, b"\x90" * 6):
                        print("  [patch] %016x  %s" % (base + off, "OK"), flush=True)
                        hits += 1
                i += 1
        return hits
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))


def setflags(pid):
    """给两个 data 区的授权标志置 1（如果字节存在该模式）"""
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        return
    try:
        pat = "启动 %d 档".encode("utf-16le")
        for base, sz, prot, st, ty in regions(h):
            if st != 0x1000 or sz > 0x400000:
                continue
            d = rd(h, base, sz)
            if pat not in d:
                continue
            for off in (0xb3d0, 0xb3a8):
                if off < len(d) and d[off] == 0:
                    wr(h, base + off, b"\x01")
    finally:
        k32.CloseHandle(ctypes.c_void_p(h))


def find_pid():
    try:
        o = subprocess.check_output(
            ["powershell.exe", "-NoProfile", "-Command",
             "(Get-Process terminal64 -ErrorAction SilentlyContinue | Select-Object -First 1).Id"],
            text=True, timeout=10).strip()
        return int(o) if o.isdigit() else 0
    except Exception:
        return 0


def main():
    timeout = int(sys.argv[1]) if len(sys.argv) > 1 else 180
    t0 = time.time()
    last = 0
    while time.time() - t0 < timeout:
        pid = find_pid()
        if pid and pid != last:
            last = pid
            print("pid %d appeared" % pid, flush=True)
            for _ in range(60):
                n = patch(pid)
                if n:
                    print("  patched %d at once" % n, flush=True)
                    setflags(pid)
                    break
                time.sleep(0.08)
            else:
                print("  no SIG hit yet", flush=True)
        time.sleep(0.08)
        if pid == 0 and last:
            print("process gone (pid %d)" % last, flush=True)
            last = 0
    print("done", flush=True)


if __name__ == "__main__":
    main()
