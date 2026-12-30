# -*- coding: utf-8 -*-
"""盯原版配对：等它爬到 15 档 → 出现 `多/空 保护 X手@Y 还差 Z` → 读出保护单手数。

用法: python pairwait.py <pid> <秒数>
每 5 秒：扫内存里的格式化面板串 + 读日志尾部的档位行。
"""
import ctypes, re, sys, time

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


import glob, os
LOGDIR = r"C:\Users\Administrator\AppData\Roaming\MetaQuotes\Terminal\D0E8209F77C8CF37AD8BF550E51FF075\MQL5\logs"

def logfile():
    files = sorted(glob.glob(os.path.join(LOGDIR, "*.log")), key=os.path.getmtime)
    return files[-1] if files else os.path.join(LOGDIR, "20261231.log")

PAT = {
    "保护": " 保护 ",
    "配对": "同向配对｜",
    "面板": "启动 ",
}
RX = [
    re.compile(r"(多|空) 保护 ([\d.]+)手@([\d.]+) 还差 ([\d.]+)"),
    re.compile(r"★ 同向配对｜(多|空) 第(\d+)轮｜顺向 ([\d.]+)｜保护单浮盈 ([-+\d.]+)｜带走 (\d+) 笔\(最远([\d.]+)美元,亏([\d.]+)\)｜净 ([-+\d.]+)｜剩 (\d+) 单"),
    re.compile(r"启动 (\d+) 档 · 触发 ([\d.]+) 美元 · 已配对 (\d+) 次"),
]


def scan(pid):
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    out = []
    a = 0
    while a < 0x7FFFFFFF0000:
        m = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
            break
        if m.st == 0x1000 and m.sz <= 0x800000 and m.prot in (0x04, 0x20, 0x40, 0x02):
            buf = ctypes.create_string_buffer(m.sz)
            g = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h, ctypes.c_void_p(m.base), buf, m.sz, ctypes.byref(g)):
                data = buf.raw
                for k, p in PAT.items():
                    e = p.encode("utf-16le")
                    pos = 0
                    while True:
                        j = data.find(e, pos)
                        if j < 0:
                            break
                        s = data[max(0, j - 60):j + 320].decode("utf-16le", "ignore")
                        for r in RX:
                            mm = r.search(s)
                            if mm:
                                out.append(mm.group(0))
                        pos = j + 2
        a = m.base + m.sz
    return out


def tail():
    LOG = logfile()
    try:
        with open(LOG, "rb") as f:
            raw = f.read()
        txt = raw.decode("utf-16-le", "ignore") if raw.count(b"\x00") > len(raw) // 4 else raw.decode("utf-8", "ignore")
        lines = txt.splitlines()[-40:]
    except Exception:
        return "", ""
    tier = ""
    for ln in lines:
        m = re.search(r"★ (多|空) 第(\d+)档 → ([\d.]+) 手", ln)
        if m:
            tier = "%s 第%s档 %s手" % (m.group(1), m.group(2), m.group(3))
    pair = ""
    for ln in lines:
        if "同向配对" in ln and "%s" not in ln:
            pair = ln.strip()
    return tier, pair


def main():
    pid = int(sys.argv[1])
    dur = int(sys.argv[2])
    seen = set()
    t0 = time.time()
    last = None
    while time.time() - t0 < dur:
        LOG = logfile()
        hits = scan(pid)
        for t in hits:
            if t not in seen:
                seen.add(t)
                print(time.strftime("%H:%M:%S"), "MEM:", t, flush=True)
        tier, pair = tail()
        cur = (tier, pair)
        if cur != last:
            last = cur
            print(time.strftime("%H:%M:%S"), "LOG:", tier, "|", pair, flush=True)
        time.sleep(5)
    print("done", len(seen), flush=True)


if __name__ == "__main__":
    main()


