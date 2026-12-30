# -*- coding: utf-8 -*-
"""强跑一次原版「同向配对」——绕过 §5.8 反汇编出来的闸门。

闸门（HandlePair, 0x116bbc6a1a0 起）:
    tiers = int(|[rax+0x3c] - [rax+0x24]| / 加单间距) + 1
    edx   = byte[flag] ? 15 : 0            <- flag = data+0x707a
    if tiers < edx: return
    if [rax] < 2: return
    if [rax+0x34] == 0: return
    if 配对触发 > xmm6: return             <- xmm6 = |现价 - [rax+0x24]|
          配对触発 = data+0x7080 (double, 原值 2.00)

把 flag 写 0 → edx=0，档数门恒真；把 配对触发 写 0.0 → 价差门恒真。
两处都是 data 区的字节/double，可直接写。

用法:
    python pairforce.py <pid>            # 打印当前值 + 预检是否够条件
    python pairforce.py <pid> on         # 打补丁 (flag=0, trig=0.0, 总开关=1, NOP 资金门)
    python pairforce.py <pid> off        # 还原 (flag=1, trig=2.0, 总开关=0, 代码复原)
    python pairforce.py <pid> show       # 只读
"""
import ctypes
import struct
import sys

k32 = ctypes.windll.kernel32
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.VirtualProtectEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]

# 配对总开关: [0x116bbc7b750] = 1 才进 HandlePair
PAIR_ENABLE = 0x116bbc7b750
# 资金门: jbe 0x116bbc6a8bc (6 字节), NOP 掉才收订单进数组
MONEY_GATE = 0x116bbc6a7a5
MONEY_GATE_ORIG = bytes.fromhex("0f8611010000")
MONEY_GATE_NOP = bytes.fromhex("909090909090")

# data 基址不写死：用授权字节签名（跟 licfix.py 同法）定位
TAIL = bytes.fromhex("31ff4c8930418910c60101")
PREFIX = bytes.fromhex("48b8")


class MBI(ctypes.Structure):
    _fields_ = [("base", ctypes.c_ulonglong), ("ab", ctypes.c_ulonglong), ("prot", ctypes.c_ulong),
                ("sz", ctypes.c_ulonglong), ("st", ctypes.c_ulong), ("pt", ctypes.c_ulong),
                ("ty", ctypes.c_ulong)]


def read(h, addr, n):
    buf = ctypes.create_string_buffer(n)
    g = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(g)):
        raise OSError("ReadProcessMemory %#x failed" % addr)
    return buf.raw[:g.value]


def write(h, addr, data):
    buf = ctypes.create_string_buffer(data, len(data))
    g = ctypes.c_size_t(0)
    if not k32.WriteProcessMemory(h, ctypes.c_void_p(addr), buf, len(data), ctypes.byref(g)):
        raise OSError("WriteProcessMemory %#x failed" % addr)
    return g.value


def find_data_base(h):
    """定位 data 区。

    首选：从「启动 %d 档」字符串描述符反推（字符串 → 描述符 → data 区的引用）。
    备选：扫 授权初始化字节序列拿 g_authorized 再 -0x73d0。
    两者都失败返回 None。
    """
    # 备选：授权字节签名
    a = 0
    cand = []
    while a < 0x7FFFFFFF0000:
        m = MBI()
        if not k32.VirtualQueryEx(h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
            break
        if m.st == 0x1000 and m.sz <= 0x200000 and m.prot in (0x20, 0x40, 0x04, 0x02):
            buf = ctypes.create_string_buffer(m.sz)
            g = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h, ctypes.c_void_p(m.base), buf, m.sz, ctypes.byref(g)):
                d = buf.raw
                i = d.find(PREFIX)
                while i >= 0:
                    j = d.find(TAIL, i)
                    if 0 <= j - i <= 64 and i + 10 <= len(d):
                        cand.append(struct.unpack_from("<Q", d, i + 2)[0])
                    i = d.find(PREFIX, i + 1)
        a = m.base + m.sz
    if cand:
        return cand[0] - 0x73d0, cand[0]
    return None, None


KNOWN_DATA = 0x116bbc74000   # pid 26456 本轮实测（重启后会变，脚本会用签名重扫）


def write_code(h, addr, data):
    """写代码页 (先 VirtualProtectEx 改 PAGE_EXECUTE_READWRITE)。"""
    old = ctypes.c_ulong()
    if not k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), 0x40, ctypes.byref(old)):
        raise OSError("VirtualProtectEx %#x failed" % addr)
    n = write(h, addr, data)
    k32.VirtualProtectEx(h, ctypes.c_void_p(addr), len(data), old.value, ctypes.byref(old))
    return n


def main():
    pid = int(sys.argv[1])
    mode = sys.argv[2].lower() if len(sys.argv) > 2 else "show"
    h = k32.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        raise SystemExit("OpenProcess failed")

    data, g_auth = find_data_base(h)
    if data is None or data <= 0x1000:
        print("签名扫描失败 → 用已知 data=%#x" % KNOWN_DATA)
        data = KNOWN_DATA
        g_auth = 0
    # 校验: 授权字节 + 面板 flag
    try:
        auth = read(h, data + 0x73d0, 1)[0]
    except OSError:
        raise SystemExit("data 基址不可读: %#x" % data)
    print("g_authorized = %#x  data = %#x  auth = %d" % (g_auth or 0, data, auth))

    FLAG = data + 0x707a
    TRIG = data + 0x7080
    flag = read(h, FLAG, 1)[0]
    trig = struct.unpack("<d", read(h, TRIG, 8))[0]
    print("flag(data+0x707a) = %d   trig(data+0x7080) = %.3f" % (flag, trig))
    print("flag=1 → 配对启动档 15；flag=0 → 门槛 0")

    if mode == "on":
        write(h, FLAG, b"\x00")
        write(h, TRIG, struct.pack("<d", 0.0))
        write(h, PAIR_ENABLE, struct.pack("<i", 1))
        write_code(h, MONEY_GATE, MONEY_GATE_NOP)
        print("PATCHED: flag=0, trig=0.0, pair_enable=1, money_gate NOP")
        print("  → 档数门/价差门/总开关/资金门 全部放通")
    elif mode == "off":
        write(h, FLAG, b"\x01")
        write(h, TRIG, struct.pack("<d", 2.0))
        write(h, PAIR_ENABLE, struct.pack("<i", 0))
        write_code(h, MONEY_GATE, MONEY_GATE_ORIG)
        print("RESTORED: flag=1, trig=2.0, pair_enable=0, money_gate jbe")
    else:
        print("(dry-run, 加 on/off)")

    flag = read(h, FLAG, 1)[0]
    trig = struct.unpack("<d", read(h, TRIG, 8))[0]
    en = struct.unpack("<i", read(h, PAIR_ENABLE, 4))[0]
    gate = read(h, MONEY_GATE, 6).hex()
    print("now: flag=%d trig=%.3f pair_enable=%d money_gate=%s" % (flag, trig, en, gate))


if __name__ == "__main__":
    main()
