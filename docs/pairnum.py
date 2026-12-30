# -*- coding: utf-8 -*-
import struct, sys, os

for fn in sys.argv[1:]:
    d = open(fn, "rb").read()
    print("=====", os.path.basename(fn), len(d))
    # 找整数 3 附近的值 + 浮点 5.0 / 0.01
    for i in range(0, len(d) - 4, 4):
        v = struct.unpack_from("<i", d, i)[0]
        if v in (2, 3, 4):
            # 看它前后是不是有 5.0 / 0.01 的 double
            for j in range(max(0, i - 64), min(len(d) - 8, i + 64), 8):
                f = struct.unpack_from("<d", d, j)[0]
                if abs(f - 5.0) < 1e-9 or abs(f - 0.01) < 1e-12:
                    print("  int %d @+%x   double %.6f @+%x" % (v, i, f, j))
