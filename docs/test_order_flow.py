# -*- coding: utf-8 -*-
"""本地自测 2：订单发卡(预设账号) + 客户下载链接"""
import os, sys, json, time, subprocess, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SRV = os.path.join(HERE, "..", "server")
sys.path.insert(0, SRV)
os.environ["EAEASY_DB"] = os.path.join(HERE, "t_ord.db")
os.environ["EAEASY_PORT"] = "8022"
os.environ["EAEASY_HOST"] = "127.0.0.1"
if os.path.exists(os.environ["EAEASY_DB"]):
    os.remove(os.environ["EAEASY_DB"])

import db
db.init()
o = db.create_order(2, buyer="张三", contact="qq@x.com", pay_type="manual")
db.set_order_paid(o["out_trade_no"], trade_no="T1")
o2, st = db.deliver_order(o["out_trade_no"], "自测", account=20063314)
print("delivered:", st, o2["license_key"], "account:", o2["account"])

p = subprocess.Popen([sys.executable, os.path.join(SRV, "app.py")],
                     env=dict(os.environ), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(2.5)


def get(path):
    try:
        return urllib.request.urlopen("http://127.0.0.1:8022" + path, timeout=10).read()
    except Exception as e:
        return b"_err:" + str(e).encode()


try:
    no = o["out_trade_no"]
    print("api/order :", get("/api/order/%s?contact=qq@x.com" % no).decode())
    b = get("/dl/ea/" + no)
    print("dl/ea/%s : %d bytes, ex5=%s" % (no, len(b), b[:3] == b"EX5"))
    import urllib.request as _u
    _r = _u.urlopen("http://127.0.0.1:8022/dl/ea/" + no)
    print("dl filename :", _r.headers.get("Content-Disposition"))
    s = get("/dl/set/" + no).decode()
    print("dl/set/%s : %r" % (no, s))
finally:
    p.terminate()
