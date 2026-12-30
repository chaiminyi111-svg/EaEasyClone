# -*- coding: utf-8 -*-
"""本地自测：免卡密按账号激活 + 订单下载链接"""
import os, sys, json, time, subprocess, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SRV = os.path.join(HERE, "..", "server")
sys.path.insert(0, SRV)
os.environ["EAEASY_DB"] = os.path.join(HERE, "t_acc.db")
os.environ["EAEASY_PORT"] = "8021"
os.environ["EAEASY_HOST"] = "127.0.0.1"

if os.path.exists(os.environ["EAEASY_DB"]):
    os.remove(os.environ["EAEASY_DB"])

import db
db.init()
keys = db.create_licenses("月卡", 30, 1, 1, "本地自测", account=20063314)
print("preset key:", keys[0], "bind_account:", db.find_license_by_account(20063314)["bind_account"])

p = subprocess.Popen([sys.executable, os.path.join(SRV, "app.py")],
                     env=dict(os.environ), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(2.5)


def post(path, obj):
    r = urllib.request.Request("http://127.0.0.1:8021" + path,
                               data=json.dumps(obj).encode(),
                               headers={"Content-Type": "application/json"})
    try:
        return json.loads(urllib.request.urlopen(r, timeout=10).read())
    except Exception as e:
        return {"_err": str(e)}


def get(path):
    try:
        return urllib.request.urlopen("http://127.0.0.1:8021" + path, timeout=10).read()
    except Exception as e:
        return b"_err:" + str(e).encode()


try:
    print("\n1) 空卡密 + 预设账号 ->",
          json.dumps(post("/api/v1/activate", {"key": "", "account": 20063314, "broker": "X",
                                                "terminal": "MT5", "machine": "TESTMACHINE0001"}),
                     ensure_ascii=False))
    print("2) 空卡密 + 没开通的账号 ->",
          json.dumps(post("/api/v1/activate", {"key": "", "account": 99999999, "machine": "M"}),
                     ensure_ascii=False))
    print("3) 填了卡密但账号不对 ->",
          json.dumps(post("/api/v1/activate", {"key": keys[0], "account": 11112222,
                                               "machine": "TESTMACHINE0001"}), ensure_ascii=False))
    print("4) 正确卡密 + 正确账号 ->",
          json.dumps(post("/api/v1/activate", {"key": keys[0], "account": 20063314,
                                               "machine": "TESTMACHINE0001"}), ensure_ascii=False))
    print("5) 通用卡密(无预设账号) + 任意账号 ->",
          json.dumps(post("/api/v1/activate", {"key": db.create_licenses("体验卡", 3, 1, 1, "通用")[0],
                                               "account": 77770001, "machine": "M2"}), ensure_ascii=False))
    print("6) /dl/ea ->", len(get("/dl/ea")), "bytes")
finally:
    p.terminate()
