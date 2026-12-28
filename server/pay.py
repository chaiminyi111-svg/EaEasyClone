# -*- coding: utf-8 -*-
"""
彩虹易支付 (epay) 兼容签名 / 下单 / 回调校验

环境变量：
  EPAY_PID          商户ID
  EPAY_KEY          商户密钥
  EPAY_URL          网关地址，如 https://pay.example.com
  EPAY_NOTIFY_URL   异步回调，如 https://lic.example.com/api/pay/notify
  EPAY_RETURN_URL   同步跳转，如 https://lic.example.com/order
"""
import os
import hmac
import hashlib
from urllib.parse import urlencode

PID = os.environ.get("EPAY_PID", "")
KEY = os.environ.get("EPAY_KEY", "")
GATEWAY = os.environ.get("EPAY_URL", "").rstrip("/")
NOTIFY_URL = os.environ.get("EPAY_NOTIFY_URL", "")
RETURN_URL = os.environ.get("EPAY_RETURN_URL", "")


def configured():
    return bool(PID and KEY and GATEWAY)


def sign(params, key=None):
    """易支付签名：参数按 key 升序拼接 k=v&... 末尾直接拼密钥，md5 小写"""
    key = key if key is not None else KEY
    items = sorted((k, str(v)) for k, v in params.items()
                   if k not in ("sign", "sign_type") and v not in (None, ""))
    raw = "&".join("%s=%s" % (k, v) for k, v in items) + key
    return hashlib.md5(raw.encode("utf-8")).hexdigest()


def verify(params):
    sig = (params.get("sign") or "").lower()
    if not sig:
        return False
    return hmac.compare_digest(sig, sign(params).lower())


def build_pay_url(out_trade_no, name, money, pay_type="alipay"):
    """拼出跳转支付的 URL（GET 方式提交到网关 /submit.php）"""
    p = {
        "pid": PID,
        "type": pay_type,
        "out_trade_no": out_trade_no,
        "notify_url": NOTIFY_URL,
        "return_url": RETURN_URL,
        "name": name,
        "money": "%.2f" % float(money),
    }
    p["sign"] = sign(p)
    p["sign_type"] = "MD5"
    return GATEWAY + "/submit.php?" + urlencode(p)
