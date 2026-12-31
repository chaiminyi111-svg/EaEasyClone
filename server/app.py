# -*- coding: utf-8 -*-
"""
ailis 授权后台 — 纯标准库 HTTP 服务
  对外 API（EA 调用）:  /api/v1/activate  /api/v1/heartbeat  /api/v1/ping
  管理 API（网页调用）: /api/admin/*
  管理页面:            /admin
启动:  python app.py            (默认 0.0.0.0:8000)
环境变量: AILIS_SECRET / AILIS_HOST / AILIS_PORT / AILIS_ADMIN_USER / AILIS_ADMIN_PASS / AILIS_DB
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json
import time
import hmac
import base64
import hashlib
import secrets
import threading
import traceback
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

import db
import pay

HOST = os.environ.get("AILIS_HOST", os.environ.get("EAEASY_HOST", "127.0.0.1"))
PORT = int(os.environ.get("AILIS_PORT", os.environ.get("EAEASY_PORT", "8000")))

# 离线授权签名密钥（必须与 EA 里的 LIC_SECRET 一致）
LIC_SECRET = os.environ.get("AILIS_LIC_SECRET", os.environ.get("EAEASY_LIC_SECRET", "ailis-Offline-2026-9f3a1c7b"))


def _lic_sig(account, exp):
    """离线授权签名 = HMAC-SHA256("账号|到期", LIC_SECRET) 前 16 位 hex"""
    msg = "%d|%d" % (int(account), int(exp))
    return hmac.new(LIC_SECRET.encode("utf-8"), msg.encode("utf-8"),
                    hashlib.sha256).hexdigest()[:16]


def _dl_token(account):
    """按账号下载链接的 token（防止随便扫账号拿文件）"""
    msg = "dl|%d" % int(account)
    return hmac.new(LIC_SECRET.encode("utf-8"), msg.encode("utf-8"),
                    hashlib.sha256).hexdigest()[:16]


def _load_secret():
    """密钥：优先环境变量；否则本地随机生成并落盘（绝不使用硬编码默认值）"""
    env = os.environ.get("AILIS_SECRET", os.environ.get("EAEASY_SECRET", ""))
    if len(env) >= 16:
        return env.encode()
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret.key")
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as f:
            s = f.read().strip()
        if len(s) >= 16:
            return s.encode()
    s = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as f:
        f.write(s)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    print("[security] 已生成随机签名密钥 -> %s" % path)
    return s.encode()


SECRET = _load_secret()
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
ADMIN_TTL = 12 * 3600
ROLE_RANK = {"viewer": 1, "admin": 2, "owner": 3}

db.init()

# --------------------------------------------------------------------------
# 签名 / token
# --------------------------------------------------------------------------
def _b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sign(body):
    return _b64e(hmac.new(SECRET, body.encode(), hashlib.sha256).digest())


def make_license_token(lid, account, exp, iat):
    body = _b64e(json.dumps({"lid": lid, "acc": account, "exp": exp, "iat": iat},
                            separators=(",", ":")).encode())
    return "v1." + body + "." + _sign(body)


def parse_license_token(tok):
    try:
        v, body, sig = tok.split(".")
        if v != "v1":
            return None
        if not hmac.compare_digest(sig, _sign(body)):
            return None
        return json.loads(_b64d(body))
    except Exception:
        return None


def make_admin_token(user):
    body = _b64e(json.dumps({"u": user, "exp": int(time.time()) + ADMIN_TTL,
                             "v": db.admin_version(user)},
                            separators=(",", ":")).encode())
    return "a1." + body + "." + _sign(body)


def parse_admin_token(tok):
    try:
        v, body, sig = tok.split(".")
        if v != "a1" or not hmac.compare_digest(sig, _sign(body)):
            return None
        p = json.loads(_b64d(body))
        return p if p["exp"] > time.time() else None
    except Exception:
        return None


# --------------------------------------------------------------------------
# 限流（内存，按 IP）
# --------------------------------------------------------------------------
_rl = {}
_rl_lock = threading.Lock()


def rate_ok(ip, bucket, limit, window):
    now = time.time()
    with _rl_lock:
        arr = [t for t in _rl.get((ip, bucket), []) if now - t < window]
        if len(arr) >= limit:
            _rl[(ip, bucket)] = arr
            return False
        arr.append(now)
        _rl[(ip, bucket)] = arr
        return True


def page_args(q):
    try:
        page = max(1, int(q.get("page", ["1"])[0]))
    except Exception:
        page = 1
    try:
        size = min(200, max(1, int(q.get("size", ["50"])[0])))
    except Exception:
        size = 50
    return page, size


def days_left(exp):
    if exp == 0:
        return 99999
    return max(0, int((exp - time.time()) // 86400) + (1 if exp > time.time() else 0))


# --------------------------------------------------------------------------
# Handler
# --------------------------------------------------------------------------
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30
    server_version = "LicenseServer"
    sys_version = ""

    # ---------- 基础 ----------
    def log_message(self, fmt, *a):
        print("[%s] %s %s" % (time.strftime("%H:%M:%S"), self.address_string(), fmt % a))

    def ip(self):
        """只有直连方是本地反代时才信任 X-Forwarded-For，否则用 socket 地址（防伪造绕过限流）"""
        peer = self.client_address[0]
        if peer in ("127.0.0.1", "::1"):
            xf = self.headers.get("X-Forwarded-For")
            if xf:
                return xf.split(",")[0].strip()
        return peer

    def _send(self, code, body: bytes, ctype="application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if ctype.startswith("text/html"):
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                             "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                             "frame-ancestors 'none'; base-uri 'none'")
        origin = os.environ.get("AILIS_ALLOW_ORIGIN", os.environ.get("EAEASY_ALLOW_ORIGIN", ""))
        if origin and self.headers.get("Origin") == origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header("Vary", "Origin")
        for k, v in getattr(self, "_extra", []):
            self.send_header(k, v)
        self._extra = []
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def j(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode())

    def body_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0") or 0)
            if n < 0 or n > 65536:
                return {}
            raw = self.rfile.read(n) if n else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return {}

    def _set_cookie(self, name, value, max_age):
        if not hasattr(self, "_extra"):
            self._extra = []
        secure = "; Secure" if os.environ.get("AILIS_COOKIE_SECURE", os.environ.get("EAEASY_COOKIE_SECURE", "")) == "1" else ""
        self._extra.append(("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s"
                            % (name, value, max_age, secure)))

    def _cookie(self, name):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def admin_user(self):
        tok = ""
        a = self.headers.get("Authorization", "")
        if a.startswith("Bearer "):
            tok = a[7:]
        if not tok:
            tok = self._cookie("eae_sid")
        if tok:
            p = parse_admin_token(tok)
            if p and p.get("v") == db.admin_version(p["u"]):
                return p["u"]
        return None

    def require_admin(self, csrf=False, min_role="viewer"):
        u = self.admin_user()
        if not u:
            self.j({"ok": False, "code": "UNAUTHORIZED", "message": "请先登录"}, 401)
            return None
        info = db.get_admin(u)
        if not info or not info["active"]:
            self.j({"ok": False, "code": "UNAUTHORIZED", "message": "账号已停用"}, 401)
            return None
        if ROLE_RANK.get(info["role"], 0) < ROLE_RANK.get(min_role, 1):
            self.j({"ok": False, "code": "FORBIDDEN", "message": "权限不足（需要 %s）" % min_role}, 403)
            return None
        if csrf and self.command in ("POST", "DELETE") and self.headers.get("X-CSRF") != "1":
            self.j({"ok": False, "code": "CSRF", "message": "缺少 X-CSRF 头"}, 403)
            return None
        return u

    # ---------- 路由 ----------
    def do_OPTIONS(self):
        self._send(204, b"")

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        try:
            if p == "/":
                self.send_response(302)
                self.send_header("Location", "/admin")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if p == "/admin" or p == "/admin/":
                return self.serve_file("index.html", "text/html; charset=utf-8")
            if p == "/buy":
                return self.serve_file("buy.html", "text/html; charset=utf-8")
            if p == "/calc":
                return self.serve_file("calc.html", "text/html; charset=utf-8")
            if p == "/order" or p.startswith("/order/"):
                return self.serve_file("order.html", "text/html; charset=utf-8")
            if p == "/api/products":
                return self.j({"ok": True, "data": db.list_products(),
                               "pay_configured": pay.configured()})
            if p == "/api/pay/notify":
                return self.api_pay_notify()
            m = re.match(r"^/api/order/([A-Za-z0-9]+)$", p)
            if m:
                o = db.get_order(m.group(1))
                if not o:
                    return self.j({"ok": False, "code": "ORDER_NOT_FOUND"}, 404)
                q = parse_qs(u.query)
                contact = (q.get("contact", [""])[0] or "").strip().lower()
                ok_c = bool(contact) and contact == (o["contact"] or "").strip().lower()
                return self.j({"ok": True, "data": {
                    "out_trade_no": o["out_trade_no"], "plan": o["plan"], "days": o["days"],
                    "amount": o["amount"], "status": o["status"],
                    "license_key": o["license_key"] if ok_c else "",
                    "need_contact": bool(o["license_key"]) and not ok_c,
                    "account": int(o.get("account") or 0),
                    "dl_ea": "/dl/ea/" + o["out_trade_no"],
                    "dl_set": "/dl/set/" + o["out_trade_no"],
                    "created_at": o["created_at"], "paid_at": o["paid_at"]}})
            if p == "/api/admin/orders":
                if not self.require_admin():
                    return
                q = parse_qs(u.query)
                pg, sz = page_args(q)
                return self.j({"ok": True, "data": db.list_orders(
                    q.get("status", [""])[0], q.get("q", [""])[0], pg, sz)})
            if p == "/api/admin/orderstats":
                if not self.require_admin():
                    return
                return self.j({"ok": True, "data": db.order_stats()})
            if p == "/api/admin/me":
                u = self.require_admin()
                if not u:
                    return
                info = db.get_admin(u) or {}
                return self.j({"ok": True, "username": u, "role": info.get("role", "viewer")})
            if p == "/api/admin/products":
                if not self.require_admin():
                    return
                return self.j({"ok": True, "data": db.list_products(active_only=False)})
            if p == "/api/admin/users":
                if not self.require_admin(min_role="owner"):
                    return
                return self.j({"ok": True, "data": db.list_admins()})
            if p == "/dl/ea":
                return self.serve_download("ailis.ex5", "ailis.ex5")
            m = re.match(r"^/dl/acct/(\d+)$", p)
            if m:
                acct = int(m.group(1))
                tok = (parse_qs(u.query).get("t") or [""])[0]
                if tok != _dl_token(acct):
                    return self.j({"ok": False, "code": "BAD_TOKEN",
                                   "message": "下载链接无效，请向客服要新的链接"}, 403)
                lic = db.find_license_by_account(acct)
                if not lic:
                    return self.j({"ok": False, "code": "NO_LICENSE",
                                   "message": "该账号未开通授权"}, 404)
                exp = lic["expires_at"]
                if exp is None:
                    exp = 0 if lic["days"] == 0 else int(lic["created_at"]) + int(lic["days"]) * 86400
                nm = "ailis_%d_%d_%s.ex5" % (acct, exp, _lic_sig(acct, exp))
                # 浏览器打开 → 给一个落地页；?d=1 或非浏览器 → 直推文件
                qs = parse_qs(u.query)
                if "d" not in qs and "text/html" in (self.headers.get("Accept") or ""):
                    exp_txt = "永久" if exp == 0 else time.strftime("%Y-%m-%d", time.localtime(exp))
                    left = "永久" if exp == 0 else "%d 天" % max(0, (exp - int(time.time())) // 86400)
                    dl = "/dl/acct/%d?t=%s&d=1" % (acct, tok)
                    body = ("<!doctype html><meta charset=utf-8>"
                            "<title>ailis 下载</title>"
                            "<style>body{font:16px/1.7 -apple-system,'Microsoft YaHei',sans-serif;"
                            "max-width:620px;margin:40px auto;padding:0 20px;color:#111}"
                            "a.big{display:block;text-align:center;padding:16px;background:#2563eb;color:#fff;"
                            "text-decoration:none;border-radius:10px;font-size:18px;margin:22px 0}"
                            "code{background:#f2f4f8;padding:2px 6px;border-radius:4px}"
                            ".warn{background:#fff7e6;border-left:4px solid #f59e0b;padding:12px 14px;"
                            "border-radius:6px;margin:18px 0}ol{padding-left:22px}</style>"
                            "<h2>ailis 1.0 授权已开通</h2>"
                            "<p>账号 <b>%d</b>｜到期 <b>%s</b>｜剩余 <b>%s</b></p>"
                            "<a class=big href='%s'>⬇ 下载 EA（离线授权·零配置）</a>"
                            "<p style='color:#666'>文件名：<code>%s</code></p>"
                            "<ol><li>把下载的 .ex5 放到 MT5 的 <code>MQL5\\Experts\\</code> 文件夹</li>"
                            "<li>Ctrl+N 导航器 → 右键刷新 → 把它拖到 XAUUSD 图表上</li>"
                            "<li>参数一个都不用填，直接点确定；确认顶部「算法交易」是绿色</li></ol>"
                            "<div class=warn>⚠ <b>不要重命名这个 .ex5 文件</b>——文件名就是授权。"
                            "浏览器重复下载自动加的 (1) 不影响。<br>"
                            "无需联网、无需加 WebRequest 白名单。</div>") % (acct, exp_txt, left, dl, nm)
                    b = body.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
                    return
                return self.serve_download("ailis.ex5", nm)

            m = re.match(r"^/dl/ea/([A-Za-z0-9]+)$", p)
            if m:
                o = db.get_order(m.group(1))
                if not o:
                    return self.j({"ok": False, "code": "ORDER_NOT_FOUND"}, 404)
                acct = int(o.get("account") or 0)
                nm = "ailis.ex5"
                if acct and o.get("license_key"):
                    lic = db.get_license_by_key(o["license_key"])
                    if lic:
                        exp = lic["expires_at"]
                        if exp is None:
                            # 未激活的授权：到期时间 = 开卡时间 + 天数（不写库，保持可重复下载一致）
                            exp = 0 if lic["days"] == 0 else int(lic["created_at"]) + int(lic["days"]) * 86400
                        nm = "ailis_%d_%d_%s.ex5" % (acct, exp, _lic_sig(acct, exp))
                return self.serve_download("ailis.ex5", nm)
            m = re.match(r"^/dl/set/([A-Za-z0-9]+)$", p)
            if m:
                o = db.get_order(m.group(1))
                if not o or not o["license_key"]:
                    return self.j({"ok": False, "code": "NOT_READY"}, 404)
                base = os.environ.get("AILIS_PUBLIC_URL", os.environ.get("EAEASY_PUBLIC_URL")) or (
                    "https://" + (self.headers.get("Host") or "dajiao.cc.cd:8010"))
                txt = ("InpKey=%s\r\nInpServer=%s\r\n" % (o["license_key"], base.rstrip("/")))
                self._extra = [("Content-Disposition",
                                'attachment; filename="ailis_%s.set"' % (o["account"] or o["out_trade_no"]))]
                return self._send(200, txt.encode("utf-8"), "application/octet-stream")
            if p == "/api/v1/version":
                vj = {"ok": True, "version": "1.0", "note": ""}
                try:
                    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "version.json"), "r", encoding="utf-8") as f:
                        vj.update(json.load(f))
                except Exception:
                    pass
                try:
                    import hashlib
                    eap = os.path.join(STATIC_DIR, "ailis.ex5")
                    with open(eap, "rb") as f:
                        vj["md5"] = hashlib.md5(f.read()).hexdigest()
                    vj["size"] = os.path.getsize(eap)
                except Exception:
                    pass
                vj["url"] = "/dl/ea"
                return self.j(vj)
            if p.startswith("/static/"):
                fn = os.path.basename(p)
                ct = "text/html; charset=utf-8" if fn.endswith(".html") else \
                     "application/javascript; charset=utf-8" if fn.endswith(".js") else \
                     "text/css; charset=utf-8" if fn.endswith(".css") else "application/octet-stream"
                return self.serve_file(fn, ct)
            if p == "/api/v1/ping":
                return self.j({"ok": True, "server_time": int(time.time()),
                               "name": "ailis License Server", "version": "1.0"})
            if p == "/api/admin/stats":
                if not self.require_admin():
                    return
                return self.j({"ok": True, "data": db.stats()})
            if p == "/api/admin/licenses":
                if not self.require_admin():
                    return
                q = parse_qs(u.query)
                pg, sz = page_args(q)
                r = db.list_licenses(q.get("q", [""])[0], q.get("status", [""])[0], pg, sz)
                for it in r.get("items", []):
                    if it.get("bind_account"):
                        it["dl_url"] = "/dl/acct/%d?t=%s" % (it["bind_account"],
                                                             _dl_token(it["bind_account"]))
                return self.j({"ok": True, "data": r})
            if p == "/api/admin/events":
                if not self.require_admin():
                    return
                q = parse_qs(u.query)
                return self.j({"ok": True, "data": db.list_events(int(q.get("limit", ["100"])[0]))})
            self.j({"ok": False, "code": "NOT_FOUND"}, 404)
        except Exception:
            traceback.print_exc()
            self.j({"ok": False, "code": "SERVER_ERROR"}, 500)

    def do_DELETE(self):
        p = urlparse(self.path).path
        m = re.match(r"^/api/admin/licenses/(\d+)$", p)
        if not m:
            return self.j({"ok": False, "code": "NOT_FOUND"}, 404)
        if not self.require_admin(csrf=True, min_role="admin"):
            return
        db.delete_license(int(m.group(1)))
        return self.j({"ok": True})

    def do_POST(self):
        p = urlparse(self.path).path
        try:
            if p == "/api/v1/activate":
                return self.api_activate()
            if p == "/api/v1/heartbeat":
                return self.api_heartbeat()
            if p == "/api/pay/create":
                return self.api_pay_create()
            if p == "/api/pay/notify":
                return self.api_pay_notify()
            m = re.match(r"^/api/admin/orders/([A-Za-z0-9]+)/deliver$", p)
            if m:
                return self.api_admin_order_deliver(m.group(1))
            if p == "/api/admin/login":
                return self.api_admin_login()
            if p == "/api/admin/changepw":
                return self.api_admin_changepw()
            if p == "/api/admin/users":
                return self.api_admin_user_create()
            if p == "/api/admin/products":
                return self.api_admin_product_save()
            m = re.match(r"^/api/admin/users/([A-Za-z0-9_.\-]+)/(role|active|resetpw|del)$", p)
            if m:
                return self.api_admin_user_action(m.group(1), m.group(2))
            if p == "/api/admin/logout":
                return self.api_admin_logout()
            if p == "/api/admin/licenses":
                return self.api_create_licenses()
            m = re.match(r"^/api/admin/licenses/(\d+)/(revoke|restore|extend|unbind)$", p)
            if m:
                return self.api_license_action(int(m.group(1)), m.group(2))
            self.j({"ok": False, "code": "NOT_FOUND"}, 404)
        except Exception:
            traceback.print_exc()
            self.j({"ok": False, "code": "SERVER_ERROR"}, 500)

    # ---------- 静态文件 ----------
    def serve_download(self, fn, dlname):
        fp = os.path.join(STATIC_DIR, fn)
        if not os.path.isfile(fp):
            return self.j({"ok": False, "code": "NOT_FOUND"}, 404)
        with open(fp, "rb") as f:
            data = f.read()
        if not hasattr(self, "_extra"):
            self._extra = []
        self._extra.append(("Content-Disposition", 'attachment; filename="%s"' % dlname))
        self._send(200, data, "application/octet-stream")

    def serve_file(self, fn, ctype):
        fp = os.path.join(STATIC_DIR, fn)
        if not os.path.isfile(fp):
            return self.j({"ok": False, "code": "NOT_FOUND"}, 404)
        with open(fp, "rb") as f:
            data = f.read()
        self._send(200, data, ctype)

    # ---------- EA 接口 ----------
    def api_activate(self):
        ip = self.ip()
        if not rate_ok(ip, "activate", 30, 60):
            return self.j({"ok": False, "code": "RATE_LIMIT", "message": "请求过于频繁"}, 429)
        d = self.body_json()
        key = str(d.get("key", "")).strip().upper()
        if key in ("AUTO", "-", "0", "NONE"):
            key = ""
        try:
            account = int(d.get("account", 0))
        except Exception:
            account = 0
        if account <= 0:
            return self.j({"ok": False, "code": "BAD_REQUEST", "message": "缺少 account"})

        if key:
            lic = db.get_license_by_key(key)
            if not lic:
                db.add_event("activate_fail", None, account, "卡密不存在: " + key, ip)
                return self.j({"ok": False, "code": "KEY_NOT_FOUND", "message": "卡密不存在"})
            ba = int(lic.get("bind_account") or 0)
            if ba and ba != account:
                db.add_event("activate_fail", lic["id"], account,
                             "卡密指定账号 %s，本次账号 %s" % (ba, account), ip)
                return self.j({"ok": False, "code": "BOUND_OTHER",
                               "message": "该卡密已指定账号 %s" % ba})
        else:
            # 免卡密：按账号找预设授权
            lic = db.find_license_by_account(account)
            if not lic:
                db.add_event("activate_fail", None, account, "该账号未开通授权", ip)
                return self.j({"ok": False, "code": "NO_LICENSE",
                               "message": "该账号未开通授权，请把账号发给客服开通"})
        if lic["status"] == "revoked":
            db.add_event("activate_fail", lic["id"], account, "卡密已撤销", ip)
            return self.j({"ok": False, "code": "REVOKED", "message": "卡密已被撤销"})

        now = int(time.time())
        # 首次激活 → 开始计时
        if lic["expires_at"] is None:
            exp = 0 if lic["days"] == 0 else now + lic["days"] * 86400
            db.set_expires(lic["id"], exp)
            lic["expires_at"] = exp
        exp = lic["expires_at"]

        if exp not in (0, None) and exp <= now:
            db.add_event("activate_fail", lic["id"], account, "已过期", ip)
            return self.j({"ok": False, "code": "EXPIRED", "message": "授权已过期"})

        # 机器码校验（防同一账号多机共享）
        machine = str(d.get("machine", ""))[:64].strip().upper()
        if machine:
            if (not db.machine_bound(lic["id"], machine)
                    and db.count_machines(lic["id"]) >= int(lic.get("max_machines") or 1)):
                db.add_event("activate_fail", lic["id"], account, "设备数超限 " + machine, ip)
                return self.j({"ok": False, "code": "MACHINE_LIMIT",
                               "message": "该卡密已绑定其他设备，请联系客服解绑"})

        # 绑定校验
        b = db.get_binding(lic["id"], account)
        if not b:
            if db.count_bindings(lic["id"]) >= lic["max_accounts"]:
                db.add_event("activate_fail", lic["id"], account, "账号数超限", ip)
                return self.j({"ok": False, "code": "BOUND_OTHER",
                               "message": "该卡密已绑定其他账号"})
            db.add_binding(lic["id"], account, d.get("broker", ""), d.get("terminal", ""), ip, machine)
        else:
            db.touch_binding(lic["id"], account, ip, machine)

        tok = make_license_token(lic["id"], account, exp, now)
        db.add_event("activate", lic["id"], account, "激活成功 plan=%s" % lic["plan"], ip)
        return self.j({"ok": True, "token": tok, "expires_at": exp,
                       "days_left": days_left(exp), "plan": lic["plan"],
                       "server_time": now})

    def api_heartbeat(self):
        ip = self.ip()
        if not rate_ok(ip, "hb", 120, 60):
            return self.j({"ok": False, "code": "RATE_LIMIT"}, 429)
        d = self.body_json()
        tok = str(d.get("token", ""))
        try:
            account = int(d.get("account", 0))
        except Exception:
            account = 0
        p = parse_license_token(tok)
        if not p or p["acc"] != account:
            return self.j({"ok": False, "code": "BAD_TOKEN", "message": "令牌无效"})
        lic = db.get_license(p["lid"])
        if not lic:
            return self.j({"ok": False, "code": "KEY_NOT_FOUND"})
        if lic["status"] == "revoked":
            return self.j({"ok": False, "code": "REVOKED", "message": "卡密已被撤销"})
        now = int(time.time())
        exp = lic["expires_at"]
        if exp is None:
            return self.j({"ok": False, "code": "EXPIRED"})
        if exp not in (0,) and exp <= now:
            db.add_event("expired", lic["id"], account, "心跳发现已过期", ip)
            return self.j({"ok": False, "code": "EXPIRED", "message": "授权已过期"})
        db.touch_binding(lic["id"], account, ip)
        return self.j({"ok": True, "expires_at": exp, "days_left": days_left(exp),
                       "server_time": now, "plan": lic["plan"]})

    # ---------- 支付 / 自动发卡 ----------
    def api_pay_create(self):
        if not rate_ok(self.ip(), "paycreate", 10, 60):
            return self.j({"ok": False, "code": "RATE_LIMIT", "message": "下单过于频繁"}, 429)
        d = self.body_json()
        try:
            pid = int(d.get("product_id", 0))
        except Exception:
            pid = 0
        p = db.get_product(pid)
        if not p or not p["active"]:
            return self.j({"ok": False, "code": "NO_PRODUCT", "message": "商品不存在"}, 400)
        contact = str(d.get("contact", ""))[:120].strip()
        buyer = str(d.get("buyer", ""))[:120].strip()
        ptype = str(d.get("pay_type", "alipay"))[:16]
        o = db.create_order(pid, buyer, contact, ptype)
        pay_url = ""
        if pay.configured():
            pay_url = pay.build_pay_url(o["out_trade_no"], p["name"], o["amount"],
                                        str(d.get("pay_type", "alipay")))
        db.add_event("order_create", None, None, "订单 %s %.2f" % (o["out_trade_no"], o["amount"]), self.ip())
        return self.j({"ok": True, "order": o, "pay_url": pay_url,
                       "pay_configured": pay.configured()})

    def api_pay_notify(self):
        """易支付异步回调（GET query 或 POST form 均可）"""
        u = urlparse(self.path)
        params = {k: v[0] for k, v in parse_qs(u.query).items()}
        if self.command == "POST":
            try:
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
            except Exception:
                raw = ""
            if raw.strip().startswith("{"):
                try:
                    params.update(json.loads(raw))
                except Exception:
                    pass
            elif raw:
                params.update({k: v[0] for k, v in parse_qs(raw).items()})

        def reply(txt):
            self._send(200, txt.encode(), "text/plain; charset=utf-8")

        if not pay.verify(params):
            db.add_event("pay_fail", None, None, "验签失败: %s" % params.get("out_trade_no", ""), self.ip())
            return reply("fail")
        if pay.PID and str(params.get("pid", "")) != str(pay.PID):
            db.add_event("pay_fail", None, None, "pid 不匹配", self.ip())
            return reply("fail")
        no = str(params.get("out_trade_no", ""))
        o = db.get_order(no)
        if not o:
            return reply("fail")
        if params.get("trade_status") != "TRADE_SUCCESS":
            return reply("fail")
        try:
            money = float(params.get("money", "0"))
        except Exception:
            money = -1
        if abs(money - o["amount"]) > 0.011:
            db.add_event("pay_fail", None, None,
                         "金额不符 %s %.2f!=%.2f" % (no, money, o["amount"]), self.ip())
            return reply("fail")
        o = db.set_order_paid(no, str(params.get("trade_no", "")), json.dumps(params, ensure_ascii=False))
        if o and not o["license_key"]:
            o, _st = db.deliver_order(no)
            db.add_event("deliver", None, None,
                         "订单 %s 自动发卡 %s" % (no, o["license_key"] if o else ""), self.ip())
        return reply("success")

    def api_admin_order_deliver(self, no):
        if not self.require_admin(csrf=True, min_role="admin"):
            return
        d = self.body_json()
        try:
            account = int(d.get("account", 0) or 0)
        except Exception:
            account = 0
        o, st = db.deliver_order(no, "手动发卡 " + no, account)
        if not o:
            return self.j({"ok": False, "code": st}, 404)
        db.add_event("deliver", None, account or None,
                     "管理员手动发卡 %s -> %s%s" % (no, o["license_key"],
                                                    (" (预设账号 %s)" % account) if account else ""), self.ip())
        return self.j({"ok": True, "order": o})

    # ---------- 管理接口 ----------
    def api_admin_user_create(self):
        if not self.require_admin(csrf=True, min_role="owner"):
            return
        d = self.body_json()
        name = str(d.get("username", "")).strip()
        ok, msg = db.create_admin(name, str(d.get("password", "")), str(d.get("role", "admin")))
        if not ok:
            return self.j({"ok": False, "code": "BAD", "message": msg})
        db.add_event("admin_create", None, None,
                     "新建管理员 %s (%s)" % (name, d.get("role", "admin")), self.ip())
        return self.j({"ok": True})

    def api_admin_user_action(self, name, act):
        me = self.require_admin(csrf=True, min_role="owner")
        if not me:
            return
        d = self.body_json()
        tgt = db.get_admin(name)
        if not tgt:
            return self.j({"ok": False, "code": "NO_USER"}, 404)
        last_owner = tgt["role"] == "owner" and db.count_owners() <= 1
        if act == "role":
            role = str(d.get("role", ""))
            if last_owner and role != "owner":
                return self.j({"ok": False, "code": "LAST_OWNER", "message": "至少保留一个 owner"})
            db.set_admin_role(name, role)
            db.add_event("admin_role", None, None, "%s 角色 → %s" % (name, role), self.ip())
            return self.j({"ok": True})
        if act == "active":
            active = bool(d.get("active", 1))
            if not active and (name == me or last_owner):
                return self.j({"ok": False, "code": "PROTECTED", "message": "不能停用自己或最后一个 owner"})
            db.set_admin_active(name, active)
            db.add_event("admin_active", None, None, "%s active=%s" % (name, active), self.ip())
            return self.j({"ok": True})
        if act == "resetpw":
            pw = str(d.get("password", ""))
            if len(pw) < 8:
                return self.j({"ok": False, "code": "WEAK", "message": "密码至少 8 位"})
            db.set_admin_password(name, pw)
            db.add_event("admin_resetpw", None, None, "重置 %s 密码" % name, self.ip())
            return self.j({"ok": True})
        if act == "del":
            if name == me or last_owner:
                return self.j({"ok": False, "code": "PROTECTED", "message": "不能删自己或最后一个 owner"})
            db.delete_admin(name)
            db.add_event("admin_del", None, None, "删除管理员 %s" % name, self.ip())
            return self.j({"ok": True})
        return self.j({"ok": False}, 400)

    def api_admin_product_save(self):
        """仅 owner：修改套餐名称/天数/价格/可绑账号数/上下架"""
        me = self.require_admin(csrf=True, min_role="owner")
        if not me:
            return
        d = self.body_json()
        try:
            pid = int(d.get("id", 0))
        except Exception:
            pid = 0
        if pid <= 0:
            return self.j({"ok": False, "code": "BAD", "message": "缺少套餐 id"}, 400)
        kw = {}
        for k in ("name", "plan", "days", "price", "max_accounts", "active"):
            if k in d:
                kw[k] = d[k]
        ok, msg = db.update_product(pid, **kw)
        if not ok:
            return self.j({"ok": False, "code": "BAD", "message": msg}, 400)
        db.add_event("product_edit", None, None,
                     "修改套餐 #%d %s" % (pid, json.dumps(kw, ensure_ascii=False)), self.ip())
        return self.j({"ok": True, "data": db.get_product(pid)})

    def api_admin_login(self):
        ip = self.ip()
        if not rate_ok(ip, "login", 8, 300):
            return self.j({"ok": False, "code": "RATE_LIMIT",
                           "message": "尝试过于频繁，请 5 分钟后再试"}, 429)
        d = self.body_json()
        if not db.check_admin(str(d.get("username", "")), str(d.get("password", ""))):
            db.add_event("login_fail", None, None,
                         "管理员登录失败: %s" % str(d.get("username", ""))[:32], ip)
            time.sleep(0.5)
            return self.j({"ok": False, "code": "BAD_LOGIN", "message": "账号或密码错误"}, 401)
        tok = make_admin_token(d["username"])
        self._set_cookie("eae_sid", tok, ADMIN_TTL)
        return self.j({"ok": True, "username": d["username"]})

    def api_admin_logout(self):
        self._set_cookie("eae_sid", "", 0)
        return self.j({"ok": True})

    def api_admin_changepw(self):
        u = self.require_admin(csrf=True)
        if not u:
            return
        d = self.body_json()
        old = str(d.get("old", ""))
        new = str(d.get("new", ""))
        if len(new) < 8:
            return self.j({"ok": False, "code": "WEAK", "message": "新密码至少 8 位"})
        if not db.change_admin_password(u, old, new):
            return self.j({"ok": False, "code": "BAD_OLD", "message": "原密码不对"}, 401)
        db.add_event("changepw", None, None, "管理员 %s 修改密码" % u, self.ip())
        tok = make_admin_token(u)
        self._set_cookie("eae_sid", tok, ADMIN_TTL)
        return self.j({"ok": True})

    def api_create_licenses(self):
        if not self.require_admin(csrf=True, min_role="admin"):
            return
        d = self.body_json()
        plan = str(d.get("plan", "月卡"))
        days = int(d.get("days", 30))
        count = int(d.get("count", 1))
        mx = int(d.get("max_accounts", 1))
        note = str(d.get("note", ""))
        try:
            acct = int(d.get("account", 0) or 0)
        except Exception:
            acct = 0
        keys = db.create_licenses(plan, days, count, mx, note, account=acct)
        db.add_event("create", None, acct or None,
                     "生成 %d 张 %s(%d天)%s" % (len(keys), plan, days,
                                              (" 预设账号 %s" % acct) if acct else ""), self.ip())
        return self.j({"ok": True, "keys": keys, "account": acct})

    def api_license_action(self, lid, act):
        if not self.require_admin(csrf=True, min_role="admin"):
            return
        d = self.body_json()
        if act == "revoke":
            db.revoke_license(lid)
            db.add_event("revoke", lid, None, "管理员撤销", self.ip())
            return self.j({"ok": True})
        if act == "restore":
            db.restore_license(lid)
            db.add_event("restore", lid, None, "管理员恢复", self.ip())
            return self.j({"ok": True})
        if act == "extend":
            days = int(d.get("days", 30))
            new = db.extend_license(lid, days)
            db.add_event("extend", lid, None, "延长 %d 天" % days, self.ip())
            return self.j({"ok": True, "expires_at": new})
        if act == "unbind":
            db.unbind_license(lid)
            db.add_event("unbind", lid, None, "管理员解绑", self.ip())
            return self.j({"ok": True})
        return self.j({"ok": False}, 400)


def _prune_loop():
    while True:
        try:
            n = db.prune_events(90)
            if n:
                print("[prune] 清理 %d 条 90 天前的事件" % n)
        except Exception:
            pass
        time.sleep(3600)


class Srv(ThreadingHTTPServer):
    daemon_threads = True
    ssl_ctx = None

    def handle_error(self, request, client_address):
        import sys
        if sys.exc_info()[0] in (ConnectionResetError, BrokenPipeError, TimeoutError):
            return
        super().handle_error(request, client_address)

    def process_request_thread(self, request, client_address):
        # TLS 握手放在工作线程里做，握手超时就丢，不能堵住主 accept 循环
        if self.ssl_ctx is not None:
            try:
                request.settimeout(15)
                request = self.ssl_ctx.wrap_socket(request, server_side=True)
                request.settimeout(None)
            except Exception:
                try:
                    request.close()
                except Exception:
                    pass
                return
        super().process_request_thread(request, client_address)


def main():
    srv = Srv((HOST, PORT), H)
    scheme = "http"
    cert = os.environ.get("AILIS_TLS_CERT", os.environ.get("EAEASY_TLS_CERT", ""))
    key = os.environ.get("AILIS_TLS_KEY", os.environ.get("EAEASY_TLS_KEY", ""))
    if cert and key and os.path.isfile(cert) and os.path.isfile(key):
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        srv.ssl_ctx = ctx
        scheme = "https"
    threading.Thread(target=_prune_loop, daemon=True).start()
    print("=" * 60)
    print(" ailis 授权后台  %s://%s:%d/admin" % (scheme, HOST if HOST != "0.0.0.0" else "127.0.0.1", PORT))
    print(" 数据库: %s" % db.DB_PATH)
    print(" 监听: %s:%d    TLS: %s" % (HOST, PORT, "on" if scheme == "https" else "off"))
    print("=" * 60)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("bye")


if __name__ == "__main__":
    main()
