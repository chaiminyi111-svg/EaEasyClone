# -*- coding: utf-8 -*-
"""
ailis 授权后台 — SQLite 存储层（零第三方依赖）
表：licenses / bindings / events / admins
"""
import os
import re
import sqlite3
import time
import secrets
import hashlib
import threading

DB_PATH = os.environ.get("AILIS_DB", os.environ.get("EAEASY_DB")) or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "ailis.db")

_lock = threading.RLock()
KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 去掉 I O 0 1


def conn():
    c = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    return c


SCHEMA = """
CREATE TABLE IF NOT EXISTS licenses (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  key          TEXT UNIQUE NOT NULL,
  plan         TEXT NOT NULL DEFAULT '月卡',
  days         INTEGER NOT NULL DEFAULT 30,       -- 0 = 永久
  max_accounts INTEGER NOT NULL DEFAULT 1,
  status       TEXT NOT NULL DEFAULT 'active',    -- active / revoked
  note         TEXT DEFAULT '',
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER,                           -- NULL=未激活  0=永久  >0=时间戳
  created_by   TEXT DEFAULT 'admin',
  max_machines INTEGER NOT NULL DEFAULT 1,
  bind_account INTEGER NOT NULL DEFAULT 0      -- 预设账号: >0 时免卡密按账号激活
);
CREATE INDEX IF NOT EXISTS idx_lic_key ON licenses(key);

CREATE TABLE IF NOT EXISTS bindings (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id   INTEGER NOT NULL,
  account      INTEGER NOT NULL,
  broker       TEXT DEFAULT '',
  terminal     TEXT DEFAULT '',
  ip           TEXT DEFAULT '',
  activated_at INTEGER NOT NULL,
  last_seen    INTEGER NOT NULL,
  machine      TEXT DEFAULT '',
  UNIQUE(license_id, account)
);

CREATE TABLE IF NOT EXISTS events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,
  kind       TEXT NOT NULL,
  license_id INTEGER,
  account    INTEGER,
  message    TEXT,
  ip         TEXT
);
CREATE INDEX IF NOT EXISTS idx_ev_ts ON events(ts);

CREATE TABLE IF NOT EXISTS admins (
  username  TEXT PRIMARY KEY,
  salt      TEXT NOT NULL,
  pw_hash   TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS products (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  name         TEXT NOT NULL,
  plan         TEXT NOT NULL,
  days         INTEGER NOT NULL,
  price        REAL NOT NULL,
  max_accounts INTEGER NOT NULL DEFAULT 1,
  active       INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS orders (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  out_trade_no TEXT UNIQUE NOT NULL,
  trade_no     TEXT DEFAULT '',
  product_id   INTEGER,
  plan         TEXT DEFAULT '',
  days         INTEGER DEFAULT 0,
  max_accounts INTEGER DEFAULT 1,
  amount       REAL DEFAULT 0,
  buyer        TEXT DEFAULT '',
  contact      TEXT DEFAULT '',
  pay_type     TEXT DEFAULT '',
  status       TEXT NOT NULL DEFAULT 'pending',
  license_key  TEXT DEFAULT '',
  created_at   INTEGER NOT NULL,
  paid_at      INTEGER DEFAULT 0,
  raw          TEXT DEFAULT '',
  account      INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_order_no ON orders(out_trade_no);
"""

DEFAULT_PRODUCTS = [
    ("体验卡 3天", "体验卡", 3, 9.9, 1),
    ("月卡 30天", "月卡", 30, 99.0, 1),
    ("季卡 90天", "季卡", 90, 259.0, 1),
    ("年卡 365天", "年卡", 365, 799.0, 1),
    ("永久卡", "永久卡", 0, 1999.0, 1),
]


def init():
    with _lock:
        c = conn()
        c.executescript(SCHEMA)
        _migrate(c)
        if c.execute("SELECT COUNT(*) n FROM products").fetchone()["n"] == 0:
            c.executemany("INSERT INTO products(name,plan,days,price,max_accounts,active) VALUES(?,?,?,?,?,1)",
                          DEFAULT_PRODUCTS)
        c.commit()
        c.close()
    _ensure_default_admin()


def _migrate(c):
    """老库补列：bindings.machine / licenses.max_machines / admins.role,active"""
    bcols = {r["name"] for r in c.execute("PRAGMA table_info(bindings)")}
    if "machine" not in bcols:
        c.execute("ALTER TABLE bindings ADD COLUMN machine TEXT DEFAULT ''")
    lcols = {r["name"] for r in c.execute("PRAGMA table_info(licenses)")}
    if "max_machines" not in lcols:
        c.execute("ALTER TABLE licenses ADD COLUMN max_machines INTEGER NOT NULL DEFAULT 1")
    if "bind_account" not in lcols:
        c.execute("ALTER TABLE licenses ADD COLUMN bind_account INTEGER NOT NULL DEFAULT 0")
    ocols = {r["name"] for r in c.execute("PRAGMA table_info(orders)")}
    if "account" not in ocols:
        c.execute("ALTER TABLE orders ADD COLUMN account INTEGER DEFAULT 0")
    acols = {r["name"] for r in c.execute("PRAGMA table_info(admins)")}
    if "role" not in acols:
        c.execute("ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
        c.execute("UPDATE admins SET role='owner'")   # 老库里那个唯一的管理员升为 owner
    if "active" not in acols:
        c.execute("ALTER TABLE admins ADD COLUMN active INTEGER NOT NULL DEFAULT 1")


# --------------------------------------------------------------------------
# 管理员
# --------------------------------------------------------------------------
def _hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"),
                               bytes.fromhex(salt), 120000).hex()


def _ensure_default_admin():
    c = conn()
    row = c.execute("SELECT COUNT(*) n FROM admins").fetchone()
    if row["n"] == 0:
        u = os.environ.get("AILIS_ADMIN_USER", os.environ.get("EAEASY_ADMIN_USER", "admin"))
        p = os.environ.get("AILIS_ADMIN_PASS", os.environ.get("EAEASY_ADMIN_PASS", ""))
        if not p:
            p = secrets.token_urlsafe(9)   # 首次启动随机密码，只打印一次
        salt = secrets.token_hex(16)
        c.execute("INSERT INTO admins(username,salt,pw_hash,created_at,role,active) VALUES(?,?,?,?,'owner',1)",
                  (u, salt, _hash_pw(p, salt), int(time.time())))
        c.commit()
        print("[init] 已创建管理员 %s / %s  （只显示这一次，请立刻保存）" % (u, p))
    c.close()


def admin_version(username):
    """密码版本号：改密后旧 token 立即失效"""
    c = conn()
    r = c.execute("SELECT pw_hash FROM admins WHERE username=?", (username,)).fetchone()
    c.close()
    if not r:
        return None
    return hashlib.sha256(r["pw_hash"].encode()).hexdigest()[:12]


def change_admin_password(username, old, new):
    if not check_admin(username, old):
        return False
    set_admin_password(username, new)
    return True


def check_admin(username, password):
    c = conn()
    r = c.execute("SELECT * FROM admins WHERE username=?", (username,)).fetchone()
    c.close()
    if not r or not r["active"]:
        return False
    return secrets.compare_digest(_hash_pw(password, r["salt"]), r["pw_hash"])


def get_admin(username):
    """不含密码哈希的管理员信息"""
    c = conn()
    r = c.execute("SELECT username,role,active,created_at FROM admins WHERE username=?",
                  (username,)).fetchone()
    c.close()
    return dict(r) if r else None


def list_admins():
    c = conn()
    rows = c.execute("SELECT username,role,active,created_at FROM admins ORDER BY created_at").fetchall()
    c.close()
    return [dict(r) for r in rows]


def create_admin(username, password, role="admin"):
    if not re.match(r"^[A-Za-z0-9_.\-]{2,32}$", username or ""):
        return False, "用户名只能是字母数字 _ . -，2–32 位"
    if len(password) < 8:
        return False, "密码至少 8 位"
    if role not in ("owner", "admin", "viewer"):
        return False, "角色只能是 owner/admin/viewer"
    c = conn()
    if c.execute("SELECT 1 FROM admins WHERE username=?", (username,)).fetchone():
        c.close()
        return False, "用户已存在"
    salt = secrets.token_hex(16)
    c.execute("INSERT INTO admins(username,salt,pw_hash,created_at,role,active) VALUES(?,?,?,?,?,1)",
              (username, salt, _hash_pw(password, salt), int(time.time()), role))
    c.commit()
    c.close()
    return True, "ok"


def count_owners():
    c = conn()
    n = c.execute("SELECT COUNT(*) n FROM admins WHERE role='owner' AND active=1").fetchone()["n"]
    c.close()
    return n


def set_admin_role(username, role):
    if role not in ("owner", "admin", "viewer"):
        return False
    c = conn()
    c.execute("UPDATE admins SET role=? WHERE username=?", (role, username))
    c.commit()
    c.close()
    return True


def set_admin_active(username, active):
    c = conn()
    c.execute("UPDATE admins SET active=? WHERE username=?", (1 if active else 0, username))
    c.commit()
    c.close()


def delete_admin(username):
    c = conn()
    c.execute("DELETE FROM admins WHERE username=?", (username,))
    c.commit()
    c.close()


def set_admin_password(username, password):
    c = conn()
    salt = secrets.token_hex(16)
    c.execute("INSERT INTO admins(username,salt,pw_hash,created_at) VALUES(?,?,?,?) "
              "ON CONFLICT(username) DO UPDATE SET salt=excluded.salt, pw_hash=excluded.pw_hash",
              (username, salt, _hash_pw(password, salt), int(time.time())))
    c.commit()
    c.close()


# --------------------------------------------------------------------------
# 卡密
# --------------------------------------------------------------------------
def gen_key():
    g = lambda n: "".join(secrets.choice(KEY_ALPHABET) for _ in range(n))
    return "AIL-%s-%s-%s-%s" % (g(4), g(4), g(4), g(4))


def create_licenses(plan, days, count=1, max_accounts=1, note="", created_by="admin", max_machines=1, account=0):
    out = []
    c = conn()
    now = int(time.time())
    account = int(account or 0)
    for _ in range(max(1, min(count, 500))):
        for _try in range(8):
            k = gen_key()
            try:
                c.execute("INSERT INTO licenses(key,plan,days,max_accounts,status,note,created_at,expires_at,created_by,max_machines,bind_account)"
                          " VALUES(?,?,?,?,'active',?,?,NULL,?,?,?)",
                          (k, plan, days, max_accounts, note, now, created_by, max_machines, account))
                out.append(k)
                break
            except sqlite3.IntegrityError:
                continue
    c.commit()
    c.close()
    return out


def find_license_by_account(account):
    """免卡密模式：找该账号预设的、仍然有效的授权（最新的一张）"""
    try:
        account = int(account)
    except Exception:
        return None
    if account <= 0:
        return None
    c = conn()
    r = c.execute("SELECT * FROM licenses WHERE bind_account=? AND status='active'"
                  " ORDER BY id DESC LIMIT 1", (account,)).fetchone()
    c.close()
    return dict(r) if r else None


def get_license_by_key(key):
    c = conn()
    r = c.execute("SELECT * FROM licenses WHERE key=?", (key.strip().upper(),)).fetchone()
    c.close()
    return dict(r) if r else None


def get_license(lic_id):
    c = conn()
    r = c.execute("SELECT * FROM licenses WHERE id=?", (lic_id,)).fetchone()
    c.close()
    return dict(r) if r else None


def list_licenses(q="", status="", page=1, size=50):
    where, args = [], []
    if q:
        where.append("(key LIKE ? OR note LIKE ? OR plan LIKE ?)")
        args += ["%%%s%%" % q] * 3
    if status:
        where.append("status=?")
        args.append(status)
    w = (" WHERE " + " AND ".join(where)) if where else ""
    c = conn()
    total = c.execute("SELECT COUNT(*) n FROM licenses" + w, args).fetchone()["n"]
    rows = c.execute("SELECT * FROM licenses" + w + " ORDER BY id DESC LIMIT ? OFFSET ?",
                     args + [size, (page - 1) * size]).fetchall()
    # 附上绑定数
    out = []
    now = int(time.time())
    for r in rows:
        d = dict(r)
        d["bind_count"] = c.execute("SELECT COUNT(*) n FROM bindings WHERE license_id=?",
                                    (r["id"],)).fetchone()["n"]
        d["accounts"] = [x["account"] for x in c.execute(
            "SELECT account FROM bindings WHERE license_id=? ORDER BY id", (r["id"],)).fetchall()]
        d["machines"] = [x["machine"] for x in c.execute(
            "SELECT DISTINCT machine FROM bindings WHERE license_id=? AND machine<>''", (r["id"],)).fetchall()]
        d["state"] = lic_state(d, now)
        out.append(d)
    c.close()
    return {"total": total, "page": page, "size": size, "items": out}


def lic_state(lic, now=None):
    """返回 未激活 / 正常 / 已过期 / 已撤销"""
    now = now or int(time.time())
    if lic["status"] == "revoked":
        return "revoked"
    if lic["expires_at"] is None:
        return "unused"
    if lic["expires_at"] == 0:
        return "active"
    return "active" if lic["expires_at"] > now else "expired"


def set_expires(lic_id, exp):
    c = conn()
    c.execute("UPDATE licenses SET expires_at=? WHERE id=?", (exp, lic_id))
    c.commit()
    c.close()


def revoke_license(lic_id):
    c = conn()
    c.execute("UPDATE licenses SET status='revoked' WHERE id=?", (lic_id,))
    c.commit()
    c.close()


def restore_license(lic_id):
    c = conn()
    c.execute("UPDATE licenses SET status='active' WHERE id=?", (lic_id,))
    c.commit()
    c.close()


def extend_license(lic_id, days):
    c = conn()
    r = c.execute("SELECT expires_at FROM licenses WHERE id=?", (lic_id,)).fetchone()
    if not r:
        c.close()
        return None
    exp = r["expires_at"]
    now = int(time.time())
    if exp is None:
        new = now + days * 86400
    elif exp == 0:
        new = 0
    else:
        new = max(exp, now) + days * 86400
    c.execute("UPDATE licenses SET expires_at=? WHERE id=?", (new, lic_id))
    c.commit()
    c.close()
    return new


def delete_license(lic_id):
    c = conn()
    c.execute("DELETE FROM bindings WHERE license_id=?", (lic_id,))
    c.execute("DELETE FROM licenses WHERE id=?", (lic_id,))
    c.commit()
    c.close()


def unbind_license(lic_id):
    c = conn()
    c.execute("DELETE FROM bindings WHERE license_id=?", (lic_id,))
    c.commit()
    c.close()


# --------------------------------------------------------------------------
# 绑定
# --------------------------------------------------------------------------
def get_binding(lic_id, account):
    c = conn()
    r = c.execute("SELECT * FROM bindings WHERE license_id=? AND account=?",
                  (lic_id, account)).fetchone()
    c.close()
    return dict(r) if r else None


def count_bindings(lic_id):
    c = conn()
    n = c.execute("SELECT COUNT(*) n FROM bindings WHERE license_id=?", (lic_id,)).fetchone()["n"]
    c.close()
    return n


def add_binding(lic_id, account, broker="", terminal="", ip="", machine=""):
    now = int(time.time())
    c = conn()
    c.execute("INSERT OR IGNORE INTO bindings(license_id,account,broker,terminal,ip,machine,activated_at,last_seen)"
              " VALUES(?,?,?,?,?,?,?,?)", (lic_id, account, broker, terminal, ip, machine, now, now))
    c.commit()
    c.close()


def touch_binding(lic_id, account, ip="", machine=""):
    c = conn()
    c.execute("UPDATE bindings SET last_seen=?, ip=?, machine=CASE WHEN machine='' THEN ? ELSE machine END"
              " WHERE license_id=? AND account=?", (int(time.time()), ip, machine, lic_id, account))
    c.commit()
    c.close()


def count_machines(lic_id):
    c = conn()
    n = c.execute("SELECT COUNT(DISTINCT machine) n FROM bindings WHERE license_id=? AND machine<>''",
                  (lic_id,)).fetchone()["n"]
    c.close()
    return n


def machine_bound(lic_id, machine):
    c = conn()
    r = c.execute("SELECT 1 FROM bindings WHERE license_id=? AND machine=?", (lic_id, machine)).fetchone()
    c.close()
    return bool(r)


def get_machines(lic_id):
    c = conn()
    rows = c.execute("SELECT DISTINCT machine FROM bindings WHERE license_id=? AND machine<>''",
                     (lic_id,)).fetchall()
    c.close()
    return [r["machine"] for r in rows]


# --------------------------------------------------------------------------
# 事件日志
# --------------------------------------------------------------------------
def add_event(kind, license_id=None, account=None, message="", ip=""):
    c = conn()
    c.execute("INSERT INTO events(ts,kind,license_id,account,message,ip) VALUES(?,?,?,?,?,?)",
              (int(time.time()), kind, license_id, account, message, ip))
    c.commit()
    c.close()


def prune_events(days=90):
    """删掉超过 N 天的事件日志，返回删除条数"""
    cutoff = int(time.time()) - days * 86400
    c = conn()
    n = c.execute("DELETE FROM events WHERE ts<?", (cutoff,)).rowcount
    c.commit()
    c.close()
    return n


def list_events(limit=100):
    c = conn()
    rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    c.close()
    return [dict(r) for r in rows]


def stats():
    now = int(time.time())
    c = conn()
    total = c.execute("SELECT COUNT(*) n FROM licenses").fetchone()["n"]
    revoked = c.execute("SELECT COUNT(*) n FROM licenses WHERE status='revoked'").fetchone()["n"]
    unused = c.execute("SELECT COUNT(*) n FROM licenses WHERE expires_at IS NULL AND status='active'").fetchone()["n"]
    active = c.execute("SELECT COUNT(*) n FROM licenses WHERE status='active' AND expires_at IS NOT NULL "
                       "AND (expires_at=0 OR expires_at>?)", (now,)).fetchone()["n"]
    expired = c.execute("SELECT COUNT(*) n FROM licenses WHERE expires_at IS NOT NULL AND expires_at>0 "
                        "AND expires_at<=? AND status='active'", (now,)).fetchone()["n"]
    binds = c.execute("SELECT COUNT(*) n FROM bindings").fetchone()["n"]
    today = c.execute("SELECT COUNT(*) n FROM events WHERE kind='activate' AND ts>=?",
                      (now - now % 86400,)).fetchone()["n"]
    online = c.execute("SELECT COUNT(*) n FROM bindings WHERE last_seen>=?", (now - 600,)).fetchone()["n"]
    c.close()
    return {"total": total, "active": active, "unused": unused, "expired": expired,
            "revoked": revoked, "bindings": binds, "today_activate": today,
            "online_10m": online, "server_time": now}


# --------------------------------------------------------------------------
# 商品 / 订单 / 自动发卡
# --------------------------------------------------------------------------
def list_products(active_only=True):
    c = conn()
    w = " WHERE active=1" if active_only else ""
    rows = c.execute("SELECT * FROM products" + w + " ORDER BY price").fetchall()
    c.close()
    return [dict(r) for r in rows]


def get_product(pid):
    c = conn()
    r = c.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    c.close()
    return dict(r) if r else None


def update_product(pid, **kw):
    """更新套餐（仅 owner）。允许字段：name, plan, days, price, max_accounts, active"""
    allowed = {}
    if "name" in kw and kw["name"]:
        allowed["name"] = str(kw["name"])[:64]
    if "plan" in kw and kw["plan"]:
        allowed["plan"] = str(kw["plan"])[:32]
    if "days" in kw:
        allowed["days"] = int(kw["days"])
    if "price" in kw:
        allowed["price"] = round(float(kw["price"]), 2)
    if "max_accounts" in kw:
        allowed["max_accounts"] = max(1, int(kw["max_accounts"]))
    if "active" in kw:
        allowed["active"] = 1 if kw["active"] else 0
    if not allowed:
        return False, "没有可更新的字段"
    if allowed.get("price", 1) <= 0:
        return False, "价格必须大于 0"
    if allowed.get("days", 1) < 0:
        return False, "天数不能为负"
    c = conn()
    if not c.execute("SELECT 1 FROM products WHERE id=?", (pid,)).fetchone():
        c.close()
        return False, "套餐不存在"
    sets = ",".join("%s=?" % k for k in allowed)
    c.execute("UPDATE products SET %s WHERE id=?" % sets, list(allowed.values()) + [pid])
    c.commit()
    c.close()
    return True, "ok"


def new_order_no():
    return "EE" + time.strftime("%Y%m%d%H%M%S") + secrets.token_hex(4).upper()


def create_order(product_id, buyer="", contact="", pay_type="alipay"):
    p = get_product(product_id)
    if not p or not p["active"]:
        return None
    no = new_order_no()
    c = conn()
    c.execute("INSERT INTO orders(out_trade_no,product_id,plan,days,max_accounts,amount,buyer,contact,"
              "pay_type,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,'pending',?)",
              (no, p["id"], p["plan"], p["days"], p["max_accounts"], p["price"],
               buyer, contact, pay_type, int(time.time())))
    c.commit()
    c.close()
    return get_order(no)


def get_order(no):
    c = conn()
    r = c.execute("SELECT * FROM orders WHERE out_trade_no=?", (no,)).fetchone()
    c.close()
    return dict(r) if r else None


def set_order_paid(no, trade_no="", raw=""):
    """幂等：已支付的直接返回原单"""
    o = get_order(no)
    if not o:
        return None
    if o["status"] in ("paid", "delivered"):
        return o
    c = conn()
    c.execute("UPDATE orders SET status='paid', trade_no=?, paid_at=?, raw=? WHERE out_trade_no=?",
              (trade_no, int(time.time()), raw[:2000], no))
    c.commit()
    c.close()
    return get_order(no)


def set_order_delivered(order_id, key, account=0):
    c = conn()
    c.execute("UPDATE orders SET status='delivered', license_key=?, account=? WHERE id=?",
              (key, int(account or 0), order_id))
    c.commit()
    c.close()


def deliver_order(no, note="", account=0):
    """给已支付订单发卡（幂等）。account>0 则直接预设账号，客户无需卡密"""
    o = get_order(no)
    if not o:
        return None, "ORDER_NOT_FOUND"
    if o["license_key"]:
        return o, "OK"
    keys = create_licenses(o["plan"], o["days"], 1, o["max_accounts"],
                           note=note or ("订单 " + no), account=account)
    if not keys:
        return o, "CREATE_FAILED"
    set_order_delivered(o["id"], keys[0], account)
    return get_order(no), "OK"


def list_orders(status="", q="", page=1, size=50):
    where, args = [], []
    if status:
        where.append("status=?")
        args.append(status)
    if q:
        where.append("(out_trade_no LIKE ? OR contact LIKE ? OR license_key LIKE ?)")
        args += ["%%%s%%" % q] * 3
    w = (" WHERE " + " AND ".join(where)) if where else ""
    c = conn()
    total = c.execute("SELECT COUNT(*) n FROM orders" + w, args).fetchone()["n"]
    rows = c.execute("SELECT * FROM orders" + w + " ORDER BY id DESC LIMIT ? OFFSET ?",
                     args + [size, (page - 1) * size]).fetchall()
    c.close()
    return {"total": total, "page": page, "size": size, "items": [dict(r) for r in rows]}


def order_stats():
    now = int(time.time())
    day0 = now - now % 86400
    c = conn()
    paid = "status IN ('paid','delivered')"
    rev = c.execute("SELECT COALESCE(SUM(amount),0) s FROM orders WHERE " + paid).fetchone()["s"]
    rev_today = c.execute("SELECT COALESCE(SUM(amount),0) s FROM orders WHERE " + paid + " AND paid_at>=?",
                          (day0,)).fetchone()["s"]
    cnt = c.execute("SELECT COUNT(*) n FROM orders").fetchone()["n"]
    cnt_paid = c.execute("SELECT COUNT(*) n FROM orders WHERE " + paid).fetchone()["n"]
    cnt_pending = c.execute("SELECT COUNT(*) n FROM orders WHERE status='pending'").fetchone()["n"]
    c.close()
    return {"revenue": round(rev, 2), "revenue_today": round(rev_today, 2),
            "orders": cnt, "orders_paid": cnt_paid, "orders_pending": cnt_pending}
