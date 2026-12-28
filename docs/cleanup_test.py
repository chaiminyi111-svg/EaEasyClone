import sqlite3

DB = "/opt/eaeasy/data/eaeasy.db"
KEY = "EAE-HM33-74NE-ZRWT-V7CW"
NO = "EE202612281950073C15B1CC"

c = sqlite3.connect(DB)
row = c.execute("SELECT id FROM licenses WHERE key=?", (KEY,)).fetchone()
if row:
    lid = row[0]
    c.execute("DELETE FROM bindings WHERE license_id=?", (lid,))
    c.execute("DELETE FROM events WHERE license_id=?", (lid,))
    c.execute("DELETE FROM licenses WHERE id=?", (lid,))
c.execute("DELETE FROM orders WHERE out_trade_no=?", (NO,))
c.execute("DELETE FROM events WHERE message LIKE ?", ("%" + NO + "%",))
c.commit()
for t in ("licenses", "bindings", "orders", "events", "admins"):
    print(t, c.execute("SELECT COUNT(*) FROM " + t).fetchone()[0])
