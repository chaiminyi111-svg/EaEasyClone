import sqlite3, os, time

SRC = '/opt/ailis/data/ailis.db'
DST_DIR = '/root/ailis_backup'
os.makedirs(DST_DIR, exist_ok=True)
dst = time.strftime(DST_DIR + '/ailis-%Y-%m-%d.db')
s = sqlite3.connect(SRC)
d = sqlite3.connect(dst)
s.backup(d)
d.close(); s.close()
os.chmod(dst, 0o600)
# 保留 14 天
now = time.time()
for f in os.listdir(DST_DIR):
    p = os.path.join(DST_DIR, f)
    if os.path.isfile(p) and now - os.path.getmtime(p) > 14 * 86400:
        os.remove(p)
print('backup ->', dst)
