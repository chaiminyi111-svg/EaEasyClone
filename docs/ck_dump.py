import os, glob, shutil, sqlite3, sys, json

# 找浏览器里的 github cookies（Chrome/Edge 所有 profile）
roots = [
    os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data"),
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\User Data"),
]
tmp = os.path.join(os.environ.get("TEMP", "."), "ckdump")
os.makedirs(tmp, exist_ok=True)

found = False
for r in roots:
    for prof in ("Default", "Profile 1", "Profile 2"):
        src = os.path.join(r, prof, "Cookies")
        if not os.path.isfile(src):
            continue
        dst = os.path.join(tmp, "ck.db")
        try:
            shutil.copy2(src, dst)
        except Exception as e:
            print("copy fail", src, e); continue
        try:
            c = sqlite3.connect(dst)
            rows = c.execute(
                "SELECT host_key,name,length(value),length(encrypted_value) FROM cookies "
                "WHERE host_key LIKE '%github%'").fetchall()
            c.close()
        except Exception as e:
            print("db fail", e); continue
        if rows:
            print("==", src)
            for r2 in rows:
                print("   ", r2)
            found = True
print("found" if found else "no github cookie")
