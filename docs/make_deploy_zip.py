import os, zipfile

ROOT = r"C:\Users\Administrator\Desktop\EaEasyClone"
OUT  = r"C:\Users\Administrator\Desktop\EaEasy-deploy.zip"

EXCLUDE_DIR = {"__pycache__"}
EXCLUDE_FILE = {"eaeasy.db", "eaeasy.db-wal", "eaeasy.db-shm",
                "secret.key", "out.log", "err.log", "make_zip.py", "make_deploy_zip.py"}

if os.path.exists(OUT):
    os.remove(OUT)

n = 0
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIR]
        for f in files:
            if f in EXCLUDE_FILE:
                continue
            p = os.path.join(base, f)
            rel = os.path.relpath(p, ROOT).replace("\\", "/")
            z.write(p, "EaEasy/" + rel)
            n += 1

with zipfile.ZipFile(OUT) as z:
    for i in z.infolist():
        print("%-46s %7d -> %7d" % (i.filename, i.file_size, i.compress_size))
print("files=%d  zip=%d bytes" % (n, os.path.getsize(OUT)))
