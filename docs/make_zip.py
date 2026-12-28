import os, zipfile

ROOT = r"C:\Users\Administrator\Desktop\EaEasyClone"
OUT  = r"C:\Users\Administrator\Desktop\EaEasy管理说明.zip"

files = [
    ("docs/管理说明书.md", "管理说明书.md"),
    ("docs/使用说明书.md", "使用说明书.md"),
    ("docs/运营手册.md",   "运营手册.md"),
    ("docs/API.md",        "API.md"),
    ("docs/安全加固.md",    "安全加固.md"),
    ("README.md",          "README.md"),
]

if os.path.exists(OUT):
    os.remove(OUT)

with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for src, arc in files:
        p = os.path.join(ROOT, src)
        if not os.path.exists(p):
            print("MISSING", p); continue
        z.write(p, "EaEasy管理说明/" + arc)

with zipfile.ZipFile(OUT) as z:
    for i in z.infolist():
        print("%-48s %8d -> %8d" % (i.filename, i.file_size, i.compress_size))
print("ZIP:", OUT, os.path.getsize(OUT), "bytes")
