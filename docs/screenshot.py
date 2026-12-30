import ctypes, ctypes.wintypes as wt, zlib, struct
from ctypes import wintypes
u=ctypes.windll.user32; g=ctypes.windll.gdi32
W=u.GetSystemMetrics(0); H=u.GetSystemMetrics(1)
print("screen", W, H)
hdc=u.GetDC(0); mdc=g.CreateCompatibleDC(hdc)
bmp=g.CreateCompatibleBitmap(hdc, W, H); g.SelectObject(mdc, bmp)
g.BitBlt(mdc, 0, 0, W, H, hdc, 0, 0, 0x00CC0020)
class BMI(ctypes.Structure):
    _fields_=[("biSize",wintypes.DWORD),("biWidth",wintypes.LONG),("biHeight",wintypes.LONG),("biPlanes",wintypes.WORD),("biBitCount",wintypes.WORD),("biCompression",wintypes.DWORD),("biSizeImage",wintypes.DWORD),("biXPelsPerMeter",wintypes.LONG),("biYPelsPerMeter",wintypes.LONG),("biClrUsed",wintypes.DWORD),("biClrImportant",wintypes.DWORD)]
bi=BMI(); bi.biSize=ctypes.sizeof(BMI); bi.biWidth=W; bi.biHeight=-H; bi.biPlanes=1; bi.biBitCount=32
buf=ctypes.create_string_buffer(W*H*4)
g.GetDIBits(mdc, bmp, 0, H, buf, ctypes.byref(bi), 0)
raw=buf.raw
rows=[]
for y in range(H):
    row=bytearray([0])
    for x in range(W):
        o=(y*W+x)*4
        row += bytes((raw[o+2], raw[o+1], raw[o]))
    rows.append(bytes(row))
def chunk(t,d): return struct.pack(">I", len(d))+t+d+struct.pack(">I", zlib.crc32(t+d)&0xffffffff)
out=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR", struct.pack(">IIBBBBB", W,H,8,2,0,0,0))+chunk(b"IDAT", zlib.compress(b"".join(rows),6))+chunk(b"IEND", b"")
open(r"C:\Users\Administrator\Desktop\EaEasyClone\docs\并排对比.png","wb").write(out)
print("saved screen png", len(out))
blue=[(x,y) for y in range(H) for x in range(W) if raw[(y*W+x)*4+2]==59 and raw[(y*W+x)*4+1]==130 and raw[(y*W+x)*4]==246]
print("blue", len(blue))
if blue:
    xs=[p[0] for p in blue]; ys=[p[1] for p in blue]
    print("bbox", min(xs), min(ys), max(xs), max(ys))
    g1=[p for p in blue if p[0]<800]; g2=[p for p in blue if p[0]>=800]
    print("left", len(g1), "right", len(g2))
