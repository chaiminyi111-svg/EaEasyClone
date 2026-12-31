//+------------------------------------------------------------------+
//|  ailis.mq5                                                 |
//|  ailis 1.0 —— 双向网格 EA 商业授权版（账号绑定 + 到期日）                  |
//|  行为对齐原版（内存抓取实证，见 docs/原版真实逻辑_内存抓取.md）|
//+------------------------------------------------------------------+
#property copyright "ailis"
#property link      ""
#property version   "1.00"
#property description "ailis"
#property description "双向网格 + 等差数列手数阶梯 + 整组加权均价保本止盈"
#property description "参数默认值已按原版配置好，挂上即可"
#property description "* 默认无止损：请先设置止损金额再实盘运行"
#property description "ailis 1.0（同向配对平仓 + 授权绑定账号 + 到期日）"

#include <Trade\Trade.mqh>

//======================= 输入参数（与原版一致，共 8 项）===============
input group "① 参数表（与原版完全一致）"
input double 加单间距       = 3.0;     // 加单间距(美元，属性可调)
input int    magic_number   = 0;       // 魔术号(原版=0，靠 comment 认单)

input group "② 止盈与加仓逻辑（价格单位：美元，如 0.80 表示 80 个点）"
input int    最大层数       = 38;      // 最大层数
input bool   超限后继续加仓 = true;    // 超限后继续加仓

input group "③ 风控（原版没有，建议全部开启）"
input bool   启用金额止损   = true;    // 全仓浮亏达到止损金额就全平
input double 止损金额       = 0.0;     // 全仓浮亏达到这个金额就全平并重新开始
input bool   启用层数止损   = true;    // 某一方向达到层数上限就整组平仓

input group "⑤ 同向配对平仓"
input bool   启用配对       = false;   // 同向配对平仓

//======================= 内部常量（原版不暴露在参数表）================
const string 授权服务器   = "https://dajiao.cc.cd:8010";  // 授权服务器
const int    宽限分钟     = 120;      // 离线宽限
const double 单兵止盈     = 1.00;     // 单兵止盈
const double 保本偏移     = 1.00;     // 整组加权均价±
const double 最大点差     = 0.60;     // 最大点差
const int    配对启动档   = 15;       // 配对启动档（原版实证）
const double 配对触发     = 2.00;     // 配对触发金额（原版实证）
const double 保护单手数   = 0.01;     // 保护单手数
const int    上膛秒数     = 5;        // 一键平仓上膛秒数（原版 b079*5 = 1*5 = 5 秒）
const int    滑点         = 30;       // 滑点(点)
const double 手数倍数     = 1.0;      // 手数倍数
const double 首单手数     = 0.01;     // 仅显示
const double 末档手数     = 2.00;     // 仅显示
//======================= 全局状态 ===================================
CTrade g_trade;
bool   g_auth    = false;   // 授权有效
long   g_expire  = 0;       // 到期时间戳 (0=永久)
int    g_days    = 0;       // 剩余天数
string g_plan    = "";
string g_token   = "";
long   g_lastOk  = 0;       // 上次心跳成功(本地时间)
long   g_acct    = 0;
string g_machine = "";      // 设备码
int    g_levels  = 38;      // 实际层数
string PFX       = "AIL_";
bool   g_offline = false;    // 离线授权（文件名携带签名）
string g_licsrc  = "";       // 授权来源说明

// —— 原版行为状态 ——
int    g_cntBuy  = 0;       // 多方向档位计数器
int    g_cntSell = 0;       // 空方向档位计数器
int    g_pairRounds = 0;    // 已配对次数
bool   g_paused  = false;   // 暂停 EA
bool   g_armed   = false;   // 一键平仓已上膛
long   g_armUntil= 0;       // 上膛失效时间
int    g_today   = 0;       // 今日开仓单数
double g_todayProfit = 0.0;  // 今日已平仓盈亏
long   g_dayStamp= 0;
int    g_slow    = 0;       // 低频刷新计数

struct PosInfo
{
   ulong  tk;
   double px;
   double lot;
   double profit;
   string cmt;
};

//+------------------------------------------------------------------+
//| 工具: JSON 取值                                                    |
//+------------------------------------------------------------------+
int JFind(const string js, const string key)
{
   string pat = "\"" + key + "\"";
   int p = StringFind(js, pat);
   if(p < 0) return -1;
   p += StringLen(pat);
   int n = StringLen(js);
   while(p < n && (StringGetCharacter(js, p) == ' ' || StringGetCharacter(js, p) == '\t')) p++;
   if(p < n && StringGetCharacter(js, p) == ':') p++;
   while(p < n && (StringGetCharacter(js, p) == ' ' || StringGetCharacter(js, p) == '\t')) p++;
   return p;
}

string JStr(const string js, const string key)
{
   int p = JFind(js, key);
   if(p < 0 || p >= StringLen(js) || StringGetCharacter(js, p) != '"') return "";
   p++;
   int e = p;
   while(e < StringLen(js) && StringGetCharacter(js, e) != '"') e++;
   return StringSubstr(js, p, e - p);
}

long JNum(const string js, const string key)
{
   int p = JFind(js, key);
   if(p < 0) return -999999999;
   int e = p;
   if(e < StringLen(js) && StringGetCharacter(js, e) == '-') e++;
   while(e < StringLen(js))
   {
      ushort c = StringGetCharacter(js, e);
      if(c < '0' || c > '9') break;
      e++;
   }
   if(e == p) return -999999999;
   return StringToInteger(StringSubstr(js, p, e - p));
}

bool JBool(const string js, const string key)
{
   int p = JFind(js, key);
   if(p < 0) return false;
   return StringSubstr(js, p, 4) == "true";
}

//+------------------------------------------------------------------+
//| HTTP 请求                                                          |
//+------------------------------------------------------------------+
int HttpPost(const string path, const string body, string &resp)
{
   string url = 授权服务器 + path;
   uchar ubuf[];
   int n = StringLen(body);
   char data[];
   if(n > 0)
   {
      StringToCharArray(body, ubuf, 0, n, CP_UTF8);
      ArrayResize(data, n);
      for(int i = 0; i < n; i++) data[i] = (char)ubuf[i];
   }
   else ArrayResize(data, 0);

   char   result[];
   string rh;
   ResetLastError();
   int code = WebRequest("POST", url, "Content-Type: application/json\r\n", 6000, data, result, rh);
   if(code == -1)
   {
      int err = GetLastError();
      PrintFormat("✗ WebRequest 失败 err=%d (检查 工具→选项→EA→允许 WebRequest 白名单: %s)", err, 授权服务器);
      resp = "";
      return -err;
   }
   resp = CharArrayToString(result, 0, WHOLE_ARRAY, CP_UTF8);
   return code;
}

//+------------------------------------------------------------------+
//| 设备码：终端数据目录 + build + 终端名 的 SHA256 前 8 字节            |
//+------------------------------------------------------------------+
string MachineCode()
{
   string s = TerminalInfoString(TERMINAL_DATA_PATH) + "|" +
              IntegerToString(TerminalInfoInteger(TERMINAL_BUILD)) + "|" +
              TerminalInfoString(TERMINAL_NAME);
   uchar src[], key[], res[];
   int n = StringToCharArray(s, src, 0, StringLen(s), CP_UTF8);
   if(n > 0) ArrayResize(src, n);
   if(CryptEncode(CRYPT_HASH_SHA256, src, key, res) != 0 && ArraySize(res) >= 8)
   {
      string hex = "";
      for(int i = 0; i < 8; i++) hex += StringFormat("%02X", res[i]);
      return hex;
   }
   return "NOMACHINE";
}

uint Fnv1a(const string s)
{
   uint h = 2166136261;
   int n = StringLen(s);
   for(int i = 0; i < n; i++)
   {
      h ^= (uint)StringGetCharacter(s, i);
      h *= 16777619;
   }
   return h;
}

//+------------------------------------------------------------------+
//| 离线授权：HMAC-SHA256（MQL5 的 CryptEncode 不支持 HMAC，手写）        |
//+------------------------------------------------------------------+
#define LIC_SECRET "ailis-Offline-2026-9f3a1c7b"

string ToHexStr(const uchar &a[])
{
   string s = "";
   for(int i = 0; i < ArraySize(a); i++) s += StringFormat("%02x", a[i]);
   return s;
}

void Sha256Raw(const uchar &data[], uchar &out[])
{
   uchar nokey[];
   ArrayResize(out, 0);
   if(!CryptEncode(CRYPT_HASH_SHA256, data, nokey, out))
      PrintFormat("✗ CryptEncode 失败 err=%d", GetLastError());
}

void HmacSha256Raw(const string msg, const string key, uchar &out[])
{
   uchar kb[64];
   ArrayInitialize(kb, 0);
   uchar kraw[];
   StringToCharArray(key, kraw, 0, StringLen(key), CP_UTF8);
   if(ArraySize(kraw) > 64)
   {
      uchar kh[];
      Sha256Raw(kraw, kh);
      ArrayCopy(kb, kh, 0, 0, ArraySize(kh));
   }
   else if(ArraySize(kraw) > 0)
      ArrayCopy(kb, kraw, 0, 0, ArraySize(kraw));

   uchar ipad[64], opad[64];
   for(int i = 0; i < 64; i++) { ipad[i] = kb[i] ^ 0x36; opad[i] = kb[i] ^ 0x5C; }

   uchar mraw[];
   StringToCharArray(msg, mraw, 0, StringLen(msg), CP_UTF8);

   uchar inner_in[], inner[];
   ArrayResize(inner_in, 64 + ArraySize(mraw));
   ArrayCopy(inner_in, ipad, 0, 0, 64);
   ArrayCopy(inner_in, mraw, 64, 0, ArraySize(mraw));
   Sha256Raw(inner_in, inner);

   uchar outer_in[];
   ArrayResize(outer_in, 64 + ArraySize(inner));
   ArrayCopy(outer_in, opad, 0, 0, 64);
   ArrayCopy(outer_in, inner, 64, 0, ArraySize(inner));
   Sha256Raw(outer_in, out);
}

string HmacSha256Hex(const string msg, const string key)
{
   uchar out[];
   HmacSha256Raw(msg, key, out);
   return ToHexStr(out);
}

//+------------------------------------------------------------------+
//| 离线授权：文件名 = ailis_<账号>_<到期时间戳>_<16位签名>.ex5        |
//| 签名 = HMAC-SHA256("账号|到期", LIC_SECRET) 的前 16 位 hex            |
//+------------------------------------------------------------------+
bool IsAllDigits(const string s)
{
   int n = StringLen(s);
   if(n == 0) return false;
   for(int i = 0; i < n; i++)
   {
      ushort c = StringGetCharacter(s, i);
      if(c < '0' || c > '9') return false;
   }
   return true;
}

bool IsHex16(const string s)
{
   if(StringLen(s) != 16) return false;
   for(int i = 0; i < 16; i++)
   {
      ushort c = StringGetCharacter(s, i);
      bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
      if(!ok) return false;
   }
   return true;
}

// 返回：0=不是离线授权文件 1=签名无效 -1=账号不符 -2=已过期 -3=成功
int OfflineCheck(long &acctOut, long &expOut)
{
   string name = MQLInfoString(MQL_PROGRAM_NAME);
   string tok[];
   int n = StringSplit(name, '_', tok);
   for(int i = 0; i + 2 < n; i++)
   {
      if(!IsAllDigits(tok[i])) continue;
      if(StringLen(tok[i]) < 4 || StringLen(tok[i]) > 12) continue;
      if(!IsAllDigits(tok[i+1])) continue;
      if(StringLen(tok[i+1]) < 9 || StringLen(tok[i+1]) > 11) continue;
      if(!IsHex16(tok[i+2])) continue;

      long acct = StringToInteger(tok[i]);
      long exp  = StringToInteger(tok[i+1]);
      string full = HmacSha256Hex(StringFormat("%I64d|%I64d", acct, exp), LIC_SECRET);
      string want = StringSubstr(full, 0, 16);
      string got  = tok[i+2];
      StringToLower(got);
      acctOut = acct;
      expOut  = exp;
      if(want != got) return 1;
      if(acct != g_acct) return -1;
      long now = MathMax((long)TimeCurrent(), (long)TimeLocal());
      if(exp != 0 && now > exp) return -2;
      return -3;
   }
   return 0;
}

//+------------------------------------------------------------------+
//| 授权缓存（带校验，改文件会失效）                                      |
//+------------------------------------------------------------------+
void CacheSave()
{
   string line = StringFormat("%s|%I64d|%I64d|%I64d|%d|%s",
                              g_token, g_expire, g_lastOk, g_acct, g_days, g_plan);
   uint ck = Fnv1a(line + "|" + g_machine);
   int h = FileOpen("ailis_lic.txt", FILE_WRITE | FILE_TXT | FILE_ANSI);
   if(h == INVALID_HANDLE) return;
   FileWriteString(h, line + "|" + IntegerToString((int)ck) + "\n");
   FileClose(h);
}

bool CacheLoad()
{
   int h = FileOpen("ailis_lic.txt", FILE_READ | FILE_TXT | FILE_ANSI);
   if(h == INVALID_HANDLE) return false;
   string line = FileReadString(h);
   FileClose(h);
   string p[];
   if(StringSplit(line, '|', p) < 7) return false;
   string core = "";
   for(int i = 0; i < 6; i++) core += (i ? "|" : "") + p[i];
   uint ck = (uint)StringToInteger(p[6]);
   if(ck != Fnv1a(core + "|" + g_machine))
   {
      Print("✗ 授权缓存校验失败（文件被改过或换了设备）");
      return false;
   }
   g_token  = p[0];
   g_expire = StringToInteger(p[1]);
   g_lastOk = StringToInteger(p[2]);
   g_acct   = StringToInteger(p[3]);
   g_days   = (int)StringToInteger(p[4]);
   g_plan   = p[5];
   return (g_token != "");
}

//+------------------------------------------------------------------+
//| 授权: 卡密（原版无此参数，改为从 MQL5\Files\ailis_key.txt 读）        |
//|   文件不存在/为空 → 按账号自动授权或离线文件名授权                        |
//+------------------------------------------------------------------+
string LicKeyFromFile()
{
   int h = FileOpen("ailis_key.txt", FILE_READ | FILE_TXT | FILE_ANSI);
   if(h == INVALID_HANDLE) return "";
   string k = FileReadString(h);
   FileClose(h);
   StringTrimLeft(k);
   StringTrimRight(k);
   StringToUpper(k);
   if(k == "AUTO" || k == "-" || k == "0" || k == "NONE") return "";
   return k;
}

//+------------------------------------------------------------------+
//| 授权: 激活                                                          |
//+------------------------------------------------------------------+
bool LicenseActivate()
{
   string key = LicKeyFromFile();
   StringTrimLeft(key);
   StringTrimRight(key);
   StringToUpper(key);
   if(key == "AUTO" || key == "-" || key == "0" || key == "NONE") key = "";

   if(key == "")
      PrintFormat("→ 未填卡密，按账号自动授权（账号 %I64d）", g_acct);

   string body = StringFormat("{\"key\":\"%s\",\"account\":%I64d,\"broker\":\"%s\",\"terminal\":\"%s\",\"machine\":\"%s\"}",
                              key, g_acct, AccountInfoString(ACCOUNT_COMPANY), "MT5", g_machine);
   string resp = "";
   int code = HttpPost("/api/v1/activate", body, resp);
   if(code != 200)
   {
      PrintFormat("✗ 激活失败 HTTP %d: %s", code, resp);
      return false;
   }
   if(!JBool(resp, "ok"))
   {
      PrintFormat("✗ 激活被拒: %s (%s)", JStr(resp, "message"), JStr(resp, "code"));
      return false;
   }
   g_token  = JStr(resp, "token");
   g_expire = JNum(resp, "expires_at");
   g_days   = (int)JNum(resp, "days_left");
   g_plan   = JStr(resp, "plan");
   g_lastOk = (long)TimeCurrent();
   CacheSave();
   PrintFormat("★ 授权通过｜账号 %I64d｜到期 %s｜剩余 %d 天",
               g_acct, (g_expire == 0 ? "永久" : TimeToString((datetime)g_expire, TIME_DATE | TIME_MINUTES)), g_days);
   return true;
}

//+------------------------------------------------------------------+
//| 授权: 心跳                                                          |
//+------------------------------------------------------------------+
bool LicenseHeartbeat()
{
   if(g_token == "") return false;
   string body = StringFormat("{\"token\":\"%s\",\"account\":%I64d}", g_token, g_acct);
   string resp = "";
   int code = HttpPost("/api/v1/heartbeat", body, resp);
   if(code != 200)
   {
      long offline = (long)TimeCurrent() - g_lastOk;
      if(宽限分钟 > 0 && offline < (long)宽限分钟 * 60) return true;
      Print("✗ 心跳失败且超过离线宽限");
      return false;
   }
   if(!JBool(resp, "ok"))
   {
      PrintFormat("✗ 心跳被拒: %s", JStr(resp, "code"));
      return false;
   }
   g_expire = JNum(resp, "expires_at");
   g_days   = (int)JNum(resp, "days_left");
   g_lastOk = (long)TimeCurrent();
   CacheSave();
   return true;
}

//+------------------------------------------------------------------+
//| 授权: 初始化时判定                                                   |
//+------------------------------------------------------------------+
bool LicenseInit()
{
   g_acct = AccountInfoInteger(ACCOUNT_LOGIN);
   g_machine = MachineCode();
   PrintFormat("设备码 %s", g_machine);

   // —— 1) 离线授权：文件名带签名，不需要联网、不需要白名单 ——
   long lAcct = 0, lExp = 0;
   int lr = OfflineCheck(lAcct, lExp);
   if(lr == -3)
   {
      long now = MathMax((long)TimeCurrent(), (long)TimeLocal());
      g_offline = true;
      g_token   = "";
      g_expire  = lExp;
      g_days    = (lExp == 0) ? 9999 : (int)((lExp - now) / 86400);
      g_plan    = "离线授权";
      g_lastOk  = now;
      g_licsrc  = "文件名";
      PrintFormat("★ 授权通过｜账号 %I64d｜到期 %s｜剩余 %d 天",
                  lAcct, (lExp == 0 ? "永久" : TimeToString((datetime)lExp, TIME_DATE)), g_days);
      return true;
   }
   if(lr != 0)
   {
      if(lr == 1)       Print("✗ 离线授权签名不对：文件名被改过，请重新下载（不要重命名文件）");
      else if(lr == -1) PrintFormat("✗ 离线授权绑定账号 %I64d，当前账号 %I64d", lAcct, g_acct);
      else if(lr == -2) PrintFormat("✗ 离线授权已过期（%s）", TimeToString((datetime)lExp, TIME_DATE));
      g_licsrc = "文件名(无效)";
      return false;
   }

   // —— 2) 联网授权（卡密 / 按账号） ——
   if(LicenseActivate()) return true;

   if(CacheLoad())
   {
      if(g_acct != AccountInfoInteger(ACCOUNT_LOGIN))
      {
         Print("✗ 缓存绑定账号不一致，需重新激活");
         return false;
      }
      long offline = (long)TimeCurrent() - g_lastOk;
      if(宽限分钟 > 0 && offline < (long)宽限分钟 * 60 && (g_expire == 0 || g_expire > (long)TimeCurrent()))
      {
         PrintFormat("⚠ 离线运行（上次心跳 %d 分钟前，宽限 %d 分钟）", (int)(offline / 60), 宽限分钟);
         return true;
      }
   }
   return false;
}

//+------------------------------------------------------------------+
//| 手数阶梯：原版 2.0 的 38 档基础手数                          |
//| 1 档 0.01 → 38 档 2.00，合计 10.54 手（未乘倍数）                     |
//+------------------------------------------------------------------+
double BASE_LOTS[38] =
{
   0.01,0.01,0.01,0.01,0.01,0.01,0.01,0.01,0.02,0.02,0.02,0.02,       // 1-12
   0.05,0.05,0.06,0.06,0.07,0.07,0.08,0.08,0.09,0.10,0.15,            // 13-23
   0.19,0.23,0.26,0.29,0.30,0.35,0.40,0.50,0.60,0.70,0.80,0.90,1,1,2  // 24-38
};

double LotForTier(int tier)
{
   if(tier < 1) tier = 1;
   int idx = tier - 1;
   if(idx > 37) idx = 37;                                  // 超过 38 档：按末档继续加
   double lot = BASE_LOTS[idx] * 手数倍数;

   double step = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_STEP);
   double mn   = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_MIN);
   double mx   = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_MAX);
   if(step <= 0) step = 0.01;
   lot = MathFloor(lot / step + 1e-9) * step;
   if(lot < mn) lot = mn;
   if(lot > mx) lot = mx;
   return NormalizeDouble(lot, 2);
}

//+------------------------------------------------------------------+
//| 认单：原版 magic = 0，靠 comment 识别                                |
//|   首单 / 加多N / 加空N / 保护多 / 保护空                            |
//+------------------------------------------------------------------+
bool IsEaCmt(const string c)
{
   if(c == "首单")   return true;
   if(c == "保护多") return true;
   if(c == "保护空") return true;
   if(StringFind(c, "加多") == 0) return true;
   if(StringFind(c, "加空") == 0) return true;
   return false;
}

string TierCmt(bool isBuy, int tier)
{
   if(tier <= 1) return "首单";
   return StringFormat("%s%d", isBuy ? "加多" : "加空", tier);
}

//+------------------------------------------------------------------+
//| 持仓扫描（按 comment 认单）                                          |
//+------------------------------------------------------------------+
void Collect(PosInfo &buys[], PosInfo &sells[])
{
   ArrayResize(buys, 0);
   ArrayResize(sells, 0);
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong tk = PositionGetTicket(i);
      if(tk == 0) continue;
      if(PositionGetString(POSITION_SYMBOL) != _Symbol) continue;
      string cmt = PositionGetString(POSITION_COMMENT);
      if(!IsEaCmt(cmt)) continue;

      PosInfo p;
      p.tk     = tk;
      p.px     = PositionGetDouble(POSITION_PRICE_OPEN);
      p.lot    = PositionGetDouble(POSITION_VOLUME);
      p.profit = PositionGetDouble(POSITION_PROFIT) + PositionGetDouble(POSITION_SWAP);
      p.cmt    = cmt;

      if(PositionGetInteger(POSITION_TYPE) == POSITION_TYPE_BUY)
      {
         int n = ArraySize(buys); ArrayResize(buys, n + 1); buys[n] = p;
      }
      else
      {
         int n = ArraySize(sells); ArrayResize(sells, n + 1); sells[n] = p;
      }
   }
}

double SumProfit(PosInfo &arr[])
{
   double s = 0;
   for(int i = 0; i < ArraySize(arr); i++) s += arr[i].profit;
   return s;
}

double SumLot(PosInfo &arr[])
{
   double s = 0;
   for(int i = 0; i < ArraySize(arr); i++) s += arr[i].lot;
   return s;
}

double WeightedAvg(PosInfo &arr[])
{
   double vol = 0, sum = 0;
   for(int i = 0; i < ArraySize(arr); i++) { vol += arr[i].lot; sum += arr[i].px * arr[i].lot; }
   if(vol <= 0) return 0;
   return sum / vol;
}

double LowPrice(PosInfo &arr[])
{
   double v = 0;
   for(int i = 0; i < ArraySize(arr); i++)
   {
      if(arr[i].cmt == "保护多" || arr[i].cmt == "保护空") continue;   // 保护单不参与加仓参照价
      if(v == 0 || arr[i].px < v) v = arr[i].px;
   }
   return v;
}

double HighPrice(PosInfo &arr[])
{
   double v = 0;
   for(int i = 0; i < ArraySize(arr); i++)
   {
      if(arr[i].cmt == "保护多" || arr[i].cmt == "保护空") continue;   // 保护单不参与加仓参照价
      if(v == 0 || arr[i].px > v) v = arr[i].px;
   }
   return v;
}

//+------------------------------------------------------------------+
//| 档位校正：计数器 vs 实际持仓                                          |
//+------------------------------------------------------------------+
void SyncCounters(PosInfo &buys[], PosInfo &sells[])
{
   int nb = 0, ns = 0;
   for(int i = 0; i < ArraySize(buys);  i++) if(buys[i].cmt  != "保护多" && buys[i].cmt  != "保护空") nb++;
   for(int i = 0; i < ArraySize(sells); i++) if(sells[i].cmt != "保护多" && sells[i].cmt != "保护空") ns++;

   if(nb != g_cntBuy)
   {
      if(nb > 0 && g_cntBuy > 0)
         PrintFormat("⚠ %s 档位校正：计数器 %d，实际持仓 %d（有残留单）", "多", g_cntBuy, nb);
      g_cntBuy = nb;
   }
   if(ns != g_cntSell)
   {
      if(ns > 0 && g_cntSell > 0)
         PrintFormat("⚠ %s 档位校正：计数器 %d，实际持仓 %d（有残留单）", "空", g_cntSell, ns);
      g_cntSell = ns;
   }
}

//+------------------------------------------------------------------+
//| 开仓                                                                |
//+------------------------------------------------------------------+
void OpenTier(bool isBuy, int tier)
{
   double lot = LotForTier(tier);
   int dg = (int)SymbolInfoInteger(_Symbol, SYMBOL_DIGITS);
   double px = isBuy ? SymbolInfoDouble(_Symbol, SYMBOL_ASK) : SymbolInfoDouble(_Symbol, SYMBOL_BID);
   double tp = NormalizeDouble(isBuy ? px + 单兵止盈 : px - 单兵止盈, dg);
   string cmt = TierCmt(isBuy, tier);

   bool ok = isBuy ? g_trade.Buy(lot, _Symbol, 0.0, 0.0, tp, cmt)
                   : g_trade.Sell(lot, _Symbol, 0.0, 0.0, tp, cmt);
   if(ok)
   {
      if(tier <= 1) PrintFormat("★ %s 第1档 → %.2f 手", isBuy ? "多" : "空", lot);
      else          PrintFormat("★ %s 第%d档 → %.2f 手 @%.2f", isBuy ? "多" : "空", tier, lot, px);
      if(isBuy) g_cntBuy = tier; else g_cntSell = tier;
   }
   else
      PrintFormat("下单失败 %d %s", g_trade.ResultRetcode(), g_trade.ResultRetcodeDescription());
}

//+------------------------------------------------------------------+
//| 休市中重试提示（原版 asm 0x1fd48df23c0，60 秒节流）                  |
//+------------------------------------------------------------------+
void MarketClosedNotice()
{
   static long nextOk = 0;
   long now = (long)TimeCurrent();
   if(now >= nextOk)
      PrintFormat("★ 休市中，已暂停平仓尝试，%s 后再试",
                  TimeToString((datetime)(now + 60), TIME_MINUTES));
   nextOk = now + 60;
}

//+------------------------------------------------------------------+
//| 全平                                                                |
//+------------------------------------------------------------------+
int CloseAll()
{
   PosInfo buys[], sells[];
   Collect(buys, sells);
   int n = 0, fail = 0;
   bool mktClosed = false;
   for(int i = 0; i < ArraySize(buys); i++)
      if(g_trade.PositionClose(buys[i].tk)) n++;
      else
      {
         fail++;
         if(g_trade.ResultRetcode() == TRADE_RETCODE_MARKET_CLOSED) mktClosed = true;
         PrintFormat("平仓失败 #%I64u：%d %s", buys[i].tk, g_trade.ResultRetcode(), g_trade.ResultRetcodeDescription());
      }
   for(int i = 0; i < ArraySize(sells); i++)
      if(g_trade.PositionClose(sells[i].tk)) n++;
      else
      {
         fail++;
         if(g_trade.ResultRetcode() == TRADE_RETCODE_MARKET_CLOSED) mktClosed = true;
         PrintFormat("平仓失败 #%I64u：%d %s", sells[i].tk, g_trade.ResultRetcode(), g_trade.ResultRetcodeDescription());
      }
   if(mktClosed) MarketClosedNotice();
   if(fail > 0) PrintFormat("平仓失败 %d 单（%d %s）", fail, g_trade.ResultRetcode(), g_trade.ResultRetcodeDescription());
   return n;
}

//+------------------------------------------------------------------+
//| 整组加权均价保本止盈（把 TP 刷到组内每一单）                          |
//|   单子 = 单兵止盈；多单 = 加权均价 ± 保本偏移                        |
//+------------------------------------------------------------------+
void ManageGroupTP()
{
   PosInfo buys[], sells[];
   Collect(buys, sells);
   int dg = (int)SymbolInfoInteger(_Symbol, SYMBOL_DIGITS);
   double point = SymbolInfoDouble(_Symbol, SYMBOL_POINT);

   if(ArraySize(buys) > 0)
   {
      double tp;
      if(ArraySize(buys) == 1) tp = buys[0].px + 单兵止盈;
      else                     tp = WeightedAvg(buys) + 保本偏移;
      tp = NormalizeDouble(tp, dg);
      for(int i = 0; i < ArraySize(buys); i++)
      {
         if(!PositionSelectByTicket(buys[i].tk)) continue;
         double cur = PositionGetDouble(POSITION_TP);
         if(MathAbs(cur - tp) < point * 2) continue;
         g_trade.PositionModify(buys[i].tk, PositionGetDouble(POSITION_SL), tp);
      }
   }

   if(ArraySize(sells) > 0)
   {
      double tp;
      if(ArraySize(sells) == 1) tp = sells[0].px - 单兵止盈;
      else                      tp = WeightedAvg(sells) - 保本偏移;
      tp = NormalizeDouble(tp, dg);
      for(int i = 0; i < ArraySize(sells); i++)
      {
         if(!PositionSelectByTicket(sells[i].tk)) continue;
         double cur = PositionGetDouble(POSITION_TP);
         if(MathAbs(cur - tp) < point * 2) continue;
         g_trade.PositionModify(sells[i].tk, PositionGetDouble(POSITION_SL), tp);
      }
   }
}

//+------------------------------------------------------------------+
//| 同向配对（原版实证 2026-12-31 04:37，见 docs/实盘验证记录.md §5.11）  |
//|   门 1: 档数 = int(|p1 - ref| / 加单间距) + 1  >= 配对启动档          |
//|   门 2: |现价 - ref| >= 配对触发（价距口径，非浮盈）                 |
//|   保护单 = 顺向（盈利侧）组里最盈的那一笔（多→开仓价最低，空→最高）|
//|   每轮平 2 笔: 保护单 + 对侧浮亏最大的一笔；（浮盈+浮亏）必须 > 0     |
//+------------------------------------------------------------------+
void SortByProfitAsc(PosInfo &arr[])
{
   int n = ArraySize(arr);
   for(int i = 0; i < n - 1; i++)
      for(int j = i + 1; j < n; j++)
         if(arr[j].profit < arr[i].profit)
         {
            PosInfo t = arr[i]; arr[i] = arr[j]; arr[j] = t;
         }
}

// 顺向最盈的那一笔（多→开仓价最低；空→开仓价最高）
int BestProtectIdx(bool isBuy, PosInfo &mine[])
{
   int idx = -1;
   for(int i = 0; i < ArraySize(mine); i++)
   {
      if(idx < 0) { idx = i; continue; }
      bool better = isBuy ? (mine[i].px < mine[idx].px) : (mine[i].px > mine[idx].px);
      if(better) idx = i;
   }
   return idx;
}

void TryPair(bool isBuy, PosInfo &mine[], PosInfo &other[])
{
   int nm = ArraySize(mine);
   if(nm < 2) return;

   // —— 门 1：档数（价距反推） ——
   double p1 = isBuy ? LowPrice(mine) : HighPrice(mine);      // 第1档
   double ref = isBuy ? HighPrice(mine) : LowPrice(mine);     // 最新档（最远）
   if(p1 <= 0 || ref <= 0) return;
   if(加单间距 <= 0) return;
   int tiers = (int)(MathAbs(p1 - ref) / 加单间距) + 1;
   if(tiers < 配对启动档) return;

   // —— 门 2：价距（|现价 - ref| >= 配对触发） ——
   double cur = isBuy ? SymbolInfoDouble(_Symbol, SYMBOL_BID) : SymbolInfoDouble(_Symbol, SYMBOL_ASK);
   double gap = MathAbs(cur - ref);
   if(gap < 配对触发) return;

   // —— 保护单 = 顺向最盈那一笔 ——
   int pi = BestProtectIdx(isBuy, mine);
   if(pi < 0) return;
   double pf = isBuy ? (cur - mine[pi].px) : (mine[pi].px - cur);   // 价距口径
   if(pf < 配对触发) return;

   // —— 对侧最亏的一笔 ——
   PosInfo cand[];
   ArrayResize(cand, 0);
   for(int i = 0; i < ArraySize(other); i++)
   {
      int n = ArraySize(cand); ArrayResize(cand, n + 1); cand[n] = other[i];
   }
   if(ArraySize(cand) == 0) return;
   SortByProfitAsc(cand);

   double loss = cand[0].profit;
   if(pf + loss <= 0) return;                                  // 净额必须为正

   g_trade.PositionClose(cand[0].tk);                           // 对侧最亏
   g_trade.PositionClose(mine[pi].tk);                          // 保护单自己

   g_pairRounds++;
   double maxDist = MathAbs(cand[0].px - cur);

   PrintFormat("★ 同向配对｜%s 第%d轮｜顺向 %.2f｜保护单浮盈 %+.2f｜带走 1 笔(最远%.1f美元,亏%.2f)｜净 %+.2f｜剩 %d 单",
               isBuy ? "多" : "空", g_pairRounds, pf, pf, maxDist, loss, pf + loss, ArraySize(cand) - 1);
}

void ManagePair()
{
   if(!启用配对) return;
   PosInfo buys[], sells[];
   Collect(buys, sells);
   TryPair(true,  buys,  sells);
   TryPair(false, sells, buys);
}

//+------------------------------------------------------------------+
//| 金额止损                                                            |
//+------------------------------------------------------------------+
void ManageMoneySL()
{
   if(!启用金额止损 || 止损金额 <= 0) return;
   PosInfo buys[], sells[];
   Collect(buys, sells);
   double pf = SumProfit(buys) + SumProfit(sells);
   if(pf > -止损金额) return;

   PrintFormat("★ 金额止损触发｜浮亏 %.2f ≥ %.2f，全平后重新开始", pf, 止损金额);
   CloseAll();
   g_cntBuy = 0; g_cntSell = 0;
}

//+------------------------------------------------------------------+
//| 注：原版「启用层数止损」是死 input（反汇编实证）                      |
//|   加仓闸门只有：最大层数 + 超限后继续加仓（asm 0x1fd48deaf1e）：      |
//|   if(cnt < 最大层数) 继续加仓; else if(超限后继续加仓==0) return;     |
//|   全盘无任何「到层数上限就整组平仓」的代码，也无该字符串。              |
//|   本 EA 与原版一致：该 input 保留（参数表不能动），不做任何动作。        |
//+------------------------------------------------------------------+

//+------------------------------------------------------------------+
//| 网格主逻辑                                                          |
//+------------------------------------------------------------------+
void ManageGrid()
{
   double ask = SymbolInfoDouble(_Symbol, SYMBOL_ASK);
   double bid = SymbolInfoDouble(_Symbol, SYMBOL_BID);
   double spread = ask - bid;

   PosInfo buys[], sells[];
   Collect(buys, sells);
   SyncCounters(buys, sells);

   ManageMoneySL();
   ManageGroupTP();
   ManagePair();

   // 点差保护
   if(spread > 最大点差)
   {
      PrintFormat("点差 %.2f 过大，暂停开仓", spread);
      return;
   }
   // 休市保护
   if((ENUM_SYMBOL_TRADE_MODE)SymbolInfoInteger(_Symbol, SYMBOL_TRADE_MODE) != SYMBOL_TRADE_MODE_FULL)
   {
      Print("休市，暂停开仓");
      return;
   }

   // 保证金检查（原版文案）
   {
      double freeMargin = AccountInfoDouble(ACCOUNT_MARGIN_FREE);
      double need = 0;
      double step = SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_STEP);
      if(step <= 0) step = 0.01;
      ENUM_ORDER_TYPE ot = g_cntBuy == 0 ? ORDER_TYPE_BUY : ORDER_TYPE_SELL;
      double px = (ot == ORDER_TYPE_BUY) ? ask : bid;
      double lot = (g_cntBuy == 0) ? 首单手数 : LotForTier(g_cntBuy + 1);
      if(!OrderCalcMargin(ot, _Symbol, lot, px, need))
         Print("保证金计算失败");
      else if(need > freeMargin)
      {
         Print("可用保证金不足，跳过加仓");
         return;
      }
   }

   // 多方向
   if(g_cntBuy == 0)
      OpenTier(true, 1);
   else
   {
      double low = LowPrice(buys);
      if(low > 0 && ask <= low - 加单间距)
      {
         int next = g_cntBuy + 1;
         if(next <= 最大层数 || 超限后继续加仓) OpenTier(true, next);
      }
   }

   // 空方向
   if(g_cntSell == 0)
      OpenTier(false, 1);
   else
   {
      double high = HighPrice(sells);
      if(high > 0 && bid >= high + 加单间距)
      {
         int next = g_cntSell + 1;
         if(next <= 最大层数 || 超限后继续加仓) OpenTier(false, next);
      }
   }
}

//+------------------------------------------------------------------+
//| 今日单数                                                            |
//+------------------------------------------------------------------+
void CalcToday()
{
   long dayStart = (long)TimeCurrent() - ((long)TimeCurrent() % 86400);
   if(g_dayStamp != dayStart) { g_dayStamp = dayStart; g_today = 0; g_todayProfit = 0; }
   if(!HistorySelect((datetime)dayStart, TimeCurrent())) return;
   int total = HistoryDealsTotal();
   int cnt = 0;
   double pnl = 0.0;
   for(int i = 0; i < total; i++)
   {
      ulong tk = HistoryDealGetTicket(i);
      if(tk == 0) continue;
      if(HistoryDealGetString(tk, DEAL_SYMBOL) != _Symbol) continue;
      if(!IsEaCmt(HistoryDealGetString(tk, DEAL_COMMENT))) continue;
      if(HistoryDealGetInteger(tk, DEAL_ENTRY) == DEAL_ENTRY_IN) cnt++;
      pnl += HistoryDealGetDouble(tk, DEAL_PROFIT)
           + HistoryDealGetDouble(tk, DEAL_SWAP)
           + HistoryDealGetDouble(tk, DEAL_COMMISSION);
   }
   g_today = cnt;
   g_todayProfit = pnl;
}

//+------------------------------------------------------------------+
//| 面板                                                                |
//+------------------------------------------------------------------+
void Rct(const string name, int x, int y, int w, int h, color bg)
{
   string obj = PFX + name;
   if(ObjectFind(ChartID(), obj) < 0)
   {
      ObjectCreate(ChartID(), obj, OBJ_RECTANGLE_LABEL, 0, 0, 0);
      ObjectSetInteger(ChartID(), obj, OBJPROP_CORNER, CORNER_LEFT_UPPER);
      ObjectSetInteger(ChartID(), obj, OBJPROP_XDISTANCE, x);
      ObjectSetInteger(ChartID(), obj, OBJPROP_YDISTANCE, y);
      ObjectSetInteger(ChartID(), obj, OBJPROP_XSIZE, w);
      ObjectSetInteger(ChartID(), obj, OBJPROP_YSIZE, h);
      ObjectSetInteger(ChartID(), obj, OBJPROP_BORDER_TYPE, BORDER_FLAT);
      ObjectSetInteger(ChartID(), obj, OBJPROP_COLOR, bg);
      ObjectSetInteger(ChartID(), obj, OBJPROP_BGCOLOR, bg);
      ObjectSetInteger(ChartID(), obj, OBJPROP_BACK, false);
      ObjectSetInteger(ChartID(), obj, OBJPROP_SELECTABLE, false);
      ObjectSetInteger(ChartID(), obj, OBJPROP_ZORDER, 0);
   }
   ObjectSetInteger(ChartID(), obj, OBJPROP_BGCOLOR, bg);
}

void LblA(const string name, int x, int y, ENUM_ANCHOR_POINT anchor,
          color c, int size, const string text = "")
{
   string obj = PFX + name;
   if(ObjectFind(ChartID(), obj) < 0)
   {
      ObjectCreate(ChartID(), obj, OBJ_LABEL, 0, 0, 0);
      ObjectSetInteger(ChartID(), obj, OBJPROP_CORNER, CORNER_LEFT_UPPER);
      ObjectSetInteger(ChartID(), obj, OBJPROP_XDISTANCE, x);
      ObjectSetInteger(ChartID(), obj, OBJPROP_YDISTANCE, y);
      ObjectSetString(ChartID(), obj, OBJPROP_FONT, "Microsoft YaHei");
      ObjectSetInteger(ChartID(), obj, OBJPROP_FONTSIZE, size);
      ObjectSetInteger(ChartID(), obj, OBJPROP_SELECTABLE, false);
      ObjectSetInteger(ChartID(), obj, OBJPROP_BACK, false);
      ObjectSetInteger(ChartID(), obj, OBJPROP_ZORDER, 1);
   }
   ObjectSetInteger(ChartID(), obj, OBJPROP_ANCHOR, anchor);
   ObjectSetInteger(ChartID(), obj, OBJPROP_COLOR, c);
   ObjectSetInteger(ChartID(), obj, OBJPROP_FONTSIZE, size);
   ObjectSetString(ChartID(), obj, OBJPROP_TEXT, text);
}

void Btn(const string name, int x, int y, int w, int h, color bg, color fg)
{
   string obj = PFX + name;
   if(ObjectFind(ChartID(), obj) < 0)
   {
      ObjectCreate(ChartID(), obj, OBJ_BUTTON, 0, 0, 0);
      ObjectSetInteger(ChartID(), obj, OBJPROP_CORNER, CORNER_LEFT_UPPER);
      ObjectSetInteger(ChartID(), obj, OBJPROP_XDISTANCE, x);
      ObjectSetInteger(ChartID(), obj, OBJPROP_YDISTANCE, y);
      ObjectSetInteger(ChartID(), obj, OBJPROP_XSIZE, w);
      ObjectSetInteger(ChartID(), obj, OBJPROP_YSIZE, h);
      ObjectSetString(ChartID(), obj, OBJPROP_FONT, "Microsoft YaHei");
      ObjectSetInteger(ChartID(), obj, OBJPROP_FONTSIZE, 9);
      ObjectSetInteger(ChartID(), obj, OBJPROP_SELECTABLE, false);
      ObjectSetInteger(ChartID(), obj, OBJPROP_ZORDER, 2);
   }
   ObjectSetInteger(ChartID(), obj, OBJPROP_BGCOLOR, bg);
   ObjectSetInteger(ChartID(), obj, OBJPROP_COLOR, fg);
}

void SetTxt(const string name, const string text, color c)
{
   string obj = PFX + name;
   ObjectSetString(ChartID(), obj, OBJPROP_TEXT, text);
   ObjectSetInteger(ChartID(), obj, OBJPROP_COLOR, c);
}

void PanelUpdate()
{
   PosInfo buys[], sells[];
   Collect(buys, sells);

   double pfBuy  = SumProfit(buys);
   double pfSell = SumProfit(sells);
   double pfAll  = pfBuy + pfSell;
   double lotsBuy = SumLot(buys), lotsSell = SumLot(sells);
   double avgBuy  = WeightedAvg(buys), avgSell = WeightedAvg(sells);
   double lotsAll = lotsBuy + lotsSell;
   double avgAll  = (lotsAll > 0 ? (avgBuy * lotsBuy + avgSell * lotsSell) / lotsAll : 0.0);

   // ---- 静态布局（原版 63 对象）----
   Rct("bg",     13, 21, 332, 258, (color)4535598);
   Rct("card",   14, 22, 330, 256, (color)2760475);
   Rct("pbge",   13, 287, 332, 126, (color)4535598);
   Rct("pbg",    14, 288, 330, 124, (color)3680291);
   Rct("phd",    14, 288, 330, 22, (color)2960790);
   Rct("psl",    14, 310, 330, 20, (color)3680291);
   Rct("hdr",    14, 22, 330, 30, (color)16155195);
   Rct("hdrac",  14, 49, 330, 3, (color)15820387);
   Rct("strip",  14, 52, 330, 26, (color)3680291);
   Rct("th",     14, 78, 330, 20, (color)3286047);
   Rct("lrow",   14, 98, 330, 24, (color)2169641);
   Rct("lac",    14, 98, 3, 24, (color)6176756);
   Rct("srow",   14, 122, 330, 24, (color)3155224);
   Rct("sac",    14, 122, 3, 24, (color)16301368);
   Rct("trow",   14, 146, 330, 26, (color)3483425);
   Rct("drow",   14, 172, 330, 24, (color)3680291);
   Rct("barbg",  26, 214, 306, 8, (color)4469290);
   Rct("barfg",  26, 214, 2, 8, (color)10081076);

   LblA("ptt",   24, 291, ANCHOR_LEFT_UPPER,  (color)16777215, 9);
   LblA("pst",  334, 291, ANCHOR_RIGHT_UPPER, (color)13487615, 9);
   LblA("title", 26, 30, ANCHOR_LEFT_UPPER,  (color)16777215, 9);
   LblA("gap",  110, 29, ANCHOR_LEFT_UPPER,  (color)3984895, 10);
   LblA("sym",  332, 31, ANCHOR_RIGHT_UPPER, (color)16706267, 8);
   LblA("dot",   26, 58, ANCHOR_LEFT_UPPER,  (color)10081076, 9);
   LblA("state", 40, 59, ANCHOR_LEFT_UPPER,  (color)15788258, 9);
   LblA("info", 332, 60, ANCHOR_RIGHT_UPPER, (color)12100500, 8);
   LblA("th0",   28, 82, ANCHOR_LEFT_UPPER,  (color)12100500, 8);
   LblA("th1",  114, 82, ANCHOR_RIGHT_UPPER, (color)12100500, 8);
   LblA("th2",  196, 82, ANCHOR_RIGHT_UPPER, (color)12100500, 8);
   LblA("th3",  256, 82, ANCHOR_RIGHT_UPPER, (color)12100500, 8);
   LblA("th4",  332, 82, ANCHOR_RIGHT_UPPER, (color)12100500, 8);
   LblA("l0",    28, 104, ANCHOR_LEFT_UPPER,  (color)15788258, 9);
   LblA("l1",   114, 104, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("l2",   196, 104, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("l3",   256, 104, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("l4",   332, 104, ANCHOR_RIGHT_UPPER, (color)7434744, 9);
   LblA("s0",    28, 128, ANCHOR_LEFT_UPPER,  (color)15788258, 9);
   LblA("s1",   114, 128, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("s2",   196, 128, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("s3",   256, 128, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("s4",   332, 128, ANCHOR_RIGHT_UPPER, (color)7434744, 9);
   LblA("t0",    28, 153, ANCHOR_LEFT_UPPER,  (color)15788258, 9);
   LblA("t1",   114, 153, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("t2",   196, 153, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("t3",   256, 153, ANCHOR_RIGHT_UPPER, (color)15788258, 9);
   LblA("t4",   332, 153, ANCHOR_RIGHT_UPPER, (color)7434744, 9);
   LblA("d0",    28, 178, ANCHOR_LEFT_UPPER,  (color)12100500, 8);
   LblA("d1",   259, 178, ANCHOR_RIGHT_UPPER, (color)12100500, 8);
   LblA("d2",   332, 177, ANCHOR_RIGHT_UPPER, (color)10081076, 9);
   LblA("barl",  26, 200, ANCHOR_LEFT_UPPER,  (color)12100500, 8);
   LblA("barr", 332, 200, ANCHOR_RIGHT_UPPER, (color)12100500, 8);
   LblA("f1",    26, 260, ANCHOR_LEFT_UPPER,  (color)12100500, 8);
   LblA("f2",   332, 260, ANCHOR_RIGHT_UPPER, (color)7434744, 8);
   LblA("ps1",   24, 314, ANCHOR_LEFT_UPPER,  (color)12100500, 8);
   LblA("ps2",  334, 314, ANCHOR_RIGHT_UPPER, (color)7434744, 9);
   LblA("p1",    24, 332, ANCHOR_LEFT_UPPER,  (color)12100500, 8);
   LblA("p2",    24, 348, ANCHOR_LEFT_UPPER,  (color)15788258, 8);
   LblA("p3",    24, 364, ANCHOR_LEFT_UPPER,  (color)7434744, 8);
   LblA("p4",    24, 382, ANCHOR_LEFT_UPPER,  (color)12100500, 8);
   LblA("p5",    24, 398, ANCHOR_LEFT_UPPER,  (color)7434744, 8);

   Btn("benable",  26, 226, 98, 28, (color)8501520, (color)16777215);
   Btn("bclose",  130, 226, 98, 28, (color)4474095, (color)16777215);
   Btn("bconfirm",234, 226, 98, 28, (color)3680291, (color)12100500);

   // ---- 动态文字 ----
   // 原版：`层 %d/%d · 止损%s` 的 %s 实参恒为常量「关」（asm 0x1fd48de5ea6 → data 0x3d58）
   string sSL = "关";
   string sAuth = g_auth ? StringFormat("%s · 余%d天", _Symbol, g_days)
                         : "授权无效 ｜ 只显示面板，不会下单";

   SetTxt("title", "ailis 1.0", (color)16777215);
   SetTxt("gap",   StringFormat("· 间距 %.2f", 加单间距), (color)3984895);
   SetTxt("sym",   sAuth, (color)16706267);
   SetTxt("dot",   g_paused ? "●" : "●", g_paused ? (color)7434744 : (color)10081076);
   SetTxt("state", g_paused ? "已暂停" : "运行中", (color)15788258);
   // 原版：分子 = max(多单数, 空单数)（asm 0x1fd48de5e30 maxsd），分母 = 最大层数（0xb728）
   int 层数显示 = MathMax(g_cntBuy, g_cntSell);
   SetTxt("info",  启用配对
                   ? StringFormat("层 %d/%d · 止损%s · 配对%d", 层数显示, 最大层数, sSL, g_pairRounds)
                   : StringFormat("层 %d/%d · 止损%s", 层数显示, 最大层数, sSL), (color)12100500);

   SetTxt("th0", "方向", (color)12100500);
   SetTxt("th1", "手数", (color)12100500);
   SetTxt("th2", "持仓均价", (color)12100500);
   SetTxt("th3", "单次", (color)12100500);
   SetTxt("th4", "盈亏", (color)12100500);

   SetTxt("l0", "多", (color)15788258);
   SetTxt("l1", DoubleToString(lotsBuy, 2), (color)15788258);
   SetTxt("l2", DoubleToString(avgBuy, 2), (color)15788258);
   SetTxt("l3", IntegerToString(g_cntBuy), (color)15788258);
   SetTxt("l4", DoubleToString(pfBuy, 2), pfBuy >= 0 ? (color)10081076 : (color)7434744);

   SetTxt("s0", "空", (color)15788258);
   SetTxt("s1", DoubleToString(lotsSell, 2), (color)15788258);
   SetTxt("s2", DoubleToString(avgSell, 2), (color)15788258);
   SetTxt("s3", IntegerToString(g_cntSell), (color)15788258);
   SetTxt("s4", DoubleToString(pfSell, 2), pfSell >= 0 ? (color)10081076 : (color)7434744);

   SetTxt("t0", "总", (color)15788258);
   SetTxt("t1", DoubleToString(lotsAll, 2), (color)15788258);
   SetTxt("t2", DoubleToString(avgAll, 2), (color)15788258);
   SetTxt("t3", IntegerToString(g_cntBuy + g_cntSell), (color)15788258);
   SetTxt("t4", DoubleToString(pfAll, 2), pfAll >= 0 ? (color)10081076 : (color)7434744);

   SetTxt("d0", "今日收益", (color)12100500);
   SetTxt("d1", StringFormat("今日 %d 单", g_today), (color)12100500);
   SetTxt("d2", StringFormat("%+.2f", g_todayProfit), g_todayProfit >= 0 ? (color)10081076 : (color)7434744);

   double absPf = MathAbs(pfAll);
   SetTxt("barl", "浮亏占用", (color)12100500);
   // 原版：止损金额>0 → "%.2f / %.2f"；=0 → "%.2f / 未设"（asm 0x1fd48de78f6 ucomisd）
   SetTxt("barr", 止损金额 > 0 ? StringFormat("%.2f / %.2f", absPf, 止损金额)
                               : StringFormat("%.2f / 未设", absPf), (color)12100500);
   ObjectSetInteger(ChartID(), PFX + "barfg", OBJPROP_XSIZE,
                    (int)MathMax(2.0, MathMin(306.0, 306.0 * absPf / (止损金额 > 0 ? 止损金额 : 1.0))));

   SetTxt("f1", StringFormat("权益 %s   可用 %s",
                              DoubleToString(AccountInfoDouble(ACCOUNT_EQUITY), 2),
                              DoubleToString(AccountInfoDouble(ACCOUNT_MARGIN_FREE), 2)), (color)12100500);
   SetTxt("f2", StringFormat("浮亏 %.2f", pfAll), pfAll >= 0 ? (color)10081076 : (color)7434744);

   SetTxt("ps1", "层数止损", (color)12100500);
   // 原版字符串表只有「关闭」没有「开启」→ ps2 恒为「关闭」
   SetTxt("ps2", "关闭", (color)7434744);

   // 配对区
   SetTxt("ptt", "同向配对", (color)16777215);
   SetTxt("pst", 启用配对 ? "● 已开启" : "● 已关闭", 启用配对 ? (color)10081076 : (color)13487615);
   SetTxt("p1", StringFormat("启动 %d 档 · 触发 %.2f 美元 · 已配对 %d 次",
                             配对启动档, 配对触发, g_pairRounds), (color)12100500);

   string sBuy = "", sSell = "", sWorstBuy = "", sWorstSell = "";
   if(ArraySize(buys) > 0)
   {
      int pi = BestProtectIdx(true, buys);
      double cur = SymbolInfoDouble(_Symbol, SYMBOL_BID);
      double pf  = cur - buys[pi].px;
      sBuy = StringFormat("多 保护 %.2f手@%.2f 还差 %.2f", buys[pi].lot, buys[pi].px,
                          MathMax(0.0, 配对触发 - pf));
      if(ArraySize(sells) > 0)
      {
         int wi = 0;
         for(int i = 1; i < ArraySize(sells); i++)
            if(sells[i].profit < sells[wi].profit) wi = i;
         sWorstBuy = StringFormat("    最亏 %.2f · 保护浮盈 %+.2f", MathAbs(sells[wi].profit), pf);
      }
   }
   if(ArraySize(sells) > 0)
   {
      int pi = BestProtectIdx(false, sells);
      double cur = SymbolInfoDouble(_Symbol, SYMBOL_ASK);
      double pf  = sells[pi].px - cur;
      sSell = StringFormat("空 保护 %.2f手@%.2f 还差 %.2f", sells[pi].lot, sells[pi].px,
                           MathMax(0.0, 配对触发 - pf));
      if(ArraySize(buys) > 0)
      {
         int wi = 0;
         for(int i = 1; i < ArraySize(buys); i++)
            if(buys[i].profit < buys[wi].profit) wi = i;
         sWorstSell = StringFormat("    最亏 %.2f · 保护浮盈 %+.2f", MathAbs(buys[wi].profit), pf);
      }
   }
   if(sBuy == "")  sBuy  = StringFormat("多 层数 %d/%d 未启动", g_cntBuy, 配对启动档);
   if(sSell == "") sSell = StringFormat("空 层数 %d/%d 未启动", g_cntSell, 配对启动档);

   SetTxt("p2", sBuy, (color)15788258);
   SetTxt("p3", sWorstBuy == "" ? "Label" : sWorstBuy, (color)7434744);
   SetTxt("p4", sSell, (color)12100500);
   SetTxt("p5", sWorstSell == "" ? "Label" : sWorstSell, (color)7434744);

   // 按钮文字
   ObjectSetString(ChartID(), PFX + "benable", OBJPROP_TEXT, g_paused ? "开始 EA" : "暂停 EA");
   ObjectSetString(ChartID(), PFX + "bclose", OBJPROP_TEXT, "一键平仓");
   if(g_armed)
   {
      int left = (int)(g_armUntil - (long)TimeCurrent());
      if(left < 0) left = 0;
      ObjectSetString(ChartID(), PFX + "bconfirm", OBJPROP_TEXT, StringFormat("确认 %d", left));
      ObjectSetInteger(ChartID(), PFX + "bconfirm", OBJPROP_BGCOLOR, (color)4474095);
   }
   else
   {
      ObjectSetString(ChartID(), PFX + "bconfirm", OBJPROP_TEXT, "确认平仓");
      ObjectSetInteger(ChartID(), PFX + "bconfirm", OBJPROP_BGCOLOR, (color)3680291);
   }
   ChartRedraw(ChartID());
   static int dbg=0;
}

//+------------------------------------------------------------------+
//| 一键平仓（两步：上膛 → 确认）                                        |
//|   原版流程（asm 0x1fd48dec321 起）：                                  |
//|   bclose：已上膛 → “已取消平仓”；无持仓 → “当前没有持仓”；否则上膛     |
//|   bconfirm：未上膛 → “请先点『一键平仓』上膛”；超时 → “确认已超时，请重新上膛”；|
//|   否则 “已确认平仓” → 平仓前才查休市 / 算法交易                        |
//+------------------------------------------------------------------+
void ArmClose()
{
   if(g_armed) { g_armed = false; Print("已取消平仓"); PanelUpdate(); return; }

   PosInfo buys[], sells[];
   Collect(buys, sells);
   int n = ArraySize(buys) + ArraySize(sells);
   if(n == 0) { Print("当前没有持仓"); return; }

   g_armed = true;
   g_armUntil = (long)TimeCurrent() + 上膛秒数;
   PrintFormat("已上膛：%d 秒内点『确认』平掉全部 %d 单", 上膛秒数, n);
   PanelUpdate();
}

void ConfirmClose()
{
   if(!g_armed) { Print("请先点『一键平仓』上膛"); return; }
   if((long)TimeCurrent() > g_armUntil)
   {
      g_armed = false;
      Print("确认已超时，请重新上膛");
      return;
   }
   g_armed = false;
   Print("已确认平仓");

   // 原版：休市 / 算法交易 两道闸在真正平仓前才查（asm 0x1fd48dec6a0）
   if((ENUM_SYMBOL_TRADE_MODE)SymbolInfoInteger(_Symbol, SYMBOL_TRADE_MODE) != SYMBOL_TRADE_MODE_FULL)
   { Print("休市中，无法平仓"); PanelUpdate(); return; }
   if(!TerminalInfoInteger(TERMINAL_TRADE_ALLOWED))
   {
      Print("算法交易未开启，无法平仓");
      Print("★ 平仓被拒：算法交易(Algo Trading)总开关未开启");
      PanelUpdate(); return;
   }

   int n = CloseAll();
   PrintFormat("手动一键平仓｜共 %d 单", n);
   g_cntBuy = 0; g_cntSell = 0;
   PanelUpdate();
}

void OnChartEvent(const int id, const long &lparam, const double &dparam, const string &sparam)
{
   if(id != CHARTEVENT_OBJECT_CLICK) return;

   if(sparam == PFX + "bclose")
   {
      ObjectSetInteger(ChartID(), sparam, OBJPROP_STATE, false);
      ArmClose();
   }
   else if(sparam == PFX + "bconfirm")
   {
      ObjectSetInteger(ChartID(), sparam, OBJPROP_STATE, false);
      ConfirmClose();
   }
   else if(sparam == PFX + "benable")
   {
      ObjectSetInteger(ChartID(), sparam, OBJPROP_STATE, false);
      g_paused = !g_paused;
      if(g_paused) Print("暂停 EA");
      else         Print("开始 EA");
      PanelUpdate();
   }
}

void PanelDelete()
{
   ObjectsDeleteAll(ChartID(), PFX);
}

//+------------------------------------------------------------------+
//| OnInit                                                             |
//+------------------------------------------------------------------+
int OnInit()
{
   g_levels = MathMax(1, 最大层数);

   if((ENUM_ACCOUNT_MARGIN_MODE)AccountInfoInteger(ACCOUNT_MARGIN_MODE) != ACCOUNT_MARGIN_MODE_RETAIL_HEDGING)
   {
      Print("⚠⚠⚠ 账户不是对冲模式！当前为【锁定模式 Netting】");
      Print("⚠⚠⚠ 双向下单会互相抵消，只能看到一边的持仓！请换对冲账户。");
      Print("非对冲账户，无法双向");
      return INIT_FAILED;
   }
   Print("✓ 账户为【对冲模式 Hedging】｜双向网格正常");

   PrintFormat("账户 %I64d｜余额 %.2f｜杠杆 1:%d｜点差 %d 点",
               AccountInfoInteger(ACCOUNT_LOGIN), AccountInfoDouble(ACCOUNT_BALANCE),
               (int)AccountInfoInteger(ACCOUNT_LEVERAGE),
               (int)SymbolInfoInteger(_Symbol, SYMBOL_SPREAD));
   PrintFormat("品种 %s｜最小手 %.2f｜手数步长 %.2f｜止损距离 %d 点",
               _Symbol, SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_MIN),
               SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_STEP),
               (int)SymbolInfoInteger(_Symbol, SYMBOL_TRADE_STOPS_LEVEL));
   PrintFormat("价格参数：加单间距 %.2f 美元｜单兵止盈 %.2f｜保本偏移 %.2f｜最大点差 %.2f",
               加单间距, 单兵止盈, 保本偏移, 最大点差);

   g_trade.SetExpertMagicNumber(magic_number);
   g_trade.SetDeviationInPoints(滑点);
   g_trade.SetTypeFillingBySymbol(_Symbol);
   g_trade.SetAsyncMode(false);

   g_auth = LicenseInit();
   if(!g_auth)
      PrintFormat("★ 授权无效｜账号 %I64d｜只显示面板，不会下单", g_acct);
   else
      PrintFormat("★ 授权有效｜账号 %I64d｜剩余 %d 天", g_acct, g_days);

   PrintFormat("初始化完成 1.0｜阶梯 %d 档｜倍数 %.1f｜首单 %.2f 手｜末档 %.2f 手｜间距 %.2f",
      g_levels, 手数倍数, 首单手数, 末档手数, 加单间距);
   if(!启用金额止损 || 止损金额 <= 0)
      Print("★ 提醒：止损金额 = 0（无硬止损），与原版一致，风险自担");

   // 重启后恢复计数器（按实际持仓）
   PosInfo buys[], sells[];
   Collect(buys, sells);
   SyncCounters(buys, sells);

   CalcToday();
   PanelUpdate();
   EventSetTimer(1);
   return INIT_SUCCEEDED;
}

//+------------------------------------------------------------------+
//| OnDeinit                                                           |
//+------------------------------------------------------------------+
void OnDeinit(const int reason)
{
   EventKillTimer();
   PanelDelete();
}

//+------------------------------------------------------------------+
//| OnTimer —— 心跳 + 上膛倒计时 + 面板                                   |
//+------------------------------------------------------------------+
void OnTimer()
{
   if(g_armed && (long)TimeCurrent() > g_armUntil)
   {
      g_armed = false;
      Print("确认已超时，已自动取消");
   }

   g_slow++;
   if(g_slow >= 30) { g_slow = 0; CalcToday(); }

   if(g_slow == 1 && g_token != "")
   {
      bool ok = LicenseHeartbeat();
      if(!ok && g_auth)
      {
         g_auth = false;
         if(g_expire != 0 && g_expire <= (long)TimeCurrent())
            Print("★ 授权到期，EA 已停止交易");
         else
            Print("★ 授权无效｜账号 %I64d｜只显示面板，不会下单", g_acct);
      }
      else if(ok && !g_auth)
      {
         g_auth = true;
         Print("★ 授权恢复");
      }
   }
   PanelUpdate();
}

//+------------------------------------------------------------------+
//| OnTick                                                             |
//+------------------------------------------------------------------+
void OnTick()
{
   if(!g_auth) return;
   if(g_paused) return;
   ManageGrid();
}
//+------------------------------------------------------------------+
