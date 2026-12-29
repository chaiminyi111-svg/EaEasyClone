//+------------------------------------------------------------------+
//|  EaEasyClone.mq5                                                 |
//|  同向网格 EA v2.0 —— 商业授权版（账号绑定 + 到期日）                  |
//+------------------------------------------------------------------+
#property copyright "EaEasyClone"
#property link      ""
#property version   "2.00"
#property description "EaEasy v2.0 ｜ 同向配对平仓 + 授权绑定账号+到期日"

#include <Trade\Trade.mqh>

//======================= 输入参数 ===================================
input string InpKey        = "";                      // 授权卡密
input string InpServer     = "http://127.0.0.1:8000"; // 授权服务器地址
input int    InpGraceMin   = 120;                    // 离线宽限(分钟)

input double InpGridStep   = 3.00;   // 加单间距(美元)
input int    InpMaxLevels  = 38;     // 最大层数
input bool   InpOver       = true;   // 超限后继续加仓
input double InpSingleTP   = 1.00;   // 单兵止盈
input double InpBreakeven  = 1.00;   // 保本偏移
input double InpMaxSpread  = 0.60;   // 最大点差
input double InpFirstLot   = 0.01;   // 首单手数
input double InpLastLot    = 2.00;   // 末档手数
input double InpLotMult    = 1.0;    // 手数倍数
input int    InpMagic      = 20261229; // 魔术号
input int    InpSlippage   = 30;     // 滑点(点)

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
string PFX       = "EEC_";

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
   string url = InpServer + path;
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
      PrintFormat("✗ WebRequest 失败 err=%d (检查 工具→选项→EA→允许 WebRequest 白名单: %s)", err, InpServer);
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
//| 授权缓存（带校验，改文件会失效）                                      |
//+------------------------------------------------------------------+
void CacheSave()
{
   string line = StringFormat("%s|%I64d|%I64d|%I64d|%d|%s",
                              g_token, g_expire, g_lastOk, g_acct, g_days, g_plan);
   uint ck = Fnv1a(line + "|" + g_machine);
   int h = FileOpen("eaeasy_lic.txt", FILE_WRITE | FILE_TXT | FILE_ANSI);
   if(h == INVALID_HANDLE) return;
   FileWriteString(h, line + "|" + IntegerToString((int)ck) + "\n");
   FileClose(h);
}

bool CacheLoad()
{
   int h = FileOpen("eaeasy_lic.txt", FILE_READ | FILE_TXT | FILE_ANSI);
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
//| 授权: 激活                                                          |
//+------------------------------------------------------------------+
bool LicenseActivate()
{
   if(StringLen(InpKey) < 8)
   {
      Print("✗ 未填写授权卡密 InpKey");
      return false;
   }
   string body = StringFormat("{\"key\":\"%s\",\"account\":%I64d,\"broker\":\"%s\",\"terminal\":\"%s\",\"machine\":\"%s\"}",
                              InpKey, g_acct, AccountInfoString(ACCOUNT_COMPANY), "MT5", g_machine);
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
   PrintFormat("✓ 授权激活成功｜套餐 %s｜到期 %s｜剩余 %d 天",
               g_plan, (g_expire == 0 ? "永久" : TimeToString((datetime)g_expire, TIME_DATE | TIME_MINUTES)), g_days);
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
      // 网络不通 → 走离线宽限
      long offline = (long)TimeCurrent() - g_lastOk;
      if(InpGraceMin > 0 && offline < (long)InpGraceMin * 60) return true;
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

   if(LicenseActivate()) return true;

   // 激活失败 → 用本地缓存（离线宽限）
   if(CacheLoad())
   {
      if(g_acct != AccountInfoInteger(ACCOUNT_LOGIN))
      {
         Print("✗ 缓存绑定账号不一致，需重新激活");
         return false;
      }
      long offline = (long)TimeCurrent() - g_lastOk;
      if(InpGraceMin > 0 && offline < (long)InpGraceMin * 60 && (g_expire == 0 || g_expire > (long)TimeCurrent()))
      {
         PrintFormat("⚠ 离线运行（上次心跳 %d 分钟前，宽限 %d 分钟）", (int)(offline / 60), InpGraceMin);
         return true;
      }
   }
   return false;
}

//+------------------------------------------------------------------+
//| 手数阶梯                                                            |
//+------------------------------------------------------------------+
//| 手数阶梯                                                            |
//+------------------------------------------------------------------+
//| 原版 EaEasy 2.0 的 38 档基础手数（与客户/官方仓位计算器同一张表）      |
//| 1 档 0.01 → 38 档 2.00，合计 10.54 手（未乘倍数）                     |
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
   int mn_idx = 0;
   if(idx > 37) idx = 37;                                  // 超过 38 档：按末档继续加
   double lot = BASE_LOTS[idx] * InpLotMult;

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
//| 持仓扫描                                                            |
//+------------------------------------------------------------------+
void ScanPos(int &nbuy, int &nsell, double &lowBuy, double &highSell, double &profit)
{
   nbuy = 0; nsell = 0; profit = 0.0;
   lowBuy = 0; highSell = 0;
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong tk = PositionGetTicket(i);
      if(tk == 0) continue;
      if(PositionGetString(POSITION_SYMBOL) != _Symbol) continue;
      if(PositionGetInteger(POSITION_MAGIC) != InpMagic) continue;

      long   type = PositionGetInteger(POSITION_TYPE);
      double op   = PositionGetDouble(POSITION_PRICE_OPEN);
      profit += PositionGetDouble(POSITION_PROFIT) + PositionGetDouble(POSITION_SWAP);

      if(type == POSITION_TYPE_BUY)
      {
         nbuy++;
         if(lowBuy == 0 || op < lowBuy) lowBuy = op;
      }
      else
      {
         nsell++;
         if(highSell == 0 || op > highSell) highSell = op;
      }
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
   double tp = NormalizeDouble(isBuy ? px + InpSingleTP : px - InpSingleTP, dg);
   string cmt = StringFormat("EEC_%s_T%d", isBuy ? "B" : "S", tier);

   bool ok = isBuy ? g_trade.Buy(lot, _Symbol, 0.0, 0.0, tp, cmt)
                   : g_trade.Sell(lot, _Symbol, 0.0, 0.0, tp, cmt);
   if(ok)
      PrintFormat("★ %s 第%d档 → %.2f 手 @%.2f", isBuy ? "多" : "空", tier, lot, px);
   else
      PrintFormat("✗ %s 第%d档 失败 %d %s", isBuy ? "多" : "空", tier,
                  g_trade.ResultRetcode(), g_trade.ResultRetcodeDescription());
}

//+------------------------------------------------------------------+
//| 全平                                                                |
//+------------------------------------------------------------------+
void CloseAll()
{
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong tk = PositionGetTicket(i);
      if(tk == 0) continue;
      if(PositionGetString(POSITION_SYMBOL) != _Symbol) continue;
      if(PositionGetInteger(POSITION_MAGIC) != InpMagic) continue;
      g_trade.PositionClose(tk);
   }
}

//+------------------------------------------------------------------+
//| 保本处理                                                            |
//+------------------------------------------------------------------+
void ManageBreakeven()
{
   double bid = SymbolInfoDouble(_Symbol, SYMBOL_BID);
   double ask = SymbolInfoDouble(_Symbol, SYMBOL_ASK);
   int dg = (int)SymbolInfoInteger(_Symbol, SYMBOL_DIGITS);

   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong tk = PositionGetTicket(i);
      if(tk == 0) continue;
      if(PositionGetString(POSITION_SYMBOL) != _Symbol) continue;
      if(PositionGetInteger(POSITION_MAGIC) != InpMagic) continue;

      long   type = PositionGetInteger(POSITION_TYPE);
      double op   = PositionGetDouble(POSITION_PRICE_OPEN);
      double sl   = PositionGetDouble(POSITION_SL);
      double tp   = PositionGetDouble(POSITION_TP);

      if(type == POSITION_TYPE_BUY)
      {
         if(bid - op >= InpBreakeven && (sl < op - 1e-9 || sl == 0))
            g_trade.PositionModify(tk, NormalizeDouble(op, dg), tp);
      }
      else
      {
         if(op - ask >= InpBreakeven && (sl > op + 1e-9 || sl == 0))
            g_trade.PositionModify(tk, NormalizeDouble(op, dg), tp);
      }
   }
}

//| 网格主逻辑                                                          |
//+------------------------------------------------------------------+
void ManageGrid()
{
   double ask = SymbolInfoDouble(_Symbol, SYMBOL_ASK);
   double bid = SymbolInfoDouble(_Symbol, SYMBOL_BID);
   double spread = ask - bid;

   int nbuy, nsell;
   double lowBuy, highSell, profit;
   ScanPos(nbuy, nsell, lowBuy, highSell, profit);

   // 点差保护
   if(spread > InpMaxSpread) return;

   // 多单
   if(nbuy == 0)
      OpenTier(true, 1);
   else if(bid <= lowBuy - InpGridStep)
   {
      int next = nbuy + 1;
      if(next <= InpMaxLevels || InpOver) OpenTier(true, next);
   }

   // 空单
   if(nsell == 0)
      OpenTier(false, 1);
   else if(ask >= highSell + InpGridStep)
   {
      int next = nsell + 1;
      if(next <= InpMaxLevels || InpOver) OpenTier(false, next);
   }

   ManageBreakeven();
}

//+------------------------------------------------------------------+
//| 面板                                                                |
//+------------------------------------------------------------------+
void Lbl(const string name, int x, int y, const string text, color c, int size = 9)
{
   string obj = PFX + name;
   if(ObjectFind(0, obj) < 0)
   {
      ObjectCreate(0, obj, OBJ_LABEL, 0, 0, 0);
      ObjectSetInteger(0, obj, OBJPROP_CORNER, CORNER_LEFT_UPPER);
      ObjectSetInteger(0, obj, OBJPROP_XDISTANCE, x);
      ObjectSetInteger(0, obj, OBJPROP_YDISTANCE, y);
      ObjectSetString(0, obj, OBJPROP_FONT, "Microsoft YaHei");
      ObjectSetInteger(0, obj, OBJPROP_FONTSIZE, size);
      ObjectSetInteger(0, obj, OBJPROP_SELECTABLE, false);
   }
   ObjectSetString(0, obj, OBJPROP_TEXT, text);
   ObjectSetInteger(0, obj, OBJPROP_COLOR, c);
}

void PanelUpdate()
{
   int nbuy, nsell;
   double lowBuy, highSell, profit;
   ScanPos(nbuy, nsell, lowBuy, highSell, profit);

   color cAuth = g_auth ? clrLime : clrTomato;
   string sAuth = g_auth
                  ? StringFormat("授权有效 ｜ %s ｜ 余 %d 天", g_plan, g_days)
                  : "授权无效 ｜ 只显示面板，不会下单";

   Lbl("title", 12, 14, "EaEasy v2.0 ｜ 同向网格", clrWhite, 11);
   Lbl("auth",  12, 40, sAuth, cAuth, 10);
   Lbl("acct",  12, 62, StringFormat("账户 %I64d ｜ 余额 %.2f ｜ 净值 %.2f",
                                     g_acct, AccountInfoDouble(ACCOUNT_BALANCE),
                                     AccountInfoDouble(ACCOUNT_EQUITY)), clrSilver, 9);
   Lbl("grid",  12, 82, StringFormat("%s ｜ 多 %d 档 ｜ 空 %d 档 ｜ 浮动 %.2f",
                                     _Symbol, nbuy, nsell, profit), clrSilver, 9);
   Lbl("step",  12, 102, StringFormat("间距 %.2f ｜ 单兵止盈 %.2f ｜ 最大层数 %d ｜ 首单 %.2f",
                                      InpGridStep, InpSingleTP, InpMaxLevels, InpFirstLot), clrGray, 9);

   // 一键平仓按钮
   string btn = PFX + "btn_close";
   if(ObjectFind(0, btn) < 0)
   {
      ObjectCreate(0, btn, OBJ_BUTTON, 0, 0, 0);
      ObjectSetInteger(0, btn, OBJPROP_CORNER, CORNER_LEFT_UPPER);
      ObjectSetInteger(0, btn, OBJPROP_XDISTANCE, 12);
      ObjectSetInteger(0, btn, OBJPROP_YDISTANCE, 124);
      ObjectSetInteger(0, btn, OBJPROP_XSIZE, 118);
      ObjectSetInteger(0, btn, OBJPROP_YSIZE, 26);
      ObjectSetString(0, btn, OBJPROP_FONT, "Microsoft YaHei");
      ObjectSetInteger(0, btn, OBJPROP_FONTSIZE, 9);
      ObjectSetInteger(0, btn, OBJPROP_SELECTABLE, false);
      ObjectSetInteger(0, btn, OBJPROP_STATE, false);
   }
   ObjectSetString(0, btn, OBJPROP_TEXT, "手动一键平仓");
   ObjectSetInteger(0, btn, OBJPROP_BGCOLOR, clrFireBrick);
   ObjectSetInteger(0, btn, OBJPROP_COLOR, clrWhite);
}

//+------------------------------------------------------------------+
//| 一键平仓（面板按钮）                                                        |
//+------------------------------------------------------------------+
void CloseAllManual()
{
   int n = 0;
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong tk = PositionGetTicket(i);
      if(tk == 0) continue;
      if(PositionGetString(POSITION_SYMBOL) != _Symbol) continue;
      if(PositionGetInteger(POSITION_MAGIC) != InpMagic) continue;
      if(g_trade.PositionClose(tk)) n++;
      else PrintFormat("平仓失败 #%I64u：%d %s", tk, g_trade.ResultRetcode(),
                       g_trade.ResultRetcodeDescription());
   }
   PrintFormat("手动一键平仓｜共 %d 单", n);
}

void OnChartEvent(const int id, const long &lparam, const double &dparam, const string &sparam)
{
   if(id == CHARTEVENT_OBJECT_CLICK && sparam == PFX + "btn_close")
   {
      ObjectSetInteger(0, sparam, OBJPROP_STATE, false);
      CloseAllManual();
      PanelUpdate();
   }
}

void PanelDelete()
{
   ObjectsDeleteAll(0, PFX);
}

//+------------------------------------------------------------------+
//| OnInit                                                             |
//+------------------------------------------------------------------+
int OnInit()
{
   g_levels = MathMax(1, InpMaxLevels);

   // 对冲账户检查
   if((ENUM_ACCOUNT_MARGIN_MODE)AccountInfoInteger(ACCOUNT_MARGIN_MODE) != ACCOUNT_MARGIN_MODE_RETAIL_HEDGING)
   {
      Print("✗ 需要【对冲模式 Hedging】账户，当前为净额模式");
      return INIT_FAILED;
   }
   Print("✓ 账户为【对冲模式 Hedging】｜双向网格正常");

   PrintFormat("账户 %I64d｜余额 %.2f｜杠杆 1:%I64d｜点差 %d 点",
               AccountInfoInteger(ACCOUNT_LOGIN), AccountInfoDouble(ACCOUNT_BALANCE),
               AccountInfoInteger(ACCOUNT_LEVERAGE),
               (int)SymbolInfoInteger(_Symbol, SYMBOL_SPREAD));
   PrintFormat("品种 %s｜最小手 %.2f｜手数步长 %.2f｜止损距离 %d 点",
               _Symbol, SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_MIN),
               SymbolInfoDouble(_Symbol, SYMBOL_VOLUME_STEP),
               (int)SymbolInfoInteger(_Symbol, SYMBOL_TRADE_STOPS_LEVEL));
   PrintFormat("价格参数：加单间距 %.2f 美元｜单兵止盈 %.2f｜保本偏移 %.2f｜最大点差 %.2f",
               InpGridStep, InpSingleTP, InpBreakeven, InpMaxSpread);

   g_trade.SetExpertMagicNumber(InpMagic);
   g_trade.SetDeviationInPoints(InpSlippage);
   g_trade.SetTypeFillingBySymbol(_Symbol);
   g_trade.SetAsyncMode(false);

   g_auth = LicenseInit();
   if(!g_auth)
      PrintFormat("★ 授权无效｜账号 %I64d｜只显示面板，不会下单", g_acct);
   else
      PrintFormat("★ 授权有效｜账号 %I64d｜剩余 %d 天", g_acct, g_days);

   PrintFormat("初始化完成 v2.0｜阶梯 %d 档｜倍数 %.1f｜首单 %.2f 手｜末档 %.2f 手｜间距 %.2f",
               g_levels, InpLotMult, InpFirstLot, InpLastLot, InpGridStep);
   if(0 < 1)
      Print("★ 提醒：止损金额 = 0（无硬止损），与原版一致，风险自担");

   PanelUpdate();
   EventSetTimer(60);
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
//| OnTimer —— 心跳 + 面板                                              |
//+------------------------------------------------------------------+
void OnTimer()
{
   if(g_token != "")
   {
      bool ok = LicenseHeartbeat();
      if(!ok && g_auth)
      {
         g_auth = false;
         Print("★ 授权失效，停止下单");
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
   ManageGrid();
}
//+------------------------------------------------------------------+
