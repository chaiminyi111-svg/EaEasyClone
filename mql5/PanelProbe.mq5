//+------------------------------------------------------------------+
//|  PanelProbe.mq5  (indicator version)                              |
//|  一次性取证：把当前图表上 EAE_* 面板对象的全部属性打印到日志       |
//|  指标可以和 EA 共存于同一图表，不会顶掉正在跑的原版 EA             |
//+------------------------------------------------------------------+
#property version   "1.00"
#property indicator_chart_window
#property indicator_plots 0

int OnCalculate(const int rates_total, const int prev_calculated,
                const datetime &time[], const double &open[],
                const double &high[], const double &low[],
                const double &close[], const long &tick_volume[],
                const long &volume[], const int &spread[])
{
   if(prev_calculated > 0) return rates_total;   // 只跑一次

   int total = ObjectsTotal(0, -1, -1);
   PrintFormat("=== PanelProbe: 对象总数 %d ===", total);
   for(int i = 0; i < total; i++)
   {
      string nm = ObjectName(0, i, -1, -1);
      if(StringFind(nm, "EAE_") != 0) continue;
      long typ = ObjectGetInteger(0, nm, OBJPROP_TYPE);
      long x   = ObjectGetInteger(0, nm, OBJPROP_XDISTANCE);
      long y   = ObjectGetInteger(0, nm, OBJPROP_YDISTANCE);
      long w   = ObjectGetInteger(0, nm, OBJPROP_XSIZE);
      long h   = ObjectGetInteger(0, nm, OBJPROP_YSIZE);
      long clr = ObjectGetInteger(0, nm, OBJPROP_COLOR);
      long bg  = ObjectGetInteger(0, nm, OBJPROP_BGCOLOR);
      long brd = ObjectGetInteger(0, nm, OBJPROP_BORDER_COLOR);
      long fsz = ObjectGetInteger(0, nm, OBJPROP_FONTSIZE);
      long crn = ObjectGetInteger(0, nm, OBJPROP_CORNER);
      long sel = ObjectGetInteger(0, nm, OBJPROP_SELECTABLE);
      long bks = ObjectGetInteger(0, nm, OBJPROP_BACK);
      long st  = ObjectGetInteger(0, nm, OBJPROP_STATE);
      string txt = ObjectGetString(0, nm, OBJPROP_TEXT);
      string fname = ObjectGetString(0, nm, OBJPROP_FONT);
      PrintFormat("OBJ %s|type=%d|x=%d|y=%d|w=%d|h=%d|color=%d|bg=%d|border=%d|fontsize=%d|font=%s|corner=%d|sel=%d|back=%d|state=%d|text=[%s]",
                  nm, typ, x, y, w, h, clr, bg, brd, fsz, fname, crn, sel, bks, st, txt);
   }
   Print("=== PanelProbe 完成 ===");
   return rates_total;
}
