# EaEasyClone v2.0 —— 同向网格 EA + 商业授权后台

一套可商业运营的 MT5 网格 EA 及其独立授权后台。EA 端按"账号绑定 + 到期日"授权，后台提供卡密签发、
绑定管理、撤销、续期、统计与事件日志。

```
EaEasyClone/
├─ mql5/
│   ├─ EaEasyClone.mq5         EA 源码（策略 + 授权客户端 + 面板）
│   ├─ EaEasyClone.ex5         编译产物（可直接放进 MT5）
│   └─ compile.log             编译日志（0 errors, 0 warnings）
├─ server/
│   ├─ app.py                  HTTP 服务（纯标准库，零依赖）
│   ├─ db.py                   SQLite 存储层（licenses/bindings/events/products/orders）
│   ├─ pay.py                  易支付签名 / 下单 / 回调校验
│   ├─ static/index.html       管理后台网页
│   ├─ static/buy.html         购买页（/buy）
│   ├─ static/order.html       订单/取卡页（/order/<订单号>）
│   └─ eaeasy.db               运行后生成
└─ docs/
    ├─ API.md                  接口文档
    ├─ 使用说明书.md            客户版说明书（下载/充值/填卡密 一步步）
    ├─ 运营手册.md              上线、发卡、风控、运维
    └─ 安全加固.md              安全审计与加固清单
```

---

## 1. 三分钟跑起来

**① 起后台**（需要 Python 3.8+，无第三方依赖）

```powershell
cd server
python app.py                      # 默认只监听 127.0.0.1:8000
```

首次启动会在控制台**打印一行随机管理员密码（只显示一次）**，形如：
`[init] 已创建管理员 admin / xxxxxxxx （只显示这一次）`
同时自动生成 `server/secret.key`（令牌签名密钥）。

**② 打开管理后台** → http://127.0.0.1:8000/admin

登录 → 点「＋ 生成卡密」→ 选套餐 / 天数 / 数量 → 拿到一串 `EAE-XXXX-XXXX-XXXX-XXXX`。

> 想做**自动发卡**？把 `EPAY_PID / EPAY_KEY / EPAY_URL / EPAY_NOTIFY_URL / EPAY_RETURN_URL`
> 配上，把 `http://<host>:8000/buy` 发给客户即可（付款→回调→自动出卡→客户在 `/order/<单号>` 拿卡密）。
> 不配也能用：`/buy` 下单后后台点「手动发卡」。详见 `docs/运营手册.md` 2.5 节。

**③ 装 EA**

把 `mql5/EaEasyClone.ex5` 复制到 MT5 数据目录的 `MQL5\Experts\`，刷新导航器，拖到图表上。

| 参数 | 说明 |
|---|---|
| `InpKey` | 上面生成的卡密 |
| `InpServer` | 授权服务器地址，如 `http://你的VPS:8000` |
| `InpGraceMin` | 离线宽限分钟数（默认 120 = 2 小时，断网超过就停单） |

**④ 放行 WebRequest（必须做，否则 EA 连不上授权服务器）**

MT5 → 工具 → 选项 → EA 交易 → 勾选「允许 WebRequest for listed URL」→ 添加
`http://你的VPS:8000`（协议+主机+端口，不带路径）。

> 这一步没做的话 EA 日志会打印：
> `✗ WebRequest 失败 err=4014 (检查 工具→选项→EA→允许 WebRequest 白名单)`

**⑤ 验证**

EA 日志应出现：

```
✓ 授权激活成功｜套餐 月卡｜到期 2027-01-28 21:00｜剩余 30 天
★ 授权有效｜账号 20063314｜剩余 30 天
初始化完成 v2.0｜阶梯 38 档｜倍数 1.0｜首单 0.01 手｜末档 2.00 手｜间距 3.00
```

图表左上角面板显示 `授权有效 ｜ 月卡 ｜ 余 30 天`。
若卡密无效 / 过期 / 被撤销，面板变红显示 `授权无效 ｜ 只显示面板，不会下单`，`OnTick` 直接 return。

---

## 2. EA 策略说明

对冲账户（Hedging）双向网格，多空各自独立成阶梯：

| 参数 | 默认 | 含义 |
|---|---|---|
| 加单间距 | 3.00 | 价格逆行 3 美元加一档 |
| 最大层数 | 38 | 阶梯档数 |
| 超限后继续加仓 | true | 满 38 档后仍可继续加 |
| 首单 / 末档 / 倍数 | 0.01 / 2.00 / 1.0 | 手数按等比阶梯从首单递增到末档 |
| 单兵止盈 | 1.00 | 每单独立 TP = 开仓价 ± 1.00 |
| 保本偏移 | 1.00 | 浮盈 ≥ 1.00 后把 SL 移到开仓价 |
| 最大点差 | 0.60 | 点差超过就不开新单 |
| 启用金额止损 | true | 止损金额 ≤ 0 时等于关闭（默认关闭） |
| 启用配对 | false | 开：一多一空合计浮盈 ≥ 0 即配对平掉 |

手数公式（`LotForTier`）：

```
lot(i) = 首单 × (末档/首单)^((i-1)/(层数-1)) × 倍数   → 向下取整到 手数步长，夹在 [最小手, 最大手]
```

---

## 3. 授权模型

```
EA 启动 ──POST /api/v1/activate {key, account}──►  服务器
                 │                                  ├─ 查卡密
                 │                                  ├─ 首次激活 → 开始计时 expires_at = now + days
                 │                                  ├─ 校验绑定账号数 ≤ max_accounts
                 │                                  └─ 返回 HMAC 令牌 v1.<payload>.<sig>
                 ▼
        令牌存本地（MQL5\Files\eaeasy_lic.txt）
                 │
        每 60 秒 ──POST /api/v1/heartbeat {token, account}──► 服务器
                 │        └─ 被撤销 / 过期 → 立刻停单
                 └─ 网络断 → 离线宽限（默认 3 天）内继续跑
```

- 令牌是 `HMAC-SHA256(secret, payload)`，payload 含 `lid/acc/exp/iat`；
- 账号绑定写死在 `bindings` 表，换账号激活直接 `BOUND_OTHER`；
- **设备绑定**：EA 上报设备码（终端数据目录+build+终端名的 SHA256），超出 `max_machines` 直接 `MACHINE_LIMIT`；
- 卡密到期时间 **首次激活才开始算**（未激活的卡密不过期）；
- 后台撤销后，EA 下一次心跳（≤60s）即停单；
- EA 本地缓存带校验（含设备码），手改文件会失效；离线宽限默认 2 小时。

---

## 4. 上线到公网（简要）

```
[EA] ──HTTPS──► [Nginx 443] ──► [python app.py 127.0.0.1:8000] ──► eaeasy.db
```

- `EAEASY_SECRET` 不设也行：自动生成 `server/secret.key`（随机 64 位）。要自己控制就设环境变量（≥ 16 位）
- 管理员密码：首次启动控制台打印；后台右上角「改密码」可改（**改密后旧 token 全部失效**）
- 默认只监听 `127.0.0.1`；公网部署请前置 Nginx（443）+ `EAEASY_HOST=127.0.0.1`
- 安全加固清单与已修漏洞见 `docs/安全加固.md`
- Nginx 反代 + 证书（`docs/运营手册.md` 有配置片段）
- 只暴露 443，8000 只监听 127.0.0.1

详见 `docs/运营手册.md`。

---

## 5. 已知边界

- 令牌的 HMAC 密钥编译在 EA 里，理论上可被逆向提取 —— 商业运营请配合「服务端心跳 + 定期撤销」，
  不要依赖纯离线校验。
- 离线宽限（`InpGraceMin`）默认 3 天，可调 0 关闭。
- 后台是单进程 SQLite，日活几千账号以内够用；再大请换 Postgres。
