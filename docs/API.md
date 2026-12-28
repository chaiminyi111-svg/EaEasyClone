# 接口文档

Base: `http://<host>:8000`
所有 POST 请求体为 JSON，响应 `{"ok": true|false, ...}`。

---

## 一、EA 侧接口（无需登录）

### POST /api/v1/activate

请求
```json
{"key":"EAE-GW3K-3LD4-UFXP-LYGC","account":20063314,"broker":"ZiFi Markets Ltd.","terminal":"MT5",
 "machine":"AABBCCDD11223344"}
```
`machine`：EA 自动上报的设备码（SHA256(终端数据目录|build|终端名) 前 8 字节）。空值时不做设备校验。

成功
```json
{"ok":true,"token":"v1.eyJsaWQiOjEs...","expires_at":1801074464,"days_left":30,
 "plan":"月卡","server_time":1798482459}
```

失败（HTTP 200，`ok:false`）

| code | 含义 |
|---|---|
| `KEY_NOT_FOUND` | 卡密不存在 |
| `REVOKED` | 卡密已撤销 |
| `EXPIRED` | 已过期 |
| `BOUND_OTHER` | 该卡密已绑定其他账号（超出 max_accounts） |
| `MACHINE_LIMIT` | 该卡密已绑定其他设备（超出 max_machines，默认 1） |
| `BAD_REQUEST` | 缺 key 或 account |
| `RATE_LIMIT` | 同 IP 每分钟 > 30 次（HTTP 429） |

首次激活时 `expires_at = now + days*86400`；`days=0` 的卡密 `expires_at=0` 表示永久。

### POST /api/v1/heartbeat

```json
{"token":"v1.eyJ...","account":20063314}
```
成功 `{"ok":true,"expires_at":...,"days_left":30,"server_time":...,"plan":"月卡"}`
失败 code：`BAD_TOKEN` / `REVOKED` / `EXPIRED` / `KEY_NOT_FOUND`

### GET /api/v1/ping

`{"ok":true,"server_time":1798482459,"name":"EaEasy License Server","version":"2.0"}`

---

## 二、管理接口

**两种鉴权方式**（任选）：
- 浏览器：登录后下发 `Set-Cookie: eae_sid=...; HttpOnly; SameSite=Strict`，后续请求自动带
- 脚本：`Authorization: Bearer <admin_token>`（登录响应体里的 `token` 字段仍会返回，兼容用）

**CSRF**：所有管理写操作（POST/DELETE）必须带 `X-CSRF: 1` 头，否则 403 `CSRF`。

### POST /api/admin/login
```json
{"username":"admin","password":"***"}
→ Set-Cookie: eae_sid=...; HttpOnly; SameSite=Strict; Max-Age=43200
→ {"ok":true,"username":"admin"}
```
令牌有效期 12 小时；同 IP 5 分钟内最多 8 次尝试。

### POST /api/admin/logout
清 cookie（`Max-Age=0`）。

### POST /api/admin/changepw
```json
{"old":"***","new":"至少 8 位"}
```
成功后密码版本号变化，**所有旧 token 立即失效**，并重新下发 cookie。

### 多管理员与角色（仅 owner）

| 角色 | 权限 |
|---|---|
| `owner` | 全部，含管理管理员账号 |
| `admin` | 卡密/订单全部读写（生成、撤销、延长、解绑、删除、手动发卡） |
| `viewer` | 只读（看统计/卡密/订单/事件），任何写操作 403 |

| 接口 | 说明 |
|---|---|
| `GET /api/admin/me` | 当前登录人与角色 |
| `GET /api/admin/users` | 管理员列表（owner） |
| `POST /api/admin/users` | `{username,password,role}` 新建（owner） |
| `POST /api/admin/users/{name}/role` | `{role}` 改角色（owner） |
| `POST /api/admin/users/{name}/active` | `{active:0|1}` 停用/启用（owner） |
| `POST /api/admin/users/{name}/resetpw` | `{password}` 重置密码（owner，旧会话立刻失效） |
| `POST /api/admin/users/{name}/del` | 删除（owner） |

保护：不能删除/停用自己；不能把最后一个 owner 降级或删除（`LAST_OWNER` / `PROTECTED`）。
用户名限 `[A-Za-z0-9_.-]{2,32}`，密码至少 8 位。

### GET /api/admin/stats
```json
{"ok":true,"data":{"total":2,"active":1,"unused":1,"expired":0,"revoked":0,
 "bindings":1,"today_activate":2,"online_10m":1,"server_time":...}}
```

### GET /api/admin/licenses?q=&status=&page=1&size=50

`q` 模糊匹配 key/note/plan；`status` ∈ `active|unused|expired|revoked`。
返回项字段：`id,key,plan,days,max_accounts,status,note,created_at,expires_at,bind_count,accounts,state`。

### POST /api/admin/licenses
```json
{"plan":"月卡","days":30,"count":5,"max_accounts":1,"note":"淘宝订单 2026-xxx"}
→ {"ok":true,"keys":["EAE-....", ...]}
```

### POST /api/admin/licenses/{id}/revoke | restore | unbind
请求体 `{}`。撤销后 EA 心跳立即失败并停单；`unbind` 清空该卡密全部账号绑定（可换绑）。

### POST /api/admin/licenses/{id}/extend
```json
{"days":30}
```
`expires_at` 为 NULL（未激活）→ 变成 `now+days`；已过期 → `now+days`；未过期 → 原到期 + days。
永久卡（0）保持不变。

### DELETE /api/admin/licenses/{id}
删卡密 + 其绑定。

### GET /api/admin/events?limit=100
最近事件：`ts, kind(create/activate/activate_fail/revoke/restore/extend/unbind/expired), license_id, account, message, ip`

---

## 四、支付 / 自动发卡

### GET /api/products
公开的商品列表（来自 `products` 表，首次启动自动种 5 个套餐）：
```json
{"ok":true,"data":[{"id":2,"name":"月卡 30天","plan":"月卡","days":30,"price":99.0,"max_accounts":1,"active":1}],"pay_configured":true}
```

### POST /api/pay/create
```json
{"product_id":2,"contact":"buyer@qq.com","pay_type":"alipay"}
→ {"ok":true,"order":{...},"pay_url":"https://pay.xxx/submit.php?pid=...&sign=...","pay_configured":true}
```
`pay_url` 为空时表示未配置支付网关（`EPAY_PID/EPAY_KEY/EPAY_URL` 未设），订单已建但需后台手动发卡。

### GET|POST /api/pay/notify —— 易支付异步回调
参数：`pid, trade_no, out_trade_no, type, name, money, trade_status, sign, sign_type`

校验流程：
1. 验签 `md5(k1=v1&k2=v2... + KEY)`（排除 `sign`/`sign_type`/空值，key 升序）
2. `trade_status == TRADE_SUCCESS`
3. `money` 与订单金额差 ≤ 0.01
4. 幂等：已发卡的订单重复回调不重复发卡
5. 自动建卡密 + 写入订单 + 记事件

响应纯文本：成功 `success`，失败 `fail`。

### GET /api/order/{out_trade_no} —— 买家查单
```json
{"ok":true,"data":{"out_trade_no":"EE2026...","plan":"月卡","days":30,"amount":99.0,
 "status":"delivered","license_key":"EAE-BN69-N4BP-KVTX-5BY3"}}
```
`status`：`pending` / `paid` / `delivered`。

### 页面
| 路径 | 说明 |
|---|---|
| `/buy` | 购买页（选套餐 → 填联系方式 → 跳支付） |
| `/order/<out_trade_no>` | 订单页（3 秒轮询，出卡后一键复制卡密） |

### 管理端
| 接口 | 说明 |
|---|---|
| `GET /api/admin/orders?status=&q=&page=` | 订单列表 |
| `GET /api/admin/orderstats` | `{revenue, revenue_today, orders, orders_paid, orders_pending}` |
| `POST /api/admin/orders/{no}/deliver` | 手动发卡（幂等） |

### 环境变量
| 变量 | 含义 |
|---|---|
| `EPAY_PID` | 易支付商户 ID |
| `EPAY_KEY` | 商户密钥 |
| `EPAY_URL` | 网关，如 `https://pay.example.com` |
| `EPAY_NOTIFY_URL` | 异步回调，如 `https://lic.example.com/api/pay/notify` |
| `EPAY_RETURN_URL` | 同步跳转，如 `https://lic.example.com/order` |

---

## 五、令牌格式

```
v1.<base64url(payload)>.<base64url(HMAC-SHA256(secret, payload_b64))>
payload = {"lid":1,"acc":20063314,"exp":1801074464,"iat":1798482459}
```

管理令牌同构，前缀 `a1.`，`payload={"u":"admin","exp":...}`。
验签用 `hmac.compare_digest`，防时序侧信道。
