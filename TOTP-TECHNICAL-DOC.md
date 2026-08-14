# TOTP 验证码生成器 — 技术实现文档

## 1. 什么是 TOTP

TOTP（Time-based One-Time Password，基于时间的一次性密码）是一种双因素认证（2FA）机制，定义于 [RFC 6238](https://tools.ietf.org/html/rfc6238)。

核心思想：**客户端和服务器共享一个密钥（Secret Key），双方各自根据当前时间独立计算出相同的 6 位数字验证码**。只要时间同步且密钥一致，双方生成的验证码必然相同。

### 与 HOTP 的关系

TOTP 是 HOTP（HMAC-based OTP，RFC 4226）的扩展：

```
HOTP(K, C) = Truncate(HMAC-SHA1(K, C))    // C 是计数器
TOTP(K)    = HOTP(K, T)                    // T 是时间计数器，替代了递增计数器
```

HOTP 依赖一个递增的计数器，每用一次 +1；TOTP 用时间代替计数器，无需记录使用次数。

---

## 2. TOTP 算法流程

### 2.1 总览

```
输入: Secret Key (Base32 编码)
输出: 6 位数字验证码

Secret Key
    │
    ▼
Base32 解码为十六进制字节
    │
    ▼
获取当前 Unix 时间戳 (秒)
    │
    ▼
时间戳 ÷ 30，取整 → 时间步 (Time Step)
    │
    ▼
时间步转为 16 字节大端序十六进制字符串
    │
    ▼
HMAC-SHA1(密钥, 时间步消息)  → 20 字节哈希
    │
    ▼
动态截取 (Dynamic Truncation) → 4 字节
    │
    ▼
取模 10^6 → 6 位数字
```

### 2.2 第一步：Base32 解码

用户输入的密钥是 Base32 编码的字符串（如 `JBSWY3DPEHPK3PXP`）。

Base32 字符表：`ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`

解码过程：
1. 将每个字符映射为 5 位二进制值（2^5 = 32，所以是 5 位）
2. 将所有二进制位拼接
3. 每 4 位一组，转换为十六进制

```
示例: "JBSWY3DP"

J → 9  → 01001
B → 1  → 00001
S → 18 → 10010
W → 22 → 10110
Y → 24 → 11000
3 → 27 → 11011
D → 3  → 00011
P → 15 → 01111

拼接: 01001 00001 10010 10110 11000 11011 00011 01111

每4位分组: 0100 1000 0110 0101 0110 1100 0110 1100 0011 0111 1
十六进制:    4    8    6    5    6    C    6    C    3    7

→ "48656C6C37" (不足偶数长度则补 '0')
```

### 2.3 第二步：计算时间步

```
T = floor(currentUnixTime / 30)
```

- Unix 时间戳：从 1970-01-01 00:00:00 UTC 到现在的秒数
- 时间步长：30 秒（RFC 6238 推荐值），意味着每 30 秒生成一个新的验证码
- 将时间戳转为 16 字节（32 个十六进制字符）的大端序表示

```
示例: 假设当前时间戳 = 1717000000
T = floor(1717000000 / 30) = 57233333
十六进制 = 0x0369ED35
补齐16字节 = "000000000000000000000000000369ED35"... 实际为 "000000000369ED35" 补齐到 16 字符
→ "000000000369ED35" → leftpad 到 16 字符
```

### 2.4 第三步：HMAC-SHA1 计算

使用密钥和时间步消息进行 HMAC-SHA1 运算：

```
hmac = HMAC-SHA1(key_hex, time_step_hex)
```

HMAC-SHA1 输出固定 **20 字节（40 个十六进制字符）** 的哈希值。

```
示例输出: "1f8698690bd5c0f517889a5e3b37744a1921e709"
```

### 2.5 第四步：动态截取（Dynamic Truncation）

从 20 字节的 HMAC 结果中提取一个 31 位整数：

1. 取 HMAC 最后一个字节的低 4 位作为偏移量 `offset`
2. 从 `offset` 位置开始取 4 个字节（32 位）
3. 与 `0x7FFFFFFF` 做与运算，清除最高位（确保是正整数）

```
示例:
hmac = "1f8698690bd5c0f517889a5e3b37744a1921e709"
最后一个字节 = "09" → 9
offset = 9

从位置 9*2=18 开始取 8 个十六进制字符:
hmac.substr(18, 8) = "e3b37744"

与 0x7FFFFFFF 做与运算:
0xe3b37744 & 0x7FFFFFFF = 0x63b37744 = 1672857412
```

### 2.6 第五步：取模得到 6 位验证码

```
otp = (truncated_value) % 1000000
```

```
1672857412 % 1000000 = 857412
不足6位则前补0: "857412"
```

最终输出：**857412**

---

## 3. 本项目的技术实现

### 3.1 项目结构

```
totp/
└── index.html    # 单文件，内嵌 CSS + JS，浏览器直接打开即可
```

外部依赖：
- [jsSHA 3.3.1](https://cdnjs.cloudflare.com/ajax/libs/jsSHA/3.3.1/sha1.js) — 提供 HMAC-SHA1 计算
- 免费时间同步接口（多源自动降级，均支持 CORS）：
  - [timeapi.io](https://timeapi.io/) — 主源，JSON `dateTime`，毫秒精度
  - [time.akamai.com](https://time.akamai.com) — 备源，纯文本 epoch 秒
  - [worldtimeapi.org](https://worldtimeapi.org/) — 兜底源，JSON `unixtime`（近期不稳定）

### 3.2 核心函数

#### `base32tohex(base32)` — Base32 解码

```
输入: "JBSWY3DPEHPK3PXP"
输出: "48656C6C6F48656C6C6F" (十六进制字符串)
```

逐字符查表，每个字符转为 5 位二进制，拼接后每 4 位转一个十六进制字符。

#### `generateTOTP(secret)` — TOTP 生成主函数

```
输入: Base32 密钥字符串
输出: 6 位数字验证码
```

完整流程对应第 2 节的 5 个步骤：

```javascript
function generateTOTP(secret) {
    // 1. Base32 → Hex
    var key = base32tohex(secret);

    // 2. 获取校正后的时间戳，计算时间步
    var epoch = getEpoch();                             // 校正后的秒级时间戳
    var time = leftpad(dec2hex(Math.floor(epoch / 30)), 16, '0');  // 16字节大端序

    // 3. HMAC-SHA1
    var hmacObj = new jsSHA("SHA-1", "HEX");
    hmacObj.setHMACKey(key, "HEX");
    hmacObj.update(time);
    var hmac = hmacObj.getHMAC("HEX");

    // 4. 动态截取
    var offset = hex2dec(hmac.substring(hmac.length - 1));
    var otp = (hex2dec(hmac.substr(offset * 2, 8)) & hex2dec('7fffffff')) + '';

    // 5. 取模，返回后6位
    return otp.substr(otp.length - 6, 6);
}
```

### 3.3 时间校正机制

TOTP 对时间精度敏感，设备时钟偏差超过几秒就会导致验证码不匹配。

#### 自动同步（多源 + 中点校正 + 重试 + 周期重同步）

页面加载时、以及之后每 10 分钟，按顺序尝试多个免费时间接口，取第一个可用者：

```
TIME_SOURCES（按优先级）:
  1. timeapi.io       → JSON dateTime（毫秒精度，UTC）
  2. time.akamai.com  → 纯文本 epoch 秒
  3. worldtimeapi.org → JSON unixtime 秒（备用）
```

对每个接口采样 2 次，取 RTT 最小的一次，用**中点校正**估算偏移：

```
t1 = 请求发出时刻（本地）
t2 = 响应接收时刻（本地）
offset = serverTime − (t1 + (t2 − t1) / 2)     // 单程延迟 = RTT / 2
```

- 单请求 3 秒超时（`AbortController`），失败自动切换到下一个接口
- 全部失败则保留本地时间，15 秒后重试，最多 3 次；同时提示可手动校正
- 结果页提供「重新同步」按钮，可随时手动触发

> ⚠️ 为什么不用 HTTP `Date` 响应头？虽然每个响应都带 `Date` 头，
> 但它**不在 CORS 安全名单（CORS-safelisted response headers）中**，
> 跨域 `fetch` 读不到，必须读取响应体里的时间字段。

偏移量以**毫秒**存储（`localStorage.totp_offset_ms`），旧版按秒存储的
`totp_offset` 会自动迁移；手动 ±1 秒微调每次增减 1000ms。

#### 手动微调

提供 `−` / `+` 按钮，每次调整 1 秒，校正值持久化到 `localStorage`。

```javascript
function getEpoch() {
    return Math.floor(Date.now() / 1000) + timeOffset;
}
```

所有 TOTP 计算都使用 `getEpoch()` 获取校正后的时间，而非直接用 `Date.now()`。

### 3.4 界面交互流程

```
┌─────────────────────────┐
│    输入 Base32 密钥      │
│    [________________]    │
│    [  生成验证码  ]      │
│    时间同步状态提示       │
└──────────┬──────────────┘
           │ 点击"生成验证码"
           ▼
┌─────────────────────────┐
│       ⏱ 28              │  ← 30秒倒计时 + 环形进度
│                          │
│     857 412              │  ← 6位验证码
│                          │
│   时间校正 [−] 0s [+]   │  ← 手动微调
│   [   复制验证码   ]     │
│   ← 返回更换密钥         │
└─────────────────────────┘
```

- **每秒执行一次 `tick()`**：更新倒计时数字、环形进度条、验证码
- **倒计时归零时自动刷新验证码**（因为时间步变了，HMAC 输入不同）
- **复制功能**：通过 `navigator.clipboard.writeText()` 写入剪贴板

### 3.5 数据持久化

使用 `localStorage` 存储两项数据：

| Key | 内容 | 用途 |
|-----|------|------|
| `totp_last_secret` | 用户输入的密钥原文 | 下次打开自动填充 |
| `totp_offset_ms` | 时间校正值（毫秒） | 避免每次重新同步；旧版 `totp_offset`（秒）自动迁移 |

---

## 4. 安全性说明

### 本地运行，无服务端

- 所有计算在浏览器本地完成，密钥不会发送到任何服务器
- jsSHA 是纯 JavaScript 实现的加密库，不依赖原生模块
- 唯一的外部请求是 `worldtimeapi.org` 获取时间，不传输密钥

### 密钥存储风险

- `localStorage` 中的密钥是明文存储，同一设备的其他脚本（同源）可以读取
- 在共享设备上使用后建议手动清除浏览器数据

### TOTP 本身的安全性

- 6 位数字有 100 万种组合，暴力破解概率极低（30 秒窗口内）
- 即使截获一个验证码，也无法反推出密钥（HMAC 的单向性）
- 验证码每 30 秒失效，时间窗口有限

---

## 5. RFC 参考标准

| 标准 | 内容 |
|------|------|
| [RFC 4226](https://tools.ietf.org/html/rfc4226) | HOTP：基于 HMAC 的一次性密码 |
| [RFC 6238](https://tools.ietf.org/html/rfc6238) | TOTP：基于时间的一次性密码 |
| [RFC 2104](https://tools.ietf.org/html/rfc2104) | HMAC：基于哈希的消息认证码 |
| [RFC 4648](https://tools.ietf.org/html/rfc4648) | Base32 编码 |
