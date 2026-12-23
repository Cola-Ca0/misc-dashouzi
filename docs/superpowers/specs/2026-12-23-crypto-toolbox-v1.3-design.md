# misc大手子 v1.3.0 — Crypto 工具箱设计（RSA + 古典 + XOR）

日期：2026-12-23
状态：设计已确认（「按这版做」）
范围：v1.3.0

## 背景与目标

misc大手子 已覆盖图像 / 压缩 / 音频 / 流量 / 编码 / 古典（给定密钥）密码 / AES。
v1.3 补上 CTF Crypto 三块高频能力，仍保持单文件 HTML、默认零网络、纯 JS、无新依赖、
Node 可测、Worker 优先且主线程可回退。

## 不在范围（v1.3）

PRNG（LCG / MT19937）、哈希长度扩展、Coppersmith / LLL、加密 PEM、DSA / ECC、在线因子库。

## 1. 形态与模块

### UI

- 「编码工具」tab 的模式条三等分：`编码工具 | 加密 / 解密 | Crypto 求解`。
- `Crypto 求解` 面板内部三个子页：`RSA 工具箱 | 古典求解 | XOR 破解`。

### 核心模块（`src/`，按加载顺序登记进 `build.py` 的 `CORE_MODULES`）

| 模块 | 职责 |
|---|---|
| `16-rsa.js` | BigInt 数学、RSA 攻击、PEM/DER 解析 |
| `17-quadgrams.js` | 四字母组频率表（`MDZ.QUADGRAMS`，生成产物，不手改） |
| `18-classic.js` | 英文适应度、维吉尼亚 / 单表替换 / 凯撒 / 仿射 / 栅栏求解 |
| `19-xor.js` | 单字节 / 重复密钥 / crib-drag 破解 |

- Worker 新增 4 个消息 kind：`crypto-rsa`、`crypto-rsa-multi`、`crypto-classic`、`crypto-xor`；
  Worker 建不起来时走主线程回退。每个算法自带确定性迭代上限（不用随机、不用时间截止），
  回退路径不会卡死页面。

### `12-encode.js` 增补

- `CLASSIC_CIPHERS` 增加 `beaufort`、`autokey`。
- `hill` 接受 4 个（2×2）或 9 个（3×3）整数；3×3 用伴随矩阵求逆。
- 导出 `railFence` 供 `18-classic.js` 复用（不复制实现）。

## 2. RSA 工具箱（`16-rsa.js`）

### 输入

- `n`（必填）、`e`（默认 65537）、`c`；可展开填 `p、q、d、dp、dq`。
- PEM 文本框：`PUBLIC KEY`（SPKI）、`RSA PUBLIC KEY`（PKCS#1）、`PRIVATE KEY`（PKCS#8）、
  `RSA PRIVATE KEY`（PKCS#1）。
- 数字格式：十进制、`0x` 十六进制、下划线与空白分隔。

### 自动求解 `rsaSolve(params)`

`params = { n, e, c, p, q, d, dp, dq, pem }`（全部字符串）。

按顺序自动尝试；每个尝试都有 `attempts` 记录（成功 / 失败 / 跳过 + 原因）：

1. 已知 `p` 或 `q` → 补出另一个 → φ → d。
2. `dp` / `dq` 泄露：k = 1…e（e ≤ 200000）→ `p = (e·dp − 1)/k + 1` 整除 n。
3. 已知 `d` → 直接解密。
4. `n` 是素数 → φ = n − 1。
5. 小公钥指数开方（e ≤ 64）：`iroot(c, e)`；失败再试 `c + k·n`（k ≤ 2000）。
6. Wiener 连分数攻击（e/n 的渐近分数）。
7. 分解 n：小素数试除（筛到 100000）→ 完全平方 → Fermat（≤ 100000 步）→
   Pollard rho（Brent，≤ 200000 步）→ Pollard p−1（B = 10000，base 2、3）。
8. 有因子后：`d = e⁻¹ mod φ`；给了 `c` 就 `m = c^d mod n`，并验证 `m^e ≡ c (mod n)`。

返回结构（不含 BigInt，全部可结构化克隆）：

```
{
  ok: boolean,
  attempts: [{ id, label, status: 'success'|'failed'|'skipped', detail }],
  found: { p, q, d, phi, m, hex, text, pkcs1 } | null
}
```

- `hex` 是 m 的十六进制（无前导 0），`text` 是严格 UTF-8 解码成功时的文本；
  `pkcs1` 是左侧补零到模数字节数后剥掉 `00 02 … 00` 得到的文本。

### 多组攻击 `rsaMultiSolve(text, opts)`

每行 `n e c`（`e` 可省 → 65537），空行与 `#` 注释跳过。

- 两两 gcd 找共享素因子 → 两行都分解；
- 同 n 不同 e → 共模攻击（扩展 gcd，要求 gcd(e₁,e₂)=1）；
- 同 e 多组 n → 广播攻击（CRT + e 次整数开方，要求模数两两互素）；
- 已分解的行：算出 d 并解密 c。

返回 `{ rows, attempts, found }`。

### PEM / DER `rsaParsePem(text)`

极简 ASN.1 DER 解析（SEQUENCE / INTEGER / BIT STRING / OCTET STRING / OID / NULL）。
返回 `{ kind, n, e, d, p, q, dp, dq }`（字符串）。加密 PEM 报错「不支持加密私钥」。

### BigInt 工具（同文件导出，供测试）

`bmodPow`、`bgcd`、`begcd`、`bmodInv`、`bisqrt`、`biroot`、`bisProbablePrime`、
`bTrialFactor`、`bFermatFactor`、`bPollardRho`、`bPollardPm1`、`bWiener`、`bDpLeak`、
`bSmallERoot`、`parseBigInt`。

## 3. 古典求解（`18-classic.js`）

`classicSolve(method, params)`，`params = { text, maxLen?, restarts?, iterations? }`。
返回 `{ candidates: [{ key, text, score, ... }] }`。

- `vigenere`：对 1–20 每个钥长都解（每列卡方配英文字母频率选位移）→ 四字母组评分排序 →
  去重后前 5。（实现时改为全长度求解，比只取 IC 前 3 更稳；IC 不再参与。）
- `substitution`：频率初始化 + 模拟退火换位 + 全对贪心收尾；固定种子 xorshift32；默认 100 次重启，
  迭代次数按 2.2e8 符号运算预算自适应（上限 10000）；返回前 3。提示原文 ≥ 200 字母。
- `caesar` / `affine` / `rail-fence`：穷举 + 英文评分 → 前 5。

文本约定：只处理英文字母，非字母原样留在原位，对齐跳过非字母；保留大小写。
`rail-fence` 与现有实现一致（对所有字符做栅栏）。

适应度 `englishScore(text)`：四字母组 log10 概率均值（`MDZ.QUADGRAMS`：`Map<string, number>`），
未知四字母组用下限分；字母频率常量用于维吉尼亚的卡方。四字母组按 **27 个符号**（A–Z + 空格，
非字母串折成单个空格）统计——保留词边界，避免「TION/MENT 伪英文」比真实英文得分还高。

四字母组表：`tools/gen-quadgrams.py` 从本机英文语料（`pydoc_data/topics.py` + `~/.claude/skills`、
`~/.claude/plugins` 的英文 markdown）统计前 20000 个四字母组（约 120 KB 紧凑编码），写入
`src/17-quadgrams.js`（提交入库，离线可用）。

## 4. XOR 破解（`19-xor.js`）

`xorSolve(mode, params)`；输入格式 UTF-8 / Hex / Base64 / 本机文件（`bytes`）。

- `single`：密钥 0–255 全试 → 评分排序 → 前 10。
- `repeating`：归一化 Hamming 距离排钥长（1–40，取前 6）→ 每列单字节最优 →
  整段明文评分 → 前 5（密钥 hex / ASCII + 明文）。
- `crib`：贴已知明文片段 → 每个偏移得密钥片段 → 找最小周期当密钥 → 整段解密，
  候选含 `{ offset, keyHex, keyAscii, text, score }`；看不出周期就只报密钥片段。

评分：可打印率 + 英文字母频率 / 四字母组 + flag 格式命中加权。

## 5. 测试与验收

- Node 回归（现有 553 项之上）：BigInt 数学、各 RSA 攻击、PEM 解析、维吉尼亚 / 替换 /
  凯撒 / 仿射 / 栅栏、Hill3 / Beaufort / Autokey 往返、XOR 三种；PEM 等数据由
  `build.py` 生成 fixture。
- 浏览器自检：新增单元断言（RSA 小例、PEM、维吉尼亚、XOR 单字节）。
- CDP 冒烟：三子页切换与求解、Worker 死亡回退。
- `76-changelog.js` 加 v1.3.0；两份 README 同步；`00-util.js` 的 `VERSION` → `1.3.0`。
- 三件套（`node tests/run.js` / `?selftest=1` / `node tests/cdp-smoke.js`）全绿。

## 6. 风险与备注

- 四字母组表来自文档语料（非通用英文语料），替换爬山在 200+ 字母原文上需实测调参；
  若打分不佳先调 `restarts/iterations` 与未知组下限。
- Pollard rho / Fermat 的迭代上限以实测耗时微调（主线程回退路径也要在 2–3 秒内结束）。
- 单文件体积会增大（RSA + 古典 + XOR + 四字母组表），发布构建仍走 `--no-bg`。

## 7. 实现后对抗审查的修正（2026-12-23）

v1.3 落地后跑了 3 路只读审查 + 对抗复核（29 条全部 confirmed），已修：

- 素性：n ≥ 2^64 由「12 基底 MR」升级为 **BPSW**（12 基底 + 强 Lucas），强伪素数不再冒充素数 n。
- PEM：`e` 以密钥里为准（表单预填的 65537 不再盖掉 e=3 的密钥）；加密 PEM（含传统 Proc-Type）明确拒绝；DER 拒绝负 INTEGER / 空 INTEGER；PEM 失败原因直接抛给 UI。
- φ：不再假设 n 是两个不同素数之积 —— 用完整分解 `∏ pᵏ⁻¹(p − 1)`，覆盖 p=q、素数幂、多素因子；解密必须过 `m^e ≡ c` 校验，校验失败丢弃推导/给出的 d。
- 已知 d 不再屏蔽 dp/dq 泄露与分解攻击（校验不过就继续）；p、q 乘积不对时退回单因子；p=0/负数参数干净报错；n 为素数时不再白跑 Wiener。
- 多组：共享素因子条件改为 `g < 行模数`（较小模数整除较大模数也能分解）；解密同样校验；同 n 同 e 的提示不再自相矛盾。
- 单表替换：预算按符号运算封顶（长文本自动减重启数；贪心收尾也计预算），110k 字符 ~0.5 s（原 40 s+）。
- XOR：周期收敛只认同除数的周期；crib-drag 用 KMP 求最小周期并要求至少 2 字节重复证据，片段按可打印性排前 50、对前 8 个试整段解密；单字节打分对数字/短文本不再落到 −1e9；重复密钥用字节频次表提速（1 MiB 19 s → 0.2 s）。
- 希尔加密也校验矩阵可逆（恢复 v1.2.1 的拒绝行为）；XOR 输入格式切走时清空文件选择。
