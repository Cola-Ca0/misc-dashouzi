# crypto 工具箱（v1.3.0）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 给 misc大手子 加「Crypto 求解」第三模式：RSA 工具箱（自动攻击 + 多组 + PEM）、古典密码自动求解、XOR 自动破解。

**Architecture:** 四个新核心模块（`16-rsa.js` / `17-quadgrams.js` / `18-classic.js` / `19-xor.js`）挂在 `MDZ` 上，纯 JS、无 DOM 依赖；UI 在 `80-ui.js` 新增 `bindCrypto()`，重活经现有 Worker（新增 4 个 kind）并保留主线程回退。

**Tech Stack:** 纯 JS（BigInt、TextEncoder/Decoder）、现有 Web Worker 桥、Node 断言回归、Python stdlib 构建脚本（build.py）。

**Spec:** `docs/superpowers/specs/2026-12-23-crypto-toolbox-v1.3-design.md`

## Global Constraints

- 单文件、默认零网络、无新依赖；所有结果对象不含 BigInt（可结构化克隆）。
- 新核心模块必须登记进 `build.py` 的 `CORE_MODULES`（唯一真理源）。
- 算法确定性：不用 `Math.random()` / `Date.now()` 做决策；固定种子 xorshift32。
- 迭代上限即预算：循环上界是参数，不是时间检查。
- 每次任务结束跑 `python build.py --no-bg --out .scratch/build/misc-dashouzi.html`（或默认 out）→ `node tests/run.js` 全绿。
- 分支 `feat/crypto-toolbox`；conventional commits；不 push。
- 引用旧函数先确认导出：`MDZ.b64decode`、`MDZ.hexEncode`、`MDZ.hexDecode`、`MDZ.flagMatch` 已存在；`railFence` 需从 `12-encode.js` 补导出。

---

### Task 1: 四字母组数据（`tools/gen-quadgrams.py` → `src/17-quadgrams.js`）

**Files:**
- Create: `tools/gen-quadgrams.py`
- Create: `src/17-quadgrams.js`（生成产物）

**Interfaces:**
- Produces: `MDZ.QUADGRAMS: Map<string, number>`（4 字母大写 → 量化 `log10(p)×1000` 整数），`MDZ.QUADGRAM_FLOOR: number`。

- [ ] **Step 1: 写生成脚本**

```python
#!/usr/bin/env python3
"""从本机 Python 文档语料生成英文四字母组表 → src/17-quadgrams.js"""
import math, re, sys
from pathlib import Path

def corpus_text():
    try:
        import pydoc_data.topics as t
        return '\n'.join(t.topics.values())
    except Exception as e:
        sys.exit('找不到 pydoc_data.topics 语料: %s' % e)

def main():
    text = corpus_text()
    letters = re.sub(r'[^A-Za-z]', '', text).upper()
    counts = {}
    for i in range(len(letters) - 3):
        q = letters[i:i + 4]
        counts[q] = counts.get(q, 0) + 1
    total = sum(counts.values())
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:2000]
    items = ' '.join('%s,%d' % (q, round(math.log10(c / total) * 1000)) for q, c in top)
    floor = round(math.log10(0.5 / total) * 1000)
    out = Path(__file__).resolve().parent.parent / 'src' / '17-quadgrams.js'
    out.write_text(
        "/* misc大手子 — 17 四字母组英文频率表（生成产物，勿手改）\n"
        " * 由 tools/gen-quadgrams.py 从本机 Python 文档语料统计：%d 字母 / %d 种四字母组 / 取前 %d。\n"
        " */\n(function (root) {\n  'use strict';\n  const MDZ = root.MDZ = root.MDZ || {};\n"
        "  const RAW = '%s';\n  const map = new Map();\n"
        "  for (const item of RAW.split(' ')) {\n    if (item.length > 5) map.set(item.slice(0, 4), Number(item.slice(5)));\n  }\n"
        "  MDZ.QUADGRAMS = map;\n  MDZ.QUADGRAM_FLOOR = %d;\n"
        "})(typeof globalThis !== 'undefined' ? globalThis : this);\n"
        % (len(letters), len(counts), len(top), items, floor), encoding='utf-8')
    print('wrote', out, 'letters=%d quads=%d floor=%d' % (len(letters), len(counts), floor))

if __name__ == '__main__':
    main()
```

- [ ] **Step 2: 运行并核对**

Run: `python tools/gen-quadgrams.py` → 输出 `wrote … letters=… quads=… floor=…`
Run: `node -e "require('./src/17-quadgrams.js'); const m=globalThis.MDZ.QUADGRAMS; console.log(m.size, [...m].slice(0,5));"` → size 2000，第一条是 TION 一类高频组。

- [ ] **Step 3: Commit**

```bash
cd /z/laragon/ctf/tools/Misc/misc_dashouzi
git add tools/gen-quadgrams.py src/17-quadgrams.js
git commit -m "feat(crypto): add generated English quadgram table"
```

---

### Task 2: `src/16-rsa.js` A 部分 — BigInt 数学

**Files:**
- Create: `src/16-rsa.js`
- Modify: `build.py` CORE_MODULES 先不加（留到 Task 7 一起，测试用临时 require）

**Interfaces:**
- Produces（挂 `MDZ`）：`parseBigInt(text, label)`、`bmodPow(base, exp, mod)`、`bgcd(a,b)`、`begcd(a,b) → {g,x,y}`、`bmodInv(a,m) → BigInt|null`、`bisqrt(n)`、`biroot(n,k)`、`bisProbablePrime(n)`。
- 约定：BigInt 运算函数收 BigInt；`parseBigInt` 收字符串（十进制 / `0x…` / 空白下划线下划线分隔），空串返回 null，非法抛 `Error`。

测试向量（`tests/run.js` 新增段，正式接入在 Task 7）：

```js
console.log('\n== Crypto 工具箱 ==');
check('bmodPow 2^10 mod 1000', M.bmodPow(2n, 10n, 1000n) === 24n);
check('bgcd/begcd', M.bgcd(48n, 18n) === 6n && M.begcd(48n, 18n).g === 6n && 48n * M.begcd(48n, 18n).x + 18n * M.begcd(48n, 18n).y === 6n);
check('bmodInv', M.bmodInv(17n, 3120n) === 2753n && M.bmodInv(2n, 4n) === null);
check('bisqrt', M.bisqrt(0n) === 0n && M.bisqrt(15n) === 3n && M.bisqrt(16n) === 4n && M.bisqrt(1000000016000000063n) === 1000000007n);
check('biroot', M.biroot(27n, 3) === 3n && M.biroot(26n, 3) === 2n && M.biroot(16n, 4) === 2n && M.biroot(15n, 4) === 1n);
check('bisProbablePrime', M.bisProbablePrime(1000003n) && !M.bisProbablePrime(1000001n) && M.bisProbablePrime(2n) && !M.bisProbablePrime(1n));
check('parseBigInt', M.parseBigInt(' 1_000 ') === 1000n && M.parseBigInt('0x10') === 16n && M.parseBigInt('') === null);
```

- [ ] **Step 1: 先写测试**（上面那段加进 `tests/run.js` 的 Crypto 段；在 Task 7 之前可先临时 `node -e` 手跑）
- [ ] **Step 2: 实现**：

```js
/* misc大手子 — 16 RSA 工具箱：BigInt 数学、RSA 攻击、PEM/DER 解析 */
(function (root) {
  'use strict';
  const MDZ = root.MDZ = root.MDZ || {};
  const bAbs = x => (x < 0n ? -x : x);
  function bgcd(a, b) { a = bAbs(a); b = bAbs(b); while (b) { const t = a % b; a = b; b = t; } return a; }
  function begcd(a, b) { /* 扩展欧几里得：oldR=a, r=b, 系数同推，返回 {g,x,y} 使 ax+by=g */ }
  function bmod(a, m) { const r = a % m; return r < 0n ? r + m : r; }
  function bmodInv(a, m) { if (m <= 1n) return null; const e = begcd(bmod(a, m), m); return e.g === 1n ? bmod(e.x, m) : null; }
  function bmodPow(base, exp, mod) { /* 平方-乘；exp < 0n 抛错；mod === 1n 返回 0n */ }
  function bisqrt(n) { /* Newton：x = 1 << ((bits+1)>>1)；y=(x+n/x)>>1；y>=x 返回 x */ }
  function biroot(n, k) { /* k=1 返回 n；x = 1 << ceil(bits/k)；Newton ((k-1)x + n/x^(k-1))/k；最后 ±1 修正 */ }
  function bisProbablePrime(n) { /* 小素数表 + Miller-Rabin（n<2^64 用确定性 bases；否则前 15 个素数） */ }
  function smallPrimes(limit) { /* 缓存筛到 max(limit,100000)，返回 ≤ limit 的数组 */ }
  function parseBigInt(text, label) { /* 去空白/下划线；0x 或十进制；空 → null；否则 throw */ }
  Object.assign(MDZ, { parseBigInt, bmodPow, bgcd, begcd, bmodInv, bisqrt, biroot, bisProbablePrime });
})(typeof globalThis !== 'undefined' ? globalThis : this);
```

- [ ] **Step 3: 跑测试** → PASS
- [ ] **Step 4: Commit** `git add src/16-rsa.js tests/run.js && git commit -m "feat(crypto): add BigInt math helpers for RSA"`

---

### Task 3: `src/16-rsa.js` B 部分 — 攻击、PEM、`rsaSolve` / `rsaMultiSolve`

**Files:**
- Modify: `src/16-rsa.js`

**Interfaces (新增导出):**
- `bTrialFactor(n, limit=100000) → {p,q}|null`
- `bFermatFactor(n, maxIter=100000) → {p,q}|null`
- `bPollardRho(n, maxIter=200000) → {p,q}|null`（Brent，c=1..5，总迭代预算）
- `bPollardPm1(n, B=10000) → {p,q}|null`（base 2,3,5,7）
- `bWiener(e,n) → {d,p,q}|null`
- `bDpLeak(n,e,dp) → {p,q}|null`（e 上限 200000）
- `bSmallERoot(n,e,c,maxK=2000) → BigInt|null`（e ∈ [2,64] 整数）
- `rsaParsePem(text) → { kind, n, e, d, p, q, dp, dq }`（十进制字符串）
- `rsaSolve(params) → { ok, attempts, found }`
- `rsaMultiSolve(text) → { rows, attempts, found }`

固定向量（写进测试）：

| 场景 | 输入 | 期望 |
|---|---|---|
| 小 n 试除 | n=3233 e=17 c=2790 | p=61 q=53 d=2753，m=65 → `text` 为 `A`（65 = 'A'），hex `41` |
| Fermat | n=1000000016000000063 e=65537 c=314174733759806643 | p=1000000007 q=1000000009 d=648946405777194593 m=123456789 |
| 已知 p | n=3233 e=17 p=61 c=2790 | 同上 m=65 |
| dp 泄露 | n=5316911983141458378260344254683063767 e=65537 dp=1528808008245013601 c=3457899157136708053277358249324713488 | p=2305843009213694569 q=2305843009214471743 m=31337 |
| 小 e | n=3351951982485649274893506249551461531869841455148098344430890360930441007791887658979009428132200523513028802896045216493681482964185455913299224461489611 e=3 c=710289350683834719036028385119422721350412272214915004540951281088411529843883985989661904061166871875668248521493961827189197157 | m=8922333133093055549518785207502455683642493 → text `flag{small_e_root}` |
| Wiener | n=5316911983141997839455721847115074713 e=4915251078894031873731741915962964601 c=4081827804387168539481967566588157152 | d=268447801，m=424242 |
| n 为素数 | n=1000003 e=65537 c=891708 | d=310085 m=12345 |
| 共模 | n=28948022309329048855892746252171977035457357953649095264099812777513143250111 e1=3 c1=103538137880769142555857637236917479218920095760919834251354689190433344 e2=17 c2=21026836168661430920858471451193203764621314544711617981425756802987832337125 | m=469569755477319070084964 |
| 广播 | e=3；n 三行（见 build 脚本输出）/ c 三行 | m=33499782270070051827422633826458307619617 |
| 共享素因子 | n1=5316911983139666134111316800014783781 n2=5316911983139668518352988326974469739 e=65537 c1=4016613420952193710340161698076292248 c2=1509570048553636381504327131281057792 | p=2305843009213694087，m=999 |
| PEM | fixtures `rsa_spki_public.pem` / `rsa_pkcs1_private.pem` | n=1000000016000000063 e=65537 d=648946405777194593 |

广播向量（三组 n / c，e=3）：
```
n = 28948022309329048855892746252342118162771236643425936096358886657028388350301  18118514959394118433076083582747591889391802545150537836959485022713478846792
n = 28948022309329048855892746626486537315058712933597054456728801109490097997003  14347354525548313116496135168996131296623951975963209472746030995119936491515
n = 28948022309329048855893129376227334654722203512864806280658891256018630680749  17158076811255336624043873376605645007139786493638079891819726361762567904994
```
（每行 `n c`，e 写第一行或三行都带 `3`）

- [ ] **Step 1: 实现 DER/PEM**（`derNode/derChildren/derBigInt/parseRsaDer/rsaParsePem`），支持 PKCS#1 公私钥 / SPKI / PKCS#8；加密 PEM 抛「不支持加密的 PEM 私钥」。
- [ ] **Step 2: 实现各攻击函数**（见上签名），
  - `bTrialFactor` 先除 2，再遍历 `smallPrimes(limit)`，`n % p === 0` 时 `{p: BigInt(p), q: n/p}`（q=1 时返回 null）。
  - `bFermatFactor`：`a = ceil(sqrt(n))`，`b2 = a²−n`，每步 `b2 += 2a+1; a += 1`，`b = bisqrt(b2); b²===b2` → `{p: a−b, q: a+b}`。
  - `bPollardRho`：Brent，`ys` 回退，`gcd(q,n)`；c=1..5，共享总迭代预算 `maxIter`。
  - `bPollardPm1`：每个 base 把 a 依次 `bmodPow(a, pk, n)`（pk 为 ≤B 的最大素数幂），`g = gcd(a−1,n)`，1<g<n 返回。
  - `bWiener`：e/n 连分数渐近分数 h/k（k 当 d），检验 `(e·d−1) % h === 0` → φ → 判别式 `s²−4n` 开方。
  - `bDpLeak`：`t = e·dp−1`，k=1..min(e,200000) 整除检验。
  - `bSmallERoot`：k=0..maxK，`x = c + k·n`，`r = biroot(x, e)`，`r^e === x` 返回 r。
- [ ] **Step 3: 实现 `rsaSolve`**：按 spec 顺序（PEM 填参 → 已知 p/q → dp/dq → d → 素数 n → 小 e → Wiener → 试除/平方/Fermat/rho/p−1 → 算 d → 解密），每条尝试记 `{id,label,status,detail}`；`found` 字段全是字符串或 null；`hex` 无前导 0（奇数长度前面补 0）；`text` 严格 UTF-8 失败为 null；`pkcs1` 左侧补零到 `ceil(bits/8)` 后剥 `00 02 … 00`。
- [ ] **Step 4: 实现 `rsaMultiSolve`**：解析行 → 共享因子 → 共模（同 n 异 e）→ 广播（同 e，CRT：`N=∏n_i`，`x=Σ c_i·(N/n_i)·inv(N/n_i mod n_i) mod N`）→ 已分解行解密；返回 `rows`（`{line,nBits,e}`）、`attempts`、`found`（`{line, mHex, text, pkcs1, p, q, d}`）。
- [ ] **Step 5: 测试**（上表全部 + 负例：错 PEM 抛错、n 缺失抛错）→ 全绿。
- [ ] **Step 6: Commit** `git commit -m "feat(crypto): add RSA attacks, PEM parsing and solvers"`

---

### Task 4: `src/18-classic.js` — 英文适应度 + 古典求解

**Files:**
- Create: `src/18-classic.js`

**Interfaces:**
- `englishScore(text) → number`（四字母组平均分，单位 `log10(p)×1000`）
- `classicSolve(method, params) → { candidates: [{ key, text, score, … }] }`
  - method ∈ `vigenere | substitution | caesar | affine | rail-fence`

**约定：** 只变换英文字母；非字母留在原位；密钥对齐只数英文字母；大小写保留。

- [ ] **Step 1: 适应度**：`EN_FREQ = [8.167,1.492,2.782,4.253,12.702,2.228,2.015,6.094,6.966,0.153,0.772,4.025,2.406,6.749,7.507,1.929,0.095,5.987,6.327,9.056,2.758,0.978,2.360,0.150,1.974,0.074]`；`englishScore` 对 `MDZ.QUADGRAMS` 做平均，未知组用 `MDZ.QUADGRAM_FLOOR`。
  另外为爬山准备 `Int16Array(456976)` 平表（26⁴），首次使用时由 `MDZ.QUADGRAMS` 懒构建。
- [ ] **Step 2: `vigenereSolve(text, opts)`**：取出字母序列 `letters`（0–25）；`n < 8` 抛错；`maxLen = min(opts.maxLen||20, max(1, floor(n/3)))`；对每个 L=1..maxLen：每列做 26 个 shift 的卡方（obs = 该列密文字母计数；exp = len × EN_FREQ[plain]/100，plain = (c−s+26)%26），取最小 chi 的 shift 作密钥字母；解密全文（保留大小写与非字母）→ `englishScore`；按分数降序去重后取前 5。候选 `{key, text, score}`。
- [ ] **Step 3: `substitutionSolve(text, opts)`**：`letters`（密文字母索引数组），`n < 40` 抛错；xorshift32 种子 `opts.seed ?? 0x9e3779b9`；`restarts = opts.restarts ?? 12`，`iterations = opts.iterations ?? 1500`；
  初始映射：第 0 次按频率（密文最高频 → ETAOINSHRDLCUMWFGYPBVKJXQZ），其余随机洗牌；换位邻域 = 随机交换 `dec[a],dec[b]`；模拟退火接受 `delta>0 || rnd()/2^32 < exp(delta/T)`，`T` 从 200 线性冷却到 1；记录每次重启最好映射与分数；跨重启按分数排序去重取前 3。
  `dec[cipherIdx] = plainIdx`；输出 `key` 为 26 字母串（密文 A..Z → 明文字母）；`text` 保留原大小写/非字母；`score` 为 `englishScore`。
- [ ] **Step 4: 穷举类**：
  - `caesarSolve`：shift 0..25 → 前 5，`key` 为数字字符串；
  - `affineSolve`：a ∈ {1,3,5,7,9,11,15,17,19,21,23,25} × b 0..25（`aInv = modInv26(a)`，`p = aInv·(c−b) mod 26`）→ 前 5，`key` 为 `"a,b"`；
  - `railFenceSolve`：rails=2..min(16, max(2,text.length))，调用 `MDZ.railFence(text, rails, true)` → 前 5，`key` 为数字字符串。
- [ ] **Step 5: `classicSolve(method, params)`** 分发；空文本抛「请填写密文」。
- [ ] **Step 6: 测试**（写进 `tests/run.js`）：

```js
const vigCT = 'Tx iof elq prdx at gtqqg, ve amg gsi icedx at gtqqg, ve amg gsi mur zj iwfosy, wg hee hup ess bq jacytwtbrdw, uh jlw fvr ptaqu zj nsytir, wg hee hup ibcps sr wanvqrhwmfm, ve amg gsi esndsz cs Wmsvg, tx iof elq grlwab bq Hmfxyieg, ve amg gsi edetrs cs ssbs, ve amg gsi iwaeid cs oiedntv.';
const vr = M.classicSolve('vigenere', { text: vigCT });
check('维吉尼亚自动求解', vr.candidates[0].key === 'LEMON' && vr.candidates[0].text.startsWith('It was the best of times'));
const subCT = 'PE IQY EKT MTYE XG EPBTY, PE IQY EKT IXRYE XG EPBTY, PE IQY EKT QFT XG IPYZXB, PE IQY EKT QFT XG GXXSPYKOTYY, PE IQY EKT TNXJK XG MTSPTG, PE IQY EKT TNXJK XG POJRTZVSPED, PE IQY EKT YTQYXO XG SPFKE, PE IQY EKT YTQYXO XG ZQRLOTYY, PE IQY EKT YNRPOF XG KXNT, PE IQY EKT IPOETR XG ZTYNQPR.';
const sr = M.classicSolve('substitution', { text: subCT });
check('单表替换爬山', sr.candidates[0].text.startsWith('It was the best of times'));
check('凯撒穷举', M.classicSolve('caesar', { text: 'AOL DHZ' }).candidates.length === 5);
const cr = M.classicSolve('caesar', { text: 'PA DHZ AOL ILZA VM APTLZ' });
check('凯撒穷举命中', cr.candidates[0].key === '7' && cr.candidates[0].text === 'IT WAS THE BEST OF TIMES');
```

- [ ] **Step 7: 调参**：若替换爬山在样例上不过，调 `restarts/iterations/T`（保持确定性种子），再跑。
- [ ] **Step 8: Commit** `git commit -m "feat(crypto): add classical cipher solvers"`

---

### Task 5: `src/19-xor.js` — XOR 自动破解

**Files:**
- Create: `src/19-xor.js`

**Interfaces:**
- `xorSolve(mode, params) → { candidates }`，mode ∈ `single | repeating | crib`
- `params`: `{ text, format: 'utf8'|'hex'|'base64', bytes?: Uint8Array, crib?: string, maxKeyLen?: number }`
- 候选对象不含 BigInt、不含 Uint8Array 以外的二进制（返回 `text` 字符串 + `keyHex`/`keyAscii`）。

- [ ] **Step 1: 输入与评分**：
  - `toBytes(params)`：`bytes` 优先；`hex` 校验偶长 hex；`base64` 用 `MDZ.b64decode`；默认 `TextEncoder().encode(text)`。
  - `plainScore(decBytes)`：可打印率（`\t\n\r` 或 32..126）×100 + 如果可打印率 > 0.8 加 `englishScore(latin1Text)/50` + `MDZ.flagMatch(text)` 命中 +100。
  - 列评分（给重复密钥每列选字节用）：空格 0.18、字母按 EN_FREQ/100、其它可打印 0.005、不可打印 1e-5，取 `log10` 累加。
- [ ] **Step 2: `single`**：k=0..255 解密（`bytes.map(b => b ^ k)`）→ `plainScore` → 降序 → 前 `params.limit||10`：`{key, keyHex, text, score}`。`text` 用 `new TextDecoder('utf-8', {fatal:false}).decode()`。
- [ ] **Step 3: `repeating`**：`maxKeyLen = min(params.maxKeyLen||40, floor(n/2))`；对每个 L 计算归一化 Hamming（把 `bytes` 按 L 分块，相邻块两两比对位差异 / L 平均）；取距离最小的前 6 个 L；每个 L：每列对 k=0..255 求列评分最大 → key 字节；解密全文 → `plainScore` → 候选 `{keyHex, keyAscii (可打印则 ASCII，否则 hex), keyLength: L, text, score}`；降序取前 5。
- [ ] **Step 4: `crib`**：`m = cribBytes.length`，要求 `0 < m <= n`，且 `n <= 65536`、`m <= 256`（超限抛错）；offset 0..n−m：`slice[i] = cipher[offset+i] ^ crib[i]`；求最小周期 p（1..m，最小使 `slice[i]===slice[i%p]` 全部成立）；`p < m` → key = slice[0..p)，解密全文 → 候选 `{offset, keyHex, keyAscii, keyLength: p, text, score}`；`p === m` → 片段 `{offset, keyHex, keyAscii, fragment: true}`；按 keyHex 去重，全量候选按 score 降序。
- [ ] **Step 5: 测试**：

```js
const xb = new TextEncoder().encode('It was the best of times, it was the worst of times, it was the age of wisdom.');
const s1 = M.xorSolve('single', { bytes: Uint8Array.from(xb, b => b ^ 0x42) });
check('XOR 单字节自动', s1.candidates[0].key === 0x42 && s1.candidates[0].text.startsWith('It was the best'));
const rk = [0x49, 0x43, 0x45];
const s2 = M.xorSolve('repeating', { bytes: Uint8Array.from(xb, (b, i) => b ^ rk[i % 3]) });
check('XOR 重复密钥自动', s2.candidates[0].keyHex === '494345' && s2.candidates[0].text.startsWith('It was the best'));
const key = new TextEncoder().encode('SECRET');
const ct = Uint8Array.from(xb, (b, i) => b ^ key[i % key.length]);
const s3 = M.xorSolve('crib', { bytes: ct, crib: 'the best' });
check('XOR crib-drag', s3.candidates.some(c => c.keyAscii && c.keyAscii.toLowerCase().includes('secret')));
```

- [ ] **Step 6: 调分** 直到上述测试通过（排序稳定性）。
- [ ] **Step 7: Commit** `git commit -m "feat(crypto): add XOR auto-crack solvers"`

---

### Task 6: `src/12-encode.js` — Beaufort / Autokey / Hill 3×3 + 导出 railFence

**Files:**
- Modify: `src/12-encode.js`（CLASSIC_CIPHERS、classicCipher、hill、导出）
- Modify: `src/index.html`（加密 / 解密 的算法下拉）

**Interfaces:**
- `CLASSIC_CIPHERS` 变 `['caesar','vigenere','affine','rail-fence','columnar','playfair','hill','beaufort','autokey']`
- `hill` 密钥接受 4 个或 9 个整数；3×3 用伴随矩阵求逆 mod 26。
- `MDZ.railFence` 导出。

固定向量：

```js
const h3 = await M.cipherApply({ algorithm: 'hill', key: '6,24,1,13,16,10,20,17,15', text: 'ACT', direction: 'encrypt' });
check('希尔 3×3 固定向量', h3.text === 'POH');
const h3d = await M.cipherApply({ algorithm: 'hill', key: '6,24,1,13,16,10,20,17,15', text: 'POH', direction: 'decrypt' });
check('希尔 3×3 解密往返', h3d.text === 'ACT');
const bf = await M.cipherApply({ algorithm: 'beaufort', key: 'FORTIFICATION', text: 'DEFENDTHEEASTWALLOFTHECASTLE', direction: 'encrypt' });
check('Beaufort 固定向量', bf.text === 'CKMPVCPVWPIWUJOGIUAPVWRIWUUK');
const ak = await M.cipherApply({ algorithm: 'autokey', key: 'QUEENLY', text: 'ATTACKATDAWN', direction: 'encrypt' });
check('Autokey 固定向量', ak.text === 'QNXEPVYTWTWP');
const akd = await M.cipherApply({ algorithm: 'autokey', key: 'QUEENLY', text: 'QNXEPVYTWTWP', direction: 'decrypt' });
check('Autokey 解密往返', akd.text === 'ATTACKATDAWN');
```

- [ ] **Step 1: 写测试**（放 `checkAsyncFeatures` 的 cipher 段之后）
- [ ] **Step 2: 实现**
  - `beaufort(text, key)`：key 只许字母 `/^[a-z]{1,1024}$/i`；对字母位置 i：`n = key[i % len]`；`p = mod26(keyLetter − c)`（加解密同式）；保留非字母与大小写。`CLASSIC_CIPHERS` 包含它 → `cipherApply` 走 `classicCipher`。
  - `autokey(text, key, decrypt)`：key 字母；迭代字母序列：加密 `k_i = i < key.length ? key[i] : plaintext[i-key.length]`，`c_i = (p_i + k_i) % 26`；解密 `p_i = (c_i − k_i) % 26`，`k_i ≈ plaintext[i-key.length]`（用已恢复的明文）。
  - `hill`：`nums = key.split(',').map(Number)`；若 length===4 → 2×2（现有逻辑）；若 length===9 → 3×3：`det` mod 26 需可逆；encrypt 用 M，decrypt 用 adj(M)·det⁻¹ mod 26；字母过滤后不足则补 X；解密时长度非 3 倍数抛错。
  - 导出 `railFence`：`Object.assign(MDZ, {... railFence ...})`。
- [ ] **Step 3: `src/index.html` 算法下拉**：`<optgroup label="古典">` 里加 `<option value="beaufort">Beaufort</option><option value="autokey">自动密钥（Autokey）</option>`，`hill` 文案改 `希尔（2×2 / 3×3）`。
- [ ] **Step 4: `src/80-ui.js` 的 `keyFields`** 增加：
  `beaufort: ['Beaufort 密钥', '例如 FORTIFICATION'], autokey: ['自动密钥种子', '例如 QUEENLY'], hill: ['矩阵 4 或 9 个数', '例如 3,3,2,5 或 6,24,1,13,16,10,20,17,15']`；hint 判断把 `beaufort`、`autokey` 归到「只变换英文字母，其他字符原样保留」一组。
- [ ] **Step 5: 跑测试** → PASS
- [ ] **Step 6: Commit** `git commit -m "feat(crypto): add Beaufort, Autokey and 3x3 Hill ciphers"`

---

### Task 7: 构建接线 + 版本 + PEM fixtures

**Files:**
- Modify: `build.py`（CORE_MODULES、fixtures）
- Modify: `src/00-util.js`（VERSION）

- [ ] **Step 1: CORE_MODULES** 在 `"15-bar.js"` 后插入 `"16-rsa.js", "17-quadgrams.js", "18-classic.js", "19-xor.js"`。
- [ ] **Step 2: VERSION** → `'1.3.0'`。
- [ ] **Step 3: PEM fixtures**：build.py 里加 DER 编码小工具 + 生成 4 个 fixture：
  ```python
  RSA_P, RSA_Q, RSA_E = 1000000007, 1000000009, 65537
  def fixture_rsa_pems():  # -> dict name -> bytes（或 4 个独立函数）
  ```
  - `rsa_pkcs1_private.pem`（RSA PRIVATE KEY，9 个 INTEGER）
  - `rsa_pkcs1_public.pem`（RSA PUBLIC KEY，2 个 INTEGER）
  - `rsa_spki_public.pem`（PUBLIC KEY：SEQ{SEQ{OID 1.2.840.113549.1.1.1, NULL}, BITSTRING(0x00 + RSAPublicKey)}）
  - `rsa_pkcs8_private.pem`（PRIVATE KEY：SEQ{INT 0, SEQ{OID,NULL}, OCTETSTRING(PKCS#1 private)}）
  DER 小工具：`der_len`、`der_tlv(tag, content)`、`der_int(x)`、`der_seq(*items)`、`pem_wrap(label, der)`（64 列 base64）。
  d = 648946405777194593；dp = d % (p−1)；dq = d % (q−1)；qinv = pow(q, −1, p)。
  把 4 个 fixture 加进 `FIXTURES`（expect 用 `[]`）。
  - [ ] **Step 4: 跑 `python build.py --no-bg`** → 生成 HTML 与 fixtures（确认无「占位符」报错、fixtures 里有 4 个 pem）。
  - [ ] **Step 5: `node tests/run.js`** → 之前所有新测试都能加载模块并全绿（加上 Task 2-6 的测试）。
- [ ] **Step 6: Commit** `git commit -m "build: register crypto modules and RSA PEM fixtures (v1.3.0)"`

---

### Task 8: UI — `index.html` / `style.css` / `80-ui.js` / selftest

**Files:**
- Modify: `src/index.html`
- Modify: `src/style.css`
- Modify: `src/80-ui.js`

**Interfaces / DOM ids：**
- 模式条按钮：`#codec-mode-crypto`（文案 `Crypto 求解`）
- 面板：`#codec-crypto`（`class="codec-mode crypto-panel" hidden`）
- 子页按钮：`#crypto-sub-rsa` / `#crypto-sub-classic` / `#crypto-sub-xor`；子页：`#crypto-rsa` / `#crypto-classic` / `#crypto-xor`
- RSA：`#rsa-n` `#rsa-e` `#rsa-c` `#rsa-p` `#rsa-q` `#rsa-d` `#rsa-dp` `#rsa-dq` `#rsa-pem` `#rsa-run` `#rsa-note` `#rsa-results` `#rsa-multi-in` `#rsa-multi-run` `#rsa-multi-note` `#rsa-multi-results`
- 古典：`#classic-method` `#classic-in` `#classic-out` `#classic-run` `#classic-note` `#classic-results`
- XOR：`#xor-mode` `#xor-format` `#xor-file` `#xor-crib` `#xor-in` `#xor-out` `#xor-run` `#xor-note` `#xor-results`

- [ ] **Step 1: index.html**：在「工具箱模式」`.codecbar` 里 `##codec-mode-cipher` 后面加 `##codec-mode-crypto` 按钮；在 `#codec-cipher` 面板后加 `#codec-crypto` 面板（结构见 spec：3 个 `<form class="codec-mode crypto-mode">`，复用 `.codecbar` / `.cipher-options` / `.codecgrid` / `.codec-results` 类）。
- [ ] **Step 2: style.css**：补：
  ```css
  .crypto-panel { overflow: auto; }
  .crypto-mode:not([hidden]) { flex: 1; overflow: auto; }
  .cipher-options textarea { width: 100%; min-width: 0; background: var(--panel2); color: var(--text); border: 1px solid var(--line); border-radius: 7px; padding: 5px 8px; font-family: var(--mono); font-size: 12px; resize: vertical; }
  .crypto-panel details { border: 1px solid var(--line); border-radius: 8px; padding: 6px 8px; background: var(--panel); }
  .crypto-panel summary { cursor: pointer; font-size: 12px; color: var(--muted); }
  .rsa-attempt { border: 1px solid var(--line); border-radius: 8px; background: var(--panel); padding: 6px 8px; font-family: var(--mono); font-size: 12px; white-space: pre-wrap; word-break: break-all; }
  .rsa-attempt.success { border-color: var(--accent); }
  .rsa-attempt pre { margin: 4px 0 0; white-space: pre-wrap; word-break: break-all; }
  ```
- [ ] **Step 3: 80-ui.js Worker boot 字符串** 增加 4 条（紧挨 `cipher` 那条）：
  ```
  'if(d.kind==="crypto-rsa"){self.postMessage({id:d.id,ok:true,result:MDZ.rsaSolve(d.params)});return;}',
  'if(d.kind==="crypto-rsa-multi"){self.postMessage({id:d.id,ok:true,result:MDZ.rsaMultiSolve(d.text)});return;}',
  'if(d.kind==="crypto-classic"){self.postMessage({id:d.id,ok:true,result:MDZ.classicSolve(d.method,d.params)});return;}',
  'if(d.kind==="crypto-xor"){self.postMessage({id:d.id,ok:true,result:MDZ.xorSolve(d.mode,d.params)});return;}',
  ```
- [ ] **Step 4: `bindCodec` / `bindCipher` 兼容第三模式**：
  - `bindCipher` 内的 `view(cipher)` 里隐藏 `#codec-crypto` 并 `#codec-mode-crypto` aria-pressed=false。
  - 新增 `bindCrypto()` 并在 DOMContentLoaded 调 `bindCrypto()`（`bindCipher()` 之后）。
- [ ] **Step 5: `bindCrypto()` 实现**：
  - 模式切换（encoding/cipher/crypto 三选一，同步 aria-pressed 与 hidden）；
  - 子页切换（rsa/classic/xor）；
  - RSA 提交：`submitWorker(ensureWorker(), { kind:'crypto-rsa', params }, () => M.rsaSolve(params), 30000)`；渲染 attempts（`.rsa-attempt` success/失败/跳过）与 found（p/q/d/phi/m/hex/text/pkcs1，带复制按钮 `data-copy-index` + `box._copy`）；
  - 多组：`{ kind:'crypto-rsa-multi', text }`，渲染 attempts 与 found；
  - 古典：method + text → `{ kind:'crypto-classic', method, params:{ text } }`；候选 `.codec-hit`（score 右对齐），点击填 `#classic-out`；
  - XOR：mode/format/text/file；file 模式先读 `file.arrayBuffer()` 得 `bytes`；`{ kind:'crypto-xor', mode, params }`；候选展示 key、keyLength/offset、text，点击填 `#xor-out`；
  - 各表单 submit 时禁用按钮防重复提交，异常写 note（`err.message`）。
- [ ] **Step 6: `runSelftest()` 增加断言**（放在其它单元断言之后）：
  ```js
  {
    check('RSAbmodPow', M.bmodPow(2n, 10n, 1000n) === 24n);
    const rr = M.rsaSolve({ n: '3233', e: '17', c: '2790' });
    check('RSA 自动求解小例', rr.ok && rr.found.m === '65' && rr.found.p === '61' && rr.found.q === '53');
    const pemFx = (S.fixtures || []).find(f => f.name === 'rsa_spki_public.pem');
    if (pemFx) {
      const pk = M.rsaParsePem(new TextDecoder().decode(M.b64decode(pemFx.b64)));
      check('RSA PEM 解析', pk.n === '1000000016000000063' && pk.e === '65537');
    }
    const vv = M.classicSolve('vigenere', { text: vigCT });
    check('维吉尼亚自动求解', vv.candidates[0].key === 'LEMON');
    const xs = M.xorSolve('single', { bytes: Uint8Array.from(new TextEncoder().encode('It was the best of times, it was the worst of times.'), b => b ^ 0x42) });
    check('XOR 单字节自动', xs.candidates[0].key === 0x42);
    check('Hill 3×3 + Beaufort + Autokey', ...);  // 与 Task 6 向量一致
  }
  ```
- [ ] **Step 7: 构建 + 浏览器跑自检**（见 Task 9）→ 全 PASS。
- [ ] **Step 8: Commit** `git commit -m "feat(ui): add Crypto solver tab with RSA, classical and XOR tools"`

---

### Task 9: 全量验证（Node + 自检 + CDP）

- [ ] **Step 1:** `python build.py --no-bg`（默认 out 即 `misc-dashouzi.html`）→ 无报错。
- [ ] **Step 2:** `node tests/run.js` → 全绿（记录新总数）。
- [ ] **Step 3:** 浏览器自检：`node tests/cdp-smoke.js`（内部会给 page 加 `?selftest=1` 并收集 diag）→ PASS。
- [ ] **Step 4:** CDP 冒烟补断言（`tests/cdp-smoke.js`）：在现有 `ev(...)` 段落里加：
  - 点 `#codec-mode-crypto` 后 `#codec-crypto` 可见；
  - 填 `#rsa-n` 3233 / e 17 / c 2790 点 `#rsa-run`，等结果含 `65`；
  - 点 `#crypto-sub-classic`，填凯撒样例，点 `#classic-run`，结果含 `IT WAS THE BEST OF TIMES`；
  - 点 `#crypto-sub-xor`，选 single，填入 hex，点 `#xor-run`，结果含文本；
  - Worker 死亡回退：利用现有 `Worker.prototype.postMessage` 篡改段落之后，重复一次 RSA 求解也出结果。
- [ ] **Step 5:** 跑 `node tests/cdp-smoke.js` → PASS 全绿。
- [ ] **Step 6: Commit** `git commit -m "test: cover crypto tab and worker fallback in CDP smoke"`

---

### Task 10: 文档 / 版本说明 / 收尾

**Files:**
- Modify: `src/76-changelog.js`（CHANGELOG 顶部加 `1.3.0`；CAPABILITIES「通用」组加 Crypto 条目）
- Modify: `README.zh-CN.md` / `README.md`（版本号、能力清单加 Crypto 段、源码模块表）
- Modify: `docs/superpowers/specs/…`（如有与实现不同的点，例如维吉尼亚改为全长度评分）

- [ ] **Step 1:** `76-changelog.js` 加：
  ```js
  {
    version: '1.3.0', date: '2026-12-23', title: 'Crypto 工具箱：RSA + 古典 + XOR',
    added: [
      'RSA 工具箱：自动尝试 已知 p/q、dp/dq 泄露、小 e 开方、Wiener、试除/Fermat/Pollard rho/Pollard p−1、素数 n；支持 PKCS#1 / SPKI / PKCS#8 PEM；多组攻击覆盖共享素因子、共模、广播',
      '古典求解：维吉尼亚自动求钥长、单表替换爬山、凯撒 / 仿射 / 栅栏穷举；新增 Beaufort、自动密钥（Autokey）、希尔 3×3',
      'XOR 破解：单字节自动、重复密钥自动（Hamming 排钥长）、crib-drag',
      '版本说明页能力总表同步'
    ],
    fixed: []
  },
  ```
  CAPABILITIES「通用」组加一行（RSA / 古典 / XOR 概述）。
- [ ] **Step 2:** README 两份同步（版本、能力清单、模块表加 16-19）。
- [ ] **Step 3:** 最终 `python build.py --no-bg && node tests/run.js && node tests/cdp-smoke.js` 全绿。
- [ ] **Step 4: Commit** `git commit -m "docs: document crypto toolbox for v1.3.0"`

---

## Self-review 清单

- Spec 覆盖率：RSA 自动 8 步 + 多组 + PEM（Task 3）、古典 5 方法（Task 4）、XOR 3 模式（Task 5）、Beaufort/Autokey/Hill3/railFence 导出（Task 6）、构建/版本（Task 7）、UI + selftest（Task 8）、CDP（Task 9）、changelog + README（Task 10）、quadgram 数据（Task 1）——全覆盖。
- 接口名一致性：`rsaSolve/rsaMultiSolve/rsaParsePem/classicSolve/englishScore/xorSolve/railFence`。
- 结果对象均无 BigInt。
