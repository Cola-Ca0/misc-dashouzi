/* misc大手子 — 16 RSA 工具箱：BigInt 数学、RSA 攻击、PEM/DER 解析
 * 纯函数、无 DOM 依赖；结果对象里不放 BigInt（要经 Worker 结构化克隆）。
 * 迭代上限一律是参数，不用随机、不看时钟 —— 结果可复现、可测试。
 */
(function (root) {
  'use strict';
  const MDZ = root.MDZ = root.MDZ || {};

  // ---------- BigInt 基础 ----------
  const bAbs = x => (x < 0n ? -x : x);
  const bBitLength = n => (n <= 0n ? 0 : n.toString(2).length);

  function bgcd(a, b) {
    a = bAbs(a); b = bAbs(b);
    while (b !== 0n) { const t = a % b; a = b; b = t; }
    return a;
  }

  function begcd(a, b) {
    a = bAbs(a); b = bAbs(b);
    let oldR = a, r = b, oldS = 1n, s = 0n, oldT = 0n, t = 1n;
    while (r !== 0n) {
      const q = oldR / r;
      let tmp = oldR - q * r; oldR = r; r = tmp;
      tmp = oldS - q * s; oldS = s; s = tmp;
      tmp = oldT - q * t; oldT = t; t = tmp;
    }
    return { g: oldR, x: oldS, y: oldT };
  }

  function bmod(a, m) {
    const r = a % m;
    return r < 0n ? r + m : r;
  }

  function bmodInv(a, m) {
    if (m <= 1n) return null;
    const e = begcd(bmod(a, m), m);
    return e.g === 1n ? bmod(e.x, m) : null;
  }

  function bmodPow(base, exp, mod) {
    if (exp < 0n) throw new Error('bmodPow 不支持负指数');
    if (mod === 1n) return 0n;
    let result = 1n;
    let b = bmod(base, mod);
    let e = exp;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % mod;
      e >>= 1n;
      if (e > 0n) b = (b * b) % mod;
    }
    return result;
  }

  function bisqrt(n) {
    if (n < 0n) throw new Error('负数没有整数平方根');
    if (n < 2n) return n;
    let x = 1n << BigInt((bBitLength(n) + 1) >> 1);
    for (;;) {
      const y = (x + n / x) >> 1n;
      if (y >= x) return x;
      x = y;
    }
  }

  function biroot(n, k) {
    k = Number(k);
    if (!Number.isInteger(k) || k < 1) throw new Error('开方次数须为正整数');
    if (k === 1) return n;
    if (k === 2) return bisqrt(n);
    if (n < 0n) throw new Error('负数没有偶次整数根');
    if (n < 2n) return n;
    const bits = bBitLength(n);
    let x = 1n << BigInt(Math.ceil(bits / k));
    const K = BigInt(k), Km1 = K - 1n;
    for (let guard = 0; guard < 500; guard++) {
      let p = 1n;
      for (let i = 0; i < k - 1; i++) p *= x;
      const y = (Km1 * x + n / p) / K;
      if (y >= x) break;
      x = y;
    }
    // 修正 Newton 的取整误差
    for (;;) {
      let p = 1n;
      for (let i = 0; i < k; i++) p *= x;
      if (p <= n) break;
      x -= 1n;
    }
    for (;;) {
      const y = x + 1n;
      let p = 1n;
      for (let i = 0; i < k; i++) p *= y;
      if (p > n) break;
      x = y;
    }
    return x;
  }

  const SMALL_PRIMES = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];

  // Jacobi 符号（n 为奇数正数）
  function bJacobi(a, n) {
    a = bmod(a, n);
    let t = 1n;
    while (a !== 0n) {
      while ((a & 1n) === 0n) {
        a >>= 1n;
        const r = n & 7n;
        if (r === 3n || r === 5n) t = -t;
      }
      const tmp = a; a = n; n = tmp;
      if ((a & 3n) === 3n && (n & 3n) === 3n) t = -t;
      a = a % n;
    }
    return n === 1n ? t : 0;
  }

  // 强 Lucas 概率素性检验（Baillie–PSW 的 Lucas 一半；Selfridge 参数）
  function bLucasPRP(n) {
    let d0 = 5n, sign = 1n;
    for (let i = 0; i < 100; i++) {
      const j = bJacobi(d0, n);
      if (j === -1n) break;
      if (j === 0n) {
        const g = bgcd(bAbs(d0), n);
        if (g > 1n && g < n) return false;
        if (g === n) return true;
      }
      sign = -sign;
      d0 = sign * (bAbs(d0) + 2n);
      if (i === 99) return false;
    }
    const D = d0, P = 1n, Q = (1n - D) / 4n;
    const inv2 = (n + 1n) >> 1n;
    let d = n + 1n, s = 0;
    while ((d & 1n) === 0n) { d >>= 1n; s++; }
    let U = 0n, V = 2n % n, Qk = 1n;
    const bits = d.toString(2);
    for (let i = 0; i < bits.length; i++) {
      U = (U * V) % n;
      V = bmod(V * V - 2n * Qk, n);
      Qk = (Qk * Qk) % n;
      if (bits[i] === '1') {
        const t1 = bmod(P * U + V, n);
        const t2 = bmod(D * U + P * V, n);
        U = (t1 * inv2) % n;
        V = (t2 * inv2) % n;
        Qk = (Qk * Q) % n;
      }
    }
    if (U === 0n || V === 0n) return true;
    for (let r = 1; r < s; r++) {
      V = bmod(V * V - 2n * Qk, n);
      Qk = (Qk * Qk) % n;
      if (V === 0n) return true;
    }
    return false;
  }

  function bisProbablePrime(n) {
    if (n < 2n) return false;
    for (const p of SMALL_PRIMES) {
      if (n === p) return true;
      if (n % p === 0n) return false;
    }
    let d = n - 1n, s = 0;
    while ((d & 1n) === 0n) { d >>= 1n; s++; }
    const tiny = n < 0x10000000000000000n;
    // n < 2^64：这 7 个基底是确定性的；更大：12 个基底 + BPSW 的 Lucas 检验
    const bases = tiny
      ? [2n, 325n, 9375n, 28178n, 450775n, 9780504n, 1795265022n]
      : [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];
    for (const a of bases) {
      if (a % n === 0n) continue;
      let x = bmodPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      let composite = true;
      for (let r = 1; r < s; r++) {
        x = (x * x) % n;
        if (x === n - 1n) { composite = false; break; }
      }
      if (composite) return false;
    }
    return tiny ? true : bLucasPRP(n);
  }

  let primeCache = null, primeCacheLimit = 0;
  function smallPrimes(limit) {
    limit = Math.max(2, Math.floor(Number(limit) || 100000));
    if (!primeCache || primeCacheLimit < limit) {
      primeCacheLimit = Math.max(100000, limit);
      const sieve = new Uint8Array(primeCacheLimit + 1);
      sieve[0] = sieve[1] = 1;
      for (let i = 2; i * i <= primeCacheLimit; i++) {
        if (!sieve[i]) for (let j = i * i; j <= primeCacheLimit; j += i) sieve[j] = 1;
      }
      primeCache = [];
      for (let i = 2; i <= primeCacheLimit; i++) if (!sieve[i]) primeCache.push(i);
    }
    const out = [];
    for (const p of primeCache) { if (p > limit) break; out.push(p); }
    return out;
  }

  function parseBigInt(text, label) {
    let s = String(text == null ? '' : text).trim().replace(/[_\s]+/g, '');
    if (!s) return null;
    let neg = false;
    if (s[0] === '+' || s[0] === '-') { neg = s[0] === '-'; s = s.slice(1); }
    let v;
    if (/^0[xX][0-9a-fA-F]+$/.test(s)) v = BigInt(s);
    else if (/^[0-9]+$/.test(s)) v = BigInt(s);
    else throw new Error((label || '数值') + ' 不是合法整数（支持十进制与 0x 十六进制）');
    return neg ? -v : v;
  }

  // ---------- 字节小工具 ----------
  function toHex(x) {
    let h = x.toString(16);
    if (h.length % 2) h = '0' + h;
    return h;
  }
  function hexBytes(h) {
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  function readableText(bytes) {
    const t = MDZ.utf8(bytes);
    if (t == null || !t.length) return null;
    for (let i = 0; i < t.length; i++) {
      const cc = t.charCodeAt(i);
      if (cc < 0x20 && cc !== 9 && cc !== 10 && cc !== 13) return null;
    }
    return t;
  }

  // ---------- 分解 / 攻击 ----------
  function factorPair(p, n) {
    if (p <= 1n || p >= n) return null;
    const q = n / p;
    return p * q === n ? { p, q } : null;
  }

  function bTrialFactor(n, limit) {
    if (n % 2n === 0n) return factorPair(2n, n);
    const lim = limit == null ? 100000 : limit;
    for (const p of smallPrimes(lim)) {
      const bp = BigInt(p);
      if (n % bp === 0n) return factorPair(bp, n);
    }
    return null;
  }

  function bFermatFactor(n, maxIter) {
    if (n % 2n === 0n) return factorPair(2n, n);
    const max = maxIter == null ? 100000 : maxIter;
    let a = bisqrt(n);
    if (a * a < n) a += 1n;
    let b2 = a * a - n;
    for (let i = 0; i <= max; i++) {
      const b = bisqrt(b2);
      if (b * b === b2) return factorPair(a - b, n);
      b2 += a + a + 1n;
      a += 1n;
    }
    return null;
  }

  function bPollardRho(n, maxIter) {
    if (n % 2n === 0n) return factorPair(2n, n);
    const max = maxIter == null ? 200000 : maxIter;
    let total = 0;
    for (let ci = 1n; ci <= 5n; ci++) {
      const c = ci;
      let y = 2n, r = 1, g = 1n, q = 1n, x = 0n, ys = 0n;
      const m = 128;
      while (g === 1n && total < max) {
        x = y;
        for (let i = 0; i < r; i++) y = (y * y + c) % n;
        let k = 0;
        while (k < r && g === 1n) {
          ys = y;
          q = 1n;
          const lim = Math.min(m, r - k);
          for (let i = 0; i < lim; i++) {
            y = (y * y + c) % n;
            q = (q * bAbs(x - y)) % n;
            total++;
          }
          g = bgcd(q, n);
          k += lim;
        }
        r *= 2;
      }
      if (g === n) {
        do {
          ys = (ys * ys + c) % n;
          g = bgcd(bAbs(x - ys), n);
          total++;
        } while (g === 1n && total < max);
      }
      if (g > 1n && g < n) return factorPair(g, n);
      if (total >= max) break;
    }
    return null;
  }

  function bPollardPm1(n, B) {
    if (n % 2n === 0n) return factorPair(2n, n);
    const bound = B == null ? 10000 : B;
    const primes = smallPrimes(bound);
    for (const base of [2n, 3n, 5n, 7n]) {
      let a = base;
      for (const p of primes) {
        let power = p;
        let pk = p * p;
        while (pk <= bound) { power = pk; pk *= p; }
        a = bmodPow(a, BigInt(power), n);
      }
      const g = bgcd(a - 1n, n);
      if (g > 1n && g < n) return factorPair(g, n);
    }
    return null;
  }

  // Wiener：e/n 的连分数渐近分数里找小 d
  function bWiener(e, n) {
    if (e <= 0n || n <= 0n || e >= n) return null;
    let r0 = e, r1 = n;
    let hPrev2 = 0n, hPrev1 = 1n, kPrev2 = 1n, kPrev1 = 0n;
    while (r1 !== 0n) {
      const a = r0 / r1;
      const r2 = r0 - a * r1; r0 = r1; r1 = r2;
      const h = a * hPrev1 + hPrev2;
      const k = a * kPrev1 + kPrev2;
      hPrev2 = hPrev1; hPrev1 = h; kPrev2 = kPrev1; kPrev1 = k;
      if (h > 0n && k > 0n && (e * k - 1n) % h === 0n) {
        const phi = (e * k - 1n) / h;
        const s = n - phi + 1n;
        const disc = s * s - 4n * n;
        if (disc >= 0n) {
          const t = bisqrt(disc);
          if (t * t === disc) {
            const p = (s + t) / 2n, q = (s - t) / 2n;
            if (p * q === n && p > 1n && q > 1n) return { d: k, p, q };
          }
        }
      }
    }
    return null;
  }

  // dp / dq 泄露：e·dp − 1 = k·(p − 1)，k ∈ [1, e)
  function bDpLeak(n, e, dp) {
    if (e <= 1n || dp <= 0n) return null;
    const t = e * dp - 1n;
    if (t <= 0n) return null;
    const maxK = e < 200000n ? e : 200000n;
    for (let k = 1n; k <= maxK; k++) {
      if (t % k === 0n) {
        const p = t / k + 1n;
        if (p > 1n && n % p === 0n) return factorPair(p, n);
      }
    }
    return null;
  }

  // 小公钥指数：m^e = c + k·n，k = 0…maxK 求整数 e 次根
  function bSmallERoot(n, e, c, maxK) {
    e = Number(e);
    if (!Number.isInteger(e) || e < 2 || e > 64) return null;
    const max = maxK == null ? 2000 : maxK;
    for (let k = 0; k <= max; k++) {
      const x = c + BigInt(k) * n;
      const r = biroot(x, e);
      let p = 1n;
      for (let i = 0; i < e; i++) p *= r;
      if (p === x) return r;
    }
    return null;
  }

  // ---------- PEM / DER ----------
  function derNode(b, pos) {
    if (pos + 2 > b.length) throw new Error('DER 长度不足');
    const tag = b[pos];
    let len = b[pos + 1], p = pos + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 4) throw new Error('DER 长度字段不支持');
      len = 0;
      for (let i = 0; i < n; i++) {
        if (p >= b.length) throw new Error('DER 长度越界');
        len = (len << 8) | b[p++];
      }
    }
    if (p + len > b.length) throw new Error('DER 内容越界');
    return { tag, contentStart: p, end: p + len };
  }
  function derChildren(b, node) {
    const out = [];
    let p = node.contentStart;
    while (p < node.end) {
      const n = derNode(b, p);
      out.push(n);
      p = n.end;
    }
    return out;
  }
  function derContent(b, node) { return b.subarray(node.contentStart, node.end); }
  function derBigInt(b, node) {
    if (node.tag !== 0x02) throw new Error('DER：期望 INTEGER');
    const raw = derContent(b, node);
    if (!raw.length) throw new Error('DER：INTEGER 为空');
    if (raw[0] & 0x80) throw new Error('DER：不支持负整数');
    let h = '';
    for (let i = 0; i < raw.length; i++) h += raw[i].toString(16).padStart(2, '0');
    return BigInt('0x' + h);
  }

  function parseRsaDer(b) {
    if (!(b instanceof Uint8Array)) b = new Uint8Array(b);
    const root = derNode(b, 0);
    if (root.tag !== 0x30) return null;
    const kids = derChildren(b, root);
    // PKCS#1 RSAPublicKey: SEQUENCE { INTEGER n, INTEGER e }
    if (kids.length === 2 && kids[0].tag === 0x02 && kids[1].tag === 0x02) {
      return { kind: 'pkcs1-public', n: derBigInt(b, kids[0]), e: derBigInt(b, kids[1]) };
    }
    // PKCS#1 RSAPrivateKey: SEQUENCE { version, n, e, d, p, q, dp, dq, qinv }
    if (kids.length >= 9 && kids.slice(0, 9).every(k => k.tag === 0x02)) {
      return {
        kind: 'pkcs1-private', n: derBigInt(b, kids[1]), e: derBigInt(b, kids[2]), d: derBigInt(b, kids[3]),
        p: derBigInt(b, kids[4]), q: derBigInt(b, kids[5]), dp: derBigInt(b, kids[6]), dq: derBigInt(b, kids[7])
      };
    }
    // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
    if (kids.length >= 2 && kids[0].tag === 0x30 && kids[1].tag === 0x03) {
      const bits = derContent(b, kids[1]);
      if (bits.length < 2) return null;
      const inner = parseRsaDer(bits.subarray(1));
      if (inner && inner.kind === 'pkcs1-public') return { kind: 'spki', n: inner.n, e: inner.e };
    }
    // PKCS#8 PrivateKeyInfo: SEQUENCE { version, AlgorithmIdentifier, OCTET STRING }
    if (kids.length >= 3 && kids[0].tag === 0x02 && kids[1].tag === 0x30 && kids[2].tag === 0x04) {
      const inner = parseRsaDer(derContent(b, kids[2]));
      if (inner && inner.kind === 'pkcs1-private') return Object.assign({}, inner, { kind: 'pkcs8' });
    }
    return null;
  }

  function rsaParsePem(text) {
    const s = String(text == null ? '' : text);
    const m = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(s);
    if (!m) throw new Error('找不到 PEM 块（-----BEGIN …-----）');
    const label = m[1].trim();
    if (/ENCRYPTED/i.test(label) || /Proc-Type\s*:[^\n]*ENCRYPTED/i.test(m[2])) throw new Error('不支持加密的 PEM 私钥');
    const body = m[2].replace(/\s+/g, '');
    if (!body || !/^[A-Za-z0-9+/]+={0,2}$/.test(body)) throw new Error('PEM 正文不是合法 Base64');
    const bytes = MDZ.b64decode(body);
    let parsed;
    try { parsed = parseRsaDer(bytes); }
    catch (e) { throw new Error('DER 解析失败：' + (e.message || e)); }
    if (!parsed) throw new Error('PEM 里没有可识别的 RSA 密钥（支持 PKCS#1 / SPKI / PKCS#8）');
    const out = { kind: parsed.kind };
    for (const key of ['n', 'e', 'd', 'p', 'q', 'dp', 'dq']) if (parsed[key] != null) out[key] = parsed[key].toString();
    return out;
  }

  // ---------- 单组自动求解 ----------
  // 把一个数完全分解为素数（含重数）；分解不完整返回 null
  function bCompleteFactors(x) {
    const out = [];
    const stack = [x];
    let guard = 0;
    while (stack.length) {
      if (++guard > 64) return null;
      const v = stack.pop();
      if (v === 1n) continue;
      if (v <= 1n) return null;
      if (bisProbablePrime(v)) { out.push(v); continue; }
      let f = bTrialFactor(v, 100000);
      if (!f) f = bFermatFactor(v, 100000);
      if (!f) f = bPollardRho(v, 200000);
      if (!f) f = bPollardPm1(v, 10000);
      if (!f) return null;
      stack.push(f.p, f.q);
    }
    return out;
  }

  // φ(n) = ∏ pᵏ⁻¹(p − 1)；list 是带重数的素因子
  function phiFromPrimes(list) {
    const sorted = list.slice().sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    let phi = 1n;
    for (let i = 0; i < sorted.length;) {
      let j = i;
      while (j < sorted.length && sorted[j] === sorted[i]) j++;
      let pk = 1n;
      for (let t = 0; t < j - i - 1; t++) pk *= sorted[i];
      phi *= pk * (sorted[i] - 1n);
      i = j;
    }
    return phi;
  }

  function rsaSolve(params) {
    const p = params || {};
    const attempts = [];
    const add = (id, label, status, detail) => attempts.push({ id, label, status, detail: detail || '' });

    let n = parseBigInt(p.n, 'n');
    let e = parseBigInt(p.e, 'e');
    let eKnown = e != null;
    let c = parseBigInt(p.c, 'c');
    let pf = parseBigInt(p.p, 'p');
    let qf = parseBigInt(p.q, 'q');
    let d = parseBigInt(p.d, 'd');
    let dp = parseBigInt(p.dp, 'dp');
    let dq = parseBigInt(p.dq, 'dq');

    let pemError = null;
    if (p.pem && String(p.pem).trim()) {
      try {
        const key = rsaParsePem(p.pem);
        if (n == null && key.n) n = BigInt(key.n);
        if (key.e) {
          // PEM 里的 e 说了算：表单的 e 输入框预填了 65537，不能让默认值盖掉 e=3 这类密钥
          const ke = BigInt(key.e);
          if (e != null && e !== ke) add('pem-e', 'PEM 指数', 'success', `用 PEM 里的 e = ${ke} 覆盖表单的 ${e}`);
          e = ke;
          eKnown = true;
        }
        if (d == null && key.d) d = BigInt(key.d);
        if (pf == null && key.p) pf = BigInt(key.p);
        if (qf == null && key.q) qf = BigInt(key.q);
        if (dp == null && key.dp) dp = BigInt(key.dp);
        if (dq == null && key.dq) dq = BigInt(key.dq);
        add('pem', 'PEM 解析', 'success', '识别为 ' + key.kind);
      } catch (err) {
        pemError = err;
        add('pem', 'PEM 解析', 'failed', err.message || String(err));
      }
    }
    if (n == null) {
      if (pemError) throw new Error('PEM 解析失败：' + (pemError.message || pemError));
      throw new Error('请填写 n（或粘贴 PEM 公钥 / 私钥）');
    }
    if (n <= 1n) throw new Error('n 必须大于 1');
    if (e == null) e = 65537n;
    if (e < 2n) throw new Error('e 必须大于 1');
    for (const pair of [['c', c], ['p', pf], ['q', qf], ['d', d], ['dp', dp], ['dq', dq]]) {
      if (pair[1] != null && pair[1] < 0n) throw new Error(pair[0] + ' 不能为负数');
    }
    add('params', '参数', 'success', `n 为 ${bBitLength(n)} 位 · e = ${e}${eKnown ? '' : '（未给，用默认值）'}` + (c != null ? ' · 给了 c' : ''));

    let factors = null, phi = null, dFound = d, dDerived = false, m = null;

    function setFactors(f, id, label) {
      if (!f || factors) return false;
      if (!(f.p > 1n && f.q > 1n && f.p < n && f.q < n)) return false;
      if (f.p * f.q !== n) return false;
      factors = f;
      add(id, label, 'success', 'p = ' + f.p + '\nq = ' + f.q);
      return true;
    }

    // 解密并校验；校验失败就丢掉 d（推出来的或用户给的都丢），继续后面的攻击
    function tryDecrypt(via, label) {
      if (m != null || c == null || dFound == null) return;
      const cand = bmodPow(c, dFound, n);
      if (eKnown || dDerived) {
        if (bmodPow(cand, e, n) !== bmod(c, n)) {
          add(via, label, 'failed', '校验 m^e ≡ c 不通过（d 或因子可能不对）');
          dFound = null;
          dDerived = false;
          return;
        }
      }
      m = cand;
      add(via, label, 'success', 'm = ' + m + (eKnown || dDerived ? '' : '（未给 e，无法校验）'));
    }

    if (d != null) add('given-d', '已知 d', 'success', 'd = ' + d);

    // 1. 已知 p / q（两个都给但乘积不对时，退回用能整除 n 的那一个）
    if (pf != null || qf != null) {
      let fa = null, label = '';
      if (pf != null && qf != null) {
        if (pf > 1n && qf > 1n && pf * qf === n) { fa = { p: pf, q: qf }; label = '已知 p、q'; }
        else {
          add('known-pq', '已知 p、q', 'failed', 'p × q ≠ n');
          if (pf > 1n && pf < n && n % pf === 0n) { fa = { p: pf, q: n / pf }; label = '已知 p（忽略不匹配的 q）'; }
          else if (qf > 1n && qf < n && n % qf === 0n) { fa = { p: n / qf, q: qf }; label = '已知 q（忽略不匹配的 p）'; }
        }
      } else if (pf != null) {
        if (pf > 1n && pf < n && n % pf === 0n) { fa = { p: pf, q: n / pf }; label = '已知 p'; }
        else add('known-pq', '已知 p', 'failed', 'p 不是 n 的真因子');
      } else {
        if (qf > 1n && qf < n && n % qf === 0n) { fa = { p: n / qf, q: qf }; label = '已知 q'; }
        else add('known-pq', '已知 q', 'failed', 'q 不是 n 的真因子');
      }
      if (fa) setFactors(fa, 'known-pq', label);
    }

    // 2. dp / dq 泄露（放在「已知 d」之前——d 可能是写错的）
    for (const pair of [['dp', dp], ['dq', dq]]) {
      const name = pair[0], val = pair[1];
      if (val == null || factors) continue;
      if (e > 200000n) { add(name + '-leak', name + ' 泄露', 'skipped', 'e 过大（> 200000），不做枚举'); continue; }
      const f = bDpLeak(n, e, val);
      if (f && f.p > 1n && f.q > 1n && f.p < n && f.q < n) setFactors(f, name + '-leak', name + ' 泄露');
      else add(name + '-leak', name + ' 泄露', 'failed', `k = 1…${e} 内未找到因子`);
    }

    // 3. 已知 d：先直接解密（校验不过就把 d 丢掉，继续后面的攻击）
    if (dFound != null) tryDecrypt('decrypt-given', '已知 d 解密');

    // 4. 小公钥指数开方
    if (m == null && c != null && e >= 2n && e <= 64n) {
      const r = bSmallERoot(n, Number(e), c, 2000);
      if (r != null) { m = r; add('small-e', '小指数开方', 'success', 'm = ' + r); }
      else add('small-e', '小指数开方', 'failed', `c + k·n（k ≤ 2000）都不是完全 ${e} 次方`);
    }

    // 5. n 是素数（n < 2^64 确定性 MR；更大 12 基底 + 强 Lucas）
    if (m == null && !factors && phi == null && n > 2n && bisProbablePrime(n)) {
      phi = n - 1n;
      add('prime-n', 'n 是素数', 'success', 'φ(n) = n − 1');
    }

    // 6. Wiener
    if (m == null && !factors && dFound == null && phi == null) {
      const w = bWiener(e, n);
      if (w) {
        setFactors({ p: w.p, q: w.q }, 'wiener', 'Wiener 攻击');
        dFound = w.d;
        dDerived = true;
        add('wiener-d', 'Wiener 求出 d', 'success', 'd = ' + w.d);
      } else add('wiener', 'Wiener 攻击', 'failed', 'e/n 的渐近分数里没有小 d');
    }

    // 7. 分解 n
    if (m == null && !factors && phi == null && dFound == null) {
      const sq = bisqrt(n);
      const trials = [
        ['trial', '小素数试除（≤ 100000）', () => bTrialFactor(n, 100000), '100000 以内没有因子'],
        ['square', '完全平方', () => (sq * sq === n ? { p: sq, q: sq } : null), 'n 不是完全平方'],
        ['fermat', 'Fermat 分解（≤ 100000 步）', () => bFermatFactor(n, 100000), '100000 步内不是平方差'],
        ['rho', 'Pollard rho（≤ 200000 步）', () => bPollardRho(n, 200000), '200000 步内没找到因子'],
        ['pm1', 'Pollard p−1（B = 10000）', () => bPollardPm1(n, 10000), 'B = 10000 内 p−1 不光滑']
      ];
      for (const t of trials) {
        if (factors) break;
        const f = t[2]();
        if (f) setFactors(f, t[0], t[1]);
        else add(t[0], t[1], 'failed', t[3]);
      }
    }

    // 8. 算 φ：p=q、多素因子都按 ∏ pᵏ⁻¹(p − 1)，不再假设 n 是两个不同素数之积
    if (m == null && phi == null && factors != null) {
      const fp = bCompleteFactors(factors.p), fq = bCompleteFactors(factors.q);
      if (fp && fq) {
        phi = phiFromPrimes(fp.concat(fq));
        const total = fp.length + fq.length;
        add('phi', 'φ 计算', 'success', total === 2 ? 'φ = (p − 1)(q − 1)' : `n 含 ${total} 个素因子（按重数），φ = ∏ pᵏ⁻¹(p − 1)`);
      } else add('phi', 'φ 计算', 'failed', '因子未完全分解为素数，φ 算不出来');
    }

    // 9. 求 d 并解密
    if (m == null && phi != null && dFound == null) {
      const g = bgcd(e, phi);
      if (g !== 1n) add('derive-d', '由 φ 求 d', 'failed', 'e 与 φ 不互素（gcd = ' + g + '）');
      else {
        dFound = bmodInv(e, phi);
        if (dFound == null) add('derive-d', '由 φ 求 d', 'failed', '模 φ 的逆元不存在');
        else { dDerived = true; add('derive-d', '由 φ 求 d', 'success', 'd = ' + dFound); }
      }
    }
    if (m == null && dFound != null && c != null) tryDecrypt('decrypt', '解密 c');

    let hex = null, text = null, pkcs1 = null;
    if (m != null) {
      hex = toHex(m);
      const bytes = hexBytes(hex);
      text = readableText(bytes);
      const k = Math.ceil(bBitLength(n) / 8);
      if (bytes.length <= k && k >= 11) {
        const padded = new Uint8Array(k);
        padded.set(bytes, k - bytes.length);
        if (padded[0] === 0 && padded[1] === 2) {
          let i = 2;
          while (i < padded.length && padded[i] !== 0) i++;
          if (i < padded.length && i >= 10) {
            const inner = readableText(padded.subarray(i + 1));
            if (inner) pkcs1 = inner;
          }
        }
      }
    }

    const found = {
      p: factors ? String(factors.p) : null,
      q: factors ? String(factors.q) : null,
      d: dFound != null ? String(dFound) : null,
      phi: phi != null ? String(phi) : null,
      m: m != null ? String(m) : null,
      hex: hex || null,
      text: text || null,
      pkcs1: pkcs1 || null
    };
    return { ok: !!(m != null || dFound != null), attempts, found, decryptOk: m != null };
  }

  // ---------- 多组攻击 ----------
  function rsaMultiSolve(text) {
    const attempts = [];
    const add = (id, label, status, detail) => attempts.push({ id, label, status, detail: detail || '' });
    const rows = [];
    String(text == null ? '' : text).split(/\r?\n/).forEach((line, i) => {
      const t = line.trim();
      if (!t || t.startsWith('#')) return;
      const parts = t.split(/[\s,]+/).filter(Boolean);
      try {
        let n, e = 65537n, c;
        if (parts.length === 2) {
          n = parseBigInt(parts[0], 'n'); c = parseBigInt(parts[1], 'c');
        } else if (parts.length >= 3) {
          n = parseBigInt(parts[0], 'n'); e = parseBigInt(parts[1], 'e'); c = parseBigInt(parts[2], 'c');
        } else throw new Error('每行需要 n e c（或 n c）');
        if (n == null || e == null || c == null) throw new Error('n / e / c 不能为空');
        if (n <= 1n) throw new Error('n 必须大于 1');
        if (e < 2n) throw new Error('e 必须大于 1');
        if (c < 0n) throw new Error('c 不能为负数');
        rows.push({ line: i + 1, n, e, c, p: null, q: null, d: null, m: null });
      } catch (err) {
        add('parse', '解析', 'failed', '第 ' + (i + 1) + ' 行：' + (err.message || err));
      }
    });
    if (!rows.length) return { rows: [], attempts, found: [] };

    // 共享素因子
    let shared = 0;
    const sameN = new Set(rows.map(r => r.n.toString())).size < rows.length;
    for (let i = 0; i < rows.length; i++) {
      for (let j = i + 1; j < rows.length; j++) {
        const a = rows[i], b = rows[j];
        if (a.n === b.n) continue;
        const g = bgcd(a.n, b.n);
        if (g <= 1n) continue;
        let hit = false;
        if (g < a.n && !a.p) { a.p = g; a.q = a.n / g; hit = true; }
        if (g < b.n && !b.p) { b.p = g; b.q = b.n / g; hit = true; }
        if (hit) { add('gcd', '共享素因子', 'success', `第 ${a.line}、${b.line} 行：gcd = ${g}`); shared++; }
      }
    }
    if (!shared) add('gcd', '共享素因子', 'failed', sameN ? '两两 gcd 都是 1（相同模数见共模）' : '两两 gcd 都是 1');

    // 共模攻击：同 n 不同 e
    const byN = new Map();
    for (const r of rows) {
      const key = r.n.toString();
      if (!byN.has(key)) byN.set(key, []);
      byN.get(key).push(r);
    }
    let commonTried = 0;
    for (const group of byN.values()) {
      for (let i = 0; i < group.length; i++) {
        for (let j = i + 1; j < group.length; j++) {
          const a = group[i], b = group[j];
          if (a.e === b.e) continue;
          commonTried++;
          const eg = begcd(a.e, b.e);
          if (eg.g !== 1n) { add('common', '共模攻击', 'failed', `第 ${a.line}、${b.line} 行：gcd(e1, e2) = ${eg.g} ≠ 1`); continue; }
          try {
            const invA = eg.x < 0n ? bmodInv(a.c, a.n) : null;
            const invB = eg.y < 0n ? bmodInv(b.c, b.n) : null;
            if ((eg.x < 0n && invA == null) || (eg.y < 0n && invB == null)) throw new Error('c 与 n 不互素');
            const pa = eg.x >= 0n ? bmodPow(a.c, eg.x, a.n) : bmodPow(invA, -eg.x, a.n);
            const pb = eg.y >= 0n ? bmodPow(b.c, eg.y, b.n) : bmodPow(invB, -eg.y, b.n);
            const m = (pa * pb) % a.n;
            const ok = bmodPow(m, a.e, a.n) === bmod(a.c, a.n) && bmodPow(m, b.e, b.n) === bmod(b.c, b.n);
            if (ok) {
              if (a.m == null) a.m = m;
              if (b.m == null) b.m = m;
              add('common', '共模攻击', 'success', `第 ${a.line}、${b.line} 行：m = ${m}`);
            } else add('common', '共模攻击', 'failed', `第 ${a.line}、${b.line} 行：恢复结果校验不通过`);
          } catch (err) {
            add('common', '共模攻击', 'failed', `第 ${a.line}、${b.line} 行：` + (err.message || err));
          }
        }
      }
    }
    if (!commonTried) add('common', '共模攻击', 'skipped', '没有同 n 不同 e 的行');

    // 广播攻击：同 e 不同 n
    const byE = new Map();
    for (const r of rows) {
      const key = r.e.toString();
      if (!byE.has(key)) byE.set(key, []);
      byE.get(key).push(r);
    }
    let broadcastTried = 0;
    for (const pair of byE) {
      const eKey = pair[0], group = pair[1];
      if (group.length < 2) continue;
      broadcastTried++;
      const eNum = Number(eKey);
      if (!Number.isInteger(eNum) || eNum < 2 || eNum > 64) {
        add('broadcast', '广播攻击', 'skipped', `e = ${eKey} 太大，不做开方`);
        continue;
      }
      let coprime = true;
      for (let i = 0; i < group.length && coprime; i++) {
        for (let j = i + 1; j < group.length; j++) {
          if (bgcd(group[i].n, group[j].n) !== 1n) { coprime = false; break; }
        }
      }
      if (!coprime) { add('broadcast', '广播攻击', 'failed', `e = ${eKey}：模数不两两互素或相同（先看共享素因子 / 共模）`); continue; }
      let N = 1n;
      for (const r of group) N *= r.n;
      let x = 0n, crtOk = true;
      for (const r of group) {
        const Ni = N / r.n;
        const inv = bmodInv(Ni % r.n, r.n);
        if (inv == null) { crtOk = false; break; }
        x = (x + bmod(r.c, r.n) * Ni * inv) % N;
      }
      if (!crtOk) { add('broadcast', '广播攻击', 'failed', `e = ${eKey}：CRT 求逆失败`); continue; }
      const root = biroot(x, eNum);
      let p = 1n;
      for (let i = 0; i < eNum; i++) p *= root;
      if (p === x) {
        add('broadcast', '广播攻击', 'success', `e = ${eKey}，${group.length} 组：m = ${root}`);
        for (const r of group) if (r.m == null) r.m = root;
      } else {
        add('broadcast', '广播攻击', 'failed', `e = ${eKey}：CRT 结果不是完全 ${eNum} 次方（明文可能带填充或超出）`);
      }
    }
    if (!broadcastTried) add('broadcast', '广播攻击', 'skipped', '没有同 e 的多组行');

    // 已分解的行：完整分解 → φ → d → 解密（必须过 m^e ≡ c 校验，不静默给错明文）
    for (const r of rows) {
      if (!r.p || !r.q) continue;
      const fp = bCompleteFactors(r.p), fq = bCompleteFactors(r.q);
      if (!fp || !fq) { add('decrypt', '解密', 'failed', `第 ${r.line} 行：找到的因子没完全分解，φ 算不出来`); continue; }
      const phi = phiFromPrimes(fp.concat(fq));
      const dd = bmodInv(r.e, phi);
      if (dd == null) { add('decrypt', '解密', 'failed', `第 ${r.line} 行：e 与 φ 不互素`); continue; }
      r.d = dd;
      if (r.m == null) {
        const cand = bmodPow(r.c, dd, r.n);
        if (bmodPow(cand, r.e, r.n) !== bmod(r.c, r.n)) {
          add('decrypt', '解密', 'failed', `第 ${r.line} 行：m^e ≡ c 校验不通过（因子不完整？）`);
          continue;
        }
        r.m = cand;
        add('decrypt', '解密', 'success', `第 ${r.line} 行：m = ${r.m}`);
      }
    }

    const found = [];
    for (const r of rows) {
      if (r.m == null) continue;
      const hex = toHex(r.m);
      found.push({
        line: r.line, m: String(r.m), hex,
        text: readableText(hexBytes(hex)),
        p: r.p ? String(r.p) : null, q: r.q ? String(r.q) : null, d: r.d ? String(r.d) : null
      });
    }
    return {
      rows: rows.map(r => ({ line: r.line, nBits: bBitLength(r.n), e: String(r.e) })),
      attempts,
      found
    };
  }

  Object.assign(MDZ, {
    parseBigInt, bmodPow, bgcd, begcd, bmodInv, bisqrt, biroot, bisProbablePrime,
    bTrialFactor, bFermatFactor, bPollardRho, bPollardPm1, bWiener, bDpLeak, bSmallERoot,
    bJacobi, bLucasPRP, parseRsaDer, rsaParsePem, rsaSolve, rsaMultiSolve
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
