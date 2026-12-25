/* misc大手子 — 19 XOR 自动破解：单字节、重复密钥（Hamming 排钥长）、crib-drag（已知明文） */
(function (root) {
  'use strict';
  const MDZ = root.MDZ = root.MDZ || {};

  function toBytes(params) {
    const o = params || {};
    if (o.bytes instanceof Uint8Array) return o.bytes;
    const format = o.format || 'utf8';
    const text = String(o.text == null ? '' : o.text);
    if (format === 'hex') {
      const s = text.replace(/\s+/g, '');
      if (!s.length) throw new Error('请填写 Hex 密文');
      if (s.length % 2 || !/^[0-9a-fA-F]+$/.test(s)) throw new Error('Hex 密文须为偶数长度的十六进制');
      const out = new Uint8Array(s.length / 2);
      for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
      return out;
    }
    if (format === 'base64') {
      const s = text.replace(/\s+/g, '');
      if (!s.length) throw new Error('请填写 Base64 密文');
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) throw new Error('不是有效的 Base64');
      return MDZ.b64decode(s);
    }
    return new TextEncoder().encode(text);
  }

  function toText(bytes) {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }

  // 明文打分：可打印率 + 四字母组英文分 + flag 命中
  function plainScore(bytes) {
    const n = bytes.length;
    if (!n) return -1e9;
    let printable = 0;
    for (let i = 0; i < n; i++) {
      const b = bytes[i];
      if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) printable++;
    }
    const ratio = printable / n;
    if (ratio < 0.9) return ratio * 60;   // 可打印率不够：只看可打印率（≤ 54）
    const txt = toText(bytes);
    const es = MDZ.englishScore(txt);     // 约 −2300（好）… −5700（差）；字母不足 4 个时是 −1e9
    let score;
    if (es <= -1e8) {
      // 数字 / 标点 / 单字母之类：英文分不可用，按可读率 + 字母/数字占比给分（字母优先）
      let letters = 0, digits = 0;
      for (let i = 0; i < n; i++) {
        const b = bytes[i];
        if ((b >= 65 && b <= 90) || (b >= 97 && b <= 122)) letters++;
        else if (b >= 48 && b <= 57) digits++;
      }
      score = 80 + ratio * 10 + (letters / n) * 20 + (digits / n) * 10;
    } else {
      score = 50 + (es + 6000) / 25;      // 英文好 ≈ 134，随机可打印 ≈ 62–70
    }
    if (MDZ.flagMatch && MDZ.flagMatch(txt)) score += 100;
    return score;
  }

  // 单字节概率模型：给重复密钥的每一列选字节用
  function byteChance(b) {
    if (b === 32) return 0.18;
    if (b >= 65 && b <= 90) return MDZ.ENGLISH_FREQ[b - 65] / 100;
    if (b >= 97 && b <= 122) return MDZ.ENGLISH_FREQ[b - 97] / 100;
    if (b === 9 || b === 10 || b === 13) return 0.01;
    if (b >= 32 && b <= 126) return 0.003;
    return 1e-5;
  }

  let logChanceCache = null;
  function logChance() {
    if (!logChanceCache) {
      logChanceCache = new Float64Array(256);
      for (let i = 0; i < 256; i++) logChanceCache[i] = Math.log10(byteChance(i));
    }
    return logChanceCache;
  }

  function xorSingle(params) {
    const bytes = toBytes(params);
    if (!bytes.length) throw new Error('密文为空');
    if (bytes.length > (1 << 20)) throw new Error('密文过长（≤ 1 MiB）');
    const cands = [];
    for (let k = 0; k < 256; k++) {
      const dec = new Uint8Array(bytes.length);
      for (let i = 0; i < bytes.length; i++) dec[i] = bytes[i] ^ k;
      cands.push({ key: k, keyHex: k.toString(16).padStart(2, '0'), text: toText(dec), score: plainScore(dec) });
    }
    cands.sort((a, b) => b.score - a.score);
    return { candidates: cands.slice(0, Math.max(1, Math.min(256, (params && params.limit) || 10))) };
  }

  function popcount(x) {
    let c = 0;
    while (x) { x &= x - 1; c++; }
    return c;
  }

  function normalizedHamming(bytes, len) {
    let total = 0, pairs = 0;
    for (let off = 0; off + 2 * len <= bytes.length; off += len) {
      let d = 0;
      for (let j = 0; j < len; j++) d += popcount(bytes[off + j] ^ bytes[off + len + j]);
      total += d; pairs++;
    }
    return pairs ? total / (pairs * len) : Infinity;
  }

  function keyHexOf(key) {
    let s = '';
    for (let i = 0; i < key.length; i++) s += key[i].toString(16).padStart(2, '0');
    return s;
  }
  function keyAsciiOf(key) {
    for (let i = 0; i < key.length; i++) if (key[i] < 32 || key[i] > 126) return null;
    let s = '';
    for (let i = 0; i < key.length; i++) s += String.fromCharCode(key[i]);
    return s;
  }

  function xorRepeating(params) {
    const bytes = toBytes(params);
    const n = bytes.length;
    if (n < 8) throw new Error('密文太短（至少 8 字节）');
    if (n > (1 << 20)) throw new Error('密文过长（≤ 1 MiB）');
    const maxLen = Math.max(1, Math.min((params && params.maxKeyLen) || 40, Math.floor(n / 2)));
    const lengths = [];
    for (let L = 1; L <= maxLen; L++) {
      const d = normalizedHamming(bytes, L);
      if (Number.isFinite(d)) lengths.push({ L, d });
    }
    lengths.sort((a, b) => a.d - b.d || a.L - b.L);
    const cands = [];
    const pickLengths = params && params.exhaustive ? lengths : lengths.slice(0, 6);
    for (const cand of pickLengths) {
      const L = cand.L;
      const key = new Uint8Array(L);
      const LC = logChance();
      const counts = new Uint32Array(256);
      const present = [];
      for (let j = 0; j < L; j++) {
        counts.fill(0);
        for (let i = j; i < n; i += L) counts[bytes[i]]++;
        present.length = 0;
        for (let b = 0; b < 256; b++) if (counts[b]) present.push(b);
        let bestK = 0, bestS = -Infinity;
        for (let k = 0; k < 256; k++) {
          let s = 0;
          for (let t = 0; t < present.length; t++) { const b = present[t]; s += counts[b] * LC[b ^ k]; }
          if (s > bestS) { bestS = s; bestK = k; }
        }
        key[j] = bestK;
      }
      // 钥长取到真钥的整数倍时（ICEICE）把密钥收敛到最小周期；
      // 只有 L 的约数才等价（非约数前缀巧合不能当周期，否则会截短真钥）
      let p = L;
      for (let q = 1; q < L; q++) {
        if (L % q) continue;
        let ok = true;
        for (let i = q; i < L; i++) if (key[i] !== key[i % q]) { ok = false; break; }
        if (ok) { p = q; break; }
      }
      const keyPart = key.subarray(0, p);
      const keyHex = keyHexOf(keyPart);
      if (cands.some(c => c.keyHex === keyHex)) continue;
      const dec = new Uint8Array(n);
      for (let i = 0; i < n; i++) dec[i] = bytes[i] ^ keyPart[i % p];
      cands.push({
        keyHex, keyAscii: keyAsciiOf(keyPart), keyLength: p,
        hamming: cand.d, text: toText(dec), score: plainScore(dec)
      });
    }
    cands.sort((a, b) => b.score - a.score);
    return { candidates: cands.slice(0, Math.max(1, Math.min(40, (params && params.limit) || 5))) };
  }

  function xorCrib(params) {
    const bytes = toBytes(params);
    const cribText = String((params && params.crib) || '');
    if (!cribText) throw new Error('请填写已知明文片段（crib）');
    const crib = new TextEncoder().encode(cribText);
    const n = bytes.length, m = crib.length;
    if (n > 65536) throw new Error('crib-drag 密文上限 64 KiB');
    if (m > 256) throw new Error('crib 片段上限 256 字节');
    if (m < 2) throw new Error('crib 至少 2 个字节');
    if (m > n) throw new Error('crib 比密文还长');
    const full = new Map(), frags = new Map();
    const pi = new Int32Array(m);
    const slice = new Uint8Array(m);
    for (let off = 0; off + m <= n; off++) {
      for (let i = 0; i < m; i++) slice[i] = bytes[off + i] ^ crib[i];
      // KMP 求最小周期 p0 = m − π[m−1]（O(m)，不再 O(m²)）
      pi[0] = 0;
      for (let i = 1; i < m; i++) {
        let j = pi[i - 1];
        while (j > 0 && slice[i] !== slice[j]) j = pi[j - 1];
        if (slice[i] === slice[j]) j++;
        pi[i] = j;
      }
      const p = m - pi[m - 1];
      // 至少要有 2 个字节的重复证据（m − p ≥ 2）才信这个周期；否则只当密钥片段
      if (p < m && m - p >= 2) {
        // slice 是「从 off 开始」的密钥流；旋转回密文下标 0 对齐（显示与解密都用对齐后的钥匙）
        const aligned = new Uint8Array(p);
        for (let j = 0; j < p; j++) aligned[j] = slice[((j - off) % p + p) % p];
        const keyHex = keyHexOf(aligned);
        if (full.has(keyHex)) continue;
        const dec = new Uint8Array(n);
        for (let i = 0; i < n; i++) dec[i] = bytes[i] ^ aligned[i % p];
        full.set(keyHex, {
          offset: off, keyHex, keyAscii: keyAsciiOf(aligned), keyLength: p,
          text: toText(dec), score: plainScore(dec)
        });
      } else {
        const keyHex = keyHexOf(slice);
        if (!frags.has(keyHex)) {
          let printable = 0;
          for (let i = 0; i < m; i++) if (slice[i] >= 32 && slice[i] <= 126) printable++;
          frags.set(keyHex, {
            offset: off, keyHex, keyAscii: keyAsciiOf(slice), keyLength: m,
            fragment: true, score: 0, printable
          });
        }
      }
    }
    // 片段按「像不像 ASCII 密钥」排，取前 50；按偏移截断会把靠后的真实命中丢掉
    const fragList = Array.from(frags.values()).sort((a, b) => b.printable - a.printable || a.offset - b.offset);
    const fragments = fragList.slice(0, 50).map(f => ({
      offset: f.offset, keyHex: f.keyHex, keyAscii: f.keyAscii, keyLength: f.keyLength, fragment: true, score: 0
    }));
    // 最像密钥的几个片段：把整段 slice 当成「长度 = crib 长」的钥匙试解密（真钥长正好等于 crib 长时命中）
    for (const f of fragList.slice(0, 8)) {
      const off = f.offset;
      const aligned = new Uint8Array(m);
      for (let j = 0; j < m; j++) aligned[j] = bytes[off + ((j - off) % m + m) % m] ^ crib[((j - off) % m + m) % m];
      const keyHex = keyHexOf(aligned);
      if (full.has(keyHex)) continue;
      const dec = new Uint8Array(n);
      for (let i = 0; i < n; i++) dec[i] = bytes[i] ^ aligned[i % m];
      const sc = plainScore(dec);
      if (sc > 95) {
        full.set(keyHex, {
          offset: off, keyHex, keyAscii: keyAsciiOf(aligned), keyLength: m,
          text: toText(dec), score: sc
        });
      }
    }
    return {
      candidates: Array.from(full.values()).sort((a, b) => b.score - a.score).slice(0, 10),
      fragments,
      fragmentTotal: fragList.length
    };
  }

  function xorSolve(mode, params) {
    switch (mode) {
      case 'single': return xorSingle(params);
      case 'repeating': return xorRepeating(params);
      case 'crib': return xorCrib(params);
      default: throw new Error('未知 XOR 模式：' + mode);
    }
  }

  Object.assign(MDZ, { xorSolve });
})(typeof globalThis !== 'undefined' ? globalThis : this);
