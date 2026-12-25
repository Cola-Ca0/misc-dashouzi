/* misc大手子 — 58 求解台核心：flag 搜索 / 自动解码 / 自动解密（XOR·古典·OpenSSL enc）/ 算式与哈希 / 校验循环反推
 * 纯函数，不碰 DOM；Node 回归直接 require。
 */
(function (root) {
  'use strict';
  const MDZ = root.MDZ = root.MDZ || {};

  // ---------- 基础小工具 ----------
  const UTF8 = new TextDecoder('utf-8', { fatal: false });
  const LATIN1 = new TextDecoder('latin1');
  const UTF16LE = new TextDecoder('utf-16le');

  function toBytesInput(x) {
    if (x instanceof Uint8Array) return x;
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    if (typeof x === 'string') return utf8Bytes(x);
    return new Uint8Array(0);
  }
  function utf8Bytes(s) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(String(s));
    return MDZ.toU8(String(s));
  }
  function latin1Of(bytes) { return LATIN1.decode(toBytesInput(bytes)); }
  function bytesFromLatin1(s) {
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
    return out;
  }

  // 可读率：可打印 ASCII / 空白 / CJK 都算可读（同 12-encode 的口径）
  function textReadableRatio(t) {
    const chars = Array.from(String(t == null ? '' : t));
    if (!chars.length) return 0;
    let ok = 0;
    for (const ch of chars) {
      const c = ch.codePointAt(0);
      if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 || (c >= 0x4e00 && c <= 0x9fff)) ok++;
    }
    return ok / chars.length;
  }
  function printableStrRatio(t) {
    const s = String(t == null ? '' : t);
    if (!s.length) return 0;
    let ok = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) ok++;
    }
    return ok / s.length;
  }

  // ---------- MD5（同步，用于哈希计算器 + 旧版 OpenSSL EVP_BytesToKey） ----------
  const MD5_S = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
  const MD5_K = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
  ];
  function md5Bytes(input) {
    const b = toBytesInput(input);
    const len = b.length;
    const total = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    buf.set(b);
    buf[len] = 0x80;
    const lo = (len << 3) >>> 0;
    const hi = Math.floor(len / 0x20000000) >>> 0;
    buf[total - 8] = lo & 0xff; buf[total - 7] = (lo >>> 8) & 0xff; buf[total - 6] = (lo >>> 16) & 0xff; buf[total - 5] = (lo >>> 24) & 0xff;
    buf[total - 4] = hi & 0xff; buf[total - 3] = (hi >>> 8) & 0xff; buf[total - 2] = (hi >>> 16) & 0xff; buf[total - 1] = (hi >>> 24) & 0xff;
    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    const M = new Uint32Array(16);
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) {
        const p = off + i * 4;
        M[i] = (buf[p] | (buf[p + 1] << 8) | (buf[p + 2] << 16) | (buf[p + 3] << 24)) >>> 0;
      }
      let A = a0, B = b0, C = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let F, g;
        if (i < 16) { F = (B & C) | (~B & D); g = i; }
        else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) & 15; }
        else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) & 15; }
        else { F = C ^ (B | ~D); g = (7 * i) & 15; }
        F = (F + A + MD5_K[i] + M[g]) >>> 0;
        A = D; D = C; C = B;
        const rot = MD5_S[i];
        B = (B + (((F << rot) | (F >>> (32 - rot))) >>> 0)) >>> 0;
      }
      a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    const out = new Uint8Array(16);
    const vals = [a0, b0, c0, d0];
    for (let i = 0; i < 4; i++) {
      out[i * 4] = vals[i] & 0xff; out[i * 4 + 1] = (vals[i] >>> 8) & 0xff;
      out[i * 4 + 2] = (vals[i] >>> 16) & 0xff; out[i * 4 + 3] = (vals[i] >>> 24) & 0xff;
    }
    return out;
  }
  function md5Hex(input) {
    const out = md5Bytes(input);
    let s = '';
    for (let i = 0; i < out.length; i++) s += (out[i] < 16 ? '0' : '') + out[i].toString(16);
    return s;
  }

  // ---------- flag 搜索 ----------
  // 通用前缀：正文只收可打印 ASCII（不含空格 / { / } / 控制字符 / 高位字节），避免在二进制里误报
  const GENERIC_FLAG_RE = /(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]{2,24}\{[\x21-\x7a\x7c\x7e]{4,200}\}/g;
  function solverFlagFind(text, opts) {
    const s = String(text == null ? '' : text);
    const o = opts || {};
    const primary = [];
    const generic = [];
    const seenP = new Set(), seenG = new Set();
    const STEP = 1024 * 1024, OVERLAP = 256;
    const chunks = [];
    if (s.length <= 8 * 1024 * 1024) chunks.push(s);
    else {
      for (let pos = 0; pos < s.length; pos += STEP) {
        chunks.push(s.slice(pos, Math.min(s.length, pos + STEP + OVERLAP)));
        if (pos + STEP >= s.length) break;
      }
    }
    const genericBodyOk = body => body.length >= 4 && body.length <= 200 && /^[A-Za-z0-9_-]+$/.test(body);
    const addGeneric = (f) => {
      if (!f || seenG.has(f) || seenP.has(f)) return;
      const b = f.indexOf('{'), e = f.lastIndexOf('}');
      if (b < 0 || e <= b) return;
      if (!genericBodyOk(f.slice(b + 1, e))) return;
      seenG.add(f); generic.push(f);
    };
    const wordCode = c => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
    const rawPrimary = new Set();
    for (const part of chunks) for (const f of MDZ.flagFindAll(part)) rawPrimary.add(f);
    const custom = !!(MDZ.isFlagFormatCustom && MDZ.isFlagFormatCustom());
    for (const f of rawPrimary) {
      if (custom) { if (!seenP.has(f)) { seenP.add(f); primary.push(f); } continue; }
      // 看这串主命中在全文里是否只出现在「更长的标识符前缀」里（如 NSSCTF{...} 里的 CTF{...}）
      const occurrences = [];
      let from = 0, unbound = false;
      for (;;) {
        const i = s.indexOf(f, from);
        if (i < 0) break;
        occurrences.push(i);
        const prev = i > 0 ? s.charCodeAt(i - 1) : 0;
        if (i === 0 || !wordCode(prev)) { unbound = true; break; }
        from = i + 1;
      }
      if (unbound || !occurrences.length) { if (!seenP.has(f)) { seenP.add(f); primary.push(f); } continue; }
      let decision = 'keep';
      for (const i of occurrences) {
        let a = i;
        while (a > 0 && wordCode(s.charCodeAt(a - 1))) a--;
        const matchPrefix = f.slice(0, f.indexOf('{'));
        const extra = s.slice(a, i);
        if (!extra) continue;
        const fullPrefix = extra + matchPrefix;
        let run = 1, maxRun = 1;
        for (let k = 1; k < extra.length; k++) { if (extra[k] === extra[k - 1]) { run++; if (run > maxRun) maxRun = run; } else run = 1; }
        if (matchPrefix.toLowerCase() === 'flag' && fullPrefix.toLowerCase().endsWith('flag')) { decision = 'keep'; break; }
        if (maxRun >= 4 || fullPrefix.length > 24) { decision = 'keep'; break; }
        // 更长的未知前缀（NSSCTF / DASCTF）：给出完整通用候选，别把里面截出来的 CTF{...} 当主命中
        addGeneric(fullPrefix + f.slice(f.indexOf('{')));
        decision = 'replace';
        break;
      }
      if (decision === 'keep' && !seenP.has(f)) { seenP.add(f); primary.push(f); }
    }
    if (o.generic !== false) {
      for (const part of chunks) {
        GENERIC_FLAG_RE.lastIndex = 0;
        let m, n = 0;
        while ((m = GENERIC_FLAG_RE.exec(part)) && n < 60) {
          const f = m[0];
          if (m.index === GENERIC_FLAG_RE.lastIndex) GENERIC_FLAG_RE.lastIndex++;
          if (seenG.has(f) || seenP.has(f)) continue;
          const body = f.slice(f.indexOf('{') + 1, f.length - 1);
          if (!genericBodyOk(body)) continue;
          if (/^(.)\1+$/.test(body)) continue;
          addGeneric(f); n++;
        }
      }
    }
    // 已有精确主命中时，丢掉以它结尾的更长的疑似通用串（AAAAflag{...} / flagflag{...}）
    const finalGeneric = generic.filter(g => !primary.some(p => g.length > p.length && g.toLowerCase().endsWith(p.toLowerCase())));
    return primary.map(f => ({ flag: f, generic: false })).concat(finalGeneric.map(f => ({ flag: f, generic: true })));
  }

  // 猜测类候选的验收：优先完整相等、主模板或正文 ≥4 字节，避免「flag{p}」这种部分命中锁死错误密钥
  function strongFlagList(text, generic) {
    const found = solverFlagFind(text, { generic: generic !== false });
    const t = String(text || '').trim();
    return found.filter(x => {
      if (x.flag !== text && x.flag !== t) return false;
      const b = x.flag.indexOf('{'), e = x.flag.lastIndexOf('}');
      if (b < 0 || e <= b) return false;
      const body = x.flag.slice(b + 1, e);
      if (body.indexOf('{') >= 0 || body.indexOf('}') >= 0) return false;
      let clean = 0;
      for (let i = 0; i < body.length; i++) if (/[A-Za-z0-9_-]/.test(body[i])) clean++;
      return body.length > 0 && clean / body.length >= 0.8;
    });
  }

  // 从输入（文本 / 原始字节）生成要搜 flag 的若干视图
  function solverTextVariants(input) {
    const isStr = typeof input === 'string';
    const text = isStr ? input : String((input && input.text) || '');
    const bytes = isStr ? null : (input && input.bytes instanceof Uint8Array ? input.bytes : null);
    const out = [];
    const seen = new Set();
    const add = (label, t) => {
      if (!t || seen.has(t)) return;
      seen.add(t);
      out.push({ label, text: t });
    };
    if (text) add('文本', text);
    if (bytes && bytes.length) {
      const cap = Math.min(bytes.length, 8 * 1024 * 1024);
      const part = bytes.subarray(0, cap);
      add('原始字节', latin1Of(part));
      if (part.length >= 4) {
        add('UTF-16LE', UTF16LE.decode(part.subarray(0, part.length & ~1)));
        if (part.length >= 5) add('UTF-16LE(偏移1)', UTF16LE.decode(part.subarray(1, 1 + ((part.length - 1) & ~1))));
      }
      if (part.length <= 1024 * 1024) {
        const latin = latin1Of(part);
        add('逆序字节', Array.from(latin).reverse().join(''));
      }
    }
    if (text && text.length <= 1024 * 1024) {
      add('文本逆序', Array.from(text).reverse().join(''));
    }
    return out;
  }

  function solverBytesToText(bytes, limit) {
    const b = toBytesInput(bytes);
    const cap = Math.max(256, limit || 65536);
    const parts = [];
    let total = 0;
    for (const s of MDZ.strings(b, 6)) {
      parts.push(s);
      total += s.length + 1;
      if (total >= cap) break;
    }
    return parts.join('\n').slice(0, cap);
  }

  // ---------- 自动解码（复用现有编码爆破） ----------
  const MAX_DECODE_TEXT = 4096;
  function solverAutoDecode(input, opts) {
    const o = opts || {};
    const isStr = typeof input === 'string';
    const textIn = isStr ? input : String((input && input.text) || '');
    const bytes = isStr ? null : (input && input.bytes instanceof Uint8Array ? input.bytes : null);
    let text = textIn;
    let fromBytes = false;
    if (!text.trim() && bytes && bytes.length) {
      text = solverBytesToText(bytes, 524288);
      fromBytes = true;
    }
    if (!text.trim()) return { ok: true, candidates: [], truncated: false, fromBytes, note: '没有可解码的文本' };
    const truncated = text.length > MAX_DECODE_TEXT;
    const raw = [];
    const runOne = (str, lim) => {
      try { for (const c of MDZ.bruteDecode(str, { limit: lim })) raw.push(c); } catch (e) { /* ignore */ }
    };
    if (!truncated) {
      runOne(text, o.limit || 40);
    } else {
      // bruteDecode 对大文本近似 O(n²)（32KB ≈ 27s）：长文本只解前 4KB + 最多的 4 个长片段
      const head = text.slice(0, MAX_DECODE_TEXT);
      runOne(head, o.limit || 30);
      const tokens = [];
      const longTokens = [];
      const re = /[A-Za-z0-9+/=%~_.\-]{12,}/g;
      let m, scans = 0;
      while ((m = re.exec(text)) && scans < 4000) {
        scans++;
        if (m[0].length <= 4096) tokens.push(m[0]);
        else if (longTokens.length < 6) longTokens.push(m[0]);
      }
      const picked = [];
      const seenT = new Set();
      for (let i = tokens.length - 1; i >= 0 && picked.length < 4; i--) {
        const tk = tokens[i];
        if (seenT.has(tk) || head.indexOf(tk) >= 0) continue;
        seenT.add(tk);
        picked.push(tk);
      }
      for (const tk of picked) runOne(tk, 10);
      // 长 token（>4KB）只走线性解码器（Base64/Hex/Base32/URL 等），避开 O(n²) 的换表大整数解码
      for (const tk of longTokens) {
        const pushLong = (kind, bytes) => {
          const rtext = latin1Of(bytes);
          const flags = solverFlagFind(rtext, { generic: o.generic !== false });
          if (flags.length) {
            // 只保留命中附近的一段，避免几千字节 NUL 把 flag 挤出预览
            const m = rtext.indexOf(flags[0].flag);
            const st = Math.max(0, m - 24), en = Math.min(rtext.length, m + flags[0].flag.length + 24);
            raw.push({ kind, path: [kind], text: MDZ.ascii(bytes.subarray(st, en), en - st), score: 100 });
          } else if (bytes.length <= 4096 && printableStrRatio(rtext) >= 0.85) {
            raw.push({ kind, path: [kind], text: rtext, score: 45 });
          }
        };
        try {
          if (/^[A-Za-z0-9+/]+={0,2}$/.test(tk) && tk.length % 4 === 0) {
            const b = MDZ.b64decode(tk);
            if (b && b.length) pushLong('base64', b);
          } else if (/^[0-9a-fA-F]+$/.test(tk) && tk.length % 2 === 0) {
            const b = new Uint8Array(tk.length / 2);
            for (let i = 0; i < b.length; i++) b[i] = parseInt(tk.substr(i * 2, 2), 16);
            pushLong('hex', b);
          }
        } catch (e) { /* ignore */ }
        let outs = [];
        try { outs = MDZ.decodeOnce(tk, { all: true, binaries: true }) || []; } catch (e) { outs = []; }
        for (const r of outs) {
          const rtext = r && typeof r.text === 'string' && r.text.length ? r.text
            : (r && r.bytes && r.bytes.length ? latin1Of(r.bytes) : '');
          if (!rtext) continue;
          const flags = solverFlagFind(rtext, { generic: o.generic !== false });
          if (!flags.length && !(rtext.length <= 4096 && printableStrRatio(rtext) >= 0.85)) continue;
          raw.push({ kind: r.kind, path: [r.kind], text: rtext, score: flags.length ? 100 : 45 });
        }
      }
    }
    const cands = [];
    const seen = new Set();
    for (const c of raw) {
      if (!c || typeof c.text !== 'string' || !c.text.length || seen.has(c.text)) continue;
      seen.add(c.text);
      const flags = solverFlagFind(c.text, { generic: o.generic !== false }).map(x => x.flag);
      cands.push({ kind: c.kind, path: c.path || [c.kind], text: c.text, score: c.score, flags });
    }
    cands.sort((a, b) => (b.flags.length ? 1 : 0) - (a.flags.length ? 1 : 0) || b.score - a.score);
    return { ok: true, candidates: cands.slice(0, o.limit || 40), truncated, fromBytes, tried: raw.length };
  }

  // ---------- 自动解密（XOR / 古典，同步） ----------
  function looksHexText(s) {
    const t = String(s || '').replace(/\s+/g, '');
    if (t.length < 4 || t.length % 2 || !/^[0-9a-fA-F]+$/.test(t)) return null;
    const out = new Uint8Array(t.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(t.substr(i * 2, 2), 16);
    return out;
  }
  function looksB64Text(s) {
    const t = String(s || '').replace(/\s+/g, '');
    if (t.length < 8 || t.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(t)) return null;
    try {
      const out = MDZ.b64decode(t);
      return out && out.length ? out : null;
    } catch (e) { return null; }
  }
  function bytesKey(bytes) { return MDZ.fnv1a(bytes) + ':' + bytes.length; }

  function guessFlagScore(text, found) {
    if (!found || !found.length) return -1;
    const t = String(text || '').trim();
    let best = -1;
    for (const x of found) {
      const exact = x.flag === t;
      const b = x.flag.indexOf('{'), e = x.flag.lastIndexOf('}');
      const body = b >= 0 && e > b ? x.flag.slice(b + 1, e) : '';
      let clean = 0;
      for (const ch of body) if (/[A-Za-z0-9_-]/.test(ch)) clean++;
      const ratio = body.length ? clean / body.length : 0;
      const es = (typeof MDZ.englishScore === 'function') ? MDZ.englishScore(t) : -5000;
      const esc = Math.max(-20, Math.min(80, (es + 6000) / 25));
      const sc = (exact ? 100 : 0) + (x.generic ? 0 : 50) + ratio * 40 + Math.min(20, body.length * 0.5) + esc;
      if (sc > best) best = sc;
    }
    return best;
  }

  // 短密文的重复密钥 XOR：利用「明文是可打印 ASCII」做逐列约束交集，
  // 对未知前缀的 flag（XYZ{...}）和任意 1–16 字节密钥都有效。
  function xorRepeatPrintable(bytes, maxL, generic) {
    const n = bytes.length;
    const results = [];
    const printable = p => (p >= 32 && p <= 126) || p === 9 || p === 10 || p === 13;
    const lim = Math.min(maxL || 16, Math.floor(n / 2));
    for (let L = 1; L <= lim; L++) {
      const cols = [];
      let ok = true;
      for (let j = 0; j < L; j++) {
        let cands = [];
        for (let k = 0; k < 256; k++) if (printable(bytes[j] ^ k)) cands.push(k);
        for (let i = j + L; i < n && cands.length; i += L) {
          cands = cands.filter(k => printable(bytes[i] ^ k));
        }
        if (!cands.length) { ok = false; break; }
        cols.push(cands);
      }
      if (!ok) continue;
      const order = cols.map((c, j) => ({ j, c })).sort((a, b) => a.c.length - b.c.length);
      const cap = n <= 64 ? 350000 : 8192;
      let total = 1;
      for (const o of order) { total *= o.c.length; if (total > cap) break; }
      if (total > cap) continue;
      const key = new Uint8Array(L);
      let best = null, bestSc = -1;
      const dfs = (idx) => {
        if (idx === order.length) {
          const dec = new Uint8Array(n);
          for (let i = 0; i < n; i++) dec[i] = bytes[i] ^ key[i % L];
          const text = latin1Of(dec);
          const t = text.trim();
          if (!/^[A-Za-z][A-Za-z0-9_]{2,24}\{[ -~]{4,200}\}$/.test(t)) return;
          const found = strongFlagList(text, generic);
          if (!found.length) return;
          const sc = guessFlagScore(text, found);
          if (sc > bestSc) {
            bestSc = sc;
            const flags = found.map(x => x.flag);
            let ascii = true;
            for (let i = 0; i < L; i++) if (key[i] < 32 || key[i] > 126) { ascii = false; break; }
            const ks = MDX_hex(key);
            best = {
              kind: 'xor-repeating', keyHex: ks, keyAscii: ascii ? latin1Of(key) : null, keyLength: L,
              label: 'XOR 重复密钥 · key ' + (ascii ? '"' + latin1Of(key) + '"' : '0x' + ks) + '（' + L + ' 字节）· 可打印约束',
              text, score: 190 + sc, flags, plausible: true
            };
          }
          return;
        }
        const grp = order[idx];
        for (const k of grp.c) { key[grp.j] = k; dfs(idx + 1); }
      };
      dfs(0);
      if (best) { results.push(best); break; }
    }
    return results;
  }

  // 已知前缀（crib）推出的密钥字节 + 未知列按可打印/flag 字符打分枚举（覆盖钥长 > crib 长度的情况）
  function solveXorCribGuess(bytes, crib, generic) {
    const n = bytes.length, m = Math.min(crib.length, n);
    if (m < 2 || m > 16) return [];
    const slice = new Uint8Array(m);
    for (let i = 0; i < m; i++) slice[i] = bytes[i] ^ crib.charCodeAt(i);
    const maxL = Math.min(16, Math.floor(n / 2));
    const out = [];
    for (let L = 1; L <= maxL; L++) {
      const key = new Uint8Array(L);
      const known = Math.min(L, m);
      for (let j = 0; j < known; j++) key[j] = slice[j];
      const freq = MDZ.ENGLISH_FREQ || [8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025,
        2.406, 6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074];
      const groups = [];
      for (let j = known; j < L; j++) {
        const cand = [];
        for (let k = 0; k < 256; k++) {
          let sc = 0, ok = true;
          for (let i = j; i < n; i += L) {
            const p = bytes[i] ^ k;
            if (p >= 65 && p <= 90) sc += freq[p - 65];
            else if (p >= 97 && p <= 122) sc += freq[p - 97];
            else if (p >= 48 && p <= 57) sc += 5;
            else if (p === 0x5f || p === 0x2d) sc += 6;
            else if (p >= 32 && p <= 126) sc += 1;
            else { ok = false; break; }
          }
          if (ok) cand.push({ k, sc });
        }
        cand.sort((a, b) => b.sc - a.sc || a.k - b.k);
        groups.push({ col: j, cands: cand.slice(0, 40).map(x => x.k) });
      }
      let keys = [key.slice()];
      for (const grp of groups) {
        const next = [];
        outer: for (const base of keys) for (const k of grp.cands) {
          const cp = base.slice(); cp[grp.col] = k; next.push(cp);
          if (next.length >= 8192) break outer;
        }
        keys = next;
        if (!keys.length) break;
      }
      let best = null, bestSc = -1;
      for (const k of keys) {
        const dec = new Uint8Array(n);
        for (let i = 0; i < n; i++) dec[i] = bytes[i] ^ k[i % L];
        const text = latin1Of(dec);
        const found = strongFlagList(text, generic);
        if (!found.length) continue;
        const sc = guessFlagScore(text, found);
        if (sc > bestSc) {
          const flags = found.map(x => x.flag);
          let ascii = true; for (let i = 0; i < L; i++) if (k[i] < 32 || k[i] > 126) { ascii = false; break; }
          const ks = MDX_hex(k);
          bestSc = sc;
          best = { keyHex: ks, keyAscii: ascii ? latin1Of(k) : null, keyLength: L, text, score: 200 + sc, flags };
        }
      }
      if (best) { out.push(best); break; }
    }
    return out;
  }

  function solverDecryptSync(input, opts) {
    const o = opts || {};
    const generic = o.generic !== false;
    const isStr = typeof input === 'string';
    const text = isStr ? input : String((input && input.text) || '');
    const rawBytes = isStr ? null : (input && input.bytes instanceof Uint8Array ? input.bytes : null);
    const results = [];
    const seen = new Set();
    const push = (c) => {
      if (!c || !c.text || !c.text.length) return;
      if (c.text === text) return;
      const k = c.kind + '|' + c.text;
      if (seen.has(k)) return;
      seen.add(k);
      results.push(c);
    };
    const sources = [];
    const addSrc = (label, bytes) => {
      if (!bytes || !bytes.length) return;
      const k = bytesKey(bytes);
      if (sources.some(s => s.k === k)) return;
      sources.push({ label, bytes, k });
    };
    if (rawBytes && rawBytes.length) addSrc('文件字节', rawBytes);
    if (text.trim()) {
      addSrc('文本 UTF-8', utf8Bytes(text));
      const hx = looksHexText(text); if (hx) addSrc('文本 Hex', hx);
      const b64 = looksB64Text(text); if (b64) addSrc('文本 Base64', b64);
    }

    for (const src of sources) {
      const bytes = src.bytes;
      if (bytes.length <= (1 << 20)) {
        let r = null;
        try { r = MDZ.xorSolve('single', { bytes, limit: 256 }); } catch (e) { r = null; }
        if (r && r.candidates) {
          let kept = 0;
          for (const c of r.candidates) {
            const primary = !!MDZ.flagMatch(c.text);
            const pr = printableStrRatio(c.text);
            if (!(primary && pr >= 0.5) && !(c.score >= 110 && pr >= 0.85) && pr < 0.95) continue;
            const found = solverFlagFind(c.text, { generic });
            const flags = found.map(x => x.flag);
            const plausible = (primary && pr >= 0.5) || (c.score >= 110 && pr >= 0.85) || (found.length > 0 && pr >= 0.95);
            if (!plausible) continue;
            if (!flags.length && kept >= 2) continue;
            push({ kind: 'xor-single', label: 'XOR 单字节 · key 0x' + c.keyHex + ' · ' + src.label, key: c.keyHex, text: c.text, score: c.score, flags, plausible: true });
            if (!flags.length) kept++;
          }
        }
      }
      if (bytes.length >= 8 && bytes.length <= 65536) {
        const exhaustive = bytes.length <= 2048;
        let r = null;
        try { r = MDZ.xorSolve('repeating', { bytes, exhaustive, limit: exhaustive ? 20 : 5 }); } catch (e) { r = null; }
        if (r && r.candidates) {
          let kept = 0;
          for (const c of r.candidates) {
            const primary = !!MDZ.flagMatch(c.text);
            const pr = printableStrRatio(c.text);
            if (!(primary && pr >= 0.5) && !(c.score >= 120 && pr >= 0.85) && pr < 0.95) continue;
            const found = solverFlagFind(c.text, { generic });
            const flags = found.map(x => x.flag);
            const plausible = (primary && pr >= 0.5) || (c.score >= 120 && pr >= 0.85) || (found.length > 0 && pr >= 0.95);
            if (!plausible) continue;
            if (!flags.length && kept >= 2) continue;
            const keyTxt = c.keyAscii ? '"' + c.keyAscii + '"' : '0x' + c.keyHex;
            push({ kind: 'xor-repeating', label: 'XOR 重复密钥 · key ' + keyTxt + '（' + c.keyLength + ' 字节）· ' + src.label, key: c.keyHex, text: c.text, score: c.score, flags, plausible: true });
            if (!flags.length) kept++;
          }
        }
        // 可打印约束：短密文直接按列求交解重复密钥（对未知前缀与任意 1–16 字节密钥有效）
        if (bytes.length <= 2048) {
          let rp = [];
          try { rp = xorRepeatPrintable(bytes, 16, generic); } catch (e) { rp = []; }
          for (const c of rp) {
            push({ kind: 'xor-repeating', label: c.label + ' · ' + src.label, key: c.keyHex, text: c.text, score: c.score, flags: c.flags, plausible: true });
          }
        }
        // 已知前缀 crib：短密文里 flag 正文可能让 Hamming 排不准钥长，直接拿常见前缀拖出周期密钥
        if (bytes.length <= 2048) {
          const cribs = [];
          const addCrib = t => { if (t && t.length >= 2 && cribs.indexOf(t) < 0) cribs.push(t); };
          for (const p of ['flag', 'FLAG', 'ctf', 'CTF', 'LitCTF', 'litctf', 'SUSCTF', 'susctf', 'QCTF', 'qctf', 'CTFShow', 'ctfshow', 'DASCTF', 'NSSCTF', 'ISCC']) addCrib(p + '{');
          const tpl = MDZ.getFlagFormat();
          const ti = tpl.indexOf('{}');
          if (ti > 0) addCrib(tpl.slice(0, ti + 1));
          for (const crib of cribs) {
            let rc = null;
            try { rc = MDZ.xorSolve('crib', { bytes, crib }); } catch (e) { rc = null; }
            if (rc && rc.candidates) {
              for (const c of rc.candidates) {
                const found = solverFlagFind(c.text, { generic });
                const flags = found.map(x => x.flag);
                const primary = found.some(x => !x.generic);
                const pr = printableStrRatio(c.text);
                const plausible = (primary && pr >= 0.5) || (c.score >= 110 && pr >= 0.85) || (found.length > 0 && pr >= 0.95);
                if (!plausible) continue;
                const keyTxt = c.keyAscii ? '"' + c.keyAscii + '"' : '0x' + c.keyHex;
                push({ kind: 'xor-crib', label: 'XOR 已知前缀 "' + crib + '" · key ' + keyTxt + '（' + (c.keyLength || '?') + ' 字节）· ' + src.label, key: c.keyHex, text: c.text, score: c.score, flags, plausible: true });
              }
            }
            const guesses = solveXorCribGuess(bytes, crib, generic);
            for (const c of guesses) {
              push({ kind: 'xor-crib', label: 'XOR 已知前缀 "' + crib + '" · key ' + (c.keyAscii ? '"' + c.keyAscii + '"' : '0x' + c.keyHex) + '（' + c.keyLength + ' 字节）· ' + src.label, key: c.keyHex, text: c.text, score: c.score, flags: c.flags, plausible: true });
            }
          }
        }
      }
    }

    if (text.trim()) {
      const letters = (text.match(/[a-z]/gi) || []).length;
      if (letters >= 1 && text.length <= 200000) {
        const lims = { caesar: 26, affine: text.length <= 20000 ? 312 : 16, 'rail-fence': 16, vigenere: letters >= 8 ? 20 : 0 };
        const plan = [['caesar', 2], ['affine', 1], ['rail-fence', 1], ['vigenere', 1]];
        for (const [method, keep] of plan) {
          if (!lims[method]) continue;
          let r = null;
          try { r = MDZ.classicSolve(method, { text, limit: lims[method] }); } catch (e) { r = null; }
          if (!r || !r.candidates) continue;
          let kept = 0;
          for (const c of r.candidates) {
            const found = solverFlagFind(c.text, { generic });
            const flags = found.map(x => x.flag);
            const readable = printableStrRatio(c.text) >= 0.85;
            if (!flags.length && (kept >= keep || !readable)) continue;
            const labels = { caesar: '凯撒 · 位移 ', affine: '仿射 · 密钥 ', 'rail-fence': '栅栏 · ', vigenere: '维吉尼亚 · 密钥 ' };
            push({ kind: method, label: labels[method] + c.key + (method === 'rail-fence' ? ' 栏' : ''), key: c.key, text: c.text, score: c.score, flags, plausible: flags.length > 0 || readable });
            if (!flags.length) kept++;
          }
        }
      }
      if (letters >= 40 && text.length <= 10000) {
        let r = null;
        try { r = MDZ.classicSolve('substitution', { text }); } catch (e) { r = null; }
        if (r && r.candidates) {
          let kept = 0;
          for (const c of r.candidates) {
            const found = solverFlagFind(c.text, { generic });
            const flags = found.map(x => x.flag);
            if (!flags.length && kept >= 1) continue;
            push({ kind: 'substitution', label: '单表替换 · 映射 ' + c.key, key: c.key, text: c.text, score: c.score, flags, plausible: true });
            if (!flags.length) kept++;
          }
        }
      }
    }
    results.sort((a, b) => (b.flags.length ? 1 : 0) - (a.flags.length ? 1 : 0));
    return { ok: true, candidates: results };
  }

  // ---------- OpenSSL enc 自动解密（Salted__） ----------
  function evpBytesToKeyMd5(passBytes, salt, need) {
    const out = new Uint8Array(need);
    let prev = new Uint8Array(0);
    let pos = 0;
    while (pos < need) {
      const buf = new Uint8Array(prev.length + passBytes.length + salt.length);
      buf.set(prev, 0);
      buf.set(passBytes, prev.length);
      buf.set(salt, prev.length + passBytes.length);
      prev = md5Bytes(buf);
      const take = Math.min(prev.length, need - pos);
      out.set(prev.subarray(0, take), pos);
      pos += take;
    }
    return out;
  }
  function hasSalted(b) {
    return b.length >= 8 && b[0] === 0x53 && b[1] === 0x61 && b[2] === 0x6c && b[3] === 0x74 && b[4] === 0x65 && b[5] === 0x64 && b[6] === 0x5f && b[7] === 0x5f;
  }
  function findSaltedPositions(b, max) {
    const out = [];
    for (let i = 0; i + 32 <= b.length && out.length < (max || 4); i++) {
      if (b[i] === 0x53 && b[i + 1] === 0x61 && b[i + 2] === 0x6c && b[i + 3] === 0x74 && b[i + 4] === 0x65 && b[i + 5] === 0x64 && b[i + 6] === 0x5f && b[i + 7] === 0x5f) out.push(i);
    }
    return out;
  }
  function collectSaltedCandidates(input) {
    const out = [];
    const seen = new Set();
    const add = (bytes, origin) => {
      if (!bytes || !hasSalted(bytes)) return;
      const k = bytesKey(bytes.subarray(0, Math.min(bytes.length, 64))) + ':' + bytes.length;
      if (seen.has(k)) return;
      seen.add(k);
      out.push({ bytes, origin });
    };
    const addTail = (tail, origin) => {
      if (!tail || tail.length < 32) return;
      add(tail, origin);
      const rem = (tail.length - 16) % 16;
      if (rem > 0 && tail.length - 16 - rem >= 16) add(tail.subarray(0, tail.length - rem), origin + '@trim' + rem);
    };
    const consider = (bytes, origin) => {
      if (!bytes || bytes.length < 32) return;
      if (hasSalted(bytes)) addTail(bytes, origin);
      for (const pos of findSaltedPositions(bytes, 6)) addTail(bytes.subarray(pos), origin + '@0x' + pos.toString(16));
    };
    const fromText = (str, label) => {
      const t = String(str || '');
      const hx = looksHexText(t); if (hx) consider(hx, label + ' hex');
      const b64 = looksB64Text(t); if (b64) consider(b64, label + ' base64');
      let n = 0;
      for (const m of t.matchAll(/[A-Za-z0-9+/]{40,}={0,2}/g)) {
        if (++n > 16) break;
        let tk = m[0];
        while (tk.length % 4) tk += '=';
        try { const b = MDZ.b64decode(tk); if (b) consider(b, label + ' base64'); } catch (e) { /* ignore */ }
      }
      n = 0;
      for (const m of t.matchAll(/[0-9a-fA-F]{48,}/g)) {
        if (++n > 16) break;
        const tk = m[0];
        if (tk.length % 2) continue;
        const b = new Uint8Array(tk.length / 2);
        for (let i = 0; i < b.length; i++) b[i] = parseInt(tk.substr(i * 2, 2), 16);
        consider(b, label + ' hex');
      }
      // 带标签 / 换行的 Base64 块：把连续 Base64 行拼起来再解码
      const lines = t.split(/\r?\n/);
      let acc = '';
      const flushB64 = () => {
        if (!acc) return;
        if (acc.length >= 40 && /^[A-Za-z0-9+/=]+$/.test(acc)) {
          let tk = acc;
          while (tk.length % 4) tk += '=';
          try { const b = MDZ.b64decode(tk); if (b) consider(b, label + ' base64'); } catch (e) { /* ignore */ }
        }
        acc = '';
      };
      for (const ln of lines) {
        const l2 = ln.trim();
        if (l2 && l2.length >= 8 && /^[A-Za-z0-9+/=]+$/.test(l2)) acc += l2;
        else flushB64();
      }
      flushB64();
      // 多行 Hex 块（可含空格）
      let hacc = '';
      const flushHex = () => {
        const hx2 = hacc.replace(/\s+/g, '');
        if (hx2.length >= 48 && hx2.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hx2)) {
          const b = new Uint8Array(hx2.length / 2);
          for (let i = 0; i < b.length; i++) b[i] = parseInt(hx2.substr(i * 2, 2), 16);
          consider(b, label + ' hex');
        }
        hacc = '';
      };
      for (const ln of lines) {
        const l2 = ln.trim();
        if (l2 && l2.length >= 16 && /^[0-9a-fA-F\s]+$/.test(l2)) hacc += l2;
        else flushHex();
      }
      flushHex();
    };
    if (input instanceof Uint8Array) { consider(input, 'bytes'); return out; }
    if (typeof input === 'string') { fromText(input, 'text'); return out; }
    if (input && input.bytes instanceof Uint8Array) consider(input.bytes, 'bytes');
    if (input && typeof input.text === 'string' && input.text.trim()) fromText(input.text, 'text');
    return out;
  }
  function judgePlain(bytes, generic) {
    const latin = latin1Of(bytes);
    const found = solverFlagFind(latin, { generic: generic !== false });
    const flags = found.map(x => x.flag);
    const pr = MDZ.printableRatio(bytes);
    const u = MDZ.utf8(bytes);
    const text = u != null ? u : MDZ.ascii(bytes, 4096);
    const readable = u != null ? textReadableRatio(u) : pr;
    const plausible = flags.length > 0 || (bytes.length > 0 && (pr >= 0.9 || readable >= 0.88));
    return { flags, text, readable, printableRatio: pr, plausible };
  }
  async function aesCbcDecrypt(keyBytes, ivBytes, ctBytes) {
    const sub = root.crypto && root.crypto.subtle;
    if (!sub) throw new Error('当前环境未启用 Web Crypto');
    const key = await sub.importKey('raw', keyBytes, { name: 'AES-CBC' }, false, ['decrypt']);
    // 先按整段密文解；失败时尝试从尾部截去 1–4 个完整 16 字节块（内嵌 Salted__ 后面常跟换行/说明/附加数据）
    const lens = [ctBytes.length];
    for (let k = 1; k <= 4; k++) if (ctBytes.length - k * 16 >= 16) lens.push(ctBytes.length - k * 16);
    let lastErr = null;
    for (const len of lens) {
      try {
        const plain = new Uint8Array(await sub.decrypt({ name: 'AES-CBC', iv: ivBytes }, key, ctBytes.subarray(0, len)));
        plain._trimmed = ctBytes.length - len;
        return plain;
      } catch (e) { lastErr = e; }
    }
    throw lastErr || new Error('解密失败');
  }
  async function pbkdf2Sha256(passBytes, salt, iterations, bits) {
    const sub = root.crypto && root.crypto.subtle;
    if (!sub) throw new Error('当前环境未启用 Web Crypto');
    const base = await sub.importKey('raw', passBytes, 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await sub.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, bits));
  }

  async function solverAesDecrypt(input, passwords, opts) {
    const o = opts || {};
    const cands = collectSaltedCandidates(input);
    const rawPasswords = Array.isArray(passwords) ? passwords : (typeof passwords === 'string' ? passwords.split(/\r?\n/) : []);
    const words = [];
    const pseen = new Set();
    const maxPw = Math.max(1, Math.min(5000, o.maxPasswords || 1000));
    for (const p of rawPasswords) {
      const w = typeof p === 'string' ? p : String(p == null ? '' : p);
      if (!w || w.length > 256 || pseen.has(w)) continue;
      pseen.add(w);
      words.push(w);
      if (words.length >= maxPw) break;
    }
    if (!cands.length) return { ok: true, salted: false, candidates: [], tried: 0, total: words.length, note: '没有发现 Salted__ 头（OpenSSL enc 密文）' };
    if (!words.length) return { ok: true, salted: true, candidates: [], tried: 0, total: 0, note: '没有可尝试的口令' };
    const maxBytes = Math.max(32, Math.min(64 * 1024 * 1024, o.maxBytes || 4 * 1024 * 1024));
    const cancelled = () => typeof o.isCancelled === 'function' && !!o.isCancelled();
    const out = [];
    const outSeen = new Set();
    let tried = 0;
    let stoppedEarly = false;
    let skippedBig = 0;
    const addOut = (c) => {
      const k = c.algo + '|' + c.password + '|' + c.text;
      if (outSeen.has(k)) return false;
      outSeen.add(k);
      out.push(c);
      return c.flags.length > 0;
    };
    const report = (done, phase) => { if (typeof o.onProgress === 'function') { try { o.onProgress(done, words.length, phase || ''); } catch (e) { /* ignore */ } } };
    outer:
    for (let ci = 0; ci < cands.length; ci++) {
      const cbytes = cands[ci].bytes;
      if (cbytes.length > maxBytes) { skippedBig++; continue; }
      if (cbytes.length < 32 || (cbytes.length - 16) % 16 !== 0) continue;
      const salt = cbytes.subarray(8, 16);
      const ct = cbytes.subarray(16);
      // 1) 旧版 OpenSSL（EVP_BytesToKey，MD5，无迭代）：便宜，先试；AES-256-CBC / AES-128-CBC
      for (let wi = 0; wi < words.length; wi++) {
        if (cancelled()) { stoppedEarly = true; break outer; }
        const pw = words[wi];
        const passBytes = utf8Bytes(pw);
        const d = evpBytesToKeyMd5(passBytes, salt, 48);
        let hitFlag = false;
        for (const mode of [{ name: 'AES-256-CBC', k: 32 }, { name: 'AES-128-CBC', k: 16 }]) {
          const iv = d.subarray(mode.k, mode.k + 16);
          try {
            const plain = await aesCbcDecrypt(d.subarray(0, mode.k), iv, ct);
            const j = judgePlain(plain, o.generic);
            if (j.plausible) {
              hitFlag = addOut({
                kind: 'aes-openssl', algo: mode.name, kdf: 'MD5/1（旧版 EVP_BytesToKey）', password: pw,
                label: 'OpenSSL enc · ' + mode.name + ' · 旧版 MD5/1 · 口令 "' + pw + '"' +
                  (plain._trimmed ? ' · 尾部截去 ' + plain._trimmed + ' 字节' : ''),
                text: j.text, bytes: plain, flags: j.flags, plausible: true, score: 1
              }) || hitFlag;
            }
          } catch (e) { /* padding 错：不是这个口令 */ }
        }
        tried = Math.max(tried, wi + 1);
        if ((wi & 15) === 15) report(wi + 1, '旧版 MD5/1 口令');
        if (hitFlag) { stoppedEarly = true; report(wi + 1, '旧版 MD5/1 口令'); break outer; }
        if ((wi & 31) === 31) await new Promise(r => setTimeout(r, 0));
      }
      // 2) 新版 OpenSSL（PBKDF2-HMAC-SHA256，10000 次）：AES-256-CBC
      for (let wi = 0; wi < words.length; wi++) {
        if (cancelled()) { stoppedEarly = true; break outer; }
        const pw = words[wi];
        try {
          const d = await pbkdf2Sha256(utf8Bytes(pw), salt, 10000, 384);
          const plain = await aesCbcDecrypt(d.subarray(0, 32), d.subarray(32, 48), ct);
          const j = judgePlain(plain, o.generic);
          if (j.plausible) {
            addOut({
              kind: 'aes-openssl', algo: 'AES-256-CBC', kdf: 'PBKDF2-SHA256/10000', password: pw,
              label: 'OpenSSL enc · AES-256-CBC · PBKDF2-SHA256/10000 · 口令 "' + pw + '"' +
                (plain._trimmed ? ' · 尾部截去 ' + plain._trimmed + ' 字节' : ''),
              text: j.text, bytes: plain, flags: j.flags, plausible: true, score: 1
            });
          }
        } catch (e) { /* 口令不对或密文坏 */ }
        tried = Math.max(tried, wi + 1);
        report(wi + 1, 'PBKDF2 口令');
        if (out.some(c => c.flags.length)) { stoppedEarly = true; break outer; }
        if ((wi & 7) === 7) await new Promise(r => setTimeout(r, 0));
      }
    }
    out.sort((a, b) => (b.flags.length ? 1 : 0) - (a.flags.length ? 1 : 0));
    const res = { ok: true, salted: true, candidates: out.slice(0, 20), tried, total: words.length, stoppedEarly };
    if (skippedBig) res.note = skippedBig + ' 个 Salted__ 密文超过 ' + Math.round(maxBytes / 1024 / 1024) + 'MB，已跳过自动口令尝试';
    return res;
  }

  // ---------- 算式 / 哈希 ----------
  const CALC_MAX_BITS = 1000000n;
  const CALC_OP_LIMIT = 1n << 65536n;   // gcd / 模幂 操作数上限（≈8KB 二进制）
  const CALC_EXP_LIMIT = 1n << 20000n; // 模幂指数上限（按位数算循环次数）
  let calcLimit = null;
  function calcGuard(v) {
    if (!calcLimit) calcLimit = 1n << CALC_MAX_BITS;
    if (v > calcLimit || v < -calcLimit) throw new Error('结果过大（限制约 30 万位十进制）');
    return v;
  }
  function calcGcd(a, b) {
    a = a < 0n ? -a : a; b = b < 0n ? -b : b;
    if (a > CALC_OP_LIMIT || b > CALC_OP_LIMIT) throw new Error('gcd 操作数过大（≤ 65536 bit）');
    while (b) { const t = a % b; a = b; b = t; }
    return a;
  }
  function calcModPow(a, e, m) {
    if (m === 0n) throw new Error('pow 的模数不能为 0');
    if (m < 0n) m = -m;
    if (m > CALC_OP_LIMIT) throw new Error('pow 模数过大（≤ 65536 bit）');
    if ((a < 0n ? -a : a) > CALC_OP_LIMIT) throw new Error('pow 底数过大（≤ 65536 bit）');
    if (e < 0n) {
      // 负指数：先求模逆
      let [old_r, r] = [((a % m) + m) % m, m];
      let [old_s, s] = [1n, 0n];
      while (r !== 0n) {
        const q = old_r / r;
        [old_r, r] = [r, old_r - q * r];
        [old_s, s] = [s, old_s - q * s];
      }
      if (old_r !== 1n) throw new Error('pow 负指数：底数与模数不互素，无模逆');
      a = ((old_s % m) + m) % m; e = -e;
    }
    if (e > CALC_EXP_LIMIT) throw new Error('pow 指数过大（≤ 20000 bit）');
    { // 成本≈指数位数×模数位数²：按典型 2048–4096 位 RSA 给一个组合上限
      const eBits = e === 0n ? 0 : e.toString(2).length;
      const mBits = m === 0n ? 0 : m.toString(2).length;
      if (eBits * mBits > 20000000) throw new Error('pow 模幂过大（指数位数×模数位数 ≤ 20,000,000）');
    }
    if (m === 1n) return 0n;
    let res = 1n; a = ((a % m) + m) % m;
    while (e > 0n) {
      if (e & 1n) res = (res * a) % m;
      a = (a * a) % m;
      e >>= 1n;
    }
    return res;
  }
  function solverCalc(expr) {
    const src = String(expr == null ? '' : expr).trim();
    if (!src) throw new Error('请输入表达式');
    if (src.length > 4000) throw new Error('表达式过长（≤ 4000 字符）');
    const toks = [];
    let i = 0;
    while (i < src.length) {
      const c = src[i];
      if (/\s/.test(c)) { i++; continue; }
      if (c === '0' && /[xXbBoO]/.test(src[i + 1] || '')) {
        const base = /[xX]/.test(src[i + 1]) ? 16 : /[bB]/.test(src[i + 1]) ? 2 : 8;
        let j = i + 2;
        while (j < src.length && /[0-9a-fA-F_]/.test(src[j])) j++;
        const digits = src.slice(i + 2, j).replace(/_/g, '');
        const re = base === 16 ? /^[0-9a-fA-F]+$/ : base === 8 ? /^[0-7]+$/ : /^[01]+$/;
        if (!digits || !re.test(digits)) throw new Error('数字字面量不合法：' + src.slice(i, j));
        toks.push({ t: 'num', v: BigInt((base === 16 ? '0x' : base === 8 ? '0o' : '0b') + digits) });
        i = j; continue;
      }
      if (c >= '0' && c <= '9') {
        let j = i;
        while (j < src.length && /[0-9_]/.test(src[j])) j++;
        toks.push({ t: 'num', v: BigInt(src.slice(i, j).replace(/_/g, '')) });
        i = j; continue;
      }
      if (/[A-Za-z_]/.test(c)) {
        let j = i;
        while (j < src.length && /[A-Za-z0-9_]/.test(src[j])) j++;
        toks.push({ t: 'id', v: src.slice(i, j) });
        i = j; continue;
      }
      const two = src.slice(i, i + 2);
      if (two === '**' || two === '<<' || two === '>>') { toks.push({ t: 'op', v: two }); i += 2; continue; }
      if ('+-*/%&|^~(),'.includes(c)) { toks.push({ t: 'op', v: c }); i++; continue; }
      throw new Error('无法识别的字符：' + c);
    }
    let p = 0;
    let depth = 0;
    function enterDepth() {
      if (++depth > 120) { depth--; throw new Error('表达式嵌套过深（≤ 120 层）'); }
    }
    function leaveDepth() { depth--; }
    const peek = () => toks[p];
    const eat = (t, v) => { const x = toks[p]; if (x && x.t === t && (v === undefined || x.v === v)) { p++; return x; } return null; };
    const expectOp = v => { if (!eat('op', v)) throw new Error('缺少 "' + v + '"'); };
    function parsePrimary() {
      const tk = peek();
      if (!tk) throw new Error('表达式不完整');
      if (tk.t === 'num') { p++; return tk.v; }
      if (tk.t === 'id') {
        p++;
        const name = tk.v.toLowerCase();
        expectOp('(');
        const args = [];
        if (!eat('op', ')')) {
          args.push(parseExpr());
          while (eat('op', ',')) args.push(parseExpr());
          expectOp(')');
        }
        return callFn(name, args);
      }
      if (tk.t === 'op' && tk.v === '(') { p++; const v = parseExpr(); expectOp(')'); return v; }
      throw new Error('意外的符号：' + tk.v);
    }
    function callFn(name, args) {
      const need = (lo, hi) => {
        if (args.length < lo || args.length > hi) throw new Error(name + '() 参数个数不对');
      };
      if (name === 'pow') {
        need(2, 3);
        if (args.length === 2) return calcGuard(powGuard(args[0], args[1]));
        return calcModPow(args[0], args[1], args[2]);
      }
      if (name === 'gcd') { need(2, 2); return calcGcd(args[0], args[1]); }
      if (name === 'mod') {
        need(2, 2);
        if (args[1] === 0n) throw new Error('mod 的模数不能为 0');
        const r = args[0] % args[1];
        return ((r % args[1]) + args[1]) % args[1];
      }
      if (name === 'abs') { need(1, 1); return args[0] < 0n ? -args[0] : args[0]; }
      if (name === 'min') { need(1, 99); return args.reduce((a, b) => (b < a ? b : a)); }
      if (name === 'max') { need(1, 99); return args.reduce((a, b) => (b > a ? b : a)); }
      throw new Error('未知函数：' + name + '（支持 pow / gcd / mod / abs / min / max）');
    }
    function powGuard(a, e) {
      if (e < 0n) throw new Error('负指数请用 pow(a, -1, m) 求模逆');
      if (a === 1n) return 1n;
      if (a === -1n) return (e & 1n) ? -1n : 1n;
      if (a === 0n) return e === 0n ? 1n : 0n;
      if (e > 2000000n) throw new Error('指数过大（≤ 2,000,000）');
      // 用二进制位数上界先拦：避免先算出几百 KB 的大整数再被 calcGuard 拒绝
      const bits = BigInt((a < 0n ? -a : a).toString(2).length);
      if (bits * e > CALC_MAX_BITS + 256n) throw new Error('结果过大（限制约 30 万位十进制）');
      return a ** e;
    }
    function parseUnary() {
      enterDepth();
      try {
        const tk = peek();
        if (tk && tk.t === 'op' && (tk.v === '+' || tk.v === '-' || tk.v === '~')) {
          p++;
          const v = parseUnary();
          if (tk.v === '-') return calcGuard(-v);
          if (tk.v === '~') return calcGuard(~v);
          return v;
        }
        return parsePow();
      } finally { leaveDepth(); }
    }
    function parsePow() {
      const base = parsePrimary();
      if (eat('op', '**')) {
        const exp = parseUnary();
        return calcGuard(powGuard(base, exp));
      }
      return base;
    }
    function parseMul() {
      let v = parseUnary();
      for (;;) {
        const tk = peek();
        if (!tk || tk.t !== 'op' || (tk.v !== '*' && tk.v !== '/' && tk.v !== '%')) break;
        p++;
        const r = parseUnary();
        if (tk.v === '*') v = calcGuard(v * r);
        else {
          if (r === 0n) throw new Error('除数不能为 0');
          v = tk.v === '/' ? v / r : v % r;
        }
      }
      return v;
    }
    function parseAdd() {
      let v = parseMul();
      for (;;) {
        const tk = peek();
        if (!tk || tk.t !== 'op' || (tk.v !== '+' && tk.v !== '-')) break;
        p++;
        const r = parseMul();
        v = calcGuard(tk.v === '+' ? v + r : v - r);
      }
      return v;
    }
    function parseShift() {
      let v = parseAdd();
      for (;;) {
        const tk = peek();
        if (!tk || tk.t !== 'op' || (tk.v !== '<<' && tk.v !== '>>')) break;
        p++;
        const r = parseAdd();
        const n = Number(r);
        if (!Number.isInteger(n) || n < 0 || n > 2000000) throw new Error('移位位数须为 0–2,000,000');
        if (tk.v === '<<') v = calcGuard(v << BigInt(n));
        else v = v >> BigInt(n);
      }
      return v;
    }
    function parseBitAnd() {
      let v = parseShift();
      while (peek() && peek().t === 'op' && peek().v === '&') { p++; v = calcGuard(v & parseShift()); }
      return v;
    }
    function parseBitXor() {
      let v = parseBitAnd();
      while (peek() && peek().t === 'op' && peek().v === '^') { p++; v = calcGuard(v ^ parseBitAnd()); }
      return v;
    }
    function parseBitOr() {
      let v = parseBitXor();
      while (peek() && peek().t === 'op' && peek().v === '|') { p++; v = calcGuard(v | parseBitXor()); }
      return v;
    }
    function parseExpr() { enterDepth(); try { return parseBitOr(); } finally { leaveDepth(); } }
    const value = parseExpr();
    if (p < toks.length) throw new Error('表达式有多余内容：' + toks[p].v);
    calcGuard(value);
    const neg = value < 0n;
    const abs = neg ? -value : value;
    const hex = (neg ? '-' : '') + abs.toString(16);
    const bin = (neg ? '-' : '') + abs.toString(2);
    const oct = (neg ? '-' : '') + abs.toString(8);
    let ascii = '';
    let flagItems = [];
    if (!neg) {
      let hx = abs.toString(16);
      if (hx.length % 2) hx = '0' + hx;
      if (hx.length >= 4 && hx.length <= 8192) {
        const bytes = new Uint8Array(hx.length / 2);
        for (let k = 0; k < bytes.length; k++) bytes[k] = parseInt(hx.substr(k * 2, 2), 16);
        if (MDZ.printableRatio(bytes) >= 0.9) {
          ascii = MDZ.ascii(bytes, bytes.length);
          flagItems = solverFlagFind(ascii);
        }
      }
    }
    return {
      ok: true, value: value.toString(10), dec: value.toString(10), hex, bin, oct,
      bits: abs === 0n ? 1 : abs.toString(2).length, ascii,
      flags: flagItems.map(x => x.flag), genericFlags: flagItems.filter(x => x.generic).map(x => x.flag)
    };
  }

  async function solverHashes(input) {
    const bytes = toBytesInput(input);
    const md5 = md5Hex(bytes);
    const sha1 = MDZ.sha1(bytes);
    const sha256 = MDZ.sha256(bytes);
    let sha512 = '';
    try {
      const sub = root.crypto && root.crypto.subtle;
      if (sub) {
        const d = new Uint8Array(await sub.digest('SHA-512', bytes));
        for (let i = 0; i < d.length; i++) sha512 += (d[i] < 16 ? '0' : '') + d[i].toString(16);
      }
    } catch (e) { sha512 = ''; }
    return { md5, sha1, sha256, sha512 };
  }

  // ---------- 校验循环反推（静态自动求 flag） ----------
  // 识别「逐字节读输入 → 简单变换（加/减/异或常量、或再异或一个循环密钥）→ 与静态表第 i 项比较」的循环，
  // 反推输入并直接用 flag 模板校验。只对最经典的逐字节查表校验模式生效。
  const JCC_RE = /^(j[a-z]+)\b/i;
  function isJcc(t) {
    const m = JCC_RE.exec(String(t || ''));
    if (!m) return false;
    return /^(je|jne|jz|jnz|ja|jae|jb|jbe|jg|jge|jl|jle|js|jns|jo|jno|jp|jnp)$/i.test(m[1]);
  }
  function regLike(tok) {
    return /^(?:[er]?(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:8|9|1[0-5])|[abcd][lh]|al|bl|cl|dl)$/i.test(tok);
  }
  function parseStackDisp(operand) {
    // 只认 [rbp ...] 形式；返回相对 rbp 的有符号位移
    const m = /\[rbp([^\]]*)\]/.exec(operand || '');
    if (!m) return null;
    const inner = m[1];
    const dm = /([+-])0x([0-9a-f]+)/i.exec(inner);
    if (dm) return dm[1] === '-' ? -parseInt(dm[2], 16) : parseInt(dm[2], 16);
    if (/^[+-](?:e?[a-z0-9]+)(?:\*\d+)?$/i.test(inner)) return 0;
    return null;
  }
  function parseImmHex(text) {
    const m = /^0x([0-9a-f]+)$/i.exec(String(text || '').trim());
    return m ? BigInt('0x' + m[1]) : null;
  }
  function bigIntToBytesLE(v, size) {
    const out = new Uint8Array(size);
    let x = v;
    for (let i = 0; i < size; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }
  function collectInsnsForCheck(bytes, info, opts) {
    const o = opts || {};
    const insns = [];
    const maxInsns = Math.max(2000, Math.min(120000, o.maxInsns || 60000));
    const timeMs = Math.max(100, Math.min(5000, o.timeMs || 900));
    const t0 = Date.now();
    for (const sec of info.sections || []) {
      if (!sec.executable || !(sec.rawSize > 0) || !(sec.va > 0) || sec.rawOffset < 0 || sec.rawOffset >= bytes.length) continue;
      const end = Math.min(bytes.length, sec.rawOffset + sec.rawSize);
      let off = sec.rawOffset, addr = sec.va;
      while (off < end) {
        const want = Math.min(5000, maxInsns - insns.length);
        if (want <= 0) return { insns, truncated: true };
        const d = MDZ.reDisasm(bytes, off, addr, { count: want, mode: info.bits, endOffset: end });
        if (!d || !d.ok || !d.insns || !d.insns.length) break;
        for (const ins of d.insns) { ins._sec = sec.name; insns.push(ins); }
        if (d.done || d.nextOffset <= off) break;
        off = d.nextOffset; addr = d.nextAddr;
        if (insns.length >= maxInsns || Date.now() - t0 > timeMs) return { insns, truncated: true };
      }
      if (insns.length >= maxInsns || Date.now() - t0 > timeMs) return { insns, truncated: true };
    }
    return { insns, truncated: false };
  }
  function extractStackString(insns, beforeIdx, baseDisp) {
    // 在 beforeIdx 之前回看 160 条指令，重建写到 [rbp+baseDisp .. +64] 的常量字节
    const stores = new Map();
    const regImm = new Map();
    const start = Math.max(0, beforeIdx - 160);
    for (let j = start; j < beforeIdx; j++) {
      const t = insns[j].text;
      let m = /^mov (r[a-z0-9]+|e[a-z]+), 0x([0-9a-f]+)$/i.exec(t);
      if (m) { regImm.set(m[1].toLowerCase(), BigInt('0x' + m[2])); continue; }
      m = /^mov (r[a-z0-9]+|e[a-z]+), /i.exec(t);
      if (m) { regImm.delete(m[1].toLowerCase()); continue; }
      m = /^mov (byte|word|dword|qword) ptr \[rbp-0x([0-9a-f]+)\], (.+)$/i.exec(t);
      if (!m) continue;
      const size = { byte: 1, word: 2, dword: 4, qword: 8 }[m[1].toLowerCase()];
      const disp = -parseInt(m[2], 16);
      if (disp < baseDisp || disp >= baseDisp + 64) continue;
      let val = parseImmHex(m[3]);
      if (val == null) val = regImm.get(String(m[3]).trim().toLowerCase());
      if (val == null) continue;
      const bs = bigIntToBytesLE(val, size);
      for (let k = 0; k < size; k++) stores.set(disp + k, bs[k]);
    }
    const out = [];
    for (let k = 0; k < 64; k++) {
      const b = stores.get(baseDisp + k);
      if (b === undefined || b === 0) break;
      out.push(b);
    }
    if (out.length < 1) return null;
    const arr = new Uint8Array(out);
    let printable = true;
    for (let i = 0; i < arr.length; i++) if (arr[i] < 32 || arr[i] > 126) { printable = false; break; }
    if (!printable) return null;
    return { bytes: arr, ascii: latin1Of(arr) };
  }
  function mapCountFromBound(insns, boundIdx, imm) {
    // 找 bound 指令后面的第一条非 nop 指令，判断比较语义
    for (let j = boundIdx + 1; j < Math.min(insns.length, boundIdx + 5); j++) {
      const t = insns[j].text;
      if (/^nop$/i.test(t)) continue;
      const jm = JCC_RE.exec(t);
      if (!jm || jm[1].length > 4) return null;
      const cc = jm[1].toLowerCase();
      if (cc === 'jle' || cc === 'jbe') return imm + 1;
      if (cc === 'jl' || cc === 'jb') return imm;
      if (cc === 'jg' || cc === 'ja') return imm + 1;
      if (cc === 'jge' || cc === 'jae') return imm;
      if (cc === 'je' || cc === 'jz' || cc === 'jne' || cc === 'jnz') return imm;
      return null;
    }
    return null;
  }
  function analyzeCheckLoop(insns, i, info, bytes, opts) {
    const cmpIns = insns[i];
    const next = insns[i + 1];
    if (!next || !isJcc(next.text)) return null;
    // 1) 最近的、指向非可执行节静态地址的 RIP 相对 lea → 表基址
    let leaIdx = -1, tableVa = null;
    for (let j = i - 1; j >= Math.max(0, i - 24); j--) {
      const ins = insns[j];
      if (ins.memAddr == null || !/^lea (e?[a-z0-9]+), \[rip[+-]0x[0-9a-f]+\]$/i.test(ins.text)) continue;
      const va = ins.memAddr;
      const sec = (info.sections || []).find(s => va >= s.va && va < s.va + Math.max(s.vsize || 0, s.rawSize || 0));
      if (sec && !sec.executable && MDZ.reAddrToOffset(info, va) != null) { leaIdx = j; tableVa = va; break; }
    }
    if (leaIdx < 0) return null;
    // 2) lea 之后必须真的从表里读了一个 dword（不是只拿地址去调用 printf）
    let tableReaded = false;
    for (let j = leaIdx + 1; j <= i; j++) {
      const t = insns[j].text;
      if (/^mov .*ptr \[[^\]]+\]$/i.test(t) && /\[[^\]]*(?:\+|\*)/.test(t) && !/\[rbp/i.test(t) && !/\[rip/i.test(t)) { tableReaded = true; break; }
    }
    if (!tableReaded) return null;
    // 3) 找输入字节读取（movzx eax, byte ptr [rbp...]）与可选的 key 读取
    let divIdx = -1;
    for (let j = Math.max(0, i - 48); j < i; j++) if (/^i?div /i.test(insns[j].text)) { divIdx = j; break; }
    const byteLoads = [];
    for (let j = Math.max(0, i - 48); j < i; j++) {
      const mm = /^mov(?:zx|sx)? (e?[a-z0-9]+|r[a-z0-9]+), byte ptr \[rbp[^\]]*\]$/i.exec(insns[j].text);
      if (mm) {
        const disp = parseStackDisp(insns[j].text.slice(insns[j].text.indexOf('[')));
        if (disp != null) byteLoads.push({ idx: j, disp });
      }
    }
    if (!byteLoads.length) return null;
    let inLoad = null, keyLoad = null, xorIdx = -1;
    if (divIdx >= 0) {
      keyLoad = byteLoads.find(b => b.idx > divIdx) || null;
      const before = byteLoads.filter(b => b.idx < divIdx && b.idx < leaIdx);
      inLoad = before.length ? before[before.length - 1] : null;
      if (keyLoad) {
        for (let j = keyLoad.idx; j < i; j++) {
          if (/^xor (e?[a-z0-9]+|r[a-z0-9]+), (?:dword|qword|byte|word) ptr \[rbp[^\]]*\]$/i.test(insns[j].text)) { xorIdx = j; break; }
        }
        if (xorIdx < 0) keyLoad = null; // 有 div 但没找到异或：不按密钥模式处理
      }
    }
    if (!inLoad) {
      const before = byteLoads.filter(b => b.idx < leaIdx);
      inLoad = before.length ? before[before.length - 1] : null;
    }
    if (!inLoad) return null;
    // 4) 变换操作（顺序很重要，反推时逆序执行）
    const ops = [];
    let xorIdxForOps = keyLoad ? xorIdx : -1;
    for (let j = inLoad.idx + 1; j < i; j++) {
      if (j === xorIdxForOps) { ops.push({ t: 'xor_key' }); continue; }
      const t = insns[j].text;
      let m = /^(add|sub|xor) (e?[a-z0-9]+|r[a-z0-9]+), 0x([0-9a-f]+)$/i.exec(t);
      if (m && regLike(m[2])) {
        const imm = parseInt(m[3], 16);
        if (imm <= 0xffffffff) ops.push({ t: m[1].toLowerCase(), imm });
        continue;
      }
      m = /^lea (e?[a-z0-9]+|r[a-z0-9]+), \[(e?[a-z0-9]+|r[a-z0-9]+)([+-])0x([0-9a-f]+)\]$/i.exec(t);
      if (m && regLike(m[1]) && regLike(m[2]) && !/^(rbp|rsp|rip|ebp|esp)$/i.test(m[2])) {
        const imm = parseInt(m[4], 16);
        if (imm <= 0xffffffff) ops.push({ t: m[3] === '+' ? 'add' : 'sub', imm });
      }
    }
    if (ops.length > 8) return null;
    if (keyLoad && !ops.some(o => o.t === 'xor_key')) return null;
    // 5) 取循环密钥（若用到）
    let key = null;
    if (keyLoad) {
      key = extractStackString(insns, inLoad.idx, keyLoad.disp);
      if (!key || !key.bytes.length) return null;
    }
    // 6) 循环上限：附近 cmp [rbp-X], imm 且同一槽有 add [rbp-X], 1
    let countInfo = null;
    const lo = Math.max(0, i - 64), hi = Math.min(insns.length, i + 64);
    let bestDist = Infinity;
    for (let j = lo; j < hi; j++) {
      const m = /^cmp (?:dword|qword) ptr \[rbp-0x([0-9a-f]+)\], 0x([0-9a-f]+)$/i.exec(insns[j].text);
      if (!m) continue;
      const imm = parseInt(m[2], 16);
      if (imm < 2 || imm > 4096) continue;
      const slot = m[1].toLowerCase();
      let hasInc = false;
      for (let k = Math.max(0, j - 90); k < Math.min(insns.length, j + 90); k++) {
        if (new RegExp('^add (?:dword|qword) ptr \\[rbp-0x' + slot + '\\], 0x1$', 'i').test(insns[k].text)) { hasInc = true; break; }
      }
      if (!hasInc) continue;
      const cnt = mapCountFromBound(insns, j, imm);
      if (cnt == null || cnt < 2 || cnt > 4096) continue;
      const dist = Math.abs(j - i);
      if (dist < bestDist) { bestDist = dist; countInfo = { count: cnt, boundIdx: j, slot }; }
    }
    if (!countInfo) return null;
    // 7) 读表并反推
    const tableOff = MDZ.reAddrToOffset(info, tableVa);
    if (tableOff == null) return null;
    const sec = (info.sections || []).find(s => tableVa >= s.va && tableVa < s.va + Math.max(s.vsize || 0, s.rawSize || 0));
    const secEnd = sec ? Math.min(bytes.length, sec.rawOffset + sec.rawSize) : bytes.length;
    const avail = Math.floor((secEnd - tableOff) / 4);
    const maxN = Math.min(Math.max(countInfo.count + 4, 128), 512, avail);
    if (maxN < 2) return null;
    const rd32 = o => (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0;
    const rev = ops.slice().reverse();
    const tryN = (n) => {
      let out = '';
      for (let idx = 0; idx < n; idx++) {
        let v = BigInt(rd32(tableOff + idx * 4));
        for (const op of rev) {
          if (op.t === 'xor_key') v ^= BigInt(key.bytes[idx % key.bytes.length]);
          else if (op.t === 'add') v -= BigInt(op.imm);
          else if (op.t === 'sub') v += BigInt(op.imm);
          else if (op.t === 'xor') v ^= BigInt(op.imm);
        }
        if (v < 0n || v > 0xffn) return null;
        out += String.fromCharCode(Number(v));
      }
      return out;
    };
    let chosen = null;
    for (let n = 2; n <= maxN; n++) {
      const text = tryN(n);
      if (!text) continue;
      if (printableStrRatio(text) < 1) continue;
      const found = solverFlagFind(text, { generic: opts && opts.generic !== false });
      if (!found.length) continue;
      const primary = MDZ.flagMatch(text);
      const exact = found.some(x => x.flag === text);
      const cand = { text, n, found, exact, primary: primary && primary === text };
      if (!chosen) chosen = cand;
      if (cand.exact && !found[0].generic) { chosen = cand; break; }
      if (cand.exact && !chosen.exact) chosen = cand;
    }
    if (!chosen) return null;
    let tf = 'x（直接等于表项）';
    if (ops.length) {
      let expr = 'x';
      for (const op of ops) {
        if (op.t === 'add') expr = '(' + expr + ' + 0x' + op.imm.toString(16) + ')';
        else if (op.t === 'sub') expr = '(' + expr + ' - 0x' + op.imm.toString(16) + ')';
        else if (op.t === 'xor') expr = '(' + expr + ' ^ 0x' + op.imm.toString(16) + ')';
        else expr = '(' + expr + ' ^ key[i%' + key.bytes.length + '])';
      }
      tf = expr;
    }
    const flag = (chosen.found.find(x => !x.generic) || chosen.found[0]).flag;
    const notes = [];
    if (chosen.n > countInfo.count) notes.push('循环上限只校验 ' + countInfo.count + ' 字节，表里第 ' + chosen.n + ' 项补齐为完整 flag');
    return {
      tableVa, tableOffset: tableOff, count: countInfo.count, usedCount: chosen.n,
      transform: tf, key: key ? (key.ascii || MDX_hex(key.bytes)) : null,
      keyHex: key ? MDX_hex(key.bytes) : null, flag, text: chosen.text,
      ops, notes, cmpAddr: cmpIns.addr, cmpText: cmpIns.text
    };
  }
  function MDX_hex(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return s;
  }
  function solverCheckLoop(input, opts) {
    const o = opts || {};
    let bytes;
    try { bytes = toBytesInput(input); } catch (e) { return { ok: false, error: '输入不是字节数组', patterns: [] }; }
    if (!bytes.length) return { ok: false, error: '空输入', patterns: [] };
    const info = MDZ.reInspect && MDZ.reInspect(bytes);
    if (!info || !info.ok) return { ok: false, error: (info && info.error) || '不是 PE / ELF / Mach-O 可执行文件', patterns: [] };
    const t0 = Date.now();
    const budget = Math.max(100, Math.min(5000, o.timeMs || 900));
    const collected = collectInsnsForCheck(bytes, info, Object.assign({}, o, { timeMs: budget }));
    const insns = collected.insns;
    let truncated = collected.truncated;
    const patterns = [];
    const seen = new Set();
    for (let i = 1; i < insns.length - 1; i++) {
      if ((i & 0x3F) === 0 && Date.now() - t0 > budget) { truncated = true; break; }
      const t = insns[i].text;
      if (!/^cmp /i.test(t)) continue;
      const m = /^cmp ([a-z][a-z0-9]{1,3}), ([a-z][a-z0-9]{1,3})$/i.exec(t);
      if (!m || !regLike(m[1]) || !regLike(m[2])) continue;
      try {
        const p = analyzeCheckLoop(insns, i, info, bytes, o);
        if (!p) continue;
        const k = p.tableVa + '|' + p.flag + '|' + p.transform;
        if (seen.has(k)) continue;
        seen.add(k);
        patterns.push(p);
        if (patterns.length >= 8) break;
      } catch (e) { /* 单个模式失败不影响其他 */ }
    }
    return { ok: true, format: info.format, arch: info.arch, bits: info.bits, patterns, scanned: insns.length, truncated: !!truncated };
  }

  Object.assign(MDZ, {
    md5Hex, solverFlagFind, solverTextVariants, solverBytesToText, solverAutoDecode,
    solverDecryptSync, solverAesDecrypt, solverCalc, solverHashes, solverCheckLoop
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
