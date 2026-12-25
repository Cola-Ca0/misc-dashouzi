/* misc大手子 — 18 古典密码自动求解：英文适应度、维吉尼亚、单表替换、凯撒 / 仿射 / 栅栏
 * 约定同现有古典算法：只变换英文字母，非字母留在原位；密钥对齐只看英文字母；大小写保留。
 * 固定种子 xorshift32 —— 同一输入永远给同一结果。
 */
(function (root) {
  'use strict';
  const MDZ = root.MDZ = root.MDZ || {};

  // 英文单字母频率（%），用于维吉尼亚每列卡方
  const ENGLISH_FREQ = [8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025,
    2.406, 6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074];

  let flatQuad = null;

  // 27 个符号（A–Z + 空格）：四字母组保留词边界，用 27^4 的平表
  // 索引 = c0*19683 + c1*729 + c2*27 + c3
  function quadTable() {
    if (flatQuad) return flatQuad;
    if (!MDZ.QUADGRAMS) throw new Error('缺少四字母组频率表（17-quadgrams.js 未加载）');
    const floor = MDZ.QUADGRAM_FLOOR == null ? -6000 : MDZ.QUADGRAM_FLOOR;
    const flat = new Int16Array(27 * 27 * 27 * 27);
    flat.fill(floor);
    const sym = ch => (ch === ' ' ? 26 : ch.charCodeAt(0) - 65);
    for (const pair of MDZ.QUADGRAMS) {
      const q = pair[0];
      const i = ((sym(q[0]) * 27 + sym(q[1])) * 27 + sym(q[2])) * 27 + sym(q[3]);
      flat[i] = pair[1];
    }
    flatQuad = flat;
    return flat;
  }

  function letterIndices(text) {
    const out = [];
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i) | 32;
      if (c >= 97 && c <= 122) out.push(c - 97);
    }
    return out;
  }

  // 文本 → 符号序列：字母 0..25，非字母串折成单个 26，首尾各补一个 26
  function textSymbols(text) {
    const out = [26];
    let gap = true;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      let v = -1;
      if (c >= 65 && c <= 90) v = c - 65;
      else if (c >= 97 && c <= 122) v = c - 97;
      if (v >= 0) { out.push(v); gap = false; }
      else if (!gap) { out.push(26); gap = true; }
    }
    if (out[out.length - 1] !== 26) out.push(26);
    return out;
  }

  // 英文适应度：四字母组平均分（log10(概率)×1000，越大越像英文）
  function englishScore(text) {
    const syms = textSymbols(String(text == null ? '' : text));
    const n = syms.length - 3;
    if (n < 1) return -1e9;
    const flat = quadTable();
    let s = 0;
    for (let i = 0; i < n; i++) {
      s += flat[syms[i] * 19683 + syms[i + 1] * 729 + syms[i + 2] * 27 + syms[i + 3]];
    }
    return s / n;
  }

  function mapScore(syms, dec) {
    const flat = quadTable();
    const n = syms.length;
    if (n < 4) return -1e9;
    let s = 0;
    let a = syms[0] === 26 ? 26 : dec[syms[0]];
    let b = syms[1] === 26 ? 26 : dec[syms[1]];
    let c = syms[2] === 26 ? 26 : dec[syms[2]];
    for (let i = 3; i < n; i++) {
      const v = syms[i];
      const d = v === 26 ? 26 : dec[v];
      s += flat[a * 19683 + b * 729 + c * 27 + d];
      a = b; b = c; c = d;
    }
    return s / (n - 3);
  }

  // ---------- 维吉尼亚 ----------
  function vigenereDecryptText(text, shifts) {
    const L = shifts.length;
    let out = '', idx = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      const low = code | 32;
      if (low >= 97 && low <= 122) {
        const p = (low - 97 - shifts[idx % L] + 26) % 26;
        idx++;
        out += String.fromCharCode((code < 97 ? 65 : 97) + p);
      } else out += text[i];
    }
    return out;
  }

  function vigenereSolve(text, opts) {
    const src = String(text == null ? '' : text);
    if (src.length > 200000) throw new Error('密文过长（≤ 200000 字符）');
    const letters = letterIndices(src);
    const n = letters.length;
    if (n < 8) throw new Error('密文太短（至少 8 个英文字母）');
    const maxLen = Math.max(1, Math.min((opts && opts.maxLen) || 20, Math.floor(n / 3)));
    const cands = [];
    for (let L = 1; L <= maxLen; L++) {
      const shifts = new Array(L);
      for (let j = 0; j < L; j++) {
        const cnt = new Array(26).fill(0);
        let len = 0;
        for (let i = j; i < n; i += L) { cnt[letters[i]]++; len++; }
        let best = 0, bestChi = Infinity;
        for (let s = 0; s < 26; s++) {
          let chi = 0;
          for (let c = 0; c < 26; c++) {
            const exp = len * ENGLISH_FREQ[(c - s + 26) % 26] / 100;
            const d = cnt[c] - exp;
            chi += d * d / exp;
          }
          if (chi < bestChi) { bestChi = chi; best = s; }
        }
        shifts[j] = best;
      }
      const dec = vigenereDecryptText(src, shifts);
      const key = shifts.map(s => String.fromCharCode(65 + s)).join('');
      cands.push({ key, text: dec, score: englishScore(dec), keyLength: L });
    }
    cands.sort((a, b) => b.score - a.score);
    const lim = Math.max(1, Math.min(100, (opts && opts.limit) || 5));
    const out = [], seen = new Set();
    for (const c of cands) {
      if (seen.has(c.text)) continue;
      seen.add(c.text);
      out.push(c);
      if (out.length >= lim) break;
    }
    return { candidates: out };
  }

  // ---------- 单表替换（模拟退火） ----------
  function substituteText(text, dec) {
    let out = '';
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      const low = code | 32;
      if (low >= 97 && low <= 122) {
        out += String.fromCharCode((code < 97 ? 65 : 97) + dec[low - 97]);
      } else out += text[i];
    }
    return out;
  }

  function substitutionSolve(text, opts) {
    const src = String(text == null ? '' : text);
    if (src.length > 200000) throw new Error('密文过长（≤ 200000 字符）');
    const o = opts || {};
    const syms = textSymbols(src);
    const n = syms.reduce((a, v) => a + (v === 26 ? 0 : 1), 0);
    if (n < 40) throw new Error('密文太短（至少 40 个英文字母；200 以上更可靠）');
    let restarts = Math.max(1, o.restarts || 100);
    // 总预算按「符号运算次数」封顶（约 2.2e8）：短文本多迭代、长文本少迭代；迭代压到 200 还不够就直接减重启数
    let iterations;
    if (o.iterations) iterations = Math.max(1, o.iterations);
    else {
      iterations = Math.min(10000, Math.floor(220000000 / (restarts * Math.max(1, n))));
      if (iterations < 200) {
        iterations = 200;
        restarts = Math.max(1, Math.floor(220000000 / (iterations * Math.max(1, n))));
      }
    }
    let seed = (o.seed == null ? 0x9e3779b9 : o.seed) >>> 0;
    const rnd = () => {
      seed ^= seed << 13; seed >>>= 0;
      seed ^= seed >>> 17;
      seed ^= seed << 5; seed >>>= 0;
      return seed;
    };
    const shuffle = arr => {
      for (let i = arr.length - 1; i > 0; i--) {
        const j = rnd() % (i + 1);
        const t = arr[i]; arr[i] = arr[j]; arr[j] = t;
      }
    };

    const counts = new Array(26).fill(0);
    for (const c of syms) if (c !== 26) counts[c]++;
    const cipherByFreq = Array.from({ length: 26 }, (_, i) => i).sort((a, b) => counts[b] - counts[a] || a - b);
    const freqOrder = [4, 19, 0, 14, 8, 13, 18, 7, 17, 3, 11, 2, 20, 12, 22, 5, 6, 24, 15, 1, 21, 10, 9, 23, 25, 16];
    const freqInit = new Uint8Array(26);
    for (let i = 0; i < 26; i++) freqInit[cipherByFreq[i]] = freqOrder[i];

    const results = [];
    for (let r = 0; r < restarts; r++) {
      let dec;
      if (r === 0) dec = Uint8Array.from(freqInit);
      else {
        dec = new Uint8Array(26);
        for (let i = 0; i < 26; i++) dec[i] = i;
        shuffle(dec);
      }
      let cur = mapScore(syms, dec);
      let best = cur, bestMap = Uint8Array.from(dec);
      for (let it = 0; it < iterations; it++) {
        const a = rnd() % 26, b = rnd() % 26;
        if (a === b || dec[a] === dec[b]) continue;
        const t = dec[a]; dec[a] = dec[b]; dec[b] = t;
        const sc = mapScore(syms, dec);
        const delta = sc - cur;
        const T = 200 - (200 - 1) * it / iterations;
        if (delta >= 0 || (rnd() / 0x100000000) < Math.exp(delta / T)) {
          cur = sc;
          if (sc > best) { best = sc; bestMap = Uint8Array.from(dec); }
        } else {
          const t2 = dec[a]; dec[a] = dec[b]; dec[b] = t2;
        }
      }
      results.push({ map: bestMap, score: best });
    }
    results.sort((a, b) => b.score - a.score);
    // 收尾：按分数从高到低给每个映射做全对贪心（任意交换两字母，有改进就收），
    // 总开销按符号运算次数封顶（约 6e7），长文本预算花完就停
    const polishBudget = 60000000;
    let polishUsed = 0;
    for (let ri = 0; ri < results.length && polishUsed < polishBudget; ri++) {
      const top = results[ri];
      const dec = Uint8Array.from(top.map);
      let cur = top.score;
      let improved = true;
      while (improved && polishUsed < polishBudget) {
        improved = false;
        outer: for (let a = 0; a < 26; a++) {
          for (let b = a + 1; b < 26; b++) {
            if (dec[a] === dec[b]) continue;
            const t = dec[a]; dec[a] = dec[b]; dec[b] = t;
            const sc = mapScore(syms, dec);
            polishUsed += n;
            if (sc > cur) { cur = sc; improved = true; break outer; }
            const t2 = dec[a]; dec[a] = dec[b]; dec[b] = t2;
            if (polishUsed >= polishBudget) break outer;
          }
        }
      }
      top.map = dec;
      top.score = cur;
    }
    results.sort((a, b) => b.score - a.score);
    const out = [], seen = new Set();
    for (const r of results) {
      const keyStr = Array.from(r.map, x => String.fromCharCode(65 + x)).join('');
      if (seen.has(keyStr)) continue;
      seen.add(keyStr);
      out.push({ key: keyStr, text: substituteText(src, r.map), score: r.score });
      if (out.length >= 3) break;
    }
    return { candidates: out };
  }

  // ---------- 凯撒 / 仿射 / 栅栏（穷举） ----------
  function caesarSolve(text, limit) {
    const src = String(text == null ? '' : text);
    const out = [];
    for (let s = 0; s < 26; s++) {
      const dec = vigenereDecryptText(src, [s]);
      out.push({ key: String(s), text: dec, score: englishScore(dec) });
    }
    out.sort((a, b) => b.score - a.score);
    return { candidates: out.slice(0, Math.max(1, Math.min(26, limit || 5))) };
  }

  function affineDecryptText(text, aInv, b) {
    let out = '';
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      const low = code | 32;
      if (low >= 97 && low <= 122) {
        const p = (aInv * (low - 97 - b) % 26 + 26) % 26;
        out += String.fromCharCode((code < 97 ? 65 : 97) + p);
      } else out += text[i];
    }
    return out;
  }

  function affineSolve(text, limit) {
    const src = String(text == null ? '' : text);
    const out = [];
    for (const a of [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]) {
      let aInv = 1;
      for (let i = 1; i < 26; i++) if ((a * i) % 26 === 1) { aInv = i; break; }
      for (let b = 0; b < 26; b++) {
        const dec = affineDecryptText(src, aInv, b);
        out.push({ key: a + ',' + b, text: dec, score: englishScore(dec) });
      }
    }
    out.sort((a, b) => b.score - a.score);
    return { candidates: out.slice(0, Math.max(1, Math.min(312, limit || 5))) };
  }

  function railFenceSolve(text, limit) {
    const src = String(text == null ? '' : text);
    if (typeof MDZ.railFence !== 'function') throw new Error('缺少 railFence（12-encode.js 未加载）');
    const maxRails = Math.min(16, Math.max(2, src.length));
    const out = [];
    for (let r = 2; r <= maxRails; r++) {
      const dec = MDZ.railFence(src, r, true);
      out.push({ key: String(r), text: dec, score: englishScore(dec) });
    }
    out.sort((a, b) => b.score - a.score);
    return { candidates: out.slice(0, Math.max(1, Math.min(16, limit || 5))) };
  }

  function classicSolve(method, params) {
    const text = String((params || {}).text || '');
    if (!text) throw new Error('请填写密文');
    switch (method) {
      case 'vigenere': return vigenereSolve(text, params);
      case 'substitution': return substitutionSolve(text, params);
      case 'caesar': return caesarSolve(text, params.limit);
      case 'affine': return affineSolve(text, params.limit);
      case 'rail-fence': return railFenceSolve(text, params.limit);
      default: throw new Error('未知求解方法：' + method);
    }
  }

  Object.assign(MDZ, { ENGLISH_FREQ, englishScore, classicSolve });
})(typeof globalThis !== 'undefined' ? globalThis : this);
