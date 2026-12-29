/* misc大手子 — 56 ZIP 口令破解
 * 首版只打 ZIP 传统加密（ZipCrypto）：字典 / 暴力 / 掩码 候选空间与校验、伪加密检测修复。
 * 纯函数：Node 回归、Worker 池、主线程回退共用；不碰 DOM。
 */
(function (root) {
  'use strict';
  const MDZ = root.MDZ = root.MDZ || {};
  const { toU8 } = MDZ;

  const TE = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
  function utf8Bytes(str) {
    if (TE) return TE.encode(String(str));
    const out = [];
    for (const ch of String(str)) {
      const c = ch.codePointAt(0);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xC0 | (c >> 6), 0x80 | (c & 63));
      else if (c < 0x10000) out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      else out.push(0xF0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return new Uint8Array(out);
  }

  // ---------- ZipCrypto（传统 PKWARE 加密） ----------
  const ZIPCRYPT_HEADER = 12;
  // 热循环直接查 CRC 表（与 crc32Byte 同一张表），省去每字节两次函数调用
  const CRC_T = MDZ.crc32Table;

  // 单口令快速校验：喂口令 → 解 12 字节头 → 看最后一字节是否等于 checkByte
  function zipCryptCheck(header, checkByte, pwdBytes) {
    let k0 = 0x12345678, k1 = 0x23456789, k2 = 0x34567890;
    for (let i = 0; i < pwdBytes.length; i++) {
      const c = pwdBytes[i];
      k0 = CRC_T[(k0 ^ c) & 0xFF] ^ (k0 >>> 8);
      k1 = Math.imul(k1 + (k0 & 0xFF), 134775813) + 1;
      k2 = CRC_T[(k2 ^ (k1 >>> 24)) & 0xFF] ^ (k2 >>> 8);
    }
    let last = -1;
    for (let i = 0; i < ZIPCRYPT_HEADER; i++) {
      const temp = k2 | 2;
      const p = header[i] ^ ((Math.imul(temp, temp ^ 1) >>> 8) & 0xFF);
      last = p;
      if (i + 1 < ZIPCRYPT_HEADER) {
        k0 = CRC_T[(k0 ^ p) & 0xFF] ^ (k0 >>> 8);
        k1 = Math.imul(k1 + (k0 & 0xFF), 134775813) + 1;
        k2 = CRC_T[(k2 ^ (k1 >>> 24)) & 0xFF] ^ (k2 >>> 8);
      }
    }
    return last === checkByte;
  }

  // 解密整段条目密文（含 12 字节头），返回去掉头之后的压缩数据
  function zipCryptDecryptRaw(enc, pwdBytes) {
    let k0 = 0x12345678, k1 = 0x23456789, k2 = 0x34567890;
    for (let i = 0; i < pwdBytes.length; i++) {
      const c = pwdBytes[i];
      k0 = CRC_T[(k0 ^ c) & 0xFF] ^ (k0 >>> 8);
      k1 = Math.imul(k1 + (k0 & 0xFF), 134775813) + 1;
      k2 = CRC_T[(k2 ^ (k1 >>> 24)) & 0xFF] ^ (k2 >>> 8);
    }
    const n = enc.length;
    const out = new Uint8Array(Math.max(0, n - ZIPCRYPT_HEADER));
    for (let i = 0; i < n; i++) {
      const temp = k2 | 2;
      const p = enc[i] ^ ((Math.imul(temp, temp ^ 1) >>> 8) & 0xFF);
      k0 = CRC_T[(k0 ^ p) & 0xFF] ^ (k0 >>> 8);
      k1 = Math.imul(k1 + (k0 & 0xFF), 134775813) + 1;
      k2 = CRC_T[(k2 ^ (k1 >>> 24)) & 0xFF] ^ (k2 >>> 8);
      if (i >= ZIPCRYPT_HEADER) out[i - ZIPCRYPT_HEADER] = p;
    }
    return out;
  }

  // 解密 + 解压 + CRC 确认（校验字节命中后的二次确认，避免 1/256 假阳性）
  function decryptEntryPayload(entryData, meta, pwdBytes) {
    if (!entryData || entryData.length <= ZIPCRYPT_HEADER) return null;
    const comp = zipCryptDecryptRaw(entryData, pwdBytes);
    const fake = {
      dataStart: 0, csize: comp.length, method: meta.method, crc: meta.crc, usize: meta.usize,
      name: meta.name || 'entry', encrypted: false, hasDescriptor: false
    };
    const r = MDZ.unzipEntry(comp, fake);
    if (!r || r.error || !r.data) return null;
    if (meta.crc && (MDZ.crc32(r.data) >>> 0) !== (meta.crc >>> 0)) return null;
    if (meta.usizeKnown && meta.usize > 0 && r.data.length !== meta.usize) return null;
    return r.data;
  }

  function zipCryptConfirm(prepared, pwdBytes) {
    return !!decryptEntryPayload(prepared.entryData, prepared, pwdBytes);
  }

  // ---------- 条目加密类型 ----------
  function zipEntryEncInfo(b, e) {
    if (!e.encrypted) return { type: 'none', burstable: false, reason: '' };
    if (e.method === 99) return { type: 'aes', burstable: false, reason: 'WinZip AES 加密（浏览器不爆破；可试 hashcat -m 13600 或外部 ARCHPR）' };
    if (e.flags & 0x0040) return { type: 'strong', burstable: false, reason: 'ZIP 强加密（PKWARE strong encryption），不支持爆破' };
    if (e.flags & 0x2000) return { type: 'strong', burstable: false, reason: '加密中央目录 / 掩密头，不支持爆破' };
    if (e.method !== 0 && e.method !== 8 && e.method !== 14) {
      return { type: 'zipcrypto', burstable: false, reason: '压缩方法 ' + e.method + ' 暂不支持' };
    }
    if (!e.csize || e.csize === 0xFFFFFFFF || e.csize < ZIPCRYPT_HEADER ||
        e.dataStart < 0 || e.dataStart + e.csize > b.length) {
      return { type: 'zipcrypto', burstable: false, reason: '条目数据不完整（截断或缺少压缩尺寸）' };
    }
    return { type: 'zipcrypto', burstable: true, reason: '' };
  }

  // 从原 ZIP 取出爆破目标：12 字节头、校验字节、整段密文（确认用）
  function zipCrackPrepare(input, entryIndex) {
    const b = toU8(input);
    const z = MDZ.parseZIP(b);
    if (z.error) return { ok: false, error: '不是 ZIP：' + z.error };
    const e = z.entries[entryIndex];
    if (!e) return { ok: false, error: '找不到 ZIP 条目' };
    const info = zipEntryEncInfo(b, e);
    if (!info.burstable) return { ok: false, error: info.reason || '该条目无法爆破', kind: info.type };
    const hasLocal = e.offset >= 0 && e.offset + 30 <= b.length &&
      b[e.offset] === 0x50 && b[e.offset + 1] === 0x4B && b[e.offset + 2] === 3 && b[e.offset + 3] === 4;
    const modTime = hasLocal ? (b[e.offset + 10] | (b[e.offset + 11] << 8)) : null;
    let checkByte;
    if (e.flags & 0x0008) {
      if (modTime == null) return { ok: false, error: '数据描述符条目缺少本地头时间，无法确定校验字节' };
      checkByte = (modTime >>> 8) & 0xFF;
    } else {
      checkByte = (e.crc >>> 24) & 0xFF;
    }
    const entryData = new Uint8Array(e.csize);
    entryData.set(b.subarray(e.dataStart, e.dataStart + e.csize));
    const header = new Uint8Array(ZIPCRYPT_HEADER);
    header.set(b.subarray(e.dataStart, e.dataStart + ZIPCRYPT_HEADER));
    return {
      ok: true, entryIndex, name: e.name || '',
      header,
      checkByte,
      entryData,
      method: e.method,
      crc: e.crc >>> 0,
      usize: e.usize >>> 0,
      usizeKnown: !!e.fromCD || !e.hasDescriptor,
      flags: e.flags,
      dataDescriptor: !!(e.flags & 0x0008)
    };
  }

  function zipCrackInspect(input) {
    const b = toU8(input);
    const z = MDZ.parseZIP(b);
    if (z.error) return { ok: false, error: z.error, entries: [], targets: [] };
    const entries = z.entries.map((e, index) => {
      const info = zipEntryEncInfo(b, e);
      return {
        index, name: e.name || '(未命名)', size: e.usize, csize: e.csize, method: e.method,
        encrypted: !!e.encrypted, kind: info.type, burstable: info.burstable, reason: info.reason || ''
      };
    });
    return { ok: true, entries, targets: entries.filter(x => x.burstable).map(x => x.index), pseudo: zipPseudoInfo(b, z) };
  }

  // ---------- 伪加密 ----------
  function zipLocalFlags(b, e) {
    if (e.offset >= 0 && e.offset + 8 <= b.length &&
        b[e.offset] === 0x50 && b[e.offset + 1] === 0x4B && b[e.offset + 2] === 0x03 && b[e.offset + 3] === 0x04) {
      return b[e.offset + 6] | (b[e.offset + 7] << 8);
    }
    return null;
  }

  // 判定伪加密：本地头/CD 的 bit0 不一致；或声称加密但明文解压 + CRC 通过
  function zipPseudoInfo(input, parsed) {
    const b = toU8(input);
    const z = parsed || MDZ.parseZIP(b);
    if (z.error) return { ok: false, error: z.error, entries: [], fixable: [] };
    const entries = [];
    z.entries.forEach((e, index) => {
      const localFlags = zipLocalFlags(b, e);
      const flagMismatch = localFlags != null && (((localFlags ^ e.flags) & 1) !== 0);
      let plainOk = false;
      // 大条目不做尝试解压：真加密时随机数据走 inflate 可能耗时
      if ((e.encrypted || flagMismatch) && e.csize > 0 && e.csize <= 4 * 1024 * 1024) {
        const e2 = Object.assign({}, e, { encrypted: false });
        const r = MDZ.unzipEntry(b, e2);
        if (r && r.data && !r.error) {
          plainOk = !e.crc || ((MDZ.crc32(r.data) >>> 0) === (e.crc >>> 0));
        }
      }
      if (flagMismatch || plainOk) {
        entries.push({ index, name: e.name || '', localFlags, cdFlags: e.flags, flagMismatch, plainOk, fixable: plainOk });
      }
    });
    return { ok: true, entries, fixable: entries.filter(x => x.fixable) };
  }

  // 清除伪加密条目的加密标志（本地头 + 中央目录 bit0），产出修复副本
  function repairPseudoZIP(input) {
    const b = toU8(input);
    const z = MDZ.parseZIP(b);
    if (z.error) return { ok: false, error: z.error };
    const info = zipPseudoInfo(b, z);
    const fixable = info.fixable;
    if (!fixable.length) return { ok: false, error: '没有可修复的伪加密条目' };
    const fixSet = new Set(fixable.map(x => x.index));
    const out = new Uint8Array(b);
    for (const p of fixable) {
      const e = z.entries[p.index];
      if (p.localFlags != null) {
        const lf = (out[e.offset + 6] | (out[e.offset + 7] << 8)) & ~1;
        out[e.offset + 6] = lf & 0xFF;
        out[e.offset + 7] = (lf >>> 8) & 0xFF;
      }
    }
    if (z.eocd) {
      let p = z.eocd.cdOffset;
      let guard = 0, cdIndex = 0;
      while (guard++ < 4096 && p + 46 <= out.length &&
             out[p] === 0x50 && out[p + 1] === 0x4B && out[p + 2] === 0x01 && out[p + 3] === 0x02) {
        if (fixSet.has(cdIndex)) {
          const cf = (out[p + 8] | (out[p + 9] << 8)) & ~1;
          out[p + 8] = cf & 0xFF;
          out[p + 9] = (cf >>> 8) & 0xFF;
        }
        const nameLen = out[p + 28] | (out[p + 29] << 8);
        const extraLen = out[p + 30] | (out[p + 31] << 8);
        const commentLen = out[p + 32] | (out[p + 33] << 8);
        p += 46 + nameLen + extraLen + commentLen;
        cdIndex++;
      }
    }
    return { ok: true, bytes: out, fixed: fixable.map(x => x.name) };
  }

  // ---------- 候选空间 ----------
  const MASK_SETS = (() => {
    const special = [];
    for (let c = 33; c <= 126; c++) {
      if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)) continue;
      special.push(String.fromCharCode(c));
    }
    const all = [];
    for (let c = 32; c <= 126; c++) all.push(String.fromCharCode(c));
    return {
      d: '0123456789'.split(''),
      l: 'abcdefghijklmnopqrstuvwxyz'.split(''),
      u: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split(''),
      s: special,
      a: all,
      h: '0123456789abcdef'.split(''),
      H: '0123456789ABCDEF'.split('')
    };
  })();

  function compileCharSet(chars) {
    const uniq = [], bytes = [], seen = new Set();
    let ascii = true;
    for (const ch of chars || []) {
      if (!ch) continue;
      const b = utf8Bytes(ch);
      // 按 UTF-8 字节去重：字符去重之外，再合并编码结果相同的替换字符
      const key = b.length === 1 ? String(b[0]) : b.length + ':' + Array.prototype.join.call(b, '.');
      if (seen.has(key)) continue;
      seen.add(key);
      uniq.push(ch);
      bytes.push(b);
      if (b.length !== 1) ascii = false;
    }
    let codes = null;
    if (ascii) {
      codes = new Uint8Array(uniq.length);
      for (let i = 0; i < bytes.length; i++) codes[i] = bytes[i][0];
    }
    return { chars: uniq, bytes, ascii, codes };
  }

  function isMaskTypeChar(t) {
    return !!t && (Object.prototype.hasOwnProperty.call(MASK_SETS, t) || (t >= '1' && t <= '4'));
  }

  // 掩码分词：
  //   · 反斜杠转义下一个字符（\? 字面问号、\\ 字面反斜杠、\a 字面 a）
  //   · 连续的 ???? 全部是裸占位符（类型交给 bareTypes 按从左到右依次选择）
  //   · 单独的 ? 后跟类型字符（?d / ?l / ?h / ?1 …）时按显式类型解析
  //   · 其余 ? （结尾、后面不是类型字符）是裸占位符
  function maskTokens(mask) {
    const cps = Array.from(String(mask == null ? '' : mask));
    const tokens = [];
    for (let i = 0; i < cps.length; i++) {
      const ch = cps[i];
      if (ch === '\\') {
        if (i + 1 < cps.length) {
          i++;
          tokens.push({ kind: 'lit', ch: cps[i], pos: i + 1 });
        } else {
          tokens.push({ kind: 'lit', ch: '\\', pos: i + 1 });
        }
        continue;
      }
      if (ch !== '?') { tokens.push({ kind: 'lit', ch, pos: i + 1 }); continue; }
      let j = i;
      while (j < cps.length && cps[j] === '?') j++;
      const run = j - i;
      if (run > 1) {
        for (let k = 0; k < run; k++) tokens.push({ kind: 'bare', pos: i + k + 1 });
        i = j - 1;
        continue;
      }
      const t = cps[i + 1];
      if (isMaskTypeChar(t)) {
        tokens.push({ kind: 'typed', type: t, pos: i + 1 });
        i++;
      } else {
        tokens.push({ kind: 'bare', pos: i + 1 });
      }
    }
    return tokens;
  }

  function maskBareCount(mask) {
    let n = 0;
    for (const t of maskTokens(mask)) if (t.kind === 'bare') n++;
    return n;
  }

  function parseMask(mask, custom, bareTypes) {
    const s = String(mask == null ? '' : mask);
    if (!s.length) return { ok: false, error: '掩码为空' };
    const cust = custom && typeof custom === 'object' ? custom : {};
    const bt = Array.isArray(bareTypes) ? bareTypes : [];
    const positions = [];
    let variable = 0, bareOrdinal = 0;
    for (const tok of maskTokens(s)) {
      let set = null;
      if (tok.kind === 'lit') {
        set = [tok.ch];
      } else {
        let type = tok.type;
        const isBare = tok.kind === 'bare';
        if (isBare) {
          bareOrdinal++;
          type = bt[bareOrdinal - 1];
          if (type == null || type === '') type = 'd';
        }
        const at = '掩码第 ' + tok.pos + ' 个字符：';
        const what = isBare ? ('占位符 #' + bareOrdinal + ' 选择了 ?' + type) : ('掩码符号 ?' + type);
        if (type === 'lit' || type === '?') {
          set = ['?'];
        } else if (Object.prototype.hasOwnProperty.call(MASK_SETS, type)) {
          set = MASK_SETS[type];
        } else if (type >= '1' && type <= '4') {
          const cs = cust[type];
          if (cs == null || String(cs).length === 0) {
            return { ok: false, error: at + what + '，未定义字符集（在上方 ?' + type + ' 输入框里填入字符）' };
          }
          set = Array.from(String(cs));
        } else {
          return { ok: false, error: at + what + ' 无效（可用 ?d ?l ?u ?s ?a ?h ?H ?1–?4 或 lit）' };
        }
      }
      const compiled = compileCharSet(set);
      if (compiled.chars.length > 1) variable++;
      positions.push(compiled);
    }
    if (!variable) {
      return { ok: false, error: '掩码里没有可变位置（把占位符类型选成数字 / 小写 / 十六进制等，或至少放一个可变占位符）' };
    }
    let count = 1;
    for (const p of positions) {
      count *= p.chars.length;
      if (!Number.isSafeInteger(count)) return { ok: false, error: '候选数超过可枚举上限，请缩小掩码范围' };
    }
    return { ok: true, positions, count, bareCount: bareOrdinal };
  }

  function compileBrute(spec) {
    const cs = compileCharSet(Array.from(String(spec.charset || '')));
    const chars = cs.chars;
    if (!chars.length) return { ok: false, error: '字符集为空：至少勾选一类字符或填写自定义字符集' };
    const minLen = Math.max(1, Math.floor(spec.minLen == null ? 1 : Number(spec.minLen)));
    const maxLen = Math.floor(spec.maxLen == null ? minLen : Number(spec.maxLen));
    if (!Number.isFinite(minLen) || !Number.isFinite(maxLen)) return { ok: false, error: '长度无效' };
    if (maxLen < minLen) return { ok: false, error: '最大长度不能小于最小长度' };
    if (maxLen > 32) return { ok: false, error: '最大长度上限是 32' };
    const variants = [];
    let offset = 0, total = 0;
    for (let len = minLen; len <= maxLen; len++) {
      let cnt = 1;
      for (let i = 0; i < len; i++) {
        cnt *= cs.chars.length;
        if (!Number.isSafeInteger(cnt)) return { ok: false, error: '候选数超过可枚举上限，请缩短长度或减少字符集' };
      }
      const positions = [];
      for (let i = 0; i < len; i++) positions.push(cs);
      variants.push({ positions, sizes: new Array(len).fill(cs.chars.length), count: cnt, offset });
      offset += cnt; total += cnt;
      if (!Number.isSafeInteger(total)) return { ok: false, error: '候选数超过可枚举上限，请缩短长度或减少字符集' };
    }
    return { ok: true, variants, count: total };
  }

  // spec: {kind:'dict', words} | {kind:'mask', mask, custom} | {kind:'brute', charset, minLen, maxLen}
  function zipCrackCompileSpace(spec) {
    if (!spec || typeof spec !== 'object') return { ok: false, error: '缺少候选空间定义' };
    if (spec.kind === 'dict') {
      const words = Array.isArray(spec.words) ? spec.words.filter(w => typeof w === 'string' && w.length > 0) : [];
      if (!words.length) return { ok: false, error: '字典为空' };
      return { ok: true, kind: 'dict', count: words.length, words };
    }
    if (spec.kind === 'mask') {
      const r = parseMask(spec.mask, spec.custom, spec.bareTypes);
      if (!r.ok) return r;
      const variant = { positions: r.positions, sizes: r.positions.map(p => p.chars.length), count: r.count, offset: 0 };
      return { ok: true, kind: 'mask', count: r.count, variants: [variant], bareCount: r.bareCount };
    }
    if (spec.kind === 'brute') {
      const r = compileBrute(spec);
      if (!r.ok) return r;
      return { ok: true, kind: 'brute', count: r.count, variants: r.variants };
    }
    return { ok: false, error: '未知候选空间类型：' + spec.kind };
  }

  // 在单个变体里从 localStart 起枚举 count 个候选；前缀密钥状态复用（每层 3 个 key）。
  // 掩码/暴力几乎全是 ASCII：单字节字符集走快路径，直接在查表后写回状态；
  // 含非 ASCII 字符（UTF-8 多字节）时走通用字节循环。两条路径共用同一套密钥递推。
  function crackVariant(variant, prepared, localStart, count) {
    const positions = variant.positions;
    const L = positions.length;
    const sizes = variant.sizes;
    if (localStart >= variant.count || count <= 0) return { found: null, checked: 0 };
    const digits = new Int32Array(L);
    let rem = localStart;
    for (let d = L - 1; d >= 0; d--) {
      const s = sizes[d];
      digits[d] = rem % s;
      rem = Math.floor(rem / s);
    }
    if (rem !== 0) return { found: null, checked: 0 };
    let ascii = true;
    for (let d = 0; d < L; d++) {
      if (!positions[d].ascii) { ascii = false; break; }
    }
    const s0 = new Uint32Array(L + 1), s1 = new Uint32Array(L + 1), s2 = new Uint32Array(L + 1);
    s0[0] = 0x12345678; s1[0] = 0x23456789; s2[0] = 0x34567890;
    if (ascii) {
      for (let d = 0; d < L; d++) {
        let k0 = s0[d], k1 = s1[d], k2 = s2[d];
        const c = positions[d].codes[digits[d]];
        k0 = CRC_T[(k0 ^ c) & 0xFF] ^ (k0 >>> 8);
        k1 = Math.imul(k1 + (k0 & 0xFF), 134775813) + 1;
        k2 = CRC_T[(k2 ^ (k1 >>> 24)) & 0xFF] ^ (k2 >>> 8);
        s0[d + 1] = k0; s1[d + 1] = k1; s2[d + 1] = k2;
      }
    } else {
      for (let d = 0; d < L; d++) {
        let k0 = s0[d], k1 = s1[d], k2 = s2[d];
        const bytes = positions[d].bytes[digits[d]];
        for (let j = 0; j < bytes.length; j++) {
          const c = bytes[j];
          k0 = CRC_T[(k0 ^ c) & 0xFF] ^ (k0 >>> 8);
          k1 = Math.imul(k1 + (k0 & 0xFF), 134775813) + 1;
          k2 = CRC_T[(k2 ^ (k1 >>> 24)) & 0xFF] ^ (k2 >>> 8);
        }
        s0[d + 1] = k0; s1[d + 1] = k1; s2[d + 1] = k2;
      }
    }
    const hdr = prepared.header;
    const want = prepared.checkByte;
    let checked = 0, found = null;
    for (let n = 0; n < count; n++) {
      let k0 = s0[L], k1 = s1[L], k2 = s2[L];
      let last = 0;
      // 12 字节头：前 11 字节解密后还要继续推进密钥，最后 1 字节只比对
      for (let i = 0; i < ZIPCRYPT_HEADER - 1; i++) {
        const temp = k2 | 2;
        const p = hdr[i] ^ ((Math.imul(temp, temp ^ 1) >>> 8) & 0xFF);
        k0 = CRC_T[(k0 ^ p) & 0xFF] ^ (k0 >>> 8);
        k1 = Math.imul(k1 + (k0 & 0xFF), 134775813) + 1;
        k2 = CRC_T[(k2 ^ (k1 >>> 24)) & 0xFF] ^ (k2 >>> 8);
      }
      {
        const temp = k2 | 2;
        last = hdr[ZIPCRYPT_HEADER - 1] ^ ((Math.imul(temp, temp ^ 1) >>> 8) & 0xFF);
      }
      checked++;
      if (last === want) {
        let pw = '';
        for (let d = 0; d < L; d++) pw += positions[d].chars[digits[d]];
        if (zipCryptConfirm(prepared, utf8Bytes(pw))) { found = pw; break; }
      }
      if (n + 1 >= count) break;
      let d = L - 1;
      while (d >= 0) {
        if (digits[d] + 1 < sizes[d]) { digits[d]++; break; }
        digits[d] = 0;
        d--;
      }
      if (d < 0) break;
      if (ascii) {
        for (let j = d; j < L; j++) {
          let a0 = s0[j], a1 = s1[j], a2 = s2[j];
          const c = positions[j].codes[digits[j]];
          a0 = CRC_T[(a0 ^ c) & 0xFF] ^ (a0 >>> 8);
          a1 = Math.imul(a1 + (a0 & 0xFF), 134775813) + 1;
          a2 = CRC_T[(a2 ^ (a1 >>> 24)) & 0xFF] ^ (a2 >>> 8);
          s0[j + 1] = a0; s1[j + 1] = a1; s2[j + 1] = a2;
        }
      } else {
        for (let j = d; j < L; j++) {
          let a0 = s0[j], a1 = s1[j], a2 = s2[j];
          const bytes = positions[j].bytes[digits[j]];
          for (let b = 0; b < bytes.length; b++) {
            const c = bytes[b];
            a0 = CRC_T[(a0 ^ c) & 0xFF] ^ (a0 >>> 8);
            a1 = Math.imul(a1 + (a0 & 0xFF), 134775813) + 1;
            a2 = CRC_T[(a2 ^ (a1 >>> 24)) & 0xFF] ^ (a2 >>> 8);
          }
          s0[j + 1] = a0; s1[j + 1] = a1; s2[j + 1] = a2;
        }
      }
    }
    return { found, checked };
  }

  // 在 [start, start+count) 全局下标里枚举；可分批调用（Worker / 主线程回退共用）
  function zipCrackRange(prepared, space, start, count) {
    const total = space.count;
    const from = Math.max(0, Math.floor(start || 0));
    const to = Math.min(total, from + Math.max(0, Math.floor(count == null ? total - from : count)));
    if (from >= to) return { found: null, checked: 0 };
    if (space.kind === 'dict') {
      let checked = 0;
      for (let i = from; i < to; i++) {
        const word = space.words[i];
        checked++;
        if (zipCryptCheck(prepared.header, prepared.checkByte, utf8Bytes(word)) &&
            zipCryptConfirm(prepared, utf8Bytes(word))) {
          return { found: word, checked };
        }
      }
      return { found: null, checked };
    }
    let checked = 0;
    for (const v of space.variants || []) {
      const a = Math.max(from, v.offset), b = Math.min(to, v.offset + v.count);
      if (b <= a) continue;
      const r = crackVariant(v, prepared, a - v.offset, b - a);
      checked += r.checked;
      if (r.found !== null) return { found: r.found, checked };
    }
    return { found: null, checked };
  }

  // ---------- 用口令解密 ----------
  function zipCrackDecryptEntry(input, entry, password) {
    const b = toU8(input);
    const e = entry;
    if (!e || !e.encrypted) return { ok: false, error: '不是加密条目' };
    const info = zipEntryEncInfo(b, e);
    if (info.type !== 'zipcrypto') return { ok: false, error: info.reason || '不支持的加密方式' };
    if (!info.burstable) return { ok: false, error: info.reason || '该条目数据不完整' };
    if (e.csize <= ZIPCRYPT_HEADER) return { ok: false, error: '条目数据不完整' };
    const pwd = typeof password === 'string' ? utf8Bytes(password) : toU8(password);
    const enc = b.subarray(e.dataStart, e.dataStart + e.csize);
    const comp = zipCryptDecryptRaw(enc, pwd);
    const fake = {
      dataStart: 0, csize: comp.length, method: e.method, crc: e.crc, usize: e.usize,
      name: e.name, encrypted: false, hasDescriptor: false
    };
    const r = MDZ.unzipEntry(comp, fake);
    if (!r || r.error || !r.data) return { ok: false, error: (r && r.error) || '解密失败（口令不对或数据损坏）' };
    if (e.crc && (MDZ.crc32(r.data) >>> 0) !== (e.crc >>> 0)) return { ok: false, error: 'CRC 校验失败' };
    return { ok: true, name: e.name, data: r.data };
  }

  function unlockZIP(input, password) {
    const b = toU8(input);
    const z = MDZ.parseZIP(b);
    if (z.error) return { ok: false, error: z.error, entries: [], okCount: 0 };
    const entries = [];
    let okCount = 0;
    for (const e of z.entries) {
      if (!e.encrypted) continue;
      const r = zipCrackDecryptEntry(b, e, password);
      if (r.ok) { okCount++; entries.push({ name: r.name, data: r.data, size: r.data.length }); }
      else entries.push({ name: e.name, error: r.error });
    }
    return { ok: true, entries, okCount };
  }

  // ---------- 字典 ----------
  const BUILTIN_WEAK_PASSWORDS = [
    '123456', '123456789', '12345678', '1234567', '1234567890', '12345', '1234', '123123',
    '111111', '11111111', '000000', '00000000', '222222', '333333', '444444', '555555',
    '666666', '777777', '888888', '999999', '88888888', '520520', '5201314', '1314520',
    '112233', '121212', '654321', '102030', '147258369', '741852963', '159753', '7758521',
    '521521', '1314', '520', '987654321', '987654', '147258', '147852', '258369',
    '123321', '123456a', 'a123456', 'abc123', 'abc12345', '123abc', '123456789a', 'a123456789',
    '123qwe', 'qwe123', '123qweasd', '1q2w3e4r', '1q2w3e', 'q1w2e3r4', '1qaz2wsx', '1qazxsw2',
    '2wsx3edc', 'zaq12wsx', 'xsw23edc', 'qazwsx', 'qazwsxedc', '1qaz2wsx3edc', '1qaz2wsx3edc4rfv',
    'qwerty', 'qwerty123', 'qwertyuiop', 'qwer1234', 'asdfgh', 'asdf1234', 'zxcvbnm', 'zxcvbn',
    'password', 'password123', 'passw0rd', 'p@ssw0rd', 'Passw0rd', 'Password1', 'admin', 'admin123',
    'admin888', 'admin@123', 'root', 'root123', 'root@123', 'letmein', 'welcome', 'welcome1',
    'iloveyou', 'sunshine', 'monkey', 'dragon', 'football', 'baseball', 'shadow', 'master',
    'superman', 'batman', 'trustno1', 'whatever', 'freedom', 'princess', 'computer', 'internet',
    'samsung', 'google', 'apple', 'goodluck', 'flower', 'lovely', 'hello', 'hello123',
    'test', 'test123', 'test123456', 'guest', 'guest123', 'changeme', 'secret', 'secret123',
    'default', 'system', 'manager', 'oracle', 'mysql', 'postgres', 'rabbit', 'woaini',
    'woaini520', 'woaini1314', 'woshishui', 'wodemima', 'mima', 'mimima', '123mima', 'buzhidao',
    'shuaige', 'meinv', 'ctf', 'ctf123', 'ctf2024', 'ctf2025', 'ctf2026', 'flag', 'flag123',
    'flag{flag}', 'secret_key', 'key', 'key123', 'zip', 'zip123', 'unzip', 'encrypt', 'decrypt'
  ];

  function parseWordlist(text, opts) {
    const o = opts || {};
    const maxLines = Math.max(1, Math.min(2000000, Math.floor(o.maxLines || 1000000)));
    const lines = String(text == null ? '' : text).split(/\r?\n/);
    const words = [];
    const seen = new Set();
    let dupes = 0, dropped = 0, truncated = false;
    for (let i = 0; i < lines.length; i++) {
      let w = lines[i];
      if (i === 0 && w.charCodeAt(0) === 0xFEFF) w = w.slice(1);
      if (w.charCodeAt(w.length - 1) === 13) w = w.slice(0, -1);
      if (!w) continue;
      if (w.length > 256) { dropped++; continue; }
      if (seen.has(w)) { dupes++; continue; }
      if (words.length >= maxLines) { truncated = true; break; }
      seen.add(w);
      words.push(w);
    }
    return { words, count: words.length, truncated, dupes, dropped };
  }

  Object.assign(MDZ, {
    zipCryptCheck, zipCryptConfirm, zipCrackPrepare, zipCrackInspect, zipCrackCompileSpace, zipCrackRange,
    zipCrackDecryptEntry, unlockZIP, zipPseudoInfo, repairPseudoZIP, parseWordlist, maskBareCount,
    BUILTIN_WEAK_PASSWORDS
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
