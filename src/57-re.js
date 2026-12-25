/* misc大手子 — 57 逆向分析
 * PE / ELF / Mach-O 静态结构解析（节表、入口、导入导出、熵、overlay、字符串、壳指纹），
 * UPX 特征识别，x86/x64 常用指令子集线性反汇编与引用查找。纯函数；不执行任何样本。
 */
(function (root) {
  'use strict';
  const MDZ = root.MDZ = root.MDZ || {};
  const { toU8 } = MDZ;

  const MAX_SECTIONS = 128;
  const MAX_SEGMENTS = 128;
  const MAX_IMPORTS = 4000;
  const MAX_EXPORTS = 2000;
  const MAX_STRINGS = 6000;
  const MAX_SYM = 20000;

  // ---------- 字节工具 ----------
  function rd16(b, o, le) {
    if (o < 0 || o + 2 > b.length) return 0;
    return le ? (b[o] | (b[o + 1] << 8)) : ((b[o] << 8) | b[o + 1]);
  }
  function rd32(b, o, le) {
    if (o < 0 || o + 4 > b.length) return 0;
    return le
      ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0
      : (((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0);
  }
  function rd64(b, o, le) {
    if (o < 0 || o + 8 > b.length) return 0;
    const lo = rd32(b, le ? o : o + 4, le);
    const hi = rd32(b, le ? o + 4 : o, le);
    return hi * 4294967296 + lo;
  }
  function readCStr(b, off, maxLen) {
    if (off < 0 || off >= b.length) return '';
    const end = Math.min(b.length, off + (maxLen || 512));
    let s = '';
    for (let i = off; i < end; i++) {
      const c = b[i];
      if (!c) break;
      if (c < 32 || c > 126) break;
      s += String.fromCharCode(c);
    }
    return s;
  }
  function latin(b, off, len) {
    if (off < 0) { len += off; off = 0; }
    if (off >= b.length || len <= 0) return '';
    let s = '';
    const end = Math.min(b.length, off + len);
    for (let i = off; i < end; i++) s += String.fromCharCode(b[i]);
    return s;
  }
  function hexStr(n) { return '0x' + (n === null || n === undefined ? 0 : n).toString(16); }
  function hex2(x) { return (x < 16 ? '0' : '') + x.toString(16); }
  function hexBytes(b, start, len) {
    let s = '';
    for (let i = 0; i < len; i++) s += (i ? ' ' : '') + hex2(b[start + i]);
    return s;
  }
  function findBytes(b, pat, from, to) {
    const end = to === undefined ? b.length : Math.min(to, b.length);
    const last = end - pat.length;
    for (let i = Math.max(0, from || 0); i <= last; i++) {
      let ok = true;
      for (let k = 0; k < pat.length; k++) if (b[i + k] !== pat[k]) { ok = false; break; }
      if (ok) return i;
    }
    return -1;
  }
  function countEntropy(b, off, size) {
    if (!(size > 0) || off < 0 || off >= b.length) return 0;
    const n = Math.min(size, b.length - off);
    if (n <= 0) return 0;
    return Math.round(MDZ.entropy(b.subarray(off, off + n)) * 100) / 100;
  }

  // ---------- 地址/偏移映射 ----------
  function offsetToVa(sections, off) {
    for (const s of sections) {
      if (!(s.va > 0) || !(s.rawSize > 0)) continue;
      if (off >= s.rawOffset && off < s.rawOffset + s.rawSize) return s.va + (off - s.rawOffset);
    }
    return null;
  }
  function vaToOffset(sections, addr) {
    for (const s of sections) {
      if (!(s.va > 0)) continue;
      const size = Math.max(s.vsize || 0, s.rawSize || 0);
      if (addr >= s.va && addr < s.va + size) {
        const d = addr - s.va;
        if (d < s.rawSize) return s.rawOffset + d;
      }
    }
    return null;
  }
  function reAddrToOffset(info, addr) {
    if (!info || !info.sections || typeof addr !== 'number' || !isFinite(addr)) return null;
    let off = vaToOffset(info.sections, addr);
    if (off == null && info.format === 'PE' && info.imageBase && addr < info.imageBase) {
      off = vaToOffset(info.sections, addr + info.imageBase);
    }
    return off;
  }
  function reOffsetToAddr(info, offset) {
    if (!info || !info.sections) return null;
    return offsetToVa(info.sections, offset);
  }

  // ---------- 字符串 ----------
  function scanStrings(b, sections) {
    const out = [];
    let total = 0;
    let i = 0;
    while (i < b.length) {
      if (b[i] < 32 || b[i] > 126) { i++; continue; }
      const st = i;
      while (i < b.length && b[i] >= 32 && b[i] <= 126) i++;
      const len = i - st;
      if (len >= 4) {
        total++;
        if (out.length < MAX_STRINGS) {
          const take = Math.min(len, 240);
          const text = latin(b, st, take) + (len > take ? '…' : '');
          out.push({ text, offset: st, va: offsetToVa(sections, st), wide: false });
        }
      }
    }
    // UTF-16LE（PE 资源/版本信息常见）
    i = 0;
    while (i + 1 < b.length) {
      if (!(b[i] >= 32 && b[i] <= 126 && b[i + 1] === 0)) { i++; continue; }
      const st = i;
      let n = 0;
      while (i + 1 < b.length && b[i] >= 32 && b[i] <= 126 && b[i + 1] === 0) { i += 2; n++; }
      if (n >= 4) {
        total++;
        if (out.length < MAX_STRINGS) {
          const take = Math.min(n, 240);
          let text = '';
          for (let k = 0; k < take; k++) text += String.fromCharCode(b[st + k * 2]);
          if (n > take) text += '…';
          out.push({ text, offset: st, va: offsetToVa(sections, st), wide: true });
        }
      }
    }
    return { strings: out, total, truncated: total > out.length };
  }

  // ---------- UPX / 壳 / 编译器指纹 ----------
  function detectUpx(b, sections, strings, format) {
    const magics = [];
    let pos = 0;
    while (magics.length < 16) {
      const i = b.indexOf(0x55, pos);
      if (i < 0 || i + 4 > b.length) break;
      if (b[i + 1] === 0x50 && b[i + 2] === 0x58 && b[i + 3] === 0x21) magics.push(i);
      pos = i + 1;
    }
    // 魔改 UPX：UPX 压缩头里 "版本串\0UPX!" 的魔数被改名（例如 5.00\0HZN!）。
    // 在 "!" 字节处回看 8 字节：d.dd\0XXX!
    const peFormat = format === 'PE';
    const rawFake = [];
    if (peFormat) {
      for (let i = 8; i < b.length && rawFake.length < 8; i++) {
        if (b[i] !== 0x21) continue;
        if (b[i - 4] !== 0x00) continue;
        const v0 = b[i - 8], v1 = b[i - 7], v2 = b[i - 6], v3 = b[i - 5];
        if (!(v0 >= 0x30 && v0 <= 0x39) || v1 !== 0x2e || !(v2 >= 0x30 && v2 <= 0x39) || !(v3 >= 0x30 && v3 <= 0x39)) continue;
        const token = String.fromCharCode(b[i - 3], b[i - 2], b[i - 1], 0x21);
        if (!/^[A-Za-z0-9_]{3}!$/.test(token) || token === 'UPX!') continue;
        rawFake.push({ offset: i - 3, token, version: String.fromCharCode(v0, v1, v2, v3) });
      }
    }
    const secNames = [];
    for (const s of sections) {
      if (/^\.?UPX[0-9]?$/i.test(s.name) && secNames.indexOf(s.name) < 0) secNames.push(s.name);
    }
    // 改名的 UPX 节名：同一前缀 + 连续数字（HZN0/HZN1/HZN2）
    const renamedGroups = new Map();
    for (const s of sections) {
      const m = /^([A-Za-z0-9_]{2,4})([0-9])$/.exec(s.name || '');
      if (!m) continue;
      if (/^UPX$/i.test(m[1])) continue;
      if (!renamedGroups.has(m[1])) renamedGroups.set(m[1], []);
      renamedGroups.get(m[1]).push({ name: s.name, digit: m[2] });
    }
    let renamedPrefix = null, renamedNames = [];
    if (peFormat) {
      for (const [prefix, list] of renamedGroups) {
        const digits = new Set(list.map(x => x.digit));
        if (list.length >= 2 && digits.has('0') && digits.has('1')) { renamedPrefix = prefix; renamedNames = list.map(x => x.name); break; }
      }
    }
    // 只有和改名节名前缀一致，或「标准 UPX 节名在但魔数被改名」时才认这个改名魔数；
    // 普通 PE 里偶然出现的 "d.dd\0XXX!" 字节序列不算 UPX 特征。
    const fakeMagics = rawFake.filter(fm => renamedPrefix
      ? fm.token.slice(0, 3) === renamedPrefix
      : (secNames.length > 0 && magics.length === 0));
    let version = '';
    for (const fm of fakeMagics) { version = fm.version; break; }
    for (const i of magics) {
      if (version) break;
      const tail = latin(b, Math.max(0, i - 8), Math.min(8, i));
      const m = /(\d+\.\d+)\x00?$/.exec(tail);
      if (m) { version = m[1]; break; }
    }
    let textHint = false;
    for (const s of strings) {
      if (!version) {
        const m = /UPX\s+(\d+\.\d+(?:\.\d+)?)/.exec(s.text);
        if (m) version = m[1];
      }
      if (/This file is packed with the UPX executable packer|upx\.sf\.net/i.test(s.text)) textHint = true;
    }
    const fakeHit = fakeMagics.length > 0;
    const renamedHit = !!(renamedPrefix && (fakeHit || version));
    const detected = magics.length > 0 || secNames.length > 0 || textHint || fakeHit || renamedHit;
    const standard = magics.length > 0 && (format !== 'PE' || secNames.length > 0) && !fakeHit && !renamedPrefix;
    const modified = detected && !standard;
    const repairable = format === 'PE' && (!!fakeHit || (!!renamedPrefix && magics.length > 0)) && (!!renamedPrefix || secNames.length > 0);
    const evidence = [];
    for (const i of magics.slice(0, 4)) evidence.push('UPX! 魔数 @0x' + i.toString(16));
    for (const fm of fakeMagics.slice(0, 2)) evidence.push('魔数 ' + fm.token + ' @0x' + fm.offset.toString(16) + '（疑似改名自 UPX!）');
    if (secNames.length) evidence.push('节名 ' + secNames.join(' / '));
    if (renamedNames.length) evidence.push('节名 ' + renamedNames.join(' / ') + '（疑似改名自 UPX0–UPX2）');
    if (version) evidence.push('版本 ' + version);
    if (textHint) evidence.push('UPX 说明字符串');
    return {
      detected, standard, modified, version, magics: magics.slice(0, 16), sectionNames: secNames,
      fakeMagics: fakeMagics.slice(0, 8), renamedPrefix, renamedNames, repairable, evidence, textHint
    };
  }

  // 魔改 UPX 头自动修复：把改名的魔数/节名改回 UPX!/UPX0·UPX1·UPX2（仅 PE；UPX 只认这两处）。
  function repairUpx(input, info) {
    const b = toU8(input);
    if (b.length < 0x40 || b[0] !== 0x4D || b[1] !== 0x5A) return { ok: false, error: '不是 PE 文件' };
    let inf = info;
    if (!inf || !inf.packer) {
      const p = parsePE(b);
      if (!p || p.error || p.ok === false) return { ok: false, error: (p && p.error) || 'PE 头解析失败' };
      inf = p;
      inf.packer = { upx: detectUpx(b, inf.sections || [], [], 'PE') };
    }
    const upx = inf.packer && inf.packer.upx;
    if (!upx || !upx.detected) return { ok: false, error: '没有识别到 UPX 特征' };
    if (upx.standard) return { ok: false, error: '这是标准 UPX，不需要修复' };
    if ((!upx.fakeMagics || !upx.fakeMagics.length) && !upx.renamedPrefix) return { ok: false, error: '没有找到可修复的魔改魔数（只支持改名型魔改）' };
    const out = new Uint8Array(b.length);
    out.set(b);
    const changes = [];
    for (const fm of upx.fakeMagics) {
      if (fm.offset < 0 || fm.offset + 4 > out.length) continue;
      const from = latin(out, fm.offset, 4);
      if (from === 'UPX!') continue;
      out[fm.offset] = 0x55; out[fm.offset + 1] = 0x50; out[fm.offset + 2] = 0x58; out[fm.offset + 3] = 0x21;
      changes.push({ offset: fm.offset, from, to: 'UPX!', what: '魔数' });
    }
    // 节头里的节名：按前缀 + 数字映射到 UPX<数字>（写入 8 字节名字段）
    if (upx.renamedPrefix) {
      const peOff = rd32(b, 0x3C, true);
      const nsec = rd16(b, peOff + 6, true);
      const optSize = rd16(b, peOff + 20, true);
      const secOff = peOff + 24 + optSize;
      for (let i = 0; i < nsec; i++) {
        const nameOff = secOff + i * 40;
        if (nameOff < 0 || nameOff + 8 > out.length) break;
        const raw = latin(out, nameOff, 8);
        const nm = raw.split('\x00')[0];
        const m = /^([A-Za-z0-9_]{2,4})([0-9])$/.exec(nm);
        if (!m || m[1] !== upx.renamedPrefix) continue;
        const to = 'UPX' + m[2];
        const bytes = [0x55, 0x50, 0x58, m[2].charCodeAt(0), 0, 0, 0, 0];
        for (let k = 0; k < 8; k++) out[nameOff + k] = bytes[k];
        changes.push({ offset: nameOff, from: nm, to, what: '节名' });
      }
    }
    if (!changes.length) return { ok: false, error: '没有可修复的字节' };
    const parsed2 = parsePE(out);
    let verified = false;
    if (parsed2 && !parsed2.error) {
      const u2 = detectUpx(out, parsed2.sections || [], [], 'PE');
      verified = !!(u2 && u2.standard);
    }
    return {
      ok: true, bytes: out, changes, verified,
      summary: changes.map(c => c.from + ' → ' + c.to).join(' · '),
      fakeMagic: upx.fakeMagics && upx.fakeMagics.length ? upx.fakeMagics[0].token : null, prefix: upx.renamedPrefix || null
    };
  }

  const OTHER_PACKER_SECS = [
    { name: 'ASPack', re: /^\.?(aspack|adata)$/i },
    { name: 'MPRESS', re: /^\.?MPRESS[12]$/i },
    { name: 'VMProtect', re: /^\.?vmp[0-9]$/i },
    { name: 'Themida / WinLicense', re: /^\.(themida|winlice)$/i },
    { name: 'Enigma Protector', re: /^\.enigma[12]$/i },
    { name: 'PECompact', re: /^PEC2$/i },
    { name: 'NsPack', re: /^\.?nsp[0-9]$/i },
    { name: 'FSG', re: /^\.?fsg$/i }
  ];
  function detectOtherPackers(info) {
    const out = [];
    for (const p of OTHER_PACKER_SECS) {
      const hits = info.sections.filter(s => p.re.test(s.name)).map(s => s.name);
      if (hits.length) out.push({ name: p.name, evidence: '节名 ' + hits.join(' / ') });
    }
    return out;
  }
  function detectCompilers(info, b) {
    const out = [];
    const anyStr = re => info.strings.some(s => re.test(s.text));
    if (info.dotnet) out.push('.NET（CLR 头）');
    if (info.format === 'PE') {
      const rich = findBytes(b, [0x52, 0x69, 0x63, 0x68], 0x40, Math.min(b.length, 0x1000));
      if (rich >= 0) out.push('MSVC（Rich header）');
      if (anyStr(/Microsoft Visual C\+\+|MSVCP\d+\.dll/i)) out.push('MSVC');
    }
    if (anyStr(/GCC: \(|__mingw|MinGW/i)) out.push('GCC / MinGW');
    if (anyStr(/clang version/i)) out.push('Clang');
    if (anyStr(/Go build ID|go1\.\d|runtime\.main/)) out.push('Go');
    if (anyStr(/rustc|rust_eh_personality|core::panicking/)) out.push('Rust');
    return out;
  }

  // ---------- PE ----------
  const PE_MACHINES = {
    0x14c: 'x86', 0x8664: 'x64', 0x1c0: 'ARM', 0x1c4: 'ARMNT', 0xaa64: 'ARM64', 0x200: 'IA64', 0xebc: 'EBC'
  };
  const PE_SUBSYSTEM = { 1: 'Native', 2: 'GUI', 3: 'Console', 7: 'POSIX', 9: 'Windows CE', 10: 'EFI', 11: 'EFI Boot' };

  function parsePE(b) {
    if (b.length < 0x40 || b[0] !== 0x4D || b[1] !== 0x5A) return null;
    const peOff = rd32(b, 0x3C, true);
    if (peOff < 0x40 || peOff + 24 > b.length) return { error: 'PE 头偏移越界（e_lfanew=0x' + peOff.toString(16) + '）' };
    if (b[peOff] !== 0x50 || b[peOff + 1] !== 0x45 || b[peOff + 2] !== 0 || b[peOff + 3] !== 0) return null;
    const machine = rd16(b, peOff + 4, true);
    const nsecRaw = rd16(b, peOff + 6, true);
    const timestamp = rd32(b, peOff + 8, true);
    const ptrSym = rd32(b, peOff + 12, true);
    const numSym = rd32(b, peOff + 16, true);
    const optSize = rd16(b, peOff + 20, true);
    const optOff = peOff + 24;
    if (optOff + 2 > b.length) return { error: 'PE 可选头越界' };
    const magic = rd16(b, optOff, true);
    const is64 = magic === 0x20B;
    const is32 = magic === 0x10B || magic === 0x107;
    if (!is64 && !is32) return { error: '未知 PE 可选头 magic 0x' + magic.toString(16) };
    if (optOff + (is64 ? 112 : 96) > b.length) return { error: 'PE 可选头截断' };
    const entryRva = rd32(b, optOff + 16, true);
    const imageBase = is64 ? rd64(b, optOff + 24, true) : rd32(b, optOff + 28, true);
    const sizeOfImage = rd32(b, optOff + 56, true);
    const subsystem = rd16(b, optOff + 68, true);
    const dllChars = rd16(b, optOff + 70, true);
    const numDirs = Math.min(rd32(b, optOff + (is64 ? 108 : 92), true), 16);
    const dirs = [];
    const ddOff = optOff + (is64 ? 112 : 96);
    for (let i = 0; i < numDirs; i++) {
      const o = ddOff + i * 8;
      if (o + 8 > b.length || o + 8 > optOff + optSize) break;
      dirs.push({ rva: rd32(b, o, true), size: rd32(b, o + 4, true) });
    }
    // COFF 符号表与字符串表（MinGW 的长节名 "/4" 从这里取；覆盖区要排除它）
    let strTabOff = 0, symEnd = 0;
    if (ptrSym && numSym && ptrSym + numSym * 18 + 4 <= b.length) {
      strTabOff = ptrSym + numSym * 18;
      const strSize = rd32(b, strTabOff, true);
      if (strTabOff + strSize <= b.length) symEnd = strTabOff + strSize;
    }
    const secStart = optOff + optSize;
    const sections = [];
    const nsec = Math.min(nsecRaw, MAX_SECTIONS);
    for (let i = 0; i < nsec; i++) {
      const o = secStart + i * 40;
      if (o + 40 > b.length) break;
      let name = readCStr(b, o, 8);
      const lm = /^\/([0-9]+)$/.exec(name);
      if (lm && strTabOff) {
        const no = strTabOff + parseInt(lm[1], 10);
        if (no < b.length) name = readCStr(b, no, 64) || name;
      }
      const vsize = rd32(b, o + 8, true), rva = rd32(b, o + 12, true);
      const rawSize = rd32(b, o + 16, true), rawOffset = rd32(b, o + 20, true);
      const chars = rd32(b, o + 36, true);
      const flags = (chars & 0x40000000 ? 'R' : '-') + (chars & 0x80000000 ? 'W' : '-') + (chars & 0x20000000 ? 'X' : '-');
      sections.push({
        name: name || ('sec_' + i), va: imageBase + rva, rva, vsize, rawOffset, rawSize,
        executable: !!(chars & 0x20000000), writable: !!(chars & 0x80000000), flags, entropy: 0
      });
    }
    const rvaToOff = (rva) => {
      if (!rva) return null;
      for (const s of sections) {
        if (rva >= s.rva && rva < s.rva + Math.max(s.vsize, s.rawSize)) {
          const d = rva - s.rva;
          if (d < s.rawSize) {
            const off = s.rawOffset + d;
            return off < b.length ? off : null;
          }
        }
      }
      return null;
    };

    // 导入表
    const imports = [];
    const impDir = dirs[1];
    if (impDir && impDir.rva) {
      const impOff = rvaToOff(impDir.rva);
      if (impOff != null) {
        for (let i = 0; i < 512 && imports.length < MAX_IMPORTS; i++) {
          const o = impOff + i * 20;
          if (o + 20 > b.length) break;
          const oft = rd32(b, o, true);
          const nameRva = rd32(b, o + 12, true);
          const ft = rd32(b, o + 16, true);
          if (!oft && !nameRva && !ft) break;
          const nameOff = nameRva ? rvaToOff(nameRva) : null;
          const lib = nameOff != null ? (readCStr(b, nameOff, 128) || ('dll_rva_' + nameRva.toString(16))) : ('dll_rva_' + nameRva.toString(16));
          const thunkRva = oft || ft;
          const thunkOff = thunkRva ? rvaToOff(thunkRva) : null;
          if (thunkOff == null) continue;
          const ptr = is64 ? 8 : 4;
          const iatBase = ft || thunkRva;
          for (let k = 0; k < 4096 && imports.length < MAX_IMPORTS; k++) {
            const to = thunkOff + k * ptr;
            if (to + ptr > b.length) break;
            const iatVa = imageBase + iatBase + k * ptr;
            if (is64) {
              const lo = rd32(b, to, true), hi = rd32(b, to + 4, true);
              if (!lo && !hi) break;
              if (hi & 0x80000000) {
                const ord = lo & 0xFFFF;
                imports.push({ library: lib, name: '#' + ord, ordinal: ord, iatVa });
              } else {
                const val = hi * 4294967296 + lo;
                const hno = rvaToOff(val);
                if (hno == null || hno + 2 > b.length) imports.push({ library: lib, name: 'rva_' + val.toString(16), iatVa });
                else imports.push({ library: lib, name: readCStr(b, hno + 2, 256) || ('ord_' + rd16(b, hno, true)), iatVa });
              }
            } else {
              const val = rd32(b, to, true);
              if (!val) break;
              if (val & 0x80000000) {
                const ord = val & 0xFFFF;
                imports.push({ library: lib, name: '#' + ord, ordinal: ord, iatVa });
              } else {
                const hno = rvaToOff(val);
                if (hno == null || hno + 2 > b.length) imports.push({ library: lib, name: 'rva_' + val.toString(16), iatVa });
                else imports.push({ library: lib, name: readCStr(b, hno + 2, 256) || ('ord_' + rd16(b, hno, true)), iatVa });
              }
            }
          }
        }
      }
    }

    // 导出表
    const exports = [];
    const expDir = dirs[0];
    if (expDir && expDir.rva) {
      const eo = rvaToOff(expDir.rva);
      if (eo != null && eo + 40 <= b.length) {
        const base = rd32(b, eo + 16, true);
        const nFuncs = Math.min(rd32(b, eo + 20, true), 65536);
        const nNames = Math.min(rd32(b, eo + 24, true), MAX_EXPORTS);
        const fnOff = rvaToOff(rd32(b, eo + 28, true));
        const nmOff = rvaToOff(rd32(b, eo + 32, true));
        const ordOff = rvaToOff(rd32(b, eo + 36, true));
        for (let i = 0; i < nNames && exports.length < MAX_EXPORTS; i++) {
          if (nmOff == null || ordOff == null || fnOff == null) break;
          if (nmOff + i * 4 + 4 > b.length || ordOff + i * 2 + 2 > b.length) break;
          const nr = rd32(b, nmOff + i * 4, true);
          const oi = rd16(b, ordOff + i * 2, true);
          if (oi >= nFuncs || fnOff + oi * 4 + 4 > b.length) continue;
          const fr = rd32(b, fnOff + oi * 4, true);
          const no = rvaToOff(nr);
          const nm = no != null ? readCStr(b, no, 256) : '';
          const inDir = fr >= expDir.rva && fr < expDir.rva + expDir.size;
          const fwdOff = inDir ? rvaToOff(fr) : null;
          exports.push({
            name: nm || ('ord_' + (base + oi)), ordinal: base + oi, rva: fr,
            va: inDir ? null : imageBase + fr,
            forwarder: inDir ? (fwdOff != null ? readCStr(b, fwdOff, 128) : '') : null
          });
        }
      }
    }

    let maxEnd = Math.max(0x40, Math.min(b.length, optOff + optSize + nsecRaw * 40));
    if (symEnd) maxEnd = Math.max(maxEnd, symEnd);
    for (const s of sections) {
      if (s.rawSize && s.rawOffset + s.rawSize <= b.length) maxEnd = Math.max(maxEnd, s.rawOffset + s.rawSize);
    }
    const overlay = b.length > maxEnd ? { offset: maxEnd, size: b.length - maxEnd } : null;
    const entryOffset = entryRva ? rvaToOff(entryRva) : null;
    const arch = PE_MACHINES[machine] || ('machine-0x' + machine.toString(16));
    const info = {
      ok: true, format: 'PE', formatName: is64 ? 'PE32+ (x64)' : 'PE32',
      bits: is64 ? 64 : 32, arch, endian: 'LE', imageBase,
      entry: { va: entryRva ? imageBase + entryRva : null, rva: entryRva || null, offset: entryOffset },
      sections, imports, exports, overlay,
      dotnet: !!(dirs[14] && dirs[14].rva),
      machine, subsystem, subsystemName: PE_SUBSYSTEM[subsystem] || ('unknown(' + subsystem + ')'),
      timestamp, sizeOfImage, dllCharacteristics: dllChars,
      dirs: dirs.map(d => ({ rva: d.rva, size: d.size }))
    };
    return info;
  }

  // ---------- ELF ----------
  const ELF_MACHINES = { 3: 'x86', 62: 'x64', 40: 'ARM', 183: 'ARM64', 8: 'MIPS', 20: 'PPC', 21: 'PPC64', 243: 'RISC-V', 22: 'S390', 258: 'LoongArch' };
  const ELF_TYPES = { 1: 'REL', 2: 'EXEC', 3: 'DYN', 4: 'CORE' };
  function elfFlags(flags) {
    return (flags & 2 ? 'A' : '-') + (flags & 1 ? 'W' : '-') + (flags & 4 ? 'X' : '-');
  }

  function parseELF(b) {
    if (b.length < 52 || b[0] !== 0x7F || b[1] !== 0x45 || b[2] !== 0x4C || b[3] !== 0x46) return null;
    const cls = b[4], data = b[5];
    if (cls !== 1 && cls !== 2) return { error: 'ELF class ' + cls + ' 不支持' };
    if (data !== 1 && data !== 2) return { error: 'ELF data ' + data + ' 不支持' };
    const is64 = cls === 2, le = data === 1;
    const u16 = o => rd16(b, o, le), u32 = o => rd32(b, o, le), u64 = o => rd64(b, o, le);
    if (b.length < (is64 ? 64 : 52)) return { error: 'ELF 头截断' };
    const eType = u16(16), eMachine = u16(18);
    const eEntry = is64 ? u64(24) : u32(24);
    let phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx;
    if (is64) {
      phoff = u64(32); shoff = u64(40); phentsize = u16(54); phnum = u16(56);
      shentsize = u16(58); shnum = u16(60); shstrndx = u16(62);
    } else {
      phoff = u32(28); shoff = u32(32); phentsize = u16(42); phnum = u16(44);
      shentsize = u16(46); shnum = u16(48); shstrndx = u16(50);
    }
    // 节头
    const rawSh = [];
    if (shoff && shentsize >= (is64 ? 64 : 40)) {
      for (let i = 0; i < Math.min(shnum, MAX_SECTIONS); i++) {
        const o = shoff + i * shentsize;
        if (o + (is64 ? 64 : 40) > b.length) break;
        let r;
        if (is64) {
          r = { index: i, nameOff: u32(o), type: u32(o + 4), flags: u64(o + 8), addr: u64(o + 16),
            offset: u64(o + 24), size: u64(o + 32), link: u32(o + 40), info: u32(o + 44), entsize: u64(o + 56) };
        } else {
          r = { index: i, nameOff: u32(o), type: u32(o + 4), flags: u32(o + 8), addr: u32(o + 12),
            offset: u32(o + 16), size: u32(o + 20), link: u32(o + 24), info: u32(o + 28), entsize: u32(o + 36) };
        }
        rawSh.push(r);
      }
    }
    const shstr = rawSh[shstrndx];
    const sections = [];
    for (const r of rawSh) {
      if (r.index === 0) continue;
      let name = '';
      if (shstr && shstr.offset + shstr.size <= b.length && r.nameOff < shstr.size) name = readCStr(b, shstr.offset + r.nameOff, 128);
      const nobits = r.type === 8;
      sections.push({
        name: name || ('sec_' + r.index), va: r.addr, vsize: r.size,
        rawOffset: r.offset, rawSize: nobits ? 0 : r.size,
        executable: !!(r.flags & 4), writable: !!(r.flags & 1), alloc: !!(r.flags & 2),
        flags: elfFlags(r.flags), entropy: 0, type: r.type, index: r.index,
        link: r.link, info: r.info, entsize: r.entsize, zeroFill: nobits
      });
    }
    // 程序头
    const segments = [];
    if (phoff && phentsize >= (is64 ? 56 : 32)) {
      for (let i = 0; i < Math.min(phnum, MAX_SEGMENTS); i++) {
        const o = phoff + i * phentsize;
        if (o + (is64 ? 56 : 32) > b.length) break;
        let p;
        if (is64) {
          p = { type: u32(o), flags: u32(o + 4), offset: u64(o + 8), va: u64(o + 16),
            filesz: u64(o + 32), memsz: u64(o + 40), align: u64(o + 48) };
        } else {
          p = { type: u32(o), offset: u32(o + 4), va: u32(o + 8), filesz: u32(o + 16),
            memsz: u32(o + 20), flags: u32(o + 24), align: u32(o + 28) };
        }
        p.flagsStr = (p.flags & 4 ? 'R' : '-') + (p.flags & 2 ? 'W' : '-') + (p.flags & 1 ? 'X' : '-');
        segments.push(p);
      }
    }
    // 无节表（UPX 常见）时用 PT_LOAD 合成映射，保证入口/反汇编可定位
    if (!sections.length) {
      let k = 0;
      for (const p of segments) {
        if (p.type !== 1 || !p.filesz) continue;
        sections.push({
          name: 'LOAD' + k++, va: p.va, vsize: p.memsz || p.filesz, rawOffset: p.offset, rawSize: p.filesz,
          executable: !!(p.flags & 1), writable: !!(p.flags & 2), flags: p.flagsStr, entropy: 0, synthesized: true
        });
      }
    }
    // 动态符号（导入/导出）
    const imports = [], exports = [];
    let symSec = rawSh.find(r => r.type === 11);
    if (!symSec) symSec = rawSh.find(r => r.type === 2);
    if (symSec && symSec.entsize) {
      const strSec = rawSh[symSec.link];
      const ent = symSec.entsize;
      const count = Math.min(Math.floor(symSec.size / ent), MAX_SYM);
      for (let i = 1; i < count && (imports.length < MAX_IMPORTS || exports.length < MAX_EXPORTS); i++) {
        const o = symSec.offset + i * ent;
        if (o + ent > b.length) break;
        let nameOff, infoB, shndx, value;
        if (is64) { nameOff = u32(o); infoB = b[o + 4]; shndx = u16(o + 6); value = u64(o + 8); }
        else { nameOff = u32(o); value = u32(o + 4); infoB = b[o + 12]; shndx = u16(o + 14); }
        if (!nameOff) continue;
        let name = '';
        if (strSec && strSec.offset + strSec.size <= b.length && nameOff < strSec.size) name = readCStr(b, strSec.offset + nameOff, 256);
        if (!name) continue;
        const bind = infoB >> 4;
        if (shndx === 0) {
          if (imports.length < MAX_IMPORTS) imports.push({ library: '', name, iatVa: null });
        } else if ((bind === 1 || bind === 2) && value) {
          if (exports.length < MAX_EXPORTS) exports.push({ name, va: value, ordinal: null });
        }
      }
    }
    let maxEnd = is64 ? 64 : 52;
    for (const s of sections) if (s.rawSize && s.rawOffset + s.rawSize <= b.length) maxEnd = Math.max(maxEnd, s.rawOffset + s.rawSize);
    for (const p of segments) if (p.filesz && p.offset + p.filesz <= b.length) maxEnd = Math.max(maxEnd, p.offset + p.filesz);
    if (shoff && shentsize) {
      const shend = shoff + rawSh.length * shentsize;
      if (shend <= b.length) maxEnd = Math.max(maxEnd, shend);
    }
    if (phoff && phentsize) {
      const phend = phoff + segments.length * phentsize;
      if (phend <= b.length) maxEnd = Math.max(maxEnd, phend);
    }
    const overlay = b.length > maxEnd ? { offset: maxEnd, size: b.length - maxEnd } : null;
    let entryOffset = eEntry ? vaToOffset(sections, eEntry) : null;
    if (entryOffset == null && eEntry) {
      for (const p of segments) {
        if (p.type === 1 && p.filesz && eEntry >= p.va && eEntry < p.va + p.filesz) { entryOffset = p.offset + (eEntry - p.va); break; }
      }
    }
    const arch = ELF_MACHINES[eMachine] || ('machine-' + eMachine);
    return {
      ok: true, format: 'ELF', formatName: 'ELF' + (is64 ? '64' : '32') + ' ' + (le ? 'LE' : 'BE') + ' ' + (ELF_TYPES[eType] || ('type' + eType)),
      bits: is64 ? 64 : 32, arch, endian: le ? 'LE' : 'BE', imageBase: null,
      entry: { va: eEntry || null, rva: null, offset: entryOffset },
      sections, segments, imports, exports, overlay,
      dotnet: false, eType, eMachine,
      dynsymCount: symSec ? Math.floor(symSec.size / (symSec.entsize || 1)) : 0
    };
  }

  // ---------- Mach-O ----------
  const MACHO_CPUS = { 7: 'x86', 0x01000007: 'x64', 12: 'ARM', 0x0100000C: 'ARM64', 18: 'PPC', 0x01000012: 'PPC64' };
  const MACHO_FILETYPES = { 1: 'OBJECT', 2: 'EXECUTE', 3: 'FIXED_VM_LIBRARY', 4: 'CORE', 5: 'PRELOAD', 6: 'DYLIB', 7: 'DYLINKER', 8: 'BUNDLE', 9: 'DYLIB_STUB', 10: 'DSYM', 11: 'KEXT_BUNDLE' };

  function machoKind(b) {
    if (b.length < 4) return null;
    const b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3];
    if (b0 === 0xCF && b1 === 0xFA && b2 === 0xED && b3 === 0xFE) return { kind: 'thin', le: true, is64: true };
    if (b0 === 0xCE && b1 === 0xFA && b2 === 0xED && b3 === 0xFE) return { kind: 'thin', le: true, is64: false };
    if (b0 === 0xFE && b1 === 0xED && b2 === 0xFA && b3 === 0xCF) return { kind: 'thin', le: false, is64: true };
    if (b0 === 0xFE && b1 === 0xED && b2 === 0xFA && b3 === 0xCE) return { kind: 'thin', le: false, is64: false };
    if (b0 === 0xCA && b1 === 0xFE && b2 === 0xBA && b3 === 0xBE) return { kind: 'fat', is64fat: false };
    if (b0 === 0xBE && b1 === 0xBA && b2 === 0xFE && b3 === 0xCA) return { kind: 'fat', is64fat: false };
    if (b0 === 0xCA && b1 === 0xFE && b2 === 0xBA && b3 === 0xBF) return { kind: 'fat', is64fat: true };
    if (b0 === 0xBF && b1 === 0xBA && b2 === 0xFE && b3 === 0xCA) return { kind: 'fat', is64fat: true };
    return null;
  }

  function parseMachOThin(b, shift) {
    const mk = machoKind(b);
    if (!mk || mk.kind !== 'thin') return { error: '不是 Mach-O thin 二进制' };
    const le = mk.le, is64 = mk.is64;
    if (b.length < (is64 ? 32 : 28)) return { error: 'Mach-O 头截断' };
    const u16 = o => rd16(b, o, le), u32 = o => rd32(b, o, le), u64 = o => rd64(b, o, le);
    const cputype = u32(4), cpusubtype = u32(8), filetype = u32(12), ncmds = u32(16), sizeofcmds = u32(20);
    let p = is64 ? 32 : 28;
    const cmdsEnd = Math.min(p + sizeofcmds, b.length);
    const sections = [], segments = [];
    let entry = { va: null, offset: null };
    let textSeg = null, symtab = null;
    for (let i = 0; i < ncmds && i < 1024 && p + 8 <= cmdsEnd; i++) {
      const cmd = u32(p), cmdsize = u32(p + 4);
      if (cmdsize < 8 || p + cmdsize > cmdsEnd) break;
      if (cmd === 0x19 || cmd === 0x1) {
        const seg64 = cmd === 0x19;
        const segname = readCStr(b, p + 8, 16);
        const vmaddr = seg64 ? u64(p + 24) : u32(p + 24);
        const vmsize = seg64 ? u64(p + 32) : u32(p + 28);
        const fileoff = seg64 ? u64(p + 40) : u32(p + 32);
        const filesize = seg64 ? u64(p + 48) : u32(p + 36);
        const nsects = u32(p + (seg64 ? 64 : 48));
        const seg = { name: segname, va: vmaddr, vsize: vmsize, rawOffset: fileoff, rawSize: filesize, flags: 'seg' };
        if (segname === '__TEXT') textSeg = seg;
        segments.push(seg);
        let q = p + (seg64 ? 72 : 56);
        const ssz = seg64 ? 80 : 68;
        for (let k = 0; k < nsects && k < 256; k++) {
          const so = q + k * ssz;
          if (so + ssz > p + cmdsize) break;
          const sectname = readCStr(b, so, 16), sseg = readCStr(b, so + 16, 16);
          const addr = seg64 ? u64(so + 32) : u32(so + 32);
          const size = seg64 ? u64(so + 40) : u32(so + 36);
          const offset = seg64 ? u32(so + 48) : u32(so + 40);
          const sflags = u32(so + (seg64 ? 64 : 56));
          const ft = sflags & 0xff;
          const zerofill = ft === 0x1 || ft === 0xc || ft === 0x12;
          const exec = !!(sflags & 0x80000000) || !!(sflags & 0x400) || (sseg === '__TEXT' && sectname === '__text');
          sections.push({
            name: (sseg ? sseg + ',' : '') + sectname, va: addr, vsize: size,
            rawOffset: offset + shift, rawSize: zerofill ? 0 : size,
            executable: exec, writable: false, flags: exec ? 'R-X' : 'R--', entropy: 0
          });
        }
        if (segname === '__TEXT') seg.rawOffset = fileoff + shift;
      } else if (cmd === 0x80000028 && cmdsize >= 24) {
        const entryoff = u64(p + 8);
        const baseOff = textSeg ? (textSeg.rawOffset - shift) : 0;
        const baseVa = textSeg ? textSeg.va : 0;
        entry = { offset: shift + baseOff + entryoff, va: baseVa + entryoff };
      } else if (cmd === 0x5 && cmdsize >= 16) {
        const flavor = u32(p + 8), count = u32(p + 12);
        if (cputype === 0x01000007 && flavor === 4 && count >= 42 && p + 16 + 16 * 8 + 8 <= p + cmdsize) {
          entry = { va: u64(p + 16 + 16 * 8), offset: null };
        }
      } else if (cmd === 0x2 && cmdsize >= 24) {
        symtab = { symoff: u32(p + 8), nsyms: u32(p + 12), stroff: u32(p + 16), strsize: u32(p + 20) };
      }
      p += cmdsize;
    }
    const imports = [], exports = [];
    if (symtab && symtab.symoff + symtab.nsyms * (is64 ? 16 : 12) <= b.length && symtab.stroff + symtab.strsize <= b.length) {
      const ent = is64 ? 16 : 12;
      const maxN = Math.min(symtab.nsyms, MAX_SYM);
      for (let i = 0; i < maxN && (imports.length < MAX_IMPORTS || exports.length < MAX_EXPORTS); i++) {
        const o = symtab.symoff + i * ent;
        const n_strx = u32(o);
        if (!n_strx) continue;
        const n_type = b[o + 4];
        const n_desc = u16(o + 6);
        void n_desc;
        const n_value = is64 ? u64(o + 8) : u32(o + 8);
        if (n_type & 0xE0) continue; // N_STAB
        if (!(symtab.stroff + n_strx < b.length)) continue;
        const name = readCStr(b, symtab.stroff + n_strx, 256);
        if (!name) continue;
        const type = n_type & 0x0E, ext = n_type & 0x01;
        if (type === 0x0) {
          if (imports.length < MAX_IMPORTS) imports.push({ library: '', name, iatVa: null });
        } else if (type === 0x0E && ext && n_value) {
          if (exports.length < MAX_EXPORTS) exports.push({ name, va: n_value, ordinal: null });
        }
      }
    }
    let maxEnd = 0;
    for (const s of sections) if (s.rawSize && s.rawOffset + s.rawSize <= b.length + shift) maxEnd = Math.max(maxEnd, s.rawOffset + s.rawSize);
    for (const s of segments) if (s.rawSize && s.rawOffset + s.rawSize <= b.length + shift) maxEnd = Math.max(maxEnd, s.rawOffset + s.rawSize);
    if (cmdsEnd + shift <= b.length + shift) maxEnd = Math.max(maxEnd, cmdsEnd + shift);
    const totalLen = b.length + shift;
    const overlay = !shift && totalLen > maxEnd ? { offset: maxEnd, size: totalLen - maxEnd } : null;
    const arch = MACHO_CPUS[cputype] || ('cpu-0x' + cputype.toString(16));
    return {
      ok: true, format: 'Mach-O', formatName: 'Mach-O ' + (is64 ? '64' : '32') + ' ' + (le ? 'LE' : 'BE'),
      bits: is64 ? 64 : 32, arch, endian: le ? 'LE' : 'BE', imageBase: null,
      entry, sections, segments, imports, exports, overlay,
      dotnet: false, cputype, cpusubtype, filetype, filetypeName: MACHO_FILETYPES[filetype] || ('type' + filetype),
      ncmds
    };
  }

  function parseMachO(b) {
    const mk = machoKind(b);
    if (!mk) return null;
    if (mk.kind === 'thin') return parseMachOThin(b, 0);
    if (b.length < 8) return { error: 'fat 头截断' };
    const nfat = Math.min(rd32(b, 4, false), 64);
    const entSize = mk.is64fat ? 32 : 20;
    const slices = [];
    for (let i = 0; i < nfat; i++) {
      const o = 8 + i * entSize;
      if (o + entSize > b.length) break;
      slices.push({
        cputype: rd32(b, o, false),
        cpusubtype: rd32(b, o + 4, false),
        offset: mk.is64fat ? rd64(b, o + 8, false) : rd32(b, o + 8, false),
        size: mk.is64fat ? rd64(b, o + 16, false) : rd32(b, o + 12, false)
      });
    }
    let pick = -1;
    for (let i = 0; i < slices.length; i++) {
      const s = slices[i];
      if (s.offset + s.size <= b.length && s.size > 0) { pick = i; break; }
    }
    if (pick < 0) return { error: 'fat 里没有可读的架构切片' };
    const sl = slices[pick];
    const info = parseMachOThin(b.subarray(sl.offset, sl.offset + sl.size), sl.offset);
    if (info && info.ok) {
      info.fat = { count: slices.length, index: pick, slices: slices.map(s => ({ cputype: s.cputype, arch: MACHO_CPUS[s.cputype] || ('0x' + s.cputype.toString(16)), offset: s.offset, size: s.size })) };
    }
    return info;
  }

  // ---------- 汇总结论 ----------
  function buildSummary(info) {
    const rows = [];
    const entry = info.entry || {};
    let entryText = '未知';
    if (entry.va != null) {
      entryText = 'VA 0x' + entry.va.toString(16);
      if (entry.rva != null) entryText += ' · RVA 0x' + entry.rva.toString(16);
      if (entry.offset != null) entryText += ' · 文件 0x' + entry.offset.toString(16);
      else entryText += ' · 文件偏移不可用';
    } else if (entry.offset != null) {
      entryText = '文件 0x' + entry.offset.toString(16);
    }
    rows.push({ k: '格式', v: info.formatName || info.format });
    rows.push({ k: '架构', v: (info.arch || '?') + ' · ' + info.bits + ' 位 · ' + info.endian });
    rows.push({ k: '入口点', v: entryText });
    if (info.imageBase != null) rows.push({ k: '映像基址', v: '0x' + info.imageBase.toString(16) });
    rows.push({ k: '节 / 段', v: info.sections.length + ' 节' + (info.segments && info.segments.length ? ' · ' + info.segments.length + ' 段' : '') });
    if (info.format === 'PE') {
      rows.push({ k: '子系统', v: info.subsystemName });
      rows.push({ k: '时间戳', v: info.timestamp ? new Date(info.timestamp * 1000).toISOString().replace('T', ' ').slice(0, 19) : '0' });
    }
    if (info.format === 'ELF') rows.push({ k: 'ELF 类型', v: ELF_TYPES[info.eType] || ('type' + info.eType) });
    if (info.format === 'Mach-O') {
      rows.push({ k: 'filetype', v: info.filetypeName || String(info.filetype) });
      if (info.fat) rows.push({ k: 'Fat', v: info.fat.count + ' 个切片（展示第 ' + (info.fat.index + 1) + ' 个：' + info.fat.slices[info.fat.index].arch + '）' });
    }
    rows.push({ k: '导入 / 导出', v: (info.imports ? info.imports.length : 0) + ' 导入 · ' + (info.exports ? info.exports.length : 0) + ' 导出' });
    rows.push({ k: '字符串', v: (info.stringsTotal || 0) + ' 条' + (info.stringsTruncated ? '（仅显示前 ' + info.strings.length + ' 条）' : '') });
    if (info.overlay) rows.push({ k: 'Overlay', v: '0x' + info.overlay.offset.toString(16) + ' 起 ' + info.overlay.size + ' 字节' });
    else rows.push({ k: 'Overlay', v: '无' });
    if (info.dotnet) rows.push({ k: '.NET', v: '是（CLR 头）——建议用 dnSpy / ILSpy' });
    const pk = info.packer || {};
    const upx = pk.upx || {};
    const packNames = [];
    if (upx.detected) packNames.push(upx.standard ? ('UPX ' + (upx.version || '')) : (upx.repairable ? 'UPX（疑似魔改，可修复）' : 'UPX（疑似魔改）'));
    for (const o of pk.others || []) packNames.push(o.name + '（疑似）');
    rows.push({ k: '壳', v: packNames.length ? packNames.join(' / ') : '未发现' });
    rows.push({ k: '编译器', v: info.compilers && info.compilers.length ? info.compilers.join(' / ') : '未识别' });
    return rows;
  }

  function finalizeInfo(info, b) {
    for (const s of info.sections) s.entropy = countEntropy(b, s.rawOffset, s.rawSize);
    const st = scanStrings(b, info.sections);
    info.strings = st.strings;
    info.stringsTotal = st.total;
    info.stringsTruncated = st.truncated;
    const upx = detectUpx(b, info.sections, info.strings, info.format);
    const others = detectOtherPackers(info);
    info.packer = { upx, others };
    info.compilers = detectCompilers(info, b);
    info.summary = buildSummary(info);
    return info;
  }

  function reInspect(input) {
    let b;
    try { b = toU8(input); } catch (e) { return { ok: false, error: '输入不是字节数组' }; }
    if (!b.length) return { ok: false, error: '空文件' };
    let info = null;
    try {
      if (b.length >= 2 && b[0] === 0x4D && b[1] === 0x5A) {
        info = parsePE(b);
        if (!info) return { ok: false, error: 'MZ 头但 PE 签名不成立' };
      } else if (b.length >= 4 && b[0] === 0x7F && b[1] === 0x45 && b[2] === 0x4C && b[3] === 0x46) {
        info = parseELF(b);
      } else if (machoKind(b)) {
        info = parseMachO(b);
      }
    } catch (e) {
      return { ok: false, error: '解析出错：' + (e && e.message || e) };
    }
    if (!info) return { ok: false, error: '不是 PE / ELF / Mach-O 可执行文件' };
    if (info.error) return { ok: false, error: info.error };
    try {
      finalizeInfo(info, b);
    } catch (e) {
      return { ok: false, error: '解析出错：' + (e && e.message || e) };
    }
    return info;
  }

  // ======================================================================
  // x86 / x86-64 反汇编（常用指令子集，线性扫描；未知字节输出 db）
  // ======================================================================
  const REG8 = ['al', 'cl', 'dl', 'bl', 'ah', 'ch', 'dh', 'bh'];
  const REG8R = ['al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil'];
  const REG16 = ['ax', 'cx', 'dx', 'bx', 'sp', 'bp', 'si', 'di'];
  const REG32 = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi'];
  const REG64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'];
  const PTR_NAME = { 8: 'byte ptr', 16: 'word ptr', 32: 'dword ptr', 64: 'qword ptr', 128: 'xmmword ptr' };
  const CC = ['o', 'no', 'b', 'ae', 'e', 'ne', 'be', 'a', 's', 'ns', 'p', 'np', 'l', 'ge', 'le', 'g'];
  const ALU = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];
  const SHIFT = ['rol', 'ror', 'rcl', 'rcr', 'shl', 'shr', 'sal', 'sar'];
  const SHORT = { short: true };
  const UNKNOWN = { unknown: true };

  function regName(idx, size, rex) {
    if (size === 128) return 'xmm' + idx;
    if (idx >= 8) {
      if (size === 8) return 'r' + idx + 'b';
      if (size === 16) return 'r' + idx + 'w';
      if (size === 32) return 'r' + idx + 'd';
      return 'r' + idx;
    }
    const i = idx & 7;
    if (size === 8) return rex ? REG8R[i] : REG8[i];
    if (size === 16) return REG16[i];
    if (size === 32) return REG32[i];
    return REG64[i];
  }

  function decodeOne(b, pos, addr, mode64) {
    const start = pos;
    let p = pos;
    let opsize = false, addrsize = false, rex = 0, rexPresent = false;
    let segPrefix = '', repPrefix = '', lock = false;
    for (let guard = 0; guard < 8 && p < b.length; guard++) {
      const c = b[p];
      if (c === 0x66) { opsize = true; p++; continue; }
      if (c === 0x67) { addrsize = true; p++; continue; }
      if (c === 0xF0) { lock = true; p++; continue; }
      if (c === 0xF2) { repPrefix = 'repne'; p++; continue; }
      if (c === 0xF3) { repPrefix = 'rep'; p++; continue; }
      if (c === 0x2E || c === 0x36 || c === 0x3E || c === 0x26) { p++; continue; }
      if (c === 0x64) { segPrefix = 'fs'; p++; continue; }
      if (c === 0x65) { segPrefix = 'gs'; p++; continue; }
      if (mode64 && c >= 0x40 && c <= 0x4F) { rex = c; rexPresent = true; p++; continue; }
      break;
    }
    if (p >= b.length) return null;
    const rexW = !!(rex & 8), rexR = !!(rex & 4), rexX = !!(rex & 2), rexB = !!(rex & 1);
    const opsz = rexW ? 64 : (opsize ? 16 : 32);
    const stackSz = mode64 ? (opsize ? 16 : 64) : (opsize ? 16 : 32);
    const memRefs = [];
    let prefixOut = '';

    function u8() { if (p >= b.length) throw SHORT; return b[p++]; }
    function u16() { if (p + 2 > b.length) throw SHORT; const v = b[p] | (b[p + 1] << 8); p += 2; return v; }
    function u32() {
      if (p + 4 > b.length) throw SHORT;
      const v = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
      p += 4; return v;
    }
    function s8() { const v = u8(); return v & 0x80 ? v - 256 : v; }
    function s32() { const v = u32(); return v & 0x80000000 ? v - 4294967296 : v; }
    function u64i() { const lo = u32(), hi = u32(); return hi * 4294967296 + lo; }
    function u64Hex() {
      const lo = u32(), hi = u32();
      return '0x' + (hi ? hi.toString(16) + (lo >>> 0).toString(16).padStart(8, '0') : lo.toString(16));
    }
    function fnHex(n) { return '0x' + n.toString(16); }
    function fnHex32(n) { return '0x' + (n >>> 0).toString(16); }
    function immOps() { return opsz === 16 ? u16() : u32(); }
    function immExact(sz) { if (sz === 8) return u8(); if (sz === 16) return u16(); if (sz === 32) return u32(); return u64i(); }

    function modrm(rmSize, regSize, ptr) {
      const m = u8();
      const mod = m >> 6;
      const digit = (m >> 3) & 7;
      const regIdx = digit | (rexR ? 8 : 0);
      const rmLow = m & 7;
      const regText = regName(regIdx, regSize, rexPresent);
      if (mod === 3) {
        const rmIdx = rmLow | (rexB ? 8 : 0);
        return { mod, digit, reg: regIdx, rm: rmIdx, isMem: false, regText, rmText: regName(rmIdx, rmSize, rexPresent), memInfo: null };
      }
      const addrSize = (mode64 && addrsize) ? 32 : (mode64 ? 64 : 32);
      let base = -1, index = -1, scale = 1, disp = 0, dispAbs = null, rip = false;
      if (rmLow === 4) {
        const sib = u8();
        scale = 1 << (sib >> 6);
        const idxLow = (sib >> 3) & 7, baseLow = sib & 7;
        if (idxLow !== 4 || rexX) index = idxLow | (rexX ? 8 : 0);
        if (mod === 0 && baseLow === 5) dispAbs = u32();
        else base = baseLow | (rexB ? 8 : 0);
      } else if (mod === 0 && rmLow === 5) {
        if (mode64) { rip = true; disp = s32(); }
        else dispAbs = u32();
      } else {
        base = rmLow | (rexB ? 8 : 0);
      }
      if (mod === 1) disp = s8();
      else if (mod === 2) disp = s32();
      const fmtReg = (i) => regName(i, addrSize, rexPresent);
      const dsfx = d => (d > 0 ? '+0x' + d.toString(16) : d < 0 ? '-0x' + (-d).toString(16) : '');
      let inner = '';
      if (rip) inner = 'rip' + dsfx(disp);
      else {
        const parts = [];
        if (base >= 0) parts.push(fmtReg(base));
        if (index >= 0) parts.push((parts.length ? '+' : '') + fmtReg(index) + (scale > 1 ? '*' + scale : ''));
        if (dispAbs != null) parts.push((parts.length ? '+' : '') + '0x' + dispAbs.toString(16));
        else if (disp) parts.push(dsfx(disp));
        inner = parts.join('') || '0';
      }
      const memInfo = { rip, ripDisp: rip ? disp : null, memAddr: dispAbs != null ? dispAbs : null, text: '' };
      const memText = (ptr ? ptr + ' ' : '') + (segPrefix ? segPrefix + ':' : '') + '[' + inner + ']';
      memInfo.text = memText;
      memRefs.push(memInfo);
      return { mod, digit, reg: regIdx, rm: -1, isMem: true, regText, rmText: memText, memInfo };
    }

    let mnem = '', operands = '', target = null, memSel = null;

    try {
      const op = u8();
      if (op <= 0x3D && (op & 7) <= 5) {
        const ai = op >> 3, k = op & 7;
        mnem = ALU[ai];
        if (k === 0 || k === 1) {
          const sz = (k === 0) ? 8 : opsz;
          const m = modrm(sz, sz, PTR_NAME[sz]);
          operands = m.rmText + ', ' + m.regText; memSel = m.memInfo;
        } else if (k === 2 || k === 3) {
          const sz = (k === 2) ? 8 : opsz;
          const m = modrm(sz, sz, PTR_NAME[sz]);
          operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
        } else if (k === 4) {
          operands = 'al, ' + fnHex(u8());
        } else {
          operands = regName(0, opsz, rexPresent) + ', ' + fnHex(immOps());
        }
      } else if (op >= 0x50 && op <= 0x57) {
        mnem = 'push'; operands = regName((op - 0x50) | (rexB ? 8 : 0), stackSz, rexPresent);
      } else if (op >= 0x58 && op <= 0x5F) {
        mnem = 'pop'; operands = regName((op - 0x58) | (rexB ? 8 : 0), stackSz, rexPresent);
      } else if (op === 0x63 && mode64) {
        mnem = 'movsxd';
        const m = modrm(32, opsz, 'dword ptr');
        operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
      } else if (op === 0x68) {
        mnem = 'push'; operands = fnHex(s32() >>> 0);
      } else if (op === 0x6A) {
        mnem = 'push'; operands = fnHex(s8() & 0xFF);
      } else if (op === 0x69 || op === 0x6B) {
        mnem = 'imul';
        const m = modrm(opsz, opsz, PTR_NAME[opsz]);
        const imm = op === 0x69 ? immOps() : u8();
        operands = m.regText + ', ' + m.rmText + ', ' + fnHex(imm); memSel = m.memInfo;
      } else if (op >= 0x70 && op <= 0x7F) {
        const rel = s8();
        target = addr + (p - start) + rel;
        mnem = 'j' + CC[op - 0x70]; operands = fnHex(target);
      } else if (op === 0x80 || op === 0x81 || op === 0x83) {
        const sz = op === 0x80 ? 8 : opsz;
        const m = modrm(sz, sz, PTR_NAME[sz]);
        const imm = op === 0x81 ? immOps() : u8();
        mnem = ALU[m.digit]; operands = m.rmText + ', ' + fnHex(imm); memSel = m.memInfo;
      } else if (op === 0x84 || op === 0x85) {
        const sz = op === 0x84 ? 8 : opsz;
        const m = modrm(sz, sz, PTR_NAME[sz]);
        mnem = 'test'; operands = m.rmText + ', ' + m.regText; memSel = m.memInfo;
      } else if (op === 0x86 || op === 0x87) {
        const sz = op === 0x86 ? 8 : opsz;
        const m = modrm(sz, sz, PTR_NAME[sz]);
        mnem = 'xchg'; operands = m.rmText + ', ' + m.regText; memSel = m.memInfo;
      } else if (op === 0x88 || op === 0x8A) {
        const m = modrm(8, 8, 'byte ptr');
        mnem = 'mov';
        operands = op === 0x88 ? (m.rmText + ', ' + m.regText) : (m.regText + ', ' + m.rmText);
        memSel = m.memInfo;
      } else if (op === 0x89 || op === 0x8B) {
        const m = modrm(opsz, opsz, PTR_NAME[opsz]);
        mnem = 'mov';
        operands = op === 0x89 ? (m.rmText + ', ' + m.regText) : (m.regText + ', ' + m.rmText);
        memSel = m.memInfo;
      } else if (op === 0x8D) {
        const m = modrm(opsz, opsz, null);
        mnem = 'lea'; operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
      } else if (op === 0x8F) {
        const m = modrm(stackSz, 0, PTR_NAME[stackSz]);
        if (m.digit !== 0) throw UNKNOWN;
        mnem = 'pop'; operands = m.rmText; memSel = m.memInfo;
      } else if (op >= 0x90 && op <= 0x97) {
        if (op === 0x90 && !rexB) {
          mnem = repPrefix === 'rep' ? 'pause' : 'nop';
        } else {
          mnem = 'xchg';
          const sz = opsize ? 16 : (mode64 ? 64 : 32);
          operands = regName(0, sz, rexPresent) + ', ' + regName((op - 0x90) | (rexB ? 8 : 0), sz, rexPresent);
        }
      } else if (op === 0x98) {
        mnem = opsz === 16 ? 'cbw' : opsz === 64 ? 'cdqe' : 'cwde';
      } else if (op === 0x99) {
        mnem = opsz === 16 ? 'cwd' : opsz === 64 ? 'cqo' : 'cdq';
      } else if (op === 0x9C) mnem = opsize ? 'pushfw' : (mode64 ? 'pushfq' : 'pushfd');
      else if (op === 0x9D) mnem = opsize ? 'popfw' : (mode64 ? 'popfq' : 'popfd');
      else if (op === 0x9E) mnem = 'sahf';
      else if (op === 0x9F) mnem = 'lahf';
      else if (op >= 0xA0 && op <= 0xA3) {
        const a = (mode64 && !addrsize) ? u64i() : u32();
        const sz = (op === 0xA0 || op === 0xA2) ? 8 : opsz;
        const acc = regName(0, sz, rexPresent);
        const mem = '[' + fnHex(a) + ']';
        mnem = 'mov';
        operands = (op === 0xA0 || op === 0xA1) ? (acc + ', ' + mem) : (mem + ', ' + acc);
        memSel = { memAddr: a };
      } else if (op >= 0xA4 && op <= 0xAF && op !== 0xA8 && op !== 0xA9) {
        const suffix = opsz === 8 ? 'b' : opsz === 16 ? 'w' : opsz === 64 ? 'q' : 'd';
        const sz = (op === 0xA4 || op === 0xA6 || op === 0xAA || op === 0xAC || op === 0xAE) ? 8 : opsz;
        const sfx = sz === 8 ? 'b' : sz === 16 ? 'w' : sz === 64 ? 'q' : 'd';
        const nameMap = { 0xA4: 'movs', 0xA5: 'movs', 0xA6: 'cmps', 0xA7: 'cmps', 0xAA: 'stos', 0xAB: 'stos',
          0xAC: 'lods', 0xAD: 'lods', 0xAE: 'scas', 0xAF: 'scas' };
        mnem = (nameMap[op] || 'movs') + sfx;
        void suffix;
        if (repPrefix === 'rep') prefixOut = 'rep ';
        else if (repPrefix === 'repne') prefixOut = (op === 0xA6 || op === 0xA7 || op === 0xAE || op === 0xAF) ? 'repne ' : 'repne ';
      } else if (op === 0xA8) {
        mnem = 'test'; operands = 'al, ' + fnHex(u8());
      } else if (op === 0xA9) {
        mnem = 'test'; operands = regName(0, opsz, rexPresent) + ', ' + fnHex(immOps());
      } else if (op >= 0xB0 && op <= 0xB7) {
        mnem = 'mov';
        operands = regName((op - 0xB0) | (rexB ? 8 : 0), 8, rexPresent) + ', ' + fnHex(u8());
      } else if (op >= 0xB8 && op <= 0xBF) {
        mnem = 'mov';
        const r = regName((op - 0xB8) | (rexB ? 8 : 0), opsz, rexPresent);
        operands = r + ', ' + (opsz === 64 ? u64Hex() : fnHex(immExact(opsz)));
      } else if (op === 0xC0 || op === 0xC1) {
        const sz = op === 0xC0 ? 8 : opsz;
        const m = modrm(sz, sz, PTR_NAME[sz]);
        const imm = u8();
        mnem = SHIFT[m.digit] || 'shl'; operands = m.rmText + ', ' + fnHex(imm); memSel = m.memInfo;
      } else if (op === 0xC2) { mnem = 'ret'; operands = fnHex(u16()); }
      else if (op === 0xC3) mnem = 'ret';
      else if (op === 0xCB) mnem = 'retf';
      else if (op === 0xCA) { mnem = 'retf'; operands = fnHex(u16()); }
      else if (op === 0xC6 || op === 0xC7) {
        const sz = op === 0xC6 ? 8 : opsz;
        const m = modrm(sz, 0, PTR_NAME[sz]);
        if (m.digit !== 0) throw UNKNOWN;
        const imm = op === 0xC6 ? u8() : immOps();
        mnem = 'mov'; operands = m.rmText + ', ' + fnHex(imm); memSel = m.memInfo;
      } else if (op === 0xC9) mnem = 'leave';
      else if (op === 0xCC) mnem = 'int3';
      else if (op === 0xCD) { mnem = 'int'; operands = fnHex(u8()); }
      else if (op === 0xD0 || op === 0xD1 || op === 0xD2 || op === 0xD3) {
        const sz = (op === 0xD0 || op === 0xD2) ? 8 : opsz;
        const m = modrm(sz, sz, PTR_NAME[sz]);
        mnem = SHIFT[m.digit] || 'shl';
        operands = m.rmText + ', ' + ((op === 0xD0 || op === 0xD1) ? '1' : 'cl');
        memSel = m.memInfo;
      } else if (op === 0xE0 || op === 0xE1 || op === 0xE2 || op === 0xE3) {
        const rel = s8();
        target = addr + (p - start) + rel;
        mnem = op === 0xE0 ? 'loopne' : op === 0xE1 ? 'loope' : op === 0xE2 ? 'loop' : (mode64 ? (addrsize ? 'jecxz' : 'jrcxz') : 'jecxz');
        operands = fnHex(target);
      } else if (op === 0xE8 || op === 0xE9) {
        const rel = s32();
        target = addr + (p - start) + rel;
        mnem = op === 0xE8 ? 'call' : 'jmp'; operands = fnHex(target);
      } else if (op === 0xEB) {
        const rel = s8();
        target = addr + (p - start) + rel;
        mnem = 'jmp'; operands = fnHex(target);
      } else if (op === 0xF4) mnem = 'hlt';
      else if (op === 0xF5) mnem = 'cmc';
      else if (op === 0xF8) mnem = 'clc';
      else if (op === 0xF9) mnem = 'stc';
      else if (op === 0xFA) mnem = 'cli';
      else if (op === 0xFB) mnem = 'sti';
      else if (op === 0xFC) mnem = 'cld';
      else if (op === 0xFD) mnem = 'std';
      else if (op === 0xF6 || op === 0xF7) {
        const sz = op === 0xF6 ? 8 : opsz;
        const m = modrm(sz, sz, PTR_NAME[sz]);
        if (m.digit === 0 || m.digit === 1) {
          mnem = 'test'; const imm = op === 0xF6 ? u8() : immOps();
          operands = m.rmText + ', ' + fnHex(imm);
        } else {
          mnem = ['test', 'test', 'not', 'neg', 'mul', 'imul', 'div', 'idiv'][m.digit];
          operands = m.rmText;
        }
        memSel = m.memInfo;
      } else if (op === 0xFE) {
        const m = modrm(8, 8, 'byte ptr');
        mnem = m.digit === 0 ? 'inc' : m.digit === 1 ? 'dec' : null;
        if (!mnem) throw UNKNOWN;
        operands = m.rmText; memSel = m.memInfo;
      } else if (op === 0xFF) {
        const raw = b[p] || 0;
        const digit = (raw >> 3) & 7;
        const sz = (mode64 && (digit === 2 || digit === 4 || digit === 6)) ? stackSz : opsz;
        const m = modrm(sz, 0, PTR_NAME[sz]);
        const names = ['inc', 'dec', 'call', 'call far', 'jmp', 'jmp far', 'push', null];
        mnem = names[m.digit];
        if (!mnem) throw UNKNOWN;
        operands = m.rmText; memSel = m.memInfo;
      } else if (op === 0x0F) {
        const op2 = u8();
        if (op2 >= 0x80 && op2 <= 0x8F) {
          const rel = s32();
          target = addr + (p - start) + rel;
          mnem = 'j' + CC[op2 - 0x80]; operands = fnHex(target);
        } else if (op2 === 0x1F) {
          modrm(opsz, 0, null); mnem = 'nop';
        } else if (op2 === 0x1E && repPrefix === 'rep') {
          const b3 = u8();
          if (b3 === 0xFA) mnem = 'endbr64';
          else if (b3 === 0xFB) mnem = 'endbr32';
          else throw UNKNOWN;
        } else if (op2 === 0x0B) mnem = 'ud2';
        else if (op2 === 0x05) mnem = 'syscall';
        else if (op2 === 0x34) mnem = 'sysenter';
        else if (op2 === 0x31) mnem = 'rdtsc';
        else if (op2 === 0xA2) mnem = 'cpuid';
        else if (op2 >= 0xC8 && op2 <= 0xCF) {
          mnem = 'bswap'; operands = regName((op2 - 0xC8) | (rexB ? 8 : 0), opsz === 64 ? 64 : 32, rexPresent);
        } else if (op2 >= 0x40 && op2 <= 0x4F) {
          const m = modrm(opsz, opsz, PTR_NAME[opsz]);
          mnem = 'cmov' + CC[op2 - 0x40]; operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
        } else if (op2 >= 0x90 && op2 <= 0x9F) {
          const m = modrm(8, 8, 'byte ptr');
          mnem = 'set' + CC[op2 - 0x90]; operands = m.rmText; memSel = m.memInfo;
        } else if (op2 === 0xB6 || op2 === 0xB7) {
          const rsz = op2 === 0xB6 ? 8 : 16;
          const m = modrm(rsz, opsz, PTR_NAME[rsz]);
          mnem = 'movzx'; operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
        } else if (op2 === 0xBE || op2 === 0xBF) {
          const rsz = op2 === 0xBE ? 8 : 16;
          const m = modrm(rsz, opsz, PTR_NAME[rsz]);
          mnem = 'movsx'; operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
        } else if (op2 === 0xAF) {
          const m = modrm(opsz, opsz, PTR_NAME[opsz]);
          mnem = 'imul'; operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
        } else if (op2 === 0xBC || op2 === 0xBD) {
          const m = modrm(opsz, opsz, PTR_NAME[opsz]);
          mnem = repPrefix === 'rep' ? (op2 === 0xBC ? 'tzcnt' : 'lzcnt') : (op2 === 0xBC ? 'bsf' : 'bsr');
          operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
        } else if (op2 === 0xA3 || op2 === 0xAB || op2 === 0xB3 || op2 === 0xBB) {
          const m = modrm(opsz, opsz, PTR_NAME[opsz]);
          mnem = op2 === 0xA3 ? 'bt' : op2 === 0xAB ? 'bts' : op2 === 0xB3 ? 'btr' : 'btc';
          operands = m.rmText + ', ' + m.regText; memSel = m.memInfo;
        } else if (op2 === 0xBA) {
          const m = modrm(opsz, opsz, PTR_NAME[opsz]);
          const imm = u8();
          const names = { 4: 'bt', 5: 'bts', 6: 'btr', 7: 'btc' };
          mnem = names[m.digit] || 'bt'; operands = m.rmText + ', ' + fnHex(imm); memSel = m.memInfo;
        } else if (op2 === 0xB0 || op2 === 0xB1) {
          const sz = op2 === 0xB0 ? 8 : opsz;
          const m = modrm(sz, sz, PTR_NAME[sz]);
          mnem = 'cmpxchg'; operands = m.rmText + ', ' + m.regText; memSel = m.memInfo;
        } else if (op2 === 0xC0 || op2 === 0xC1) {
          const sz = op2 === 0xC0 ? 8 : opsz;
          const m = modrm(sz, sz, PTR_NAME[sz]);
          mnem = 'xadd'; operands = m.rmText + ', ' + m.regText; memSel = m.memInfo;
        } else if (op2 === 0xA4 || op2 === 0xA5 || op2 === 0xAC || op2 === 0xAD) {
          const m = modrm(opsz, opsz, PTR_NAME[opsz]);
          const shld = op2 === 0xA4 || op2 === 0xA5;
          mnem = shld ? 'shld' : 'shrd';
          if (op2 === 0xA4 || op2 === 0xAC) { const imm = u8(); operands = m.rmText + ', ' + m.regText + ', ' + fnHex(imm); }
          else operands = m.rmText + ', ' + m.regText + ', cl';
          memSel = m.memInfo;
        } else if ([0x10, 0x11, 0x28, 0x29, 0x57, 0x6F, 0x7F, 0xEF, 0x6E, 0x7E].indexOf(op2) >= 0) {
          const pfx = repPrefix === 'rep' ? 'F3' : repPrefix === 'repne' ? 'F2' : (opsize ? '66' : '');
          let nm = '', store = false, rmSz = 128, regSz = 128, ptr = 'xmmword ptr';
          if (op2 === 0x10) { nm = pfx === 'F3' ? 'movss' : pfx === 'F2' ? 'movsd' : pfx === '66' ? 'movupd' : 'movups'; if (pfx === 'F3') { rmSz = 32; ptr = 'dword ptr'; } else if (pfx === 'F2') { rmSz = 64; ptr = 'qword ptr'; } }
          else if (op2 === 0x11) { store = true; nm = pfx === 'F3' ? 'movss' : pfx === 'F2' ? 'movsd' : pfx === '66' ? 'movupd' : 'movups'; if (pfx === 'F3') { rmSz = 32; ptr = 'dword ptr'; } else if (pfx === 'F2') { rmSz = 64; ptr = 'qword ptr'; } }
          else if (op2 === 0x28) nm = pfx === '66' ? 'movapd' : 'movaps';
          else if (op2 === 0x29) { store = true; nm = pfx === '66' ? 'movapd' : 'movaps'; }
          else if (op2 === 0x57) nm = pfx === '66' ? 'xorpd' : 'xorps';
          else if (op2 === 0x6F) nm = pfx === 'F3' ? 'movdqu' : 'movdqa';
          else if (op2 === 0x7F) { store = true; nm = pfx === 'F3' ? 'movdqu' : 'movdqa'; }
          else if (op2 === 0xEF) nm = 'pxor';
          else if (op2 === 0x6E) { nm = pfx === '66' ? 'movq' : 'movd'; rmSz = pfx === '66' ? 64 : 32; regSz = 128; ptr = pfx === '66' ? 'qword ptr' : 'dword ptr'; }
          else if (op2 === 0x7E) { store = true; nm = pfx === 'F3' ? 'movq' : 'movd'; rmSz = pfx === 'F3' ? 64 : 32; regSz = 128; ptr = pfx === 'F3' ? 'qword ptr' : 'dword ptr'; }
          if (!nm) throw UNKNOWN;
          if (op2 === 0x57 || op2 === 0xEF) {
            const m = modrm(128, 128, 'xmmword ptr');
            mnem = nm; operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
          } else if (store) {
            const m = modrm(rmSz, regSz, ptr);
            mnem = nm; operands = m.rmText + ', ' + m.regText; memSel = m.memInfo;
          } else {
            const m = modrm(rmSz, regSz, ptr);
            mnem = nm; operands = m.regText + ', ' + m.rmText; memSel = m.memInfo;
          }
        } else {
          throw UNKNOWN;
        }
      } else {
        throw UNKNOWN;
      }
    } catch (e) {
      if (e === SHORT || e === UNKNOWN) return null;
      throw e;
    }

    const totalLen = p - start;
    if (totalLen <= 0) return null;
    for (const m of memRefs) if (m.rip) m.memAddr = addr + totalLen + m.ripDisp;
    let memAddr = null;
    if (memSel && memSel.memAddr != null) memAddr = memSel.memAddr;
    const text = (lock ? 'lock ' : '') + prefixOut + mnem + (operands ? ' ' + operands : '');
    return { len: totalLen, text, mnemonic: mnem, target: target, memAddr: memAddr };
  }

  function reDisasm(input, startOffset, startAddr, opts) {
    const b = toU8(input);
    const o = opts || {};
    const count = Math.max(1, Math.min(5000, o.count || 300));
    const mode = o.mode || 64;
    const mode64 = mode !== 32;
    let pos = Math.max(0, Math.floor(startOffset || 0));
    const end = Math.min(b.length, o.endOffset == null ? b.length : o.endOffset);
    let addr = startAddr == null ? 0 : startAddr;
    const insns = [];
    for (let n = 0; n < count && pos < end; n++) {
      const dec = decodeOne(b, pos, addr, mode64);
      if (!dec || dec.len <= 0 || pos + dec.len > end) {
        const op = b[pos];
        insns.push({ offset: pos, addr, size: 1, bytes: hex2(op), text: 'db 0x' + hex2(op), mnemonic: 'db', target: null, memAddr: null });
        pos++; addr++;
        continue;
      }
      insns.push({
        offset: pos, addr, size: dec.len, bytes: hexBytes(b, pos, dec.len),
        text: dec.text, mnemonic: dec.mnemonic, target: dec.target, memAddr: dec.memAddr
      });
      pos += dec.len;
      addr += dec.len;
    }
    return { ok: true, insns, nextOffset: pos, nextAddr: addr, done: pos >= end };
  }

  function reFindXrefs(input, info, targetVa, opts) {
    const b = toU8(input);
    const o = opts || {};
    const maxInsns = Math.max(1000, Math.min(2000000, o.maxInsns || 200000));
    const timeMs = Math.max(100, o.timeMs || 1500);
    const t0 = Date.now();
    const hits = [];
    let scanned = 0, truncated = false;
    if (!info || !info.sections || typeof targetVa !== 'number') {
      return { ok: false, error: '缺少有效的解析信息或目标地址', hits: [], scanned: 0, truncated: false };
    }
    const mode64 = info.bits !== 32;
    const secs = info.sections.filter(s => s.executable && s.rawSize > 0 && s.rawOffset >= 0 && s.rawOffset < b.length);
    for (const s of secs) {
      const end = Math.min(b.length, s.rawOffset + s.rawSize);
      let pos = s.rawOffset, addr = s.va;
      while (pos < end && scanned < maxInsns) {
        if ((scanned & 0x3FF) === 0 && Date.now() - t0 > timeMs) { truncated = true; break; }
        const dec = decodeOne(b, pos, addr, mode64);
        let len = 1;
        if (dec && dec.len > 0 && pos + dec.len <= end) {
          len = dec.len;
          scanned++;
          if (dec.target === targetVa || dec.memAddr === targetVa) {
            hits.push({ addr, offset: pos, text: dec.text, section: s.name });
          }
        }
        pos += len; addr += len;
      }
      if (truncated || scanned >= maxInsns) { truncated = true; break; }
    }
    return { ok: true, hits, scanned, truncated };
  }

  Object.assign(MDZ, {
    reInspect, reDisasm, reFindXrefs, reAddrToOffset, reOffsetToAddr, repairUpx
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
