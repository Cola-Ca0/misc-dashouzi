#!/usr/bin/env node
/* misc大手子 回归测试：单元向量 + fixture 端到端 + 真实样本 + 畸形输入 */
'use strict';
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..');
// 模块清单的唯一真理源是 build.py 的 CORE_MODULES，构建时导出成 modules.json。
// 以前这里和 build.py 各写一份，新增模块漏改一处就静默不一致。
const MODULES = (() => {
  const p = path.join(__dirname, 'modules.json');
  if (!fs.existsSync(p)) throw new Error('缺少 tests/modules.json，请先跑 python build.py');
  return JSON.parse(fs.readFileSync(p, 'utf8')).core.map(n => n.replace(/\.js$/, ''));
})();
for (const f of MODULES) {
  require(path.join(ROOT, 'src', f + '.js'));
}
const M = globalThis.MDZ;

let pass = 0, fail = 0;
const failures = [];
function check(name, ok, detail) {
  if (ok) { pass++; console.log('  PASS', name); }
  else { fail++; failures.push(name + (detail ? ' — ' + detail : '')); console.log('  FAIL', name, detail || ''); }
}
function eq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
function findingText(r) {
  return r.findings.map(f => [f.title, f.detail, f.preview, f.actual, f.declared, f.recipe].join('\n')).join('\n')
    + '\n' + M.flags(r).join('\n');
}

console.log('\n== 单元向量 ==');
check('crc32("123456789")', M.crc32(Buffer.from('123456789')).toString(16) === 'cbf43926');
check('sha256("abc")', M.sha256(Buffer.from('abc')) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('b64encode("abc")', M.b64encode(Buffer.from('abc')) === 'YWJj');
check('b64encode 边界', M.b64encode(Buffer.from([0, 1, 2, 253, 254, 255])) === 'AAEC/f7/');
check('companion 只允许回环', M.companionUrlAllowed('http://127.0.0.1:8765') && M.companionUrlAllowed('http://localhost:1') && !M.companionUrlAllowed('http://example.com') && !M.companionUrlAllowed('http://127.0.0.1:8765/api'));
{
  const cmds = M.manualCommands();
  check('手动命令含 zsteg/binwalk/steghide/bkcrack', ['zsteg -a', 'binwalk -e', 'steghide extract', 'bkcrack -C'].every(x => cmds.some(c => c.cmd.indexOf(x) >= 0)));
}

console.log('\n== inflate 对拍 Node zlib ==');
let infOk = 0, infFail = 0;
const cases = [Buffer.alloc(0), Buffer.from('x'), crypto.randomBytes(37), crypto.randomBytes(4096), Buffer.from('A'.repeat(200000))];
for (const d of cases) {
  for (const lvl of [0, 1, 6, 9]) {
    const c = zlib.deflateSync(d, { level: lvl });
    const r = M.inflateZlib(c, 0);
    if (r.error || !eq(Buffer.from(r.out), d) || r.consumed !== c.length) { infFail++; console.log('   mismatch', d.length, lvl, r.error, r.consumed, c.length); }
    else infOk++;
  }
}
// 拼接流
const a = zlib.deflateSync(Buffer.from('first-'.repeat(100)));
const b = zlib.deflateSync(crypto.randomBytes(2000));
const cat = Buffer.concat([a, b]);
const r1 = M.inflateZlib(cat, 0);
const r2 = M.inflateZlib(cat, r1.consumed);
check('inflate 单流', infFail === 0, `${infOk} ok / ${infFail} fail`);
check('拼接流 consumed = 首流长度', r1.consumed === a.length, `${r1.consumed} vs ${a.length}`);
check('拼接流第二段可解', !!r2.out && r2.out.length === 2000 && !r2.error);

console.log('\n== 截断/校验边界 ==');
{
  // 1) stored block 截断：部分输出必须是原文前缀（不能有幻影字节）
  const orig = Buffer.from('A'.repeat(300));
  const comp = zlib.deflateSync(orig, { level: 0 });
  let bad = 0;
  for (let cut = 3; cut < comp.length; cut += 7) {
    const r = M.inflateZlib(comp.subarray(0, cut), 0);
    const out = Buffer.from(r.out || []);
    if (!orig.subarray(0, out.length).equals(out)) bad++;
    if (out.length > orig.length) bad++;
  }
  check('截断 stored block 无幻影字节', bad === 0, bad + ' 例非前缀');

  // 2) zlib adler 被改：必须报错
  const z = Buffer.from(zlib.deflateSync(Buffer.from('checksum-test'.repeat(20))));
  z[z.length - 1] ^= 0xFF;
  const rz = M.inflateZlib(z, 0);
  check('zlib adler 篡改被拒绝', !!rz.error, String(rz.error));

  // 3) gzip 数据被改：必须报错
  const g = Buffer.from(zlib.gzipSync(Buffer.from('checksum-test'.repeat(20))));
  g[Math.floor(g.length / 2)] ^= 0xFF;
  const rg = M.inflateGzip(g, 0);
  check('gzip CRC/数据篡改被拒绝', !!rg.error, String(rg.error));

  // 4) FDICT 流：明确拒绝，不能走错偏移
  const dict = Buffer.from('dictionary-words');
  const zd = Buffer.from(zlib.deflateSync(Buffer.from('hello dictionary'), { dictionary: dict }));
  const rd = M.inflateZlib(zd, 0);
  check('FDICT 流明确拒绝', !!rd.error && /FDICT/.test(rd.error), String(rd.error));
}

{
  // LZMA 单独格式没有魔数：props(1) + 字典大小(4 LE) + 原长(8 LE)
  const mk = (props, dict, lo, hi) => {
    const a = new Uint8Array(16);
    a[0] = props;
    [dict, lo, hi].forEach((v, k) => {
      const base = 1 + k * 4;
      a[base] = v & 0xff; a[base + 1] = (v >>> 8) & 0xff;
      a[base + 2] = (v >>> 16) & 0xff; a[base + 3] = (v >>> 24) & 0xff;
    });
    return a;
  };
  check('LZMA 头识别（原长未知）', M.isLzmaAlone(mk(0x5D, 1 << 23, 0xFFFFFFFF, 0xFFFFFFFF), 0));
  check('LZMA 头识别（原长已知）', M.isLzmaAlone(mk(0x5D, 1 << 23, 40, 0), 0));
  check('LZMA 字典 1.5*2^n 也算', M.isLzmaAlone(mk(0x5D, (1 << 23) + (1 << 22), 40, 0), 0));
  check('LZMA props 越界拒绝', !M.isLzmaAlone(mk(0xE1, 1 << 23, 0, 0), 0));
  check('LZMA 字典大小不合理拒绝', !M.isLzmaAlone(mk(0x5D, 0x12345, 0, 0), 0));
  check('LZMA 原长字段不合理拒绝', !M.isLzmaAlone(mk(0x5D, 1 << 23, 0, 1), 0));
  const lz = fs.readFileSync(path.join(__dirname, 'fixtures', 'lzma_rest.png'));
  const hits = M.findStreamSignatures(lz, 0, lz.length);
  check('PNG 里的 LZMA 被扫到', hits.some(h => h.kind === 'lzma'), `命中 ${hits.length} 条`);
  check('仍能扫到 PNG 自身的 zlib', hits.some(h => h.kind === 'zlib'));
  {
    const lzHit = hits.find(h => h.kind === 'lzma');
    const dec = lzHit ? M.lzmaDecompressAlone(lz.subarray(lzHit.offset), { maxOut: 1 << 20 }) : null;
    check('LZMA 内置解压出原文', !!(dec && dec.out) && Buffer.from(dec.out).toString('latin1').indexOf('flag{lzma_rest}') >= 0, dec && dec.error);
    const bad = M.lzmaDecompressAlone(new Uint8Array([0xE1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), {});
    check('LZMA 属性非法时明确报错', !!bad.error && !bad.out);
  }
  for (const name of ['qr_flag.png', 'qr_flag_rot.png']) {
    const r = M.analyze(fs.readFileSync(path.join(__dirname, 'fixtures', name)), name, {});
    const f = r.findings.find(x => x.type === 'qr');
    check('内置二维码解码（' + name + '）', !!f && f.preview.indexOf('flag{qr_builtin}') >= 0, f && f.preview);
    check('二维码 flag 被收录（' + name + '）', M.flags(r).indexOf('flag{qr_builtin}') >= 0, M.flags(r).join(','));
  }
  {
    const noise = { width: 64, height: 64, data: new Uint8ClampedArray(64 * 64 * 4) };
    for (let i = 0; i < noise.data.length; i++) noise.data[i] = (i * 2654435761 >>> 24) & 255;
    check('随机噪声不误报二维码', M.qrDecodeImageData(noise).length === 0);
  }
}

console.log('\n== 文件头修复 ==');
{
  const png = fs.readFileSync(path.join(__dirname, 'fixtures', 'text_chunk.png'));
  const cut = M.detectDamagedHeader(png.subarray(1));
  const best = cut[0];
  check('PNG 缺首字节 → 疑似 PNG', !!best && best.format === 'PNG' && best.mode === 'prepend' && best.extra.length === 1,
    JSON.stringify(best && { f: best.format, m: best.mode, e: best.extra }));
  check('PNG 修复副本能再次识别', !!best && M.detectType(best.fixed, '').format === 'PNG');
  check('PNG 修复副本 CRC 全通过', !!best && M.parseChunks(best.fixed).chunks.every(c => c.crcOk));

  const rep = M.analyze(png.subarray(1), 'cut.png', {});
  const f = rep.findings.find(x => x.type === 'damaged_header');
  check('分析时报告文件头被削', !!f && /PNG/.test(f.title), f && f.title);
  check('发现里带可一键修复的字节', !!(f && f.repair && f.repair.bytes && f.repair.bytes[0] === 0x89));

  const jpg = fs.readFileSync(path.join(__dirname, 'fixtures', 'jpeg_multi_exif.jpg'));
  check('JPEG 缺首字节 → 疑似 JPEG', M.detectDamagedHeader(jpg.subarray(1)).some(c => c.format === 'JPEG' && c.mode === 'prepend'));

  const bmp = fs.readFileSync(path.join(__dirname, 'fixtures', 'bmp_1bit_lsb.bmp'));
  check('BMP 缺首字节 → 疑似 BMP', M.detectDamagedHeader(bmp.subarray(1)).some(c => c.format === 'BMP' && c.mode === 'prepend'));

  const pref = Buffer.concat([Buffer.from([0x41]), png]);
  check('开头多一字节 → 建议裁掉', M.detectDamagedHeader(pref).some(c => c.format === 'PNG' && c.mode === 'strip' && c.extra.length === 1));

  check('PNG 整个签名被删也能认出', M.detectDamagedHeader(png.subarray(8)).some(c => c.format === 'PNG' && c.mode === 'prepend' && c.extra.length === 8));

  const noise = Buffer.alloc(256);
  for (let i = 0; i < noise.length; i++) noise[i] = (i * 2654435761 >>> 24) & 255;
  check('随机字节不乱报文件头损坏', M.detectDamagedHeader(noise).length === 0);
}

console.log('\n== 第二批审计修复 ==');
{
  const rd = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const carve = M.analyze(rd('carve_embedded.bin'), 'carve_embedded.bin', {});
  check('内嵌 PNG 被雕刻', carve.findings.some(f => f.type === 'carve'));
  check('雕刻出的 PNG 递归分析', carve.files.some(f => /carved-0x40\.png/.test(f.name) && f.format === 'PNG'));
  const usb = M.analyze(rd('pcap_usb.pcap'), 'pcap_usb.pcap', {});
  check('USB HID 键盘还原', M.flags(usb).indexOf('flag{usb_hid}') >= 0, M.flags(usb).join(','));
  const icmp = M.analyze(rd('pcap_icmp.pcap'), 'pcap_icmp.pcap', {});
  check('ICMP 载荷被提取', M.flags(icmp).indexOf('flag{icmp_payload}') >= 0, M.flags(icmp).join(','));
}


console.log('\n== 归档 / PDF / MP3 ==');
{
  const rd = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const tar = M.analyze(rd('tar_members.tar'), 'tar_members.tar', {});
  check('TAR 成员被提取', tar.artifacts.some(a => /tar-a\.txt/.test(a.name)), tar.artifacts.map(a => a.name).join(','));
  check('TAR 内嵌 PNG 递归分析', tar.files.some(f => f.name === 'tar-inner.png' && f.format === 'PNG'));
  check('TAR 里的 flag 被收录', M.flags(tar).indexOf('flag{tar_member}') >= 0);

  const rar = M.analyze(rd('rar4_stored.rar'), 'rar4_stored.rar', {});
  check('RAR4 stored 成员被提取', rar.artifacts.some(a => /rar-flag\.txt/.test(a.name)), rar.artifacts.map(a => a.name).join(','));
  check('RAR4 里的 flag 被收录', M.flags(rar).indexOf('flag{rar_stored}') >= 0);

  const sz = M.analyze(rd('seven_plain.7z'), 'seven_plain.7z', {});
  check('7Z 文件表解析出名字', sz.findings.some(f => /7Z：2 个文件/.test(f.title)), sz.findings.map(f => f.title).join(' | '));
  check('7Z LZMA2 成员解压', sz.artifacts.some(a => a.name === 'flag.txt' && a.bytes.length === 440)
    && M.flags(sz).indexOf('flag{7z_lzma2_member}') >= 0, sz.artifacts.map(a => a.name + ':' + a.bytes.length).join(','));
  const sz1 = M.analyze(rd('seven_lzma1.7z'), 'seven_lzma1.7z', {});
  check('7Z LZMA1 成员解压', sz1.artifacts.some(a => a.name === 'flag.txt' && a.bytes.length === 440)
    && M.flags(sz1).indexOf('flag{7z_lzma2_member}') >= 0, sz1.findings.map(f => f.title).join(' | '));
  const szb = M.analyze(rd('seven_bcj.7z'), 'seven_bcj.7z', {});
  const bcjWant = Buffer.concat([rd('bcj_raw.bin'), Buffer.from('flag{7z_bcj}')]);
  check('7Z x86 BCJ + LZMA2 成员解压', szb.artifacts.some(a => a.name === 'data.bin' && Buffer.from(a.bytes).equals(bcjWant)),
    szb.findings.map(f => f.title).join(' | ') + ' ' + szb.artifacts.map(a => a.name + ':' + a.bytes.length).join(','));
  const szd = M.analyze(rd('seven_delta.7z'), 'seven_delta.7z', {});
  const deltaWant = Buffer.from('flag{7z_delta}'.repeat(20));
  check('7Z Delta 过滤器还原', szd.artifacts.some(a => a.name === 'data.bin' && Buffer.from(a.bytes).equals(deltaWant)),
    szd.findings.map(f => f.title).join(' | '));
  const encHead = M.audit7Z(rd('seven_hdrenc.7z'), 'seven_hdrenc.7z');
  check('7Z 头部加密被点名', encHead.findings.some(f => /头部已加密/.test(f.title)) && encHead.parsed.encryptedHeader,
    encHead.findings.map(f => f.title).join(' | '));
  const szt = M.analyze(rd('seven_tree.7z'), 'seven_tree.7z', {});
  const ta = szt.artifacts.find(a => a.name === 'a.txt'), tb = szt.artifacts.find(a => a.name === 'b.txt');
  check('7Z 目录/空文件不偏移成员映射', !!ta && !!tb && Buffer.from(ta.bytes).toString('latin1').indexOf('flag{tree_a}') >= 0
    && Buffer.from(tb.bytes).toString('latin1').indexOf('flag{tree_b}') >= 0 && Math.max(...szt.artifacts.map(a => a.bytes.length)) === 13,
    szt.artifacts.map(a => a.name + ':' + a.bytes.length).join(','));

  const mp3 = M.analyze(rd('mp3_frames.mp3'), 'mp3_frames.mp3', {});
  check('MP3 帧表解析', mp3.findings.some(f => f.type === 'mp3_frames'));
  check('MP3 帧头 private 位还原 flag', M.flags(mp3).indexOf('flag{mp3bits}') >= 0, M.flags(mp3).join(','));

  const pdf = M.analyze(rd('pdf_objects.pdf'), 'pdf_objects.pdf', {});
  check('PDF 内嵌文件被提取', pdf.artifacts.some(a => /pdf-embedded/.test(a.name)));
  check('PDF 图片拼成可解码 PNG', pdf.artifacts.some(a => /\.png$/.test(a.name) && M.decodePNG(a.bytes).width === 2));
  check('PDF 的 JS 被点名', pdf.findings.some(f => f.type === 'pdf_js'));
  check('PDF 两个 flag 都收录', M.flags(pdf).indexOf('flag{pdf_embedded}') >= 0 && M.flags(pdf).indexOf('flag{pdf_js}') >= 0);
}

console.log('\n== 一维条码 / HTTP 对象 / 编码载荷 ==');
{
  const rd = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const BI = M.barInternals;

  check('Code128 表：107 项、除 stop 外都是 11 模块、无重复',
    BI.C128.length === 107 && BI.C128.slice(0, 106).every(s => s.split('').reduce((a, c) => a + +c, 0) === 11)
    && BI.C128[106] === '2331112' && new Set(BI.C128).size === 107,
    BI.C128.length + '/' + new Set(BI.C128).size);
  check('Code128 起始符图样正确', BI.C128[103] === '211412' && BI.C128[104] === '211214' && BI.C128[105] === '211232');
  check('Code39 表：44 个图样、每个正好 3 宽',
    Object.keys(BI.C39).length === 44 && Object.values(BI.C39).every(s => s.split('').filter(c => c === '1').length === 3));

  const imgOf = (bits, module, height) => {
    const quiet = 10 * module, W = bits.length * module + quiet * 2, H = height || 60;
    const data = new Uint8ClampedArray(W * H * 4);
    for (let y = 0; y < H; y++) {
      for (let x = 0; x < W; x++) {
        const di = (y * W + x) * 4;
        const mx = x - quiet;
        const on = mx >= 0 && mx < bits.length * module && bits[(mx / module) | 0] === '1';
        data[di] = data[di + 1] = data[di + 2] = on ? 0 : 255;
        data[di + 3] = 255;
      }
    }
    return { width: W, height: H, data };
  };
  const c128bits = text => {
    const vals = [104];
    for (const ch of text) vals.push(ch.charCodeAt(0) - 32);
    let sum = vals[0];
    for (let k = 1; k < vals.length; k++) sum += k * vals[k];
    vals.push(sum % 103);
    let bits = '';
    for (const v of vals) bits += BI.bitsOf(BI.C128[v].split('').map(Number));
    return bits + BI.bitsOf(BI.C128[106].split('').map(Number));
  };
  const c39bits = text => {
    const all = '*' + text + '*';
    let bits = '';
    for (let i = 0; i < all.length; i++) {
      const p = BI.C39[all[i]];
      for (let k = 0; k < 9; k++) bits += (k % 2 === 0 ? '1' : '0').repeat(p[k] === '1' ? 3 : 1);
      if (i < all.length - 1) bits += '0';
    }
    return bits;
  };

  const b1 = M.barDecodeRGBA(imgOf(c128bits('FLAG{1d}'), 3));
  check('Code128 从合成图解出文本', b1.length === 1 && b1[0].text === 'FLAG{1d}' && b1[0].symbology === 'Code128', JSON.stringify(b1));
  const b2 = M.barDecodeRGBA(imgOf(c39bits('FLAG39'), 2));
  check('Code39 从合成图解出文本', b2.length === 1 && b2[0].text === 'FLAG39', JSON.stringify(b2));
  const b3 = M.barDecodeRGBA(imgOf(c128bits('FLAG{1d}'), 2));
  check('Code128 1px/模块也能解', b3.length === 1 && b3[0].text === 'FLAG{1d}', JSON.stringify(b3));
  const blank = M.barDecodeRGBA({ width: 200, height: 80, data: new Uint8ClampedArray(200 * 80 * 4).fill(255) });
  check('空白图不误报条码', blank.length === 0);

  const eanPng = M.decodePNG(rd('barcode_ean13.png'));
  const eanBar = eanPng ? M.barDecodeRGBA(M.renderImage(eanPng, 0)) : [];
  check('EAN-13 从真实 PNG 解出 5901234123457', eanBar.length === 1 && eanBar[0].text === '5901234123457', JSON.stringify(eanBar));
  const rBar = M.analyze(rd('barcode_ean13.png'), 'barcode_ean13.png', {});
  check('条码发现进入分析结果', rBar.findings.some(f => f.type === 'barcode' && /EAN-13/.test(f.title)));

  const rHttp = M.analyze(rd('pcap_http_obj.pcap'), 'pcap_http_obj.pcap', {});
  const names = rHttp.artifacts.map(a => a.name);
  check('HTTP chunked 响应对象被切出', names.indexOf('http-got.png') >= 0 && rHttp.artifacts.find(a => a.name === 'http-got.png').bytes.length > 40, names.join(','));
  check('HTTP multipart 上传按 filename 命名', names.indexOf('http-up.txt') >= 0, names.join(','));
  check('multipart 里的 flag 被收录', M.flags(rHttp).indexOf('flag{http_multipart}') >= 0, M.flags(rHttp).join(','));
  check('HTTP 对象发现入结果', rHttp.findings.filter(f => f.type === 'http_object').length >= 2);

  const rB64 = M.analyze(rd('b64_png.txt'), 'b64_png.txt', {});
  check('base64 解出的二进制载荷被切成产物', rB64.artifacts.some(a => /^decoded-base64-\d+\.png$/.test(a.name)), rB64.artifacts.map(a => a.name).join(','));
  check('base64 载荷继续递归成 PNG', rB64.files.some(f => f.format === 'PNG' && f.depth === 1), JSON.stringify(rB64.files.map(f => f.name + ':' + f.format)));
}


console.log('\n== 审查修复：死循环 / 漏检 / 内存 / 门禁 ==');
{
  const rd = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const t0 = () => Date.now();

  // C1：7Z kName 的 size vint 不夹到 hdr.length 就会死循环
  {
    const nxt = Buffer.alloc(32, 0);
    nxt[0] = 0x01; nxt[1] = 0x05; nxt[2] = 0x01; nxt[3] = 0x11;
    nxt[4] = nxt[5] = nxt[6] = nxt[7] = nxt[8] = nxt[9] = nxt[10] = nxt[11] = 0xFF;
    nxt[12] = 0x7F;                                    // 9 字节 vint = 2^63-1
    const head = Buffer.alloc(32, 0);
    head.write("7z¼¯'\u001c", 0, 'latin1');
    head[6] = 0; head[7] = 4;
    head.writeUInt32LE(M.crc32(Buffer.concat([Buffer.alloc(20), nxt])) >>> 0, 8);
    head.writeUInt32LE(0, 12); head.writeUInt32LE(0, 16);
    head.writeUInt32LE(nxt.length, 20);
    const file = Buffer.concat([head, nxt]);
    const t = t0();
    const r = M.audit7Z(file, 'bang.7z');
    check('7Z 头被改坏不死循环（kName 长度夹到文件尾）', Date.now() - t < 1000 && !!r, Date.now() - t + 'ms');
  }

  // C2：ID3 加密帧的 continue 不推进 pos 就会死循环
  {
    const tag = Buffer.from([0x49, 0x44, 0x33, 3, 0, 0, 0, 0, 0, 10]);
    const frame = Buffer.from([0x54, 0x49, 0x54, 0x32, 0, 0, 0, 0, 0x00, 0x40]);
    const buf = Buffer.concat([tag, frame, Buffer.alloc(16)]);
    const t = t0();
    const r = M.auditMP3(buf, 'bang.mp3', {});
    check('ID3 加密帧不死循环（pos 正常推进）', Date.now() - t < 1000 && !!r, Date.now() - t + 'ms');
    const parsed = M.parseID3v2(buf, 0);
    check('ID3 加密帧被计数', !parsed || parsed.encryptedFrames === 1, JSON.stringify(parsed && parsed.encryptedFrames));
  }

  // C3：>1MB 文件的后半段也要扫到压缩流（以前按命中数只给 64 次）
  {
    const payload = zlib.deflateSync(Buffer.from('flag{beyond_budget}'));
    const big = Buffer.concat([crypto.randomBytes(1150 * 1024), payload]);
    const r = M.analyze(big, 'big.bin', {});
    check('大文件尾部的压缩流仍被解出', M.flags(r).indexOf('flag{beyond_budget}') >= 0, M.flags(r).join(','));
  }

  // C4：PDF 的 ASCII85 流里含 '<'（码位 60）不能被吃掉
  {
    const a85 = (bytes) => {
      let out = '';
      for (let i = 0; i < bytes.length; i += 4) {
        const n = Math.min(4, bytes.length - i);
        let v = 0;
        for (let k = 0; k < 4; k++) v = (v * 256 + (i + k < bytes.length ? bytes[i + k] : 0)) >>> 0;
        const d = [];
        for (let k = 0; k < 5; k++) { d.unshift((v % 85) + 33); v = Math.floor(v / 85); }
        out += String.fromCharCode.apply(null, d.slice(0, n === 4 ? 5 : n + 1));
      }
      return out;
    };
    const payload = Buffer.concat([Buffer.from([0, 0, 0, 0x1B]), Buffer.from('flag{ascii85_lt}')]);
    const enc = a85(payload) + '~>';
    check('测试用的 ASCII85 文本里真的含 <', enc.indexOf('<') >= 0, enc);
    const body = 'stream\r\n' + enc + '\r\nendstream';
    const pdf = '%PDF-1.4\n1 0 obj\n<< /Type /EmbeddedFile /Length ' + enc.length +
      ' /Filter /ASCII85Decode >>\n' + body + '\nendobj\n%%EOF\n';
    const r = M.auditPDF(Buffer.from(pdf, 'latin1'), 'a85.pdf');
    const art = r.artifacts.find(a => /pdf-embedded/.test(a.name));
    check('ASCII85 流里含 < 也能完整还原', !!art && Buffer.compare(Buffer.from(art.bytes), payload) === 0,
      art ? art.bytes.length + ' 字节' : '没有产物');
  }

  // C8：已知格式解析失败要退到通用兜底，别把明文 flag 吞掉
  {
    const bmp = Buffer.alloc(18);
    bmp.write('BM', 0);
    bmp.writeUInt32LE(20, 14);                          // 非法 DIB 头大小
    const file = Buffer.concat([bmp, Buffer.from('flag{bmp_bad_dib}')]);
    const r = M.analyze(file, 'bad.bmp', {});
    check('坏 BMP 头仍能捞到明文 flag', M.flags(r).indexOf('flag{bmp_bad_dib}') >= 0, M.flags(r).join(','));
    check('坏 BMP 头会跑通用兜底', r.findings.some(f => f.type === 'strings' || f.type === 'encoding'));
  }

  // C7：音频 LSB 去重不能只看前缀（长静默打头时会丢掉真正的载荷）
  {
    const printable = (n, seed) => {
      const b = Buffer.alloc(n);
      const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,;:{}_-';
      let x = seed;
      for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) >>> 0; b[i] = chars.charCodeAt(x % chars.length); }
      return b;
    };
    const payload = printable(60000, 42);
    payload.write('flag{audio_dedupe}', 59900);
    const bits = [];
    for (const b of payload) for (let k = 7; k >= 0; k--) bits.push((b >> k) & 1);
    const silence = 40000;                              // 5000 字节静音 > 4096 的旧前缀窗口
    const raw = new Uint32Array(silence + bits.length);
    for (let i = 0; i < bits.length; i++) if (bits[i]) raw[silence + i] |= 1 << 1;
    const pcm = {
      frames: raw.length, channels: 1, bits: 16, sampleRate: 8000,
      raw: [raw], data: new Uint8Array(raw.length * 2),
      value: (c, i) => raw[i] / 65535
    };
    const r = M.scanAudioLSB(pcm);
    check('音频 LSB：长静默前缀不吞掉后面的 bit1 载荷',
      r.findings.some(f => /bit1/.test(f.title) && /msb/.test(f.title)),
      JSON.stringify(r.findings.map(f => f.title).slice(0, 4)));
  }

  // P5：PNG 声明尺寸炸弹不该把内存撑到 GB
  {
    const chunk = (type, data) => {
      const out = Buffer.alloc(12 + data.length);
      out.writeUInt32BE(data.length, 0);
      out.write(type, 4, 'latin1');
      data.copy(out, 8);
      out.writeUInt32BE(M.crc32(out.subarray(4, 8 + data.length)) >>> 0, 8 + data.length);
      return out;
    };
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(40000, 0); ihdr.writeUInt32BE(40000, 4);
    ihdr[8] = 8; ihdr[9] = 6;
    const png = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
      chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(Buffer.alloc(64))), chunk('IEND', Buffer.alloc(0))
    ]);
    const t = t0();
    const d = M.decodePNG(png);
    check('PNG 尺寸炸弹被拒绝且很快返回', d.tooBig === true && Date.now() - t < 500, JSON.stringify({ tooBig: d.tooBig, err: d.error, ms: Date.now() - t }));
  }

  // C5：PDF 增量更新里同一个对象号，后面的覆盖前面的
  {
    const pdf = [
      '%PDF-1.4',
      '1 0 obj << /Type /EmbeddedFile /Length 13 >>', 'stream', 'old-object-x', 'endstream', 'endobj',
      '1 0 obj << /Type /EmbeddedFile /Length 18 >>', 'stream', 'flag{pdf_last_obj}', 'endstream', 'endobj',
      '%%EOF'
    ].join('\n');
    const r = M.auditPDF(Buffer.from(pdf, 'latin1'), 'inc.pdf');
    const art = r.artifacts.filter(a => /pdf-embedded/.test(a.name));
    check('PDF 增量更新取最后一份对象', art.length === 1 && /flag\{pdf_last_obj\}/.test(Buffer.from(art[0].bytes).toString('latin1')),
      art.map(a => Buffer.from(a.bytes).toString('latin1')).join(' | '));
  }

  // Worker 会剔掉函数：pcm.value 必须能从 format/bits/raw 重建
  {
    const pcm = { format: 1, bits: 16, channels: 1, raw: [Uint32Array.from([0, 32768, 65535, 65535])] };
    const f = M.audioPCMValue(pcm);
    check('audioPCMValue 重建取样函数', f(0, 0) === 0 && f(0, 1) === -1 && Math.abs(f(0, 2) + 1 / 32768) < 1e-9,
      [f(0, 0), f(0, 1), f(0, 2)].join(','));
  }

  // 门禁：模块清单与版本号只有一个真理源
  {
    const srcDir = path.join(ROOT, 'src');
    const files = fs.readdirSync(srcDir).filter(f => /^\d\d-.+\.js$/.test(f) && f !== '80-ui.js');
    const listed = MODULES.map(m => m + '.js');
    check('所有核心模块都登记在清单里', files.every(f => listed.indexOf(f) >= 0),
      files.filter(f => listed.indexOf(f) < 0).join(','));
    const buildTxt = fs.readFileSync(path.join(ROOT, 'build.py'), 'utf8');
    const cm = /CORE_MODULES = \[([\s\S]*?)\]/.exec(buildTxt);
    const fromBuild = cm ? (cm[1].match(/"([^"]+\.js)"/g) || []).map(s => s.slice(1, -1)) : [];
    check('modules.json 与 build.py 的 CORE_MODULES 一致', JSON.stringify(fromBuild) === JSON.stringify(listed),
      fromBuild.length + ' vs ' + listed.length);
    const builtPath = path.join(ROOT, 'misc-dashouzi.html');
    if (fs.existsSync(builtPath)) {
      const vm = /id="ver">v([^<]+)</.exec(fs.readFileSync(builtPath, 'utf8'));
      check('构建产物的版本号与 VERSION 一致', !!vm && vm[1] === M.VERSION, vm ? vm[1] + ' vs ' + M.VERSION : '找不到 #ver');
    }
  }
}

console.log('\n== 版本说明 ==');
{
  check('版本说明含当前版本', (M.CHANGELOG || []).some(v => v.version === M.VERSION), M.VERSION);
  check('能力总表齐全', (M.CAPABILITIES || []).length >= 3);
  check('最新版本排在最前', (M.CHANGELOG || [])[0] && M.CHANGELOG[0].version === M.VERSION);
}

console.log('\n== fixture 端到端 ==');
const meta = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures.json'), 'utf8'));
for (const fx of meta.fixtures) {
  const bytes = Buffer.from(fx.b64, 'base64');
  const r = M.analyze(bytes, fx.name, { maxScanPixels: 6000000 });
  const text = findingText(r);
  const missing = fx.expect.filter(x => text.indexOf(x) < 0);
  check(fx.name, missing.length === 0, missing.length ? '缺少 ' + missing.join(' / ') : '');
}

console.log('\n== 格式覆盖 ==');
for (const [f, w, h, bd] of [['palette.png', 32, 32, 8], ['gray16.png', 64, 64, 16], ['gray4_padding.png', 13, 5, 4]]) {
  const p = path.join(__dirname, 'fixtures', f);
  if (!fs.existsSync(p)) { console.log('  SKIP', f); continue; }
  const d = M.decodePNG(fs.readFileSync(p), {});
  check(`decode ${f}`, !d.error && d.width === w && d.height === h && d.bitDepth === bd && !!d.channels, d.error || `${d.width}x${d.height}`);
}
{
  // 4-bit 逐行字节对齐：第二行起必须仍然正确
  const p = path.join(__dirname, 'fixtures', 'gray4_padding.png');
  if (fs.existsSync(p)) {
    const d = M.decodePNG(fs.readFileSync(p), {});
    let bad = 0;
    for (let y = 0; y < 5; y++) for (let x = 0; x < 13; x++) {
      const want = (x * 3 + y) % 16;
      if (d.channels.R[y * 13 + x] !== want) bad++;
    }
    check('4-bit 行对齐解码', bad === 0, bad + ' 个样本错误');
  }
}

console.log('\n== 手选 LSB ==');
{
  const image = { width: 2, height: 2, channels: { R: Uint8Array.of(1, 0, 1, 0), G: Uint8Array.of(5, 4, 1, 0) } };
  const options = { channels: [{ key: 'G', bits: [2, 0] }, { key: 'R', bits: [0] }], order: 'row', packing: 'msb' };
  const read = (params = {}) => M.extractSelectedBits(image, { ...options, ...params }).bytes;
  check('手选 LSB 按通道次序读取不同位平面', eq(read(), [0xf1]));
  check('手选 LSB 逐列读取', eq(read({ order: 'col' }), [0xee]));
  check('手选 LSB 从最低位打包', eq(read({ packing: 'lsb' }), [0x8f]));
  const high = { width: 8, height: 1, channels: { R: Uint16Array.of(256, 0, 256, 0, 256, 0, 256, 0) } };
  check('手选 LSB 使用 16 位通道高字节', eq(M.extractSelectedBits(high, { ...options, channels: [{ key: 'Rhi', bits: [0] }] }).bytes, [0xaa]));
  const many = { width: 3000, height: 1, channels: { R: new Uint8Array(3000).fill(0xa5) } };
  const sample = M.extractSelectedBits(many, { ...options, channels: [{ key: 'R', bits: [7, 6, 5, 4, 3, 2, 1, 0] }], preview: true });
  check('手选 LSB 预览限制长度并给出总长', sample.bytes.length === 2048 && sample.totalBytes === 3000 && sample.bytes.every(b => b === 0xa5));
}
{
  const image = { width: 1, height: 1, channels: { R: Uint8Array.of(200), G: Uint8Array.of(50), B: Uint8Array.of(6), A: Uint8Array.of(0) } };
  check('忽略透明度只改变预览 alpha', eq(M.renderImage(image).data, [200, 50, 6, 0]) && eq(M.renderImage(image, 0, { ignoreAlpha: true }).data, [200, 50, 6, 255]) && image.channels.A[0] === 0);
  const pcm = { frames: 2, sampleRate: 4, bits: 16, raw: [Uint16Array.of(0, 16384), Uint16Array.of(0, 49152)] };
  const xy = M.stereoXY(pcm, 0.25, 0.25);
  check('WAV XY 按时间窗保留左右声道和幅值', !xy.sampled && xy.totalFrames === 1 && eq(xy.points, [0.5, -0.5]));
  const big = { frames: 100001, sampleRate: 10000, bits: 8, raw: [new Uint8Array(100001), new Uint8Array(100001)] };
  check('WAV XY 限制绘图点数并拒绝空区间和单声道', M.stereoXY(big, 0, 0).points.length <= 24000 && M.stereoXY(big, 0, 0).sampled && !M.stereoXY(big, 20, 0) && !M.stereoXY({ ...pcm, raw: pcm.raw.slice(0, 1) }, 0, 0));
}
console.log('\n== 真实样本 ==');
const real = [
  ['Z:/laragon/ctf/challenges/school/123/misc/3/3.png', ['第二条 zlib 流', 'flag{LSB_is_so_easy}']],
  ['Z:/laragon/ctf/challenges/school/123/misc/2/2.png', ['JPEG EOI 之后还有数据', 'this_is_password']],
  ['Z:/laragon/ctf/challenges/school/123/misc/1.png', ['IHDR 宽高可能被改过']],
];
for (const [p, expect] of real) {
  if (!fs.existsSync(p)) { console.log('  SKIP', p); continue; }
  const bytes = fs.readFileSync(p);
  const r = M.analyze(bytes, path.basename(p), { maxScanPixels: 6000000 });
  const text = findingText(r);
  const missing = expect.filter(x => text.indexOf(x) < 0);
  check('real ' + path.basename(p), missing.length === 0, missing.length ? '缺少 ' + missing.join(' / ') : '');
}
{
  const p = 'Z:/laragon/ctf/challenges/susctf/花好月圆/花好月圆.pcapng';
  if (!fs.existsSync(p)) console.log('  SKIP 花好月圆.pcapng');
  else {
    const r = M.analyze(fs.readFileSync(p), '花好月圆.pcapng', { maxScanPixels: 6000000 });
    check('real pcapng 全量包数', !!r.pcap && r.pcap.packets > 30000 && !(r.pcap.warnings || []).some(x => x.indexOf('包数超过上限') >= 0), r.pcap ? JSON.stringify({ packets: r.pcap.packets, warnings: r.pcap.warnings }) : 'no pcap');
    check('real pcapng 诱饵流识别', M.flags(r).some(x => x.indexOf('wrong_flow_') >= 0), M.flags(r).slice(0, 3).join(' / '));
    check('real pcapng 前导 UDP 小包', r.findings.filter(f => f.title.indexOf('UDP 可打印载荷') >= 0).length >= 5, String(r.findings.filter(f => f.title.indexOf('UDP 可打印载荷') >= 0).length));
    check('real pcapng 无解析错误', !r.findings.some(f => f.title.indexOf('不是 pcap') >= 0) && (r.pcap.streams || []).length > 0, r.findings.map(f => f.title).slice(0, 3).join(' / '));
  }
}

console.log('\n== GIF LZW 对拍 ==');
{
  const cases = [
    ['gif_lzw.gif', 'flag{gif_lzw}', 1],
    ['gif_interlaced.gif', 'flag{gif_interlace}', 0]
  ];
  for (const [file, msg, frameIdx] of cases) {
    const p = path.join(__dirname, 'fixtures', file);
    if (!fs.existsSync(p)) { console.log('  SKIP', file); continue; }
    const g = M.parseGIF(fs.readFileSync(p));
    check(`${file} 帧数`, g.frames.length >= frameIdx + 1, 'frames=' + g.frames.length);
    const r = M.gifFrameImage(g.frames[frameIdx], g.gct);
    const w = g.frames[frameIdx].width, h = g.frames[frameIdx].height;
    const bits = Array.from(Buffer.from(msg)).map(b => b.toString(2).padStart(8, '0')).join('');
    let bad = 0;
    for (let i = 0; i < w * h; i++) {
      let want = (i * 7) % 256;
      if (i < bits.length) want = (want & 0xFE) | parseInt(bits[i], 10);
      if (r.indices[i] !== want) bad++;
    }
    check(`${file} 索引逐像素`, !r.error && bad === 0, r.error || bad + ' 个不一致');
    check(`${file} 隔行标志`, g.frames[frameIdx].interlace === (file.indexOf('interlaced') >= 0));
  }
}

console.log('\n== 低位深 BMP 对拍 ==');
{
  const cases = [
    ['bmp_4bit_lsb.bmp', 4, 'flag{bmp_4bit}', (i) => (i * 7) % 16, (v) => v / 17],
    ['bmp_1bit_lsb.bmp', 1, 'flag{bmp_1bit}', (i) => i % 2, (v) => v / 255]
  ];
  for (const [file, bpp, msg, base, unscale] of cases) {
    const p = path.join(__dirname, 'fixtures', file);
    if (!fs.existsSync(p)) { console.log('  SKIP', file); continue; }
    const b = fs.readFileSync(p);
    const info = M.parseBMP(b);
    const img = M.decodeBMP(b, info);
    const bits = Array.from(Buffer.from(msg)).map(x => x.toString(2).padStart(8, '0')).join('');
    let bad = 0;
    for (let i = 0; i < info.width * info.absH; i++) {
      let want = base(i);
      if (i < bits.length) want = (want & 0xFE) | parseInt(bits[i], 10);
      const got = Math.round(unscale(img.channels.R[i]));
      if (got !== want) bad++;
    }
    check(`${file} 索引逐像素`, !img.error && bad === 0 && info.bpp === bpp, img.error || `${bad} 个不一致`);
  }
}

console.log('\n== 递归 / 位平面边界 ==');
{
  const p = path.join(__dirname, 'fixtures', 'nested_png.png');
  if (fs.existsSync(p)) {
    const r = M.analyze(fs.readFileSync(p), 'nested_png.png', { maxDepth: 3 });
    const maxD = Math.max(...r.files.map(f => f.depth));
    check('递归深度不超过 maxDepth', maxD <= 3, 'max depth=' + maxD);
    check('递归上限有提示', r.findings.some(f => f.title.indexOf('递归未完全展开') >= 0));
  }
  const dp = path.join(__dirname, 'fixtures', 'deep_lsb.png');
  if (fs.existsSync(dp)) {
    const d = M.decodePNG(fs.readFileSync(dp), {});
    const scan = M.scanImage({ width: d.width, height: d.height, bitDepth: d.bitDepth, colorType: d.colorType, channels: d.channels }, { deep: true, maxBit: 3 });
    const text = scan.findings.map(f => [f.title, f.preview, f.detail].join('\n')).join('\n');
    check('深度扫描能命中 bit3', text.indexOf('flag{deep_lsb}') >= 0);
  }
  const tp = path.join(__dirname, 'fixtures', 'iend_trailer.png');
  if (fs.existsSync(tp)) {
    const b = fs.readFileSync(tp);
    const rep = M.repairPNG(b, {});
    check('修复副本保留 IEND 后载荷', !rep.error && Buffer.from(rep.bytes).toString('latin1').indexOf('flag{iend_trailer}') >= 0);
  }
}

console.log('\n== 内存边界 ==');
{
  const p = path.join(__dirname, 'fixtures', 'bmp_bad_colors.bmp');
  if (fs.existsSync(p)) {
    const r = M.analyze(fs.readFileSync(p), 'bmp_bad_colors.bmp', {});
    const imgs = r.images.filter(x => x.image && x.image.palette);
    const maxPal = imgs.reduce((m, x) => Math.max(m, x.image.palette.length), 0);
    check('BMP colorsUsed 被收敛（palette <= 768B）', maxPal <= 768, 'palette=' + maxPal);
    check('BMP colorsUsed 异常已报告', r.findings.some(f => f.title.indexOf('调色板声明数量异常') >= 0));
  }
}

console.log('\n== 修复 ==');
{
  const cf = path.join(__dirname, 'fixtures', 'crc_fixed_height.png');
  if (fs.existsSync(cf)) {
    const b = fs.readFileSync(cf);
    const rec = M.recoverDims(b, { limit: 4000 });
    check('CRC 被重算后仍能靠 IDAT 还原 32x48', rec.candidates.some(c => c.width === 32 && c.height === 48));
  }
  const p = 'Z:/laragon/ctf/challenges/school/123/misc/1.png';
  if (fs.existsSync(p)) {
    const b = fs.readFileSync(p);
    const rec = M.recoverDims(b, { limit: 4000 });
    check('尺寸恢复首选 1587x2245', rec.candidates.length > 0 && rec.candidates[0].width === 1587 && rec.candidates[0].height === 2245 && rec.candidates[0].crcOk,
      JSON.stringify(rec.candidates[0] || {}));
    const rep = M.repairPNG(b, { width: 1587, height: 2245 });
    check('修复副本可重新解析', !rep.error && rep.bytes.length > 0);
    const parsed = M.parseChunks(rep.bytes);
    const ihdr = M.parseIHDR(parsed.chunks.find(c => c.type === 'IHDR'));
    check('修复后 IHDR 尺寸正确', ihdr.width === 1587 && ihdr.height === 2245);
    check('修复后 IHDR CRC 通过', parsed.chunks.find(c => c.type === 'IHDR').crcOk);
    check('修复后所有 chunk CRC 通过', parsed.chunks.every(c => c.crcOk));
  } else console.log('  SKIP 1.png');
}

console.log('\n== 音频 ==');
{
  const wav = fs.readFileSync(path.join(__dirname, 'fixtures', 'wav_lsb.wav'));
  const p = M.parseWAV(wav);
  const pcm = M.decodeWAVPCM(p, wav);
  check('WAV fmt/data 解析', !p.error && p.fmt.channels === 1 && p.fmt.sampleRate === 8000 && p.fmt.bits === 16 && p.dataChunks.length === 1, p.error || JSON.stringify(p.fmt));
  check('WAV PCM 帧数', !pcm.error && pcm.frames === 1600 && pcm.channels === 1, pcm.error || String(pcm.frames));
  const r = M.analyze(wav, 'wav_lsb.wav', {});
  const text = findingText(r);
  check('WAV LSB flag', text.indexOf('flag{wav_lsb}') >= 0);
  check('WAV 音频对象', !!r.audio && r.audio.format === 'WAV' && r.audio.pcm && r.audio.pcm.frames === 1600);

  const morseWav = fs.readFileSync(path.join(__dirname, 'fixtures', 'wav_morse.wav'));
  const mp = M.decodeWAVPCM(M.parseWAV(morseWav), morseWav);
  const m = M.morseDecodePCM(mp);
  check('Morse SOS', m.text === 'SOS' && m.elements >= 6, JSON.stringify(m));
  const sp = M.spectrogram(mp, { fftSize: 1024 });
  let best = -1e9, bestK = 0;
  for (let k = 0; k < sp.height; k++) {
    let sum = 0;
    for (let f = 0; f < sp.width; f++) sum += sp.data[f * sp.height + k];
    if (sum > best) { best = sum; bestK = k; }
  }
  const peakFreq = bestK * sp.sampleRate / sp.fftSize;
  check('频谱峰值 ~800Hz', sp.width > 10 && Math.abs(peakFreq - 800) < 40, `peak=${peakFreq.toFixed(1)}Hz frames=${sp.width}`);

  const stereo = fs.readFileSync(path.join(__dirname, 'fixtures', 'wav_stereo_lsb.wav'));
  const sr = M.analyze(stereo, 'wav_stereo_lsb.wav', {});
  check('WAV 立体声 LSB flag', findingText(sr).indexOf('flag{wav_stereo}') >= 0);

  const ext = fs.readFileSync(path.join(__dirname, 'fixtures', 'wav_extensible.wav'));
  const er = M.analyze(ext, 'wav_extensible.wav', {});
  check('WAVE_FORMAT_EXTENSIBLE 解码', findingText(er).indexOf('flag{wav_extensible}') >= 0 && !findingText(er).includes('非 PCM/float WAV'));

  const mp3 = fs.readFileSync(path.join(__dirname, 'fixtures', 'mp3_id3.mp3'));
  const tag = M.parseID3v2(mp3, 0);
  check('ID3v2 帧解析', !!tag && tag.version === 3 && tag.frames.some(f => f.id === 'TXXX') && tag.frames.some(f => f.id === 'APIC'), tag ? tag.frames.map(f => f.id).join(',') : 'null');
  const mr = M.analyze(mp3, 'mp3_id3.mp3', {});
  const mt = findingText(mr);
  check('ID3 文本/APIC 命中', mt.indexOf('flag{id3_txxx}') >= 0 && mt.indexOf('ID3 APIC') >= 0);
  const v1 = M.parseID3v1(fs.readFileSync(path.join(__dirname, 'fixtures', 'mp3_id3v1.mp3')));
  check('ID3v1 解析', !!v1 && v1.comment.indexOf('flag{id3v1_only}') >= 0, JSON.stringify(v1));
  const v22 = M.analyze(fs.readFileSync(path.join(__dirname, 'fixtures', 'mp3_id3v22.mp3')), 'mp3_id3v22.mp3', {});
  check('ID3v2.2 PIC', findingText(v22).indexOf('flag{id3v22}') >= 0 && findingText(v22).indexOf('ID3 APIC') >= 0);

  {
    const ss = n => Uint8Array.from([(n >> 21) & 127, (n >> 14) & 127, (n >> 7) & 127, n & 127]);
    const cat = arr => { const n = arr.reduce((a, x) => a + x.length, 0), o = new Uint8Array(n); let p = 0; for (const x of arr) { o.set(x, p); p += x.length; } return o; };
    const frame = (id, payload, flags) => cat([Buffer.from(id), ss(payload.length), Uint8Array.from([(flags >> 8) & 255, flags & 255]), payload]);
    const tagOf = frameData => cat([Uint8Array.from([73, 68, 51, 4, 0, 0]), ss(frameData.length), frameData]);
    const unsync = frame('TIT2', Uint8Array.from([0, 65, 0xff, 0, 66]), 0x0002);
    const t4 = M.parseID3v2(tagOf(unsync), 0);
    check('ID3v2.4 帧 unsync', !!t4 && Array.from(t4.frames[0].data).join(',') === '0,65,255,66' && M.decodeID3Text(t4.frames[0].data.subarray(1), 0) === 'AÿB', t4 ? Array.from(t4.frames[0].data).join(',') : 'null');
    const dliPayload = cat([ss(3), Uint8Array.from([0, 65, 66])]);
    const dli = frame('TIT2', dliPayload, 0x0001);
    const td = M.parseID3v2(tagOf(dli), 0);
    check('ID3v2.4 帧 DLI', !!td && M.decodeID3Text(td.frames[0].data.subarray(1), 0) === 'AB', td ? Array.from(td.frames[0].data).join(',') : 'null');
  }
}

console.log('\n== PCAP ==');
{
  const pb = fs.readFileSync(path.join(__dirname, 'fixtures', 'pcap_http.pcap'));
  const p = M.parsePCAP(pb);
  check('pcap 全局头/包数', !p.error && p.format === 'pcap' && p.linkTypes[0] === 1 && p.packets.length === 6, p.error || JSON.stringify({ n: p.packets.length, lt: p.linkTypes }));
  check('pcap 尾挂识别', !!p.trailing && p.trailing.length === 18, p.trailing && String(p.trailing.length));
  const r = M.analyze(pb, 'pcap_http.pcap', {});
  const text = findingText(r);
  check('PCAP HTTP flag', text.indexOf('flag{pcap_http}') >= 0);
  check('PCAP 乱序 TCP 重组', text.indexOf('flag{pcap_order}') >= 0);
  check('PCAP DNS 查询', !!r.pcap && r.pcap.dns.some(x => x.name === 'flag.example.com'), r.pcap ? JSON.stringify(r.pcap.dns) : 'no pcap');
  check('PCAP TTL 异常', !!r.pcap && r.pcap.ttlAnomalies.some(x => x.min <= 3 && x.max >= 64), r.pcap ? JSON.stringify(r.pcap.ttlAnomalies) : 'no pcap');
  check('PCAP HTTP 请求', !!r.pcap && r.pcap.http.some(x => x.kind === 'request' && x.path === '/flag'), r.pcap ? JSON.stringify(r.pcap.http) : 'no pcap');
  const st = r.pcap && r.pcap.streams.find(s => s.sport === 12347);
  check('PCAP 流 TTL 可见', !!st && st.ttlMin === 64, st ? JSON.stringify(st) : 'no stream');

  const ng = fs.readFileSync(path.join(__dirname, 'fixtures', 'pcap_ng.pcapng'));
  const np = M.parsePCAP(ng);
  check('pcapng 解析', !np.error && np.format === 'pcapng' && np.packets.length === 1 && np.linkTypes[0] === 1, np.error || JSON.stringify({ n: np.packets.length, lt: np.linkTypes }));
  const nr = M.analyze(ng, 'pcap_ng.pcapng', {});
  check('pcapng flag', findingText(nr).indexOf('flag{pcapng}') >= 0);

  const ip6 = fs.readFileSync(path.join(__dirname, 'fixtures', 'pcap_ipv6.pcap'));
  const ir = M.analyze(ip6, 'pcap_ipv6.pcap', {});
  check('IPv6 UDP flag', findingText(ir).indexOf('flag{pcap_ipv6}') >= 0);
  const nbe = M.parsePCAP(fs.readFileSync(path.join(__dirname, 'fixtures', 'pcap_ng_be.pcapng')));
  check('pcapng 大端解析', !nbe.error && nbe.packets.length === 1 && nbe.linkTypes[0] === 1, nbe.error || JSON.stringify({ n: nbe.packets.length }));
  const spb = M.parsePCAP(fs.readFileSync(path.join(__dirname, 'fixtures', 'pcap_ng_spb.pcapng')));
  check('pcapng SPB 去填充', !spb.error && spb.packets.length === 1 && spb.packets[0].inclLen === spb.packets[0].origLen && spb.packets[0].inclLen % 4 !== 0, spb.error || JSON.stringify(spb.packets[0] && { incl: spb.packets[0].inclLen, orig: spb.packets[0].origLen }));

  const wrap = M.reassembleTCP([
    { src: 'a', dst: 'b', sport: 1, dport: 2, seq: 0xfffffff0, payload: Buffer.from('A'.repeat(32)), ttl: 64 },
    { src: 'a', dst: 'b', sport: 1, dport: 2, seq: 0x10, payload: Buffer.from('B'.repeat(16)), ttl: 64 }
  ]);
  check('TCP seq wrap 重组', wrap.length === 1 && Buffer.from(wrap[0].payload).toString() === 'A'.repeat(32) + 'B'.repeat(16) && wrap[0].retrans === 0, wrap[0] ? `${wrap[0].bytes}B retrans=${wrap[0].retrans}` : 'none');

  {
    const n = 100001;
    const capBuf = Buffer.alloc(24 + n * 16);
    capBuf.writeUInt32LE(0xa1b2c3d4, 0); capBuf.writeUInt16LE(2, 4); capBuf.writeUInt16LE(4, 6);
    capBuf.writeUInt32LE(65535, 16); capBuf.writeUInt32LE(1, 20);
    for (let i = 0; i < n; i++) capBuf.writeUInt32LE(1, 24 + i * 16);
    const cp = M.parsePCAP(capBuf);
    check('pcap 包数上限不误判尾挂', cp.packets.length === 100000 && cp.trailing === null && cp.warnings.some(x => x.indexOf('包数超过上限') >= 0), JSON.stringify({ n: cp.packets.length, tail: cp.trailing && cp.trailing.length, w: cp.warnings }));
  }
}

console.log('\n== 畸形输入（不得抛异常/挂死）==');
let fuzzFail = 0;
const t0 = Date.now();
for (const fx of meta.fixtures) {
  const bytes = Buffer.from(fx.b64, 'base64');
  const cuts = [0, 1, 2, 3, 5, 8, 10, 16, 32, 64, 100, 200, 500, Math.floor(bytes.length / 2), bytes.length - 1];
  for (const n of cuts) {
    if (n < 0 || n > bytes.length) continue;
    try {
      const r = M.analyze(bytes.subarray(0, n), 'cut-' + n, { maxScanPixels: 200000 });
      if (!r || !Array.isArray(r.findings)) throw new Error('bad result');
    } catch (e) { fuzzFail++; console.log('   throw', fx.name, n, e && e.message); }
  }
}
for (let i = 0; i < 60; i++) {
  const n = 1 + (i * 37) % 4096;
  const buf = crypto.randomBytes(n);
  try {
    const r = M.analyze(buf, 'rand-' + i, { maxScanPixels: 200000 });
    if (!r || !Array.isArray(r.findings)) throw new Error('bad result');
  } catch (e) { fuzzFail++; console.log('   throw random', n, e && e.message); }
}
check('畸形输入零异常', fuzzFail === 0, fuzzFail + ' 次异常');
check('畸形输入未挂死（<20s）', Date.now() - t0 < 20000, (Date.now() - t0) + 'ms');

console.log('\n== 报告生成 ==');
{
  const bytes = fs.readFileSync(path.join(__dirname, 'fixtures', 'second_stream.png'));
  const r = M.analyze(bytes, 'second_stream.png', {});
  const md = M.buildReport(r);
  check('报告含 find/产物/复现', md.indexOf('# misc大手子') >= 0 && md.indexOf('## 发现') >= 0 && md.indexOf('## 复现路径') >= 0);
}

console.log('\n== 双图对比 ==');
{
  const mk = vals => ({ width: vals.length, height: 1, channels: { R: Uint8Array.from(vals) } });
  const d = M.diffImages(mk([0, 255, 7]), mk([255, 255, 2]), { mode: 'xor' });
  check('XOR 逐像素', !d.error && d.data[0] === 255 && d.data[4] === 0 && d.data[8] === 5 && d.data[3] === 255, d.error || Array.from(d.data).join(','));
  check('XOR 统计', d.stats.changed === 2 && d.stats.pixels === 3 && d.stats.maxDiff === 255 && Math.abs(d.stats.meanDiff - 260 / 3) < 1e-9, JSON.stringify(d.stats));
  const ab = M.diffImages(mk([255, 10]), mk([0, 30]), { mode: 'abs' });
  check('绝对差', ab.data[0] === 255 && ab.data[4] === 20, Array.from(ab.data).join(','));
  const sb = M.diffImages(mk([0, 5]), mk([1, 7]), { mode: 'sub' });
  check('差值 a-b 取模', sb.data[0] === 255 && sb.data[4] === ((5 - 7) & 255), Array.from(sb.data).join(','));
  const mm = M.diffImages(mk([1, 2]), mk([1]), {});
  check('尺寸不符拒绝', !!mm.error && /尺寸不同/.test(mm.error), mm.error);
  const g = M.diffImages({ width: 1, height: 1, channels: { R: Uint8Array.from([3]) } }, { width: 1, height: 1, channels: { R: Uint8Array.from([1]) } }, { mode: 'xor' });
  check('灰度图三通道回退', g.data[0] === 2 && g.data[1] === 2 && g.data[2] === 2, Array.from(g.data).join(','));
  const short = M.diffImages({ width: 2, height: 2, channels: { R: Uint8Array.from([1, 2, 3, 4]) } }, { width: 2, height: 2, channels: { R: Uint8Array.from([1, 2]) } }, {});
  check('通道长度不符拒绝', !!short.error && /通道长度/.test(short.error), short.error);
  const zero = M.diffImages({ width: 0, height: 1, channels: { R: new Uint8Array(0) } }, { width: 0, height: 1, channels: { R: new Uint8Array(0) } }, {});
  check('零尺寸对比拒绝', !!zero.error, zero.error);
}

console.log('\n== 报告模板 / 批量报告 ==');
{
  const r = M.analyze(fs.readFileSync(path.join(__dirname, 'fixtures', 'second_stream.png')), 'second_stream.png', {});
  const full = M.buildReport(r);
  const brief = M.buildReport(r, { template: 'brief' });
  const wp = M.buildReport(r, { template: 'wp' });
  check('完整报告', full.indexOf('## 发现') >= 0 && full.indexOf('## 复现路径') >= 0);
  check('速报', brief.indexOf('速报') >= 0 && brief.indexOf('## 关键发现') >= 0 && brief.indexOf('flag{second_stream_lsb}') >= 0);
  check('WP 框架', wp.indexOf('## 一、题目信息') >= 0 && wp.indexOf('## 二、分析过程') >= 0 && wp.indexOf('## 三、flag') >= 0);
  const other = M.analyze(fs.readFileSync(path.join(__dirname, 'fixtures', 'bmp_gap.bmp')), 'bmp_gap.bmp', {});
  const batch = M.buildBatchReport([r, other]);
  check('批量报告含两个文件与 flag', batch.indexOf('second_stream.png') >= 0 && batch.indexOf('bmp_gap.bmp') >= 0 && batch.indexOf('## 汇总') >= 0 && batch.indexOf('flag{second_stream_lsb}') >= 0);
  check('批量报告表行数', (batch.match(/^\| \d+ \|/gm) || []).length === 2, String((batch.match(/^\| \d+ \|/gm) || []).length));
  const pipe = M.analyze(fs.readFileSync(path.join(__dirname, 'fixtures', 'second_stream.png')), 'a|b.png', {});
  check('WP 表格转义竖线', M.buildReport(pipe, { template: 'wp' }).indexOf('a\\|b.png') >= 0);
}

console.log('\n== 零尺寸图 ==');
{
  const b = Buffer.alloc(54);
  b.write('BM', 0);
  b.writeUInt32LE(54, 2);
  b.writeUInt32LE(54, 10);
  b.writeUInt32LE(40, 14);
  b.writeInt32LE(0, 18);
  b.writeInt32LE(1, 22);
  b.writeUInt16LE(1, 26);
  b.writeUInt16LE(24, 28);
  const info = M.parseBMP(b);
  const img = M.decodeBMP(b, info);
  check('零宽 BMP 解码拒绝', !!img.error && /宽高为 0/.test(img.error), img.error);
  check('零尺寸位平面返回 null', M.renderPlane({ width: 0, height: 1, channels: { R: new Uint8Array(0) } }, 'R', 0) === null);
  check('零尺寸缩略图返回 null', M.renderImage({ width: 0, height: 1, channels: { R: new Uint8Array(0) } }, 100) === null);
  let threw = false, r = null;
  try { r = M.analyze(b, 'zero-width.bmp', {}); } catch (e) { threw = true; }
  check('零宽 BMP 分析不抛异常', !threw && !!r, threw ? 'threw' : 'ok');
  check('零宽 BMP 有解码/跳过提示', !!r && r.findings.some(f => f.title.indexOf('BMP 像素解码失败') >= 0 || f.title.indexOf('跳过零尺寸') >= 0), r ? r.findings.map(f => f.title).join(' / ') : '');
  check('零宽 BMP 不进入图像列表', !!r && !(r.images || []).some(x => x.image && (x.image.width <= 0 || x.image.height <= 0)));
}

console.log('\n== 递归树父子链 ==');
{
  const r = M.analyze(fs.readFileSync(path.join(__dirname, 'fixtures', 'nested_png.png')), 'nested_png.png', { maxDepth: 3 });
  check('每个文件都有 id', r.files.length > 1 && r.files.every(f => typeof f.id === 'number'), JSON.stringify(r.files.map(f => f.id)));
  const ids = new Set(r.files.map(f => f.id));
  check('父节点全部可解析', r.files.filter(f => f.id !== 0).every(f => typeof f.parentId === 'number' && ids.has(f.parentId)), JSON.stringify(r.files.map(f => [f.id, f.parentId])));
  const depths = new Map(r.files.map(f => [f.id, f.depth]));
  check('深度与父节点自洽', r.files.every(f => f.id === 0 ? f.depth === 0 : f.depth === depths.get(f.parentId) + 1), JSON.stringify(r.files.map(f => [f.id, f.parentId, f.depth])));
}

console.log('\n== One PieNG 手法回归 ==');
{
  M.setFlagFormat('#{}#');   // 这场赛题用 # 包 flag；默认是 flag{}
  const SIGP = Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
  const mkChunk = (type, data) => {
    const t = Buffer.from(type, 'latin1');
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const crc = Buffer.alloc(4); crc.writeUInt32BE(M.crc32(Buffer.concat([t, data])) >>> 0);
    return Buffer.concat([len, t, data, crc]);
  };
  const mkPng = (w, h, px, extra) => {
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 6;
    const rowLen = w * 4 + 1;
    const raw = Buffer.alloc(rowLen * h);
    for (let y = 0; y < h; y++) {
      raw[y * rowLen] = 0;
      Buffer.from(px.buffer, y * w * 4, w * 4).copy(raw, y * rowLen + 1);
    }
    const parts = [SIGP, mkChunk('IHDR', ihdr), mkChunk('IDAT', zlib.deflateSync(raw))];
    for (const [t, d] of extra || []) parts.push(mkChunk(t, d));
    parts.push(mkChunk('IEND', Buffer.alloc(0)));
    return Buffer.concat(parts);
  };
  const W = 40, H = 40;
  const blank = () => { const p = new Uint8Array(W * H * 4); p.fill(200); return p; };
  // 按 extract() 的读取顺序写回像素：每个像素先按通道序、再按位序
  const embed = (px, text, chans, bits, col) => {
    const stream = [];
    for (const ch of text) for (let i = 7; i >= 0; i--) stream.push((ch.charCodeAt(0) >> i) & 1);
    let k = 0;
    const visit = (x, y) => {
      for (const c of chans) for (const b of bits) {
        if (k >= stream.length) return;
        const i = (y * W + x) * 4 + c;
        px[i] = (px[i] & ~(1 << b)) | (stream[k++] << b);
      }
    };
    if (col) { for (let x = 0; x < W && k < stream.length; x++) for (let y = 0; y < H && k < stream.length; y++) visit(x, y); }
    else { for (let y = 0; y < H && k < stream.length; y++) for (let x = 0; x < W && k < stream.length; x++) visit(x, y); }
  };

  const agbr = blank();
  embed(agbr, '#agbr_ok#', [3, 1, 2, 0], [7], true);          // AGBR, bit7, 列序
  const rAgbr = M.analyze(mkPng(W, H, agbr), 'agbr.png', { deep: true, maxScanPixels: 100000 });
  check('AGBR 四通道 bit7 列序能解出 # 型 flag', M.flags(rAgbr).indexOf('#agbr_ok#') >= 0, M.flags(rAgbr).join(' '));

  const multi = blank();
  embed(multi, '#multi_bit#', [0, 1, 2], [1, 2], false);      // RGB, bit1+bit2, 行序
  const rMulti = M.analyze(mkPng(W, H, multi), 'multi.png', { deep: true, maxScanPixels: 100000 });
  check('RGB bit1+2 多位组合能解出 flag', M.flags(rMulti).indexOf('#multi_bit#') >= 0, M.flags(rMulti).join(' '));

  // CRC 字段当 ASCII
  const crcPng = mkPng(W, H, blank());
  const idatPos = crcPng.indexOf(Buffer.from('IDAT'));
  const crcPos = idatPos - 4 + 8 + crcPng.readUInt32BE(idatPos - 4);
  Buffer.from('#AbC', 'latin1').copy(crcPng, crcPos);
  const rCrc = M.analyze(crcPng, 'crc.png', {});
  const crcFinding = rCrc.findings.find(f => f.type === 'crc_ascii');
  check('CRC 字段里的 ASCII 会被读出来', !!crcFinding && crcFinding.preview.indexOf('#AbC') >= 0, crcFinding ? crcFinding.preview : '无');

  // 伪 chunk
  const rFake = M.analyze(mkPng(W, H, blank(), [['tXEt', Buffer.from('x#fake_chunk#x', 'latin1')]]), 'fake.png', {});
  const fakeFinding = rFake.findings.find(f => f.type === 'chunk_name');
  check('非标准 chunk 类型被点名', !!fakeFinding && fakeFinding.title.indexOf('tXEt') >= 0, fakeFinding ? fakeFinding.title : '无');
  check('伪 chunk 里的 # 型 flag 被抓出', M.flags(rFake).indexOf('#fake_chunk#') >= 0, M.flags(rFake).join(' '));

  // 元数据 hex
  const hexPayload = Buffer.from('#meta_hex#', 'latin1').toString('hex');
  const rMeta = M.analyze(mkPng(W, H, blank(), [['tEXt', Buffer.from('Comment\0' + hexPayload, 'latin1')]]), 'meta.png', {});
  const metaFinding = rMeta.findings.find(f => f.type === 'meta_decode');
  check('tEXt 里的 hex 自动解码', !!metaFinding && metaFinding.actual.indexOf('#meta_hex#') >= 0, metaFinding ? metaFinding.actual : '无');

  // 默认格式（flag{...}）不应该把 # 型当 flag；换回自定义才认
  M.setFlagFormat('flag{}');
  const rDefault = M.analyze(mkPng(W, H, blank(), [['tXEt', Buffer.from('#fake_chunk#', 'latin1')]]), 'fake2.png', {});
  check('默认格式不认 # 型 flag', M.flags(rDefault).indexOf('#fake_chunk#') < 0, M.flags(rDefault).join(' '));
  const rFlagBraces = M.analyze(mkPng(W, H, blank(), [['tEXt', Buffer.from('K\0flag{std_fmt}', 'latin1')]]), 'std.png', {});
  check('默认格式认 flag{...}', M.flags(rFlagBraces).indexOf('flag{std_fmt}') >= 0, M.flags(rFlagBraces).join(' '));
  M.setFlagFormat('flag{}');   // 恢复默认，别影响后面的用例
}

console.log('\n== 编码侦探 / 画字 / 频域 / 新载体 ==');
{
  const s = b => (b ? Buffer.from(b).toString('latin1') : null);
  check('base32 "MZXW6===" → foo', s(M.b32decode('MZXW6===')) === 'foo');
  check('ascii85 → Hello World!', s(M.a85decode('<~87cURD]i,"Ebo80~>')) === 'Hello World!');
  check('base91 → Hello World!', s(M.b91decode('>OwJh>Io0Tv!8PE')) === 'Hello World!');
  check('uuencode 多行', s(M.uudecode(['begin 644 x', '#86)C', '"9&4 ', '`', 'end'].join('\n'))) === 'abcde');
  check('rot13 / rot47', M.rotN('Uryyb', 13) === 'Hello' && M.rot47('w6==@') === 'Hello');
  const nestHex = Buffer.from(Buffer.from('flag{nest}').toString('base64'), 'latin1').toString('hex');
  check('两层链 hex→base64', M.decodeChain(nestHex).some(r => r.text === 'flag{nest}'), nestHex);
  check('scanText 认出 base32', M.scanText('x MZXW6YTBOI====== y').some(r => r.text === 'foobar'));

  const W = 200, H = 24;
  const R = new Uint8Array(W * H), G = new Uint8Array(W * H), B = new Uint8Array(W * H);
  R.fill(100); G.fill(100); B.fill(100);
  const ink = (x, y) => { B[y * W + x] = 101; };
  for (let cell = 0; cell < 20; cell++) {
    const x0 = 10 + cell * 8;
    for (let y = 6; y < 14; y++) ink(x0, y);
    for (let x = x0; x < x0 + 4; x++) ink(x, 6);
  }
  const dr = M.detectDrawn({ width: W, height: H, channels: { R, G, B } });
  check('画字检测能定位到平底上的笔画', dr.findings.length >= 1, dr.findings.map(f => f.title).join(' | '));
  check('画字候选带裁剪图', !!(dr.artifacts[0] && dr.artifacts[0].image && dr.artifacts[0].image.width > 40));

  const SW = 128, SH = 128;
  const RA = new Uint8Array(SW * SH), GA = new Uint8Array(SW * SH), BA = new Uint8Array(SW * SH);
  for (let y = 0; y < SH; y++) {
    for (let x = 0; x < SW; x++) {
      const v = Math.round(128 + 60 * Math.sin(2 * Math.PI * x / 8));
      RA[y * SW + x] = GA[y * SW + x] = BA[y * SW + x] = v;
    }
  }
  const sp = M.spectrum({ width: SW, height: SH, channels: { R: RA, G: GA, B: BA } });
  check('频域峰值落在 ±0.125', sp.peaks.slice(0, 2).every(p => Math.abs(Math.abs(p.fx) - 0.125) < 1e-6 && p.fy === 0), JSON.stringify(sp.peaks.slice(0, 2)));

  const be32 = v => { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0); return b; };
  const be16 = v => { const b = Buffer.alloc(2); b.writeUInt16BE(v & 0xffff); return b; };
  const le32 = v => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; };
  const le16 = v => { const b = Buffer.alloc(2); b.writeUInt16LE(v & 0xffff); return b; };
  const ttf = Buffer.concat([
    be32(0x00010000), be16(1), be16(16), be16(0), be16(0),
    Buffer.from('cmap', 'latin1'), be32(0), be32(28), be32(16),
    Buffer.from('flag{font_tail}XX', 'latin1'),
    Buffer.from('TRAILflag{after_tables}', 'latin1')
  ]);
  const rt = M.analyze(ttf, 'x.ttf', {});
  check('TTF 目录解析 + 尾部 flag', M.flags(rt).indexOf('flag{after_tables}') >= 0, M.flags(rt).join(' '));

  const db = Buffer.alloc(4096);
  Buffer.from('SQLite format 3\0', 'latin1').copy(db, 0);
  be16(4096).copy(db, 16); be32(1).copy(db, 28); be32(1).copy(db, 56);
  const sqlite = Buffer.concat([db, Buffer.from('flag{sqlite_tail}', 'latin1')]);
  const rd = M.analyze(sqlite, 'x.db', {});
  check('SQLite 页结构 + 尾部 flag', M.flags(rd).indexOf('flag{sqlite_tail}') >= 0, M.flags(rd).join(' '));

  const elf = Buffer.alloc(64);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(elf, 0);
  le16(2).copy(elf, 16); le16(0x3e).copy(elf, 18); le32(64).copy(elf, 40); le16(64).copy(elf, 58); le16(0).copy(elf, 60);
  const re = M.analyze(Buffer.concat([elf, Buffer.from('flag{elf_tail}', 'latin1')]), 'x.elf', {});
  check('ELF 头 + 尾部 flag', M.flags(re).indexOf('flag{elf_tail}') >= 0, M.flags(re).join(' '));

  const tiny = { width: 3, height: 2, channels: { R: Uint8Array.from([1, 2, 3, 4, 5, 6]), G: Uint8Array.from([7, 8, 9, 10, 11, 12]), B: Uint8Array.from([13, 14, 15, 16, 17, 18]) } };
  const bmpBytes = M.encodeBMP(tiny);
  const bmpInfo = M.parseBMP(bmpBytes);
  const bmpBack = M.decodeBMP(bmpBytes, bmpInfo);
  check('encodeBMP 往返一致', bmpInfo.width === 3 && bmpInfo.height === 2 && bmpBack && bmpBack.channels && bmpBack.channels.R[0] === 1 && bmpBack.channels.R[5] === 6 && bmpBack.channels.B[0] === 13);
}
console.log('\n== 节点编辑器 / CRC 工具 / JPEG 熵自检 / 自定义宽高 ==');
{
  const mk = (w, h, fn) => {
    const n = w * h;
    const R = new Uint8Array(n), G = new Uint8Array(n), B = new Uint8Array(n), A = new Uint8Array(n).fill(255);
    for (let i = 0; i < n; i++) {
      const o = fn(i % w, Math.floor(i / w));
      R[i] = o[0]; G[i] = o[1]; B[i] = o[2];
    }
    return { width: w, height: h, channels: { R, G, B, A } };
  };
  const src = mk(4, 1, x => [x * 10, x * 20, x * 30]);
  const op = (t, p, ins) => M.applyNodeOp(t, p, ins);

  const ch = op('channel', { ch: 'R' }, [src]).image;
  check('节点 通道提取', ch.channels.R[1] === 10 && ch.channels.G[1] === 10);
  const pl = op('plane', { ch: 'R', bit: 1 }, [src]).image;
  check('节点 位平面', pl.channels.R[1] === 255 && pl.channels.R[2] === 0);
  const inv = op('invert', {}, [src]).image;
  check('节点 反色', inv.channels.R[1] === 245 && inv.channels.R[3] === 225);
  const ord = op('order', { order: 'BGR' }, [src]).image;
  check('节点 通道重排', ord.channels.R[1] === 30 && ord.channels.B[1] === 10);
  const cr = op('crop', { x: 1, y: 0, w: 2, h: 1 }, [src]).image;
  check('节点 裁剪', cr.width === 2 && cr.channels.R[0] === 10 && cr.channels.R[1] === 20);
  const sc = op('scale', { w: 3, h: 2 }, [src]).image;
  check('节点 缩放', sc.width === 3 && sc.height === 2 && sc.channels.R[2] === 20);
  const xo = op('xor', {}, [src, src]).image;
  check('节点 XOR 自等零', xo.channels.R.every(v => v === 0));
  const df = op('diff', {}, [src, mk(4, 1, x => [x * 10, 0, 0])]).image;
  check('节点 差值', df.channels.R[2] === 0 && df.channels.G[2] === 40);
  const po = op('posterize', { bits: 1 }, [mk(1, 1, () => [130, 10, 200])]).image;
  check('节点 量化', po.channels.R[0] === 255 && po.channels.G[0] === 0 && po.channels.B[0] === 255);
  const gy = op('gray', {}, [mk(1, 1, () => [10, 20, 30])]).image;
  check('节点 灰度', gy.channels.R[0] === 18 && gy.channels.G[0] === 18);
  const pa = op('palette', {}, [src]).image;
  check('节点 调色板', pa.width === 256 && pa.height === 16);

  const graph = [
    { id: 1, type: 'source' },
    { id: 2, type: 'channel', params: { ch: 'R' } },
    { id: 3, type: 'invert', params: {} },
    { id: 4, type: 'output' }
  ];
  const links = [{ from: 1, to: 2, port: 0 }, { from: 2, to: 3, port: 0 }, { from: 3, to: 4, port: 0 }];
  const gr = M.evalNodeGraph(graph, links, { 1: src });
  check('节点图链式求值', gr.images[4] && gr.images[4].channels.R[1] === 245, JSON.stringify(gr.errors));
  const cyc = M.evalNodeGraph(
    [{ id: 1, type: 'invert', params: {} }, { id: 2, type: 'output' }],
    [{ from: 2, to: 1, port: 0 }, { from: 1, to: 2, port: 0 }], {});
  check('节点图环检测不挂死', /环/.test(cyc.errors[1] || ''), JSON.stringify(cyc.errors));

  const b1 = M.crc32Brute(M.crc32(Buffer.from('abc')), { charset: 'abc', maxLen: 3 });
  check('CRC 反查命中 abc', b1.hits.indexOf('abc') >= 0, JSON.stringify(b1));
  const b2 = M.crc32Brute(M.crc32(Buffer.from('flag{abc}')), { charset: 'abc', maxLen: 3, prefix: 'flag{', suffix: '}' });
  check('CRC 反查带前后缀', b2.hits.indexOf('abc') >= 0, JSON.stringify(b2));

  const tiny = { width: 3, height: 2, channels: { R: Uint8Array.from([1, 2, 3, 4, 5, 6]), G: Uint8Array.from([7, 8, 9, 10, 11, 12]), B: Uint8Array.from([13, 14, 15, 16, 17, 18]) } };
  const bmpBytes = M.encodeBMP(tiny);
  const ed = M.editBMPDims(bmpBytes, 9, 4);
  const edInfo = M.parseBMP(ed.bytes);
  check('BMP 自定义宽高', !ed.error && edInfo.width === 9 && edInfo.absH === 4 && ed.bytes.length === bmpBytes.length, ed.error || '');

  const pngIn = fs.readFileSync(path.join(__dirname, 'fixtures', 'bad_crc_height.png'));
  const pngOut = M.repairPNG(pngIn, { width: 17, height: 9 });
  const pp = M.parseChunks(pngOut.bytes);
  const ih = M.parseIHDR(pp.chunks.find(c => c.type === 'IHDR'));
  check('PNG 自定义宽高 + CRC 重算', !pngOut.error && ih.width === 17 && ih.height === 9 && pp.chunks.every(c => c.crcOk), pngOut.error || '');

  const gifBuf = fs.readFileSync(path.join(__dirname, 'fixtures', 'gif_lzw.gif'));
  const rg = M.analyze(gifBuf, 'gif_lzw.gif', {});
  check('GIF 逐帧元数据入结果', !!rg.gif && rg.gif.frames.length === 2 && !!rg.gif.frames[0].image && !!rg.gif.frames[0].image.palette,
    rg.gif ? JSON.stringify({ frames: rg.gif.frames.length, img: !!rg.gif.frames[0].image, pal: !!(rg.gif.frames[0].image && rg.gif.frames[0].image.palette) }) : 'no gif');

  // 16x16 灰度基线 JPEG（来自 CRC_CHECK/image-crc.html 的自检向量）
  const jpgHex = 'ffd8ffe000104a46494600010100000100010000ffdb004300080606070605080707070909080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c231c1c2837292c30313434341f27393d38323c2e333432ffc0000b080010001001011100ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffda0008010100003f00e07c1d6dfeaf8af79f0ecb6fa669d35fde3f976b6b134d33ed276a28cb1c0e4e003d2bc7bc1d6dfeaf8af4df155ccda57c2bd72e2048d9dedc5b90e091b6575898f0473b5c91ef8ebd2bffd9';
  const jpg = Buffer.from(jpgHex, 'hex');
  const je = M.analyzeJPEGEntropy(jpg);
  check('JPEG 熵自检：合法图剩余 0', je.supported && je.ok && je.leftover === 0 && je.extra === 0, JSON.stringify(je));
  const jt = Buffer.from(jpg);
  jt[je.hOff] = 0; jt[je.hOff + 1] = 8;
  const jb = M.analyzeJPEGEntropy(jt);
  check('JPEG 熵自检：高度改小被检出', jb.ok && jb.leftover > 0 && jb.suggestedH === 16, JSON.stringify(jb));
  const jed = M.editJPEGDims(jpg, 8, 12);
  const jSegs = M.parseSegments(jed.bytes);
  const jSof = jSegs.segs.find(s => s.marker === 0xC0);
  check('JPEG 自定义宽高', !jed.error && jSof && ((jSof.data[1] << 8) | jSof.data[2]) === 12 && ((jSof.data[3] << 8) | jSof.data[4]) === 8, jed.error || '');
  const jrec = M.recoverJPEGDims(jpg);
  check('JPEG 尺寸候选含 16x16', !jrec.error && jrec.candidates.some(c => c.width === 16 && c.height === 16), jrec.error || JSON.stringify(jrec.candidates.slice(0, 4)));

  // BMP：文件末尾再压 3 行像素，头里仍写 3x2 → 应反推出 3x5
  const bmpPad = M.encodeBMP(tiny);
  const rowPad = Buffer.alloc(12);
  const bmpExtra = Buffer.concat([bmpPad, rowPad, rowPad, rowPad]);
  const brec = M.recoverBMPDims(bmpExtra);
  check('BMP 尺寸候选含 3x5', !brec.error && brec.widthFixed.some(c => c.width === 3 && c.height === 5), brec.error || JSON.stringify(brec.widthFixed.slice(0, 4)));

  // GIF：把帧高度改小 4 行，LZW 里仍有多余像素 → 应报 gif_extra_rows
  const gif0 = fs.readFileSync(path.join(__dirname, 'fixtures', 'gif_lzw.gif'));
  const gp0 = M.parseGIF(gif0);
  const f0 = gp0.frames[0];
  const shrunk = Buffer.from(gif0);
  const nh = Math.max(2, f0.height - 4);
  shrunk[f0.offset + 7] = nh & 255;
  shrunk[f0.offset + 8] = (nh >> 8) & 255;
  const rShrunk = M.analyze(shrunk, 'gif-shrunk.gif', {});
  const extraF = rShrunk.findings.find(x => x.type === 'gif_extra_rows');
  check('GIF 多余扫描行被检出', !!extraF && rShrunk.gif && rShrunk.gif.frames[0].extraRows === 4 && rShrunk.gif.frames[0].fullHeight === f0.height,
    extraF ? JSON.stringify({ extra: rShrunk.gif.frames[0].extraRows, full: rShrunk.gif.frames[0].fullHeight }) : '无 gif_extra_rows');
  const ged = M.editGIFDims(gif0, 0, f0.height + 3);
  const gp2 = M.parseGIF(ged.bytes);
  check('GIF 帧高/画布高度可改', !ged.error && gp2.frames[0].height === f0.height + 3 && gp2.lsd.height >= f0.height + 3, ged.error || JSON.stringify({ h: gp2.frames[0].height, lsd: gp2.lsd.height }));
}
console.log('\n== 模板随任务固化 ==');
{
  M.setFlagFormat('flag{}');
  // flags() 只认这一轮结果自己的模板，不受当前侧栏设置影响
  const fakeCustom = { findings: [{ type: 'lsb', preview: '#abcde#', actual: 'flag{zzz}', detail: '', title: '' }], artifacts: [], flagFormat: '#{}#' };
  const gotCustom = M.flags(fakeCustom);
  check('flags 用结果自带模板', gotCustom.indexOf('#abcde#') >= 0 && gotCustom.indexOf('flag{zzz}') < 0, JSON.stringify(gotCustom));
  check('flags 不改全局模板', M.getFlagFormat() === 'flag{}', M.getFlagFormat());

  const zc = fs.readFileSync(path.join(__dirname, 'fixtures', 'zip_comment.zip'));
  const a = M.analyze(zc, 'zip_comment.zip', { flagFormat: 'flag{}' });
  const b = M.analyze(zc, 'zip_comment.zip', { flagFormat: '#{}#' });
  check('analyze 记录本轮模板', a.flagFormat === 'flag{}' && b.flagFormat === '#{}#', a.flagFormat + ' / ' + b.flagFormat);
  check('analyze 跑完恢复全局模板', M.getFlagFormat() === 'flag{}', M.getFlagFormat());
  check('默认模板认出 ZIP 注释 flag', M.flags(a).indexOf('flag{zip_comment}') >= 0, JSON.stringify(M.flags(a)));
  check('自定义模板不误认 flag{}', M.flags(b).indexOf('flag{zip_comment}') < 0, JSON.stringify(M.flags(b)));
}
console.log('\n== ZIP 边界与 ZIP64 ==');
{
  const cat = (...p) => Buffer.concat(p);
  const U16 = n => { const b = Buffer.alloc(2); b.writeUInt16LE(n & 0xFFFF); return b; };
  const U32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
  const U64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };

  // 自己造 ZIP，测试才是自证的：想改哪个字段就改哪个
  function buildZip(specs, opts) {
    const locals = [], cds = [];
    let off = 0;
    for (const s of specs) {
      const name = Buffer.from(s.name || 'a.txt', 'latin1');
      const data = s.data || Buffer.alloc(0);
      const crc = M.crc32(data) >>> 0;
      const local = cat(Buffer.from([0x50, 0x4B, 3, 4]), U16(20), U16(0), U16(s.method || 0), U16(0), U16(0),
        U32(s.localCrc != null ? s.localCrc : crc),
        U32(s.localCsize != null ? s.localCsize : data.length),
        U32(s.localUsize != null ? s.localUsize : data.length),
        U16(name.length), U16(0), name);
      const c = s.cd || {};
      const extra = c.extra || Buffer.alloc(0);
      cds.push(cat(Buffer.from([0x50, 0x4B, 1, 2]), U16(20), U16(20), U16(0), U16(s.method || 0), U16(0), U16(0),
        U32(s.cdCrc != null ? s.cdCrc : (s.localCrc != null ? s.localCrc : crc)),
        U32(c.csize != null ? c.csize : data.length),
        U32(c.usize != null ? c.usize : data.length),
        U16(name.length), U16(extra.length), U16(0), U16(0), U16(0), U32(0),
        U32(c.offset != null ? c.offset : off), name, extra));
      locals.push(local, data);
      off += local.length + data.length;
    }
    const body = cat(...locals);
    const cd = cat(...cds);
    if (opts && opts.zip64) {
      const recOff = body.length + cd.length;
      const rec = cat(Buffer.from([0x50, 0x4B, 6, 6]), U64(44), U16(45), U16(45), U32(0), U32(0),
        U64(specs.length), U64(specs.length), U64(cd.length), U64(body.length));
      const loc = cat(Buffer.from([0x50, 0x4B, 6, 7]), U32(0), U64(recOff), U32(1));
      const eocd64 = cat(Buffer.from([0x50, 0x4B, 5, 6]), U16(0), U16(0), U16(0xFFFF), U16(0xFFFF), U32(0xFFFFFFFF), U32(0xFFFFFFFF), U16(0));
      return cat(body, cd, rec, loc, eocd64);
    }
    const eocd = cat(Buffer.from([0x50, 0x4B, 5, 6]), U16(0), U16(0), U16(specs.length), U16(specs.length), U32(cd.length), U32(body.length), U16(0));
    return cat(body, cd, eocd);
  }

  const payload = Buffer.from('flag!', 'latin1');

  // ZIP64 中央目录：32 位字段全是哨兵，真值在 0x0001 扩展里（顺序 usize → csize → offset）
  const z64extra = cat(U16(1), U16(24), U64(payload.length), U64(payload.length), U64(0));
  const z64 = buildZip([{ name: 'a.txt', data: payload, cd: { csize: 0xFFFFFFFF, usize: 0xFFFFFFFF, offset: 0xFFFFFFFF, extra: z64extra } }]);
  const p64 = M.parseZIP(z64);
  check('ZIP64 0x0001 尺寸被解析', p64.entries.length === 1 && p64.entries[0].csize === 5 && p64.entries[0].usize === 5 && p64.entries[0].dataStart >= 0,
    JSON.stringify(p64.entries.map(e => ({ c: e.csize, u: e.usize, d: e.dataStart }))));
  const a64 = M.auditZIP(z64, 'z64.zip');
  check('ZIP64 stored 产物等于声明长度', a64.artifacts.some(a => a.bytes && a.bytes.length === 5),
    JSON.stringify(a64.artifacts.map(a => a.bytes && a.bytes.length)));

  // ZIP64 EOCD：EOCD 里的 count/offset 是哨兵，真值在 ZIP64 EOCD 记录里
  const zeocd = buildZip([{ name: 'a.txt', data: payload }], { zip64: true });
  const peocd = M.parseZIP(zeocd);
  check('ZIP64 EOCD 被解析', peocd.entries.length === 1 && peocd.eocd && peocd.eocd.count === 1,
    JSON.stringify({ n: peocd.entries.length, e: peocd.eocd && peocd.eocd.count }));

  // 截断的 stored 条目：声明 100 字节，实际只有 5 字节
  const trunc = buildZip([{ name: 't.txt', data: payload, cd: { csize: 100, usize: 100 } }]);
  const at = M.auditZIP(trunc, 'trunc.zip');
  check('截断条目标注部分恢复', at.artifacts.some(a => a.bytes && /部分/.test(a.note)) && at.findings.some(f => /截断/.test(f.title + (f.detail || '') + (f.actual || ''))),
    JSON.stringify({ notes: at.artifacts.map(a => a.note), titles: at.findings.map(f => f.title) }));

  // 损坏的 deflate 条目：必须报解码失败，不能标成「已解压」
  const badDeflate = buildZip([{ name: 'b.bin', method: 8, data: Buffer.alloc(40, 0xAA), localCrc: 0, cdCrc: 0 }]);
  const ab = M.auditZIP(badDeflate, 'bad.zip');
  check('损坏 deflate 必须报错', ab.findings.some(f => /deflate|解压|EOF|unexpected/i.test(f.title + ' ' + (f.detail || ''))),
    JSON.stringify(ab.findings.map(f => f.title)));

  // stored 条目 CRC 不符
  const wrongCrc = buildZip([{ name: 'c.txt', data: payload, cdCrc: 0x12345678 }]);
  const ac = M.auditZIP(wrongCrc, 'crc.zip');
  check('stored CRC 不符被检出', ac.findings.some(f => /CRC/.test(f.title)), JSON.stringify(ac.findings.map(f => f.title)));

  // method 14：只喂条目自己的字节，且与相邻 stored 成员的先后顺序无关
  const lzfix = fs.readFileSync(path.join(__dirname, 'fixtures', 'zip_lzma.zip'));
  const lzE = M.parseZIP(lzfix).entries[0];
  const lzData = lzfix.subarray(lzE.dataStart, lzE.dataStart + lzE.csize);
  const marker = Buffer.from('order-marker', 'latin1');
  const mkLz = storedFirst => buildZip([
    ...(storedFirst ? [{ name: 'x.txt', data: marker }] : []),
    { name: 'lz.txt', method: 14, data: lzData, localCrc: 0, cdCrc: 0, cd: { usize: lzE.usize } },
    ...(storedFirst ? [] : [{ name: 'y.txt', data: marker }])
  ]);
  const zA = mkLz(true), zB = mkLz(false);
  const decA = M.auditZIP(zA, 'a.zip').artifacts.find(a => /lz\.txt/.test(a.name));
  const decB = M.auditZIP(zB, 'b.zip').artifacts.find(a => /lz\.txt/.test(a.name));
  check('LZMA 成员与顺序无关', !!decA && !!decB && Buffer.compare(Buffer.from(decA.bytes), Buffer.from(decB.bytes)) === 0,
    JSON.stringify({ a: decA && decA.bytes.length, b: decB && decB.bytes.length }));
  const uLz = M.unzipEntry(zA, M.parseZIP(zA).entries.find(e => e.name === 'lz.txt'));
  check('LZMA 只喂条目自己的字节', uLz.fed === lzData.length - 9,
    JSON.stringify({ fed: uLz.fed, expect: lzData.length - 9, csize: lzData.length }));

  // 流被截断时必须报出来，不能当成「已解压」
  const zCut = buildZip([{ name: 'lz.txt', method: 14, data: lzData.subarray(0, 13), localCrc: 0, cdCrc: 0, cd: { usize: lzE.usize } }]);
  const aCut = M.auditZIP(zCut, 'cut.zip');
  check('LZMA 截断报部分恢复', aCut.findings.some(f => f.type === 'zip_extract'),
    JSON.stringify({ titles: aCut.findings.map(f => f.title), notes: aCut.artifacts.map(a => a.note) }));
}
console.log('\n== 产物另存名 ==');
{
  const zipHead = Buffer.from([0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0]);
  const pngHead = Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
  check('内嵌 ZIP 给出 .zip 另存名', M.alternateName('stream-zlib-0x10.bin', zipHead) === 'stream-zlib-0x10.zip',
    M.alternateName('stream-zlib-0x10.bin', zipHead));
  check('内嵌 PNG 给出 .png 另存名', M.alternateName('lsb-3-b1-gbr.bin', pngHead) === 'lsb-3-b1-gbr.png',
    M.alternateName('lsb-3-b1-gbr.bin', pngHead));
  check('已是正确后缀不再另给', M.alternateName('a.zip', zipHead) === '', M.alternateName('a.zip', zipHead));
  check('未知格式不另给', M.alternateName('a.bin', Buffer.from([1, 2, 3, 4, 5, 6])) === '',
    M.alternateName('a.bin', Buffer.from([1, 2, 3, 4, 5, 6])));
}
console.log('\n== ZIP 口令破解 ==');
{
  const fix = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const zs = fix('zipcrypto_stored.zip');
  const zd = fix('zipcrypto_deflate.zip');
  const zdesc = fix('zipcrypto_desc.zip');
  const zp = fix('zip_pseudo.zip');
  const enc = new TextEncoder();

  const ins = M.zipCrackInspect(zs);
  check('ZIP 加密条目被识别为可爆破 ZipCrypto', ins.ok && ins.targets.length === 1 && ins.entries[0].kind === 'zipcrypto' && ins.entries[0].burstable,
    JSON.stringify(ins.entries));
  const prep = M.zipCrackPrepare(zs, 0);
  check('zipCrackPrepare 取出 12 字节头与校验字节', prep.ok && prep.header.length === 12 && prep.checkByte === ((M.parseZIP(zs).entries[0].crc >>> 24) & 0xFF));
  check('zipCryptCheck 口令正确/错误', M.zipCryptCheck(prep.header, prep.checkByte, enc.encode('1234')) &&
    !M.zipCryptCheck(prep.header, prep.checkByte, enc.encode('1235')));
  check('zipCryptConfirm 全量确认', M.zipCryptConfirm(prep, enc.encode('1234')) && !M.zipCryptConfirm(prep, enc.encode('1235')));
  check('非加密 ZIP 不进入爆破', (() => { const p = M.zipCrackPrepare(fix('zip_plain.zip'), 0); return p.ok === false; })());

  const spMask = M.zipCrackCompileSpace({ kind: 'mask', mask: '?d?d?d?d' });
  check('mask 编译计数 10000', spMask.ok && spMask.count === 10000, spMask.error || String(spMask.count));
  const rMask = M.zipCrackRange(prep, spMask, 0, spMask.count);
  check('mask ?d?d?d?d 命中 1234', rMask.found === '1234' && rMask.checked === 1235, JSON.stringify(rMask));

  {
    const lh = M.zipCrackCompileSpace({ kind: 'mask', mask: '?h' });
    const uh = M.zipCrackCompileSpace({ kind: 'mask', mask: '?H' });
    check('掩码 ?h 是小写十六进制', lh.ok && lh.count === 16 && lh.variants[0].positions[0].chars.join('') === '0123456789abcdef');
    check('掩码 ?H 是大写十六进制', uh.ok && uh.count === 16 && uh.variants[0].positions[0].chars.join('') === '0123456789ABCDEF');
    check('掩码 ?h?H 混合计数 256', M.zipCrackCompileSpace({ kind: 'mask', mask: '?h?H' }).count === 256);
    const spHex = M.zipCrackCompileSpace({ kind: 'mask', mask: '?h?h?h?h' });
    const rHex = M.zipCrackRange(prep, spHex, 0, spHex.count);
    check('掩码 ?h?h?h?h 按序命中 1234', rHex.found === '1234' && rHex.checked === 4661, JSON.stringify(rHex));
    check('掩码自定义字符集按字节去重', M.zipCrackCompileSpace({ kind: 'mask', mask: '?1?1', custom: { 1: 'aa1' } }).count === 4);
    const spMb = M.zipCrackCompileSpace({ kind: 'mask', mask: '?1?1?1?1', custom: { 1: '01234中' } });
    const rMb = M.zipCrackRange(prep, spMb, 0, spMb.count);
    check('掩码含多字节字符时按序命中 1234', spMb.count === 1296 && rMb.found === '1234' && rMb.checked === 311, JSON.stringify({ c: spMb.count, r: rMb }));

    const spBare = M.zipCrackCompileSpace({ kind: 'mask', mask: '????' });
    check('掩码 ???? 默认 4 位数字（10000）', spBare.ok && spBare.count === 10000 && spBare.bareCount === 4);
    const spMix = M.zipCrackCompileSpace({ kind: 'mask', mask: '????', bareTypes: ['u', 'l', 'd', 's'] });
    check('掩码 ???? 逐位选择类型（26×26×10×32）', spMix.ok && spMix.count === 216320, spMix.error || String(spMix.count));
    const spBareHex = M.zipCrackCompileSpace({ kind: 'mask', mask: '????', bareTypes: ['h', 'h', 'h', 'h'] });
    const rBareHex = M.zipCrackRange(prep, spBareHex, 0, spBareHex.count);
    check('掩码 ???? + h 类型命中 1234', rBareHex.found === '1234' && rBareHex.checked === 4661, JSON.stringify(rBareHex));
    const spBareMb = M.zipCrackCompileSpace({ kind: 'mask', mask: '????', bareTypes: ['1', '1', '1', '1'], custom: { 1: '01234中' } });
    const rBareMb = M.zipCrackRange(prep, spBareMb, 0, spBareMb.count);
    check('掩码 ???? 选择多字节自定义集命中 1234', spBareMb.count === 1296 && rBareMb.found === '1234' && rBareMb.checked === 311, JSON.stringify({ c: spBareMb.count, r: rBareMb }));
    const spBareLit = M.zipCrackCompileSpace({ kind: 'mask', mask: '????a' });
    check('掩码 ???? 后可直接跟字面量', spBareLit.ok && spBareLit.count === 10000 && spBareLit.variants[0].positions.length === 5 && spBareLit.variants[0].positions[4].chars[0] === 'a');
    check('掩码 ?? 是两个裸占位符', M.zipCrackCompileSpace({ kind: 'mask', mask: '??' }).count === 100);
    check('掩码 \\? 是字面问号（不产生可变位）', /可变位置/.test(M.zipCrackCompileSpace({ kind: 'mask', mask: '\\?' }).error || ''));
    check('掩码显式 ?d 仍可用', M.zipCrackCompileSpace({ kind: 'mask', mask: '?d' }).count === 10);
    check('掩码 ?q 解析为占位符 + 字面 q', (() => {
      const sp = M.zipCrackCompileSpace({ kind: 'mask', mask: '?q' });
      return sp.ok && sp.count === 10 && sp.variants[0].positions.length === 2 && sp.variants[0].positions[1].chars[0] === 'q';
    })());
    check('掩码 ?\\d 为占位符 + 字面 d', (() => {
      const sp = M.zipCrackCompileSpace({ kind: 'mask', mask: '?\\d' });
      return sp.ok && sp.count === 10 && sp.variants[0].positions.length === 2 && sp.variants[0].positions[1].chars[0] === 'd';
    })());
    check('掩码占位符可选字面类型 lit', (() => {
      const sp = M.zipCrackCompileSpace({ kind: 'mask', mask: '??', bareTypes: ['lit', 'd'] });
      return sp.ok && sp.count === 10 && sp.variants[0].positions[0].chars[0] === '?';
    })());
    check('maskBareCount 计数', M.maskBareCount('????') === 4 && M.maskBareCount('?d?l') === 0 && M.maskBareCount('?q') === 1);
    check('掩码错误带字符位置（未定义 ?2）', /^掩码第 1 个字符：掩码符号 \?2，未定义字符集/.test(M.zipCrackCompileSpace({ kind: 'mask', mask: '?2' }).error || ''));
    check('掩码裸占位符自定义集未定义报错', /^掩码第 1 个字符：占位符 #1 选择了 \?1，未定义字符集/.test(M.zipCrackCompileSpace({ kind: 'mask', mask: '?', bareTypes: ['1'] }).error || ''));
    check('掩码裸占位符类型无效报错', /占位符 #1 选择了 \?x 无效/.test(M.zipCrackCompileSpace({ kind: 'mask', mask: '?', bareTypes: ['x'] }).error || ''));
  }

  const prepD = M.zipCrackPrepare(zd, 0);
  const spDict = M.zipCrackCompileSpace({ kind: 'dict', words: ['nope', 'ctf2026', 'also-nope'] });
  const rDict = M.zipCrackRange(prepD, spDict, 0, spDict.count);
  check('字典命中 ctf2026（deflate 条目）', rDict.found === 'ctf2026' && rDict.checked === 2, JSON.stringify(rDict));

  const prepDesc = M.zipCrackPrepare(zdesc, 0);
  check('bit3 数据描述符走 DOS 时间高字节校验', prepDesc.dataDescriptor && prepDesc.checkByte === 0x4A, String(prepDesc.checkByte));
  const spBrute = M.zipCrackCompileSpace({ kind: 'brute', charset: '0123456789', minLen: 1, maxLen: 2 });
  const rBrute = M.zipCrackRange(prepDesc, spBrute, 0, spBrute.count);
  check('暴力 1–2 位数字命中 9', spBrute.count === 110 && rBrute.found === '9' && rBrute.checked === 10, JSON.stringify({ c: spBrute.count, r: rBrute }));

  {
    const sp = M.zipCrackCompileSpace({ kind: 'mask', mask: '?d?d?d?d' });
    let found = null, total = 0;
    for (let s = 0; s < sp.count && !found; s += 997) {
      const rr = M.zipCrackRange(prep, sp, s, 997);
      total += rr.checked;
      if (rr.found) found = rr.found;
    }
    check('区间切分等价（分片枚举仍命中）', found === '1234' && total === 1235, JSON.stringify({ found, total }));
    const empty = M.zipCrackRange(prep, sp, sp.count + 5, 10);
    check('区间越界返回空结果', empty.found === null && empty.checked === 0);
  }

  check('掩码 \\? 转义与自定义 ?1', M.zipCrackCompileSpace({ kind: 'mask', mask: '\\?a?1', custom: { 1: 'xyz' } }).count === 3);
  check('掩码自定义 ?2 未定义报错', /未定义/.test(M.zipCrackCompileSpace({ kind: 'mask', mask: '?2' }).error || ''));
  check('掩码无可变位置报错', /可变位置/.test(M.zipCrackCompileSpace({ kind: 'mask', mask: 'flag' }).error || ''));
  check('掩码 ?a 是 95 个可打印 ASCII', M.zipCrackCompileSpace({ kind: 'mask', mask: '?a' }).count === 95);
  check('掩码 ?s 不含字母数字和空格', (() => {
    const sp = M.zipCrackCompileSpace({ kind: 'mask', mask: '?s' });
    return sp.ok && sp.variants[0].positions[0].chars.every(c => !/[A-Za-z0-9 ]/.test(c));
  })());
  check('暴力长度范围计数（2 字符集 1–2 位 = 6）', M.zipCrackCompileSpace({ kind: 'brute', charset: 'ab', minLen: 1, maxLen: 2 }).count === 6);
  check('暴力空字符集报错', /字符集为空/.test(M.zipCrackCompileSpace({ kind: 'brute', charset: '', minLen: 1, maxLen: 2 }).error || ''));
  check('暴力长度倒置报错', /最大长度/.test(M.zipCrackCompileSpace({ kind: 'brute', charset: 'ab', minLen: 3, maxLen: 2 }).error || ''));
  check('掩码中文按 UTF-8 计入口令', (() => {
    const sp = M.zipCrackCompileSpace({ kind: 'mask', mask: '?d中' });
    return sp.ok && sp.count === 10 && sp.variants[0].positions[1].bytes[0].length === 3;
  })());

  const un = M.unlockZIP(zd, 'ctf2026');
  check('unlockZIP 解出明文', un.ok && un.okCount === 1 && Buffer.from(un.entries[0].data).toString().indexOf('flag{zipcrypto_deflate}') === 0);
  check('unlockZIP 错口令报错', M.unlockZIP(zs, '9999').okCount === 0);

  const pi = M.zipPseudoInfo(zp);
  check('伪加密被识别且可修', pi.ok && pi.fixable.length === 1 && pi.fixable[0].plainOk);
  const rep = M.repairPseudoZIP(zp);
  check('repairPseudoZIP 清标志位后能直接解', rep.ok && rep.fixed.length === 1 && M.parseZIP(rep.bytes).entries[0].encrypted === false &&
    M.auditZIP(rep.bytes, 'x.zip').artifacts.some(a => a.bytes && Buffer.from(a.bytes).toString() === 'flag{zip_pseudo}'));
  check('repairPseudoZIP 不修改输入', Buffer.compare(zp, fix('zip_pseudo.zip')) === 0 && M.parseZIP(zp).entries[0].encrypted === true);
  const ap = M.analyze(zp, 'zip_pseudo.zip', { flagFormat: 'flag{}' });
  check('伪加密分析出 flag 并带修复建议', M.flags(ap).indexOf('flag{zip_pseudo}') >= 0 && ap.findings.some(f => f.type === 'zip_pseudo' && f.repair));
  const az = M.analyze(zs, 'zipcrypto_stored.zip', { flagFormat: 'flag{}' });
  check('加密 ZIP 发现带去爆破入口', az.findings.some(f => f.type === 'zip_entry' && f.crack && f.crack.index === 0));

  {
    const ez = M.parseZIP(zs);
    const aes = new Uint8Array(zs);
    aes[ez.entries[0].offset + 8] = 99; aes[ez.entries[0].offset + 9] = 0;
    aes[ez.eocd.cdOffset + 10] = 99; aes[ez.eocd.cdOffset + 11] = 0;
    const ai = M.zipCrackInspect(aes);
    check('WinZip AES 被识别且拒绝爆破', ai.entries[0].kind === 'aes' && ai.targets.length === 0 && /AES/.test(M.zipCrackPrepare(aes, 0).error || ''));
    const strong = new Uint8Array(zs);
    strong[ez.entries[0].offset + 6] |= 0x40;
    strong[ez.eocd.cdOffset + 8] |= 0x40;
    const si = M.zipCrackInspect(strong);
    check('strong encryption 标志拒绝爆破', si.entries[0].kind === 'strong' && si.targets.length === 0);
  }

  const wl = M.parseWordlist('\uFEFFa\r\nb\n\nb\na\n' + 'x'.repeat(300) + '\n', { maxLines: 10 });
  check('词表解析去 CR、空行、去重、挡超长', wl.count === 2 && wl.words[0] === 'a' && wl.words[1] === 'b' && wl.dupes === 2 && wl.dropped === 1,
    JSON.stringify(wl));
  const wt = M.parseWordlist('a\nb\nc\nd\n', { maxLines: 3 });
  check('词表截断标记', wt.count === 3 && wt.truncated === true);
  check('内置弱口令表非空且互异', M.BUILTIN_WEAK_PASSWORDS.length > 100 &&
    new Set(M.BUILTIN_WEAK_PASSWORDS).size === M.BUILTIN_WEAK_PASSWORDS.length);
}
console.log('\n== 逆向分析 ==');
{
  const fix = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const pe = fix('re_pe.exe'), elf = fix('re_elf.elf'), macho = fix('re_macho.bin');
  const upxPe = fix('re_pe_upx.exe'), susPe = fix('re_pe_suspect.exe');

  const pi = M.reInspect(pe);
  check('RE 识别 PE32+ x64', pi.ok && pi.format === 'PE' && pi.bits === 64 && pi.arch === 'x64');
  check('RE PE 入口 VA/RVA/文件偏移', pi.entry.va === 0x140001000 && pi.entry.rva === 0x1000 && pi.entry.offset === 0x200);
  check('RE PE 节表与熵', pi.sections.length === 2 && pi.sections[0].name === '.text' && pi.sections[0].executable &&
    pi.sections[0].rawOffset === 0x200 && pi.sections[0].entropy > 0.5 && pi.sections[1].name === '.rdata');
  check('RE PE 导入表', pi.imports.length === 1 && pi.imports[0].library === 'KERNEL32.dll' && pi.imports[0].name === 'ExitProcess' &&
    pi.imports[0].iatVa === 0x1400020C0, JSON.stringify(pi.imports));
  check('RE PE 导出表', pi.exports.length === 1 && pi.exports[0].name === 're_export' && pi.exports[0].va === 0x140001030 && pi.exports[0].ordinal === 1,
    JSON.stringify(pi.exports));
  check('RE PE 字符串带偏移与 VA', pi.strings.some(s => s.text === 'flag{re_pe_ok}' && s.offset === 0x540 && s.va === 0x140002140));
  check('RE PE overlay', !!pi.overlay && pi.overlay.offset === 0x600 && pi.overlay.size === 18, JSON.stringify(pi.overlay));
  check('RE 无壳 PE 不误报 UPX', pi.packer.upx.detected === false);
  check('RE 地址/偏移互转（含 RVA 兜底）', M.reOffsetToAddr(pi, 0x540) === 0x140002140 && M.reAddrToOffset(pi, 0x140002140) === 0x540 &&
    M.reAddrToOffset(pi, 0x2140) === 0x540);

  const ui = M.reInspect(upxPe);
  check('RE UPX 标准特征识别', ui.packer.upx.detected && ui.packer.upx.standard && !ui.packer.upx.modified &&
    ui.packer.upx.version === '5.00' && ui.packer.upx.sectionNames.join(',') === 'UPX0,UPX1', JSON.stringify(ui.packer.upx));
  const su = M.reInspect(susPe);
  check('RE 疑似魔改 UPX', su.packer.upx.detected && su.packer.upx.modified && !su.packer.upx.standard, JSON.stringify(su.packer.upx));

  function disOne(hexStr, addr, mode) {
    const r = M.reDisasm(Buffer.from(hexStr, 'hex'), 0, addr, { count: 1, mode: mode || 64 });
    return r.insns[0];
  }
  {
    const i1 = disOne('488d3d31110000', 0x140001008);
    check('RE 反汇编 RIP 相对 lea', i1.text === 'lea rdi, [rip+0x1131]' && i1.memAddr === 0x140002140, JSON.stringify(i1));
    const i2 = disOne('ff15ab100000', 0x14000100f);
    check('RE 反汇编间接 call 得到 IAT 地址', i2.text === 'call qword ptr [rip+0x10ab]' && i2.memAddr === 0x1400020c0, JSON.stringify(i2));
    const i3 = disOne('e816000000', 0x140001015);
    check('RE 反汇编 call rel32 目标', i3.text === 'call 0x140001030' && i3.target === 0x140001030, JSON.stringify(i3));
    const i4 = disOne('740e', 0x140001037);
    check('RE 反汇编 jcc rel8 目标', i4.text === 'je 0x140001047' && i4.target === 0x140001047, JSON.stringify(i4));
    const i5 = disOne('488b45f8', 0x1000);
    check('RE 反汇编 rbp 负偏移', i5.text === 'mov rax, qword ptr [rbp-0x8]', JSON.stringify(i5));
    const i6 = disOne('4c8b442408', 0x1000);
    check('RE 反汇编 REX.R 扩展寄存器', i6.text === 'mov r8, qword ptr [rsp+0x8]', JSON.stringify(i6));
    const i7 = disOne('f0480fb11e', 0x1000);
    check('RE 反汇编 lock cmpxchg', i7.text === 'lock cmpxchg qword ptr [rsi], rbx', JSON.stringify(i7));
    const i8 = disOne('48b8666c61677b757078', 0x1000);
    check('RE 反汇编 movabs imm64 精确', i8.text === 'mov rax, 0x7870757b67616c66', JSON.stringify(i8));
    const un = M.reDisasm(Buffer.from([0x0f, 0x0b, 0xc3]), 0, 0x1000, { count: 2, mode: 64 });
    check('RE 反汇编 ud2 / ret', un.insns[0].text === 'ud2' && un.insns[1].text === 'ret');
    const unk = M.reDisasm(Buffer.from([0x06, 0x90]), 0, 0x1000, { count: 2, mode: 64 });
    check('RE 反汇编未知字节降级 db', unk.insns[0].text === 'db 0x06' && unk.insns[1].text === 'nop', JSON.stringify(unk.insns));
    check('RE 32 位反汇编', disOne('55', 0x401000, 32).text === 'push ebp' && disOne('89e5', 0x401000, 32).text === 'mov ebp, esp' &&
      disOne('83ec10', 0x401000, 32).text === 'sub esp, 0x10');
  }

  const tsec = pi.sections.find(s => s.name === '.text');
  const rd = M.reDisasm(pe, pi.entry.offset, pi.entry.va, { count: 12, mode: 64, endOffset: tsec.rawOffset + tsec.rawSize });
  check('RE 反汇编入口指令序列', rd.insns[0].text === 'push rbp' && rd.insns[3].text === 'lea rdi, [rip+0x1131]' &&
    rd.insns[4].memAddr === 0x1400020c0 && rd.insns[5].text === 'call 0x140001030' && rd.insns[9].text === 'ret',
    JSON.stringify(rd.insns.map(i => i.text)));
  const xr = M.reFindXrefs(pe, pi, 0x140002140);
  check('RE 字符串引用查找', xr.ok && xr.hits.length === 1 && xr.hits[0].addr === 0x140001008, JSON.stringify(xr.hits));
  const xi = M.reFindXrefs(pe, pi, 0x1400020c0);
  check('RE IAT 引用查找', xi.hits.length === 1 && xi.hits[0].addr === 0x14000100f && /call/.test(xi.hits[0].text), JSON.stringify(xi.hits));
  const cut = M.reDisasm(pe, pi.entry.offset, pi.entry.va, { count: 20, mode: 64, endOffset: pi.entry.offset + 1 });
  check('RE 反汇编 endOffset 截断', cut.done && cut.insns.length === 1 && cut.nextOffset === pi.entry.offset + 1, JSON.stringify(cut.insns));

  const ei = M.reInspect(elf);
  check('RE 识别 ELF64 x64', ei.ok && ei.format === 'ELF' && ei.bits === 64 && ei.arch === 'x64');
  check('RE ELF 入口与节', ei.entry.va === 0x401000 && ei.entry.offset === 0x1000 &&
    ei.sections.some(s => s.name === '.text' && s.executable) && ei.sections.some(s => s.name === '.dynsym'));
  check('RE ELF 导入导出', ei.imports.some(i => i.name === 'puts') && ei.exports.some(e => e.name === 'main' && e.va === 0x401000),
    JSON.stringify({ i: ei.imports, e: ei.exports }));
  check('RE ELF 字符串/overlay', ei.strings.some(s => s.text === 'flag{re_elf_ok}' && s.va === 0x402000) &&
    !!ei.overlay && ei.overlay.size === 17, JSON.stringify(ei.overlay));
  check('RE ELF 反汇编 + 引用', (() => {
    const r = M.reDisasm(elf, ei.entry.offset, ei.entry.va, { count: 4, mode: 64, endOffset: 0x1040 });
    const x = M.reFindXrefs(elf, ei, 0x402000);
    return r.insns[2] && r.insns[2].text === 'lea rdi, [rip+0xff5]' && r.insns[2].memAddr === 0x402000 &&
      x.hits.length === 1 && x.hits[0].addr === 0x401004;
  })());

  const mi = M.reInspect(macho);
  check('RE 识别 Mach-O 64 x64', mi.ok && mi.format === 'Mach-O' && mi.bits === 64 && mi.arch === 'x64');
  check('RE Mach-O 入口/节/字符串', mi.entry.va === 0x100001000 && mi.entry.offset === 0x1000 &&
    mi.sections.length === 1 && mi.sections[0].name === '__TEXT,__text' && mi.sections[0].executable &&
    mi.strings.some(s => s.text === 'flag{re_macho_ok}' && s.va === 0x100001020), JSON.stringify({ e: mi.entry, s: mi.sections }));
  const mr = M.reDisasm(macho, mi.entry.offset, mi.entry.va, { count: 5, mode: 64, endOffset: 0x1040 });
  check('RE Mach-O 反汇编', mr.insns[2] && mr.insns[2].text === 'lea rdi, [rip+0x15]' && mr.insns[2].memAddr === 0x100001020 &&
    mr.insns[3].text === 'ret', JSON.stringify(mr.insns.map(i => i.text)));

  check('RE 非可执行文件拒绝', M.reInspect(Buffer.from('hello world')).ok === false);
  check('RE 截断 PE 不崩溃', (() => { const r = M.reInspect(pe.subarray(0, 0x90)); return r && r.ok === false; })());
  check('RE 随机 MZ 不崩溃', (() => {
    const rnd = Buffer.alloc(512); rnd[0] = 0x4D; rnd[1] = 0x5A; rnd.writeUInt32LE(0x80, 0x3C);
    try { const r = M.reInspect(rnd); return r && typeof r.ok === 'boolean'; } catch (e) { return false; }
  })());
  const ape = M.analyze(pe, 're_pe.exe', {});
  check('分析台 PE 发现带逆向入口', ape.findings.some(f => f.type === 'pe' && f.re === true));
  const aelf = M.analyze(elf, 're_elf.elf', {});
  check('分析台 ELF 发现带逆向入口', aelf.findings.some(f => f.type === 'elf' && f.re === true));
}
console.log('\n== 求解台 ==');
{
  const fix = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const chk = fix('solver_check.exe');
  const cr = M.solverCheckLoop(chk);
  check('求解台 校验循环自动求 flag', cr.ok && cr.patterns.length === 1 && cr.patterns[0].flag === 'flag{auto_loop_ok}' &&
    cr.patterns[0].text === 'flag{auto_loop_ok}' && cr.patterns[0].count === 18 && cr.patterns[0].transform === '(x + 0x15)', JSON.stringify(cr.patterns));
  const cutBound = Buffer.from(chk);
  const bi = cutBound.indexOf(Buffer.from([0x83, 0x7d, 0xfc, 0x11]));
  cutBound[bi + 3] = 0x10;
  const cr2 = M.solverCheckLoop(cutBound);
  check('求解台 校验循环短上限补齐完整 flag', cr2.ok && cr2.patterns[0] && cr2.patterns[0].flag === 'flag{auto_loop_ok}' &&
    cr2.patterns[0].count === 17 && cr2.patterns[0].usedCount === 18 && cr2.patterns[0].notes.length === 1, JSON.stringify(cr2.patterns));
  const padBound = Buffer.from(chk);
  padBound[bi + 3] = 0x14;
  const crPad = M.solverCheckLoop(padBound);
  check('求解台 循环上限大于 flag 长度（零填充）也能命中', crPad.ok && crPad.patterns[0] && crPad.patterns[0].flag === 'flag{auto_loop_ok}' && crPad.patterns[0].usedCount === 18, JSON.stringify(crPad.patterns));
  check('求解台 非可执行文件不误报', M.solverCheckLoop(Buffer.from('flag{x}')).ok === false);
  const hzn = fix('re_pe_hzn.exe'), upx = fix('re_pe_upx.exe');
  const hi = M.reInspect(hzn);
  check('求解台 HZN 魔改 UPX 识别', hi.packer.upx.detected && hi.packer.upx.modified && hi.packer.upx.repairable &&
    hi.packer.upx.fakeMagics[0].token === 'HZN!' && hi.packer.upx.renamedPrefix === 'HZN' && hi.packer.upx.version === '5.00', JSON.stringify(hi.packer.upx));
  const hf = M.repairUpx(hzn, hi);
  check('求解台 魔改 UPX 修复回标准字节', hf.ok && hf.verified && eq(hf.bytes, upx) && hf.changes.length === 3 && hf.summary.includes('HZN! → UPX!'), hf.summary || hf.error);
  check('求解台 标准 UPX 无需修复', (() => { const r = M.repairUpx(upx); return !r.ok && /标准 UPX/.test(r.error); })());
  const peNoise = Buffer.concat([fix('re_pe.exe'), Buffer.from('5.00\x00ABC!', 'latin1')]);
  check('求解台 普通 PE 里偶然的 d.dd\0XXX! 不误判 UPX', !M.reInspect(peNoise).packer.upx.detected);
  const renOnly = Buffer.from(upx);
  {
    const s1 = renOnly.toString('latin1').replace(/UPX0/g, 'HZN0').replace(/UPX1/g, 'HZN1');
    const rb = new Uint8Array(Buffer.from(s1, 'latin1'));
    const ri = M.reInspect(rb);
    const rf = M.repairUpx(rb, ri);
    check('求解台 仅节名改名的 UPX 也能修复', ri.packer.upx.modified && ri.packer.upx.repairable && rf.ok && rf.verified && eq(rf.bytes, upx), rf.error || rf.summary);
  }
  const truncFlag = M.solverFlagFind('DASCTF{full_flag_name}');
  check('求解台 通用前缀不再被截成 CTF{...}', truncFlag.length === 1 && truncFlag[0].flag === 'DASCTF{full_flag_name}' && truncFlag[0].generic && !truncFlag.some(x => x.flag === 'CTF{full_flag_name}'), JSON.stringify(truncFlag));
  check('求解台 通用前缀开关生效', M.solverFlagFind('XYZ{hello_world}', { generic: false }).length === 0 &&
    M.solverFlagFind('XYZ{hello_world}', { generic: true }).some(x => x.flag === 'XYZ{hello_world}' && x.generic));
  const gct = Uint8Array.from(new TextEncoder().encode('XYZ{hello_world}'), b => b ^ 0x33);
  const gOff = M.solverDecryptSync({ bytes: gct }, { generic: false });
  const gOn = M.solverDecryptSync({ bytes: gct }, { generic: true });
  check('求解台 generic 关闭时解密不把疑似当 flag', !gOff.candidates.some(c => c.flags.includes('XYZ{hello_world}')) && gOn.candidates.some(c => c.flags.includes('XYZ{hello_world}')));
  const nss = M.solverFlagFind('NSSCTF{x_y_z_w}');
  check('求解台 NSSCTF{x_y_z_w} 不截成 CTF{...}', nss.length === 1 && nss[0].flag === 'NSSCTF{x_y_z_w}' && nss[0].generic, JSON.stringify(nss));
  const yf = M.solverFlagFind('yourflag{abc_123}');
  check('求解台 yourflag{...} 保留精确 flag{...}', yf.length === 1 && yf[0].flag === 'flag{abc_123}' && !yf[0].generic, JSON.stringify(yf));
  const apad = M.solverFlagFind('X'.repeat(5) + 'A'.repeat(21) + 'flag{padded_flag}');
  check('求解台 A 填充后的 flag 仍精确命中', apad.some(x => x.flag === 'flag{padded_flag}' && !x.generic) && !apad.some(x => x.generic && x.flag.endsWith('flag{padded_flag}')), JSON.stringify(apad));
  const ff2 = M.solverFlagFind('flagflag{row_data}');
  check('求解台 flagflag{...} 保留精确 flag{...}', ff2.length === 1 && ff2[0].flag === 'flag{row_data}', JSON.stringify(ff2));
  const ff = M.solverFlagFind('prefix flag{abc_123} tail DASCTF{hello} nothing');
  check('求解台 flag 搜索（模板 + 通用前缀）', ff.some(x => x.flag === 'flag{abc_123}' && !x.generic) && ff.some(x => x.flag === 'DASCTF{hello}' && x.generic), JSON.stringify(ff));
  const revBytes = Buffer.from('}cba{galf', 'latin1');
  const vv = M.solverTextVariants({ text: '', bytes: revBytes });
  const longB64 = 'A'.repeat(5000) + Buffer.from('flag{b64_tail_5k}').toString('base64');
  const longB64Dec = M.solverAutoDecode({ text: longB64 });
  check('求解台 长 base64 token 走线性解码也能命中', longB64Dec.truncated && longB64Dec.candidates.some(c => c.flags.includes('flag{b64_tail_5k}')), JSON.stringify(longB64Dec.candidates.map(c => c.flags)));
  check('求解台 文本视图包含逆序字节', !M.flagFindAll(vv[0].text).length && vv.some(v => v.label === '逆序字节' && M.flagFindAll(v.text).includes('flag{abc}')), JSON.stringify(vv.map(v => v.label)));
  const longText = 'A'.repeat(10000) + ' ' + Buffer.from('flag{long_decode_ok}').toString('base64');
  const longT0 = Date.now();
  const longDec = M.solverAutoDecode({ text: longText });
  check('求解台 长文本解码有界且能扫到片段', longDec.truncated && longDec.candidates.some(c => c.flags.includes('flag{long_decode_ok}')) && Date.now() - longT0 < 8000,
    'truncated=' + longDec.truncated + ' ms=' + (Date.now() - longT0) + ' n=' + longDec.candidates.length);
  const dec = M.solverAutoDecode({ text: 'look: ' + Buffer.from('flag{decode_chain_ok}').toString('base64') + ' end' });
  check('求解台 自动解码命中 base64', dec.ok && dec.candidates.some(c => c.flags.includes('flag{decode_chain_ok}')), JSON.stringify(dec.candidates.slice(0, 2)));
  const xct = Buffer.from(Array.from('flag{xor_solver_ok}').map(c => c.charCodeAt(0) ^ 0x5a));
  const dx = M.solverDecryptSync({ text: '', bytes: xct });
  check('求解台 自动解密 单字节 XOR', dx.candidates.some(c => c.kind === 'xor-single' && c.flags.includes('flag{xor_solver_ok}')), JSON.stringify(dx.candidates.slice(0, 2)));
  const repKey = Buffer.from('ICE');
  const repSentence = 'It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of foolishness. ';
  const repPlain = Buffer.from(repSentence + repSentence + 'flag{repeat_xor_solver_ok}');
  const repCt = Buffer.from(repPlain.map((b, i) => b ^ repKey[i % repKey.length]));
  const dr = M.solverDecryptSync({ text: '', bytes: repCt });
  check('求解台 自动解密 重复密钥 XOR', dr.candidates.some(c => c.kind === 'xor-repeating' && c.flags.includes('flag{repeat_xor_solver_ok}')), JSON.stringify(dr.candidates.slice(0, 2).map(c => ({ k: c.kind, f: c.flags }))));
  const caes = s => s.replace(/[a-z]/g, c => String.fromCharCode((c.charCodeAt(0) - 97 + 3) % 26 + 97));
  const dc = M.solverDecryptSync({ text: caes('flag{caesar_solver_ok}') });
  check('求解台 自动解密 凯撒', dc.candidates.some(c => c.kind === 'caesar' && c.flags.includes('flag{caesar_solver_ok}')), JSON.stringify(dc.candidates.slice(0, 2)));
  const dcShort = M.solverDecryptSync({ text: caes('flag{123456}') });
  check('求解台 自动解密 短 flag（仅 4 个字母）凯撒', dcShort.candidates.some(c => c.kind === 'caesar' && c.flags.includes('flag{123456}')), JSON.stringify(dcShort.candidates.slice(0, 2)));
  const affEnc = (s, a, b) => s.replace(/[a-z]/g, c => String.fromCharCode((a * (c.charCodeAt(0) - 97) + b) % 26 + 97));
  const da = M.solverDecryptSync({ text: affEnc('flag{affine_solver_ok}', 5, 8) });
  check('求解台 自动解密 仿射（全 312 键扫描）', da.candidates.some(c => c.kind === 'affine' && c.flags.includes('flag{affine_solver_ok}')), JSON.stringify(da.candidates.filter(c => c.flags.length).slice(0, 2)));
  const railCt = M.railFence('flag{rail_fence_solver_ok}', 5, false);
  const drf = M.solverDecryptSync({ text: railCt });
  check('求解台 自动解密 栅栏（全栏数扫描）', drf.candidates.some(c => c.kind === 'rail-fence' && c.flags.includes('flag{rail_fence_solver_ok}')), JSON.stringify(drf.candidates.filter(c => c.flags.length).slice(0, 2)));
  const genXor = Uint8Array.from(new TextEncoder().encode('XYZ{xor_generic_key}'), b => b ^ 0xff);
  const dgx = M.solverDecryptSync({ bytes: genXor });
  check('求解台 单字节 XOR 全 256 键可命中靠后密钥的通用前缀', dgx.candidates.some(c => c.kind === 'xor-single' && c.flags.includes('XYZ{xor_generic_key}')), JSON.stringify(dgx.candidates.slice(0, 3).map(c => [c.key, c.flags])));
  const shortPlain = 'flag{short_xor_repeat}';
  const skey = Buffer.from('ICE');
  const sct = Uint8Array.from(Array.from(shortPlain), (ch, i) => ch.charCodeAt(0) ^ skey[i % 3]);
  const dsr = M.solverDecryptSync({ bytes: sct });
  check('求解台 重复密钥 XOR 短 flag 密文（穷举钥长 + 已知前缀）', dsr.candidates.some(c => (c.kind === 'xor-repeating' || c.kind === 'xor-crib') && c.flags.includes(shortPlain)), JSON.stringify(dsr.candidates.slice(0, 4).map(c => [c.kind, c.key, c.flags])));
  for (const [plain, key] of [
    ['flag{this_is_a_longer_flag_for_xor_test_123}', 'KEY1'],
    ['flag{this_is_a_longer_flag_for_xor_test_123}', 'ABCDEF'],
    ['flag{this_is_a_longer_flag_for_xor_test_123}', 'KEYLONG9'],
    ['SUSCTF{abcdefghijklm}', 'ICE'],
    ['QCTF{abcdefghijklm}', 'ICE'],
    ['CTF{abcdefghijklm}', 'ICE'],
    ['XYZ{abcdefghijklm}', 'ICE'],
    ['flag{W3lc0m3_tO_ReVer$e_3ng1neeR}', 'ICE']
  ]) {
    const kb = Buffer.from(key); const ct = Uint8Array.from(Array.from(plain), (ch, i) => ch.charCodeAt(0) ^ kb[i % kb.length]);
    const rr = M.solverDecryptSync({ bytes: ct });
    check('求解台 重复密钥 XOR ' + key + ' ← ' + plain.slice(0, 14), rr.candidates.some(c => c.flags.includes(plain)), JSON.stringify(rr.candidates.slice(0, 3).map(c => [c.kind, c.key, c.flags])));
  }


  const c1 = M.solverCalc('2**100');
  check('求解台 算式大整数幂', c1.dec === '1267650600228229401496703205376' && c1.hex.length > 20);
  check('求解台 算式进制与校验', M.solverCalc('0xff + 0b1010 + 0o17').dec === '280' && M.solverCalc('0x666c61677b63616c637d').flags.includes('flag{calc}'));
  check('求解台 算式 pow 模幂与模逆', M.solverCalc('pow(3, 1000, 97)').dec === '36' && M.solverCalc('pow(3, -1, 7)').dec === '5');
  check('求解台 算式 gcd/mod/优先级', M.solverCalc('gcd(48, 18)').dec === '6' && M.solverCalc('mod(-1, 5)').dec === '4' && M.solverCalc('2 + 3 * 4').dec === '14' && M.solverCalc('-2**2').dec === '-4');
  check('求解台 算式拒绝除零与过大', (() => { for (const e of ['1/0', '2**9999999', '2**2000000', '1+']) { try { M.solverCalc(e); return false; } catch (err) { /* ok */ } } return true; })());
  check('求解台 算式操作数 / 模数 / 指数上限', (() => { for (const e of ['gcd(2**70000, 3)', 'pow(2, 5, 2**70000)', 'pow(2, 2**20001, 5)', 'pow(3, 2**1000, 2**20000)']) { try { M.solverCalc(e); return false; } catch (err) { /* ok */ } } return true; })());
  check('求解台 算式通用前缀标记与嵌套深度', (() => {
    const r = M.solverCalc('0x' + Buffer.from('XYZ{calc_generic}').toString('hex'));
    let deep = false;
    try { M.solverCalc('('.repeat(200) + '1' + ')'.repeat(200)); } catch (e) { deep = /嵌套过深/.test(e.message); }
    return r.ascii === 'XYZ{calc_generic}' && r.genericFlags.includes('XYZ{calc_generic}') && deep;
  })());
  check('求解台 MD5 向量', M.md5Hex('') === 'd41d8cd98f00b204e9800998ecf8427e' && M.md5Hex('abc') === '900150983cd24fb0d6963f7d28e17f72' && M.md5Hex('The quick brown fox jumps over the lazy dog') === '9e107d9d372bb6826bd81d3542a419d6');
}
console.log('\n== bzip2 ==');
{
  const f = fs.readFileSync(path.join(__dirname, 'fixtures', 'bzip2_text.bz2'));
  check('bzip2 类型识别', M.detectType(f, 'x.bz2').format === 'BZIP2', M.detectType(f, 'x.bz2').format);
  const z = M.inflateBzip2(f, 0, 1 << 20);
  check('bzip2 解压正确', !z.error && z.crcOk && !!z.out && Buffer.from(z.out).toString('latin1').indexOf('flag{bzip2_layers}') >= 0,
    z.error || ('crc=' + z.crcOk));
  const two = fs.readFileSync(path.join(__dirname, 'fixtures', 'bzip2_two_streams.bz2'));
  const r2 = M.analyze(two, 'two.bz2', {});
  check('bzip2 双流都能解出', findingText(r2).indexOf('flag{second_bz2}') >= 0, findingText(r2).slice(0, 240));
  const cut = f.subarray(0, Math.floor(f.length / 2));
  const zc = M.inflateBzip2(cut, 0, 1 << 20);
  check('bzip2 截断必须报错', !!zc.error || !zc.crcOk, zc.error || 'crc ok');
}
console.log('\n== TGA ==');
{
  const t = fs.readFileSync(path.join(__dirname, 'fixtures', 'tga_truecolor.tga'));
  check('TGA 类型识别', M.detectType(t, 'x.tga').format === 'TGA', M.detectType(t, 'x.tga').format);
  const dec = M.decodeTGA(t, M.parseTGA(t));
  check('TGA 解码尺寸与像素', !dec.error && dec.width === 16 && dec.height === 16 && dec.channels.R[5] === 5 && dec.channels.B[5] === 80 && dec.channels.G[16] === 16,
    dec.error || JSON.stringify({ r5: dec.channels.R[5], b5: dec.channels.B[5], g16: dec.channels.G[16] }));
  const r = fs.readFileSync(path.join(__dirname, 'fixtures', 'tga_rle.tga'));
  const rd = M.decodeTGA(r, M.parseTGA(r));
  check('TGA RLE 解码', !rd.error && rd.channels.R[0] === 255 && rd.channels.G[0] === 255 && rd.channels.B[0] === 0,
    rd.error || JSON.stringify({ r: rd.channels.R[0], g: rd.channels.G[0], b: rd.channels.B[0] }));
  const withTail = Buffer.concat([t, Buffer.from('flag{tga_trailer}', 'latin1')]);
  const at = M.auditTGA(withTail, 'x.tga');
  check('TGA 尾部附加被检出', at.findings.some(f => f.type === 'tga_trailer'), JSON.stringify(at.findings.map(f => f.title)));
  const full = M.analyze(t, 'x.tga', {});
  check('TGA 进入图片扫描链', findingText(full).indexOf('TGA 16 × 16') >= 0, findingText(full).slice(0, 120));
}
console.log('\n== DTMF ==');
{
  const w = fs.readFileSync(path.join(__dirname, 'fixtures', 'dtmf.wav'));
  const a = M.auditWAV(w, 'dtmf.wav');
  check('DTMF 解出拨号串', !!(a.audio && a.audio.dtmf && a.audio.dtmf.text === '1800#*5'),
    JSON.stringify(a.audio && a.audio.dtmf && { text: a.audio.dtmf.text, n: a.audio.dtmf.tones }));
  check('DTMF 写进发现', findingText(M.analyze(w, 'dtmf.wav', {})).indexOf('DTMF') >= 0, '');
}
console.log('\n== LNK ==');
{
  const l = fs.readFileSync(path.join(__dirname, 'fixtures', 'link.lnk'));
  check('LNK 类型识别', M.detectType(l, 'x.lnk').format === 'LNK', M.detectType(l, 'x.lnk').format);
  const txt = findingText(M.analyze(l, 'link.lnk', {}));
  check('LNK 解出命令行参数', txt.indexOf('flag{lnk_args}') >= 0, txt.slice(0, 200));
  check('LNK 解出相对路径', txt.indexOf('..\\flag.exe') >= 0, '');
}
console.log('\n== OLE 复合文档 ==');
{
  const o = fs.readFileSync(path.join(__dirname, 'fixtures', 'compound.doc'));
  check('OLE 类型识别', M.detectType(o, 'x.doc').format === 'OLE', M.detectType(o, 'x.doc').format);
  const r = M.auditOLE(o, 'x.doc');
  const names = (r.artifacts || []).map(a => a.name);
  check('OLE 列出并提取流', names.indexOf('ole-flag.txt') >= 0 && r.artifacts[0].bytes.length === 4096,
    JSON.stringify(names));
  const txt = findingText(M.analyze(o, 'compound.doc', {}));
  check('OLE 流里的 flag 被捞出', txt.indexOf('flag{ole_stream}') >= 0, txt.slice(0, 200));
}
console.log('\n== Mach-O ==');
{
  const mo = fs.readFileSync(path.join(__dirname, 'fixtures', 'hello.macho'));
  check('Mach-O 类型识别', M.detectType(mo, 'x.macho').format === 'MACHO', M.detectType(mo, 'x.macho').format);
  const r = M.auditMachO(mo, 'hello.macho');
  check('Mach-O 段/节与入口', !!r.parsed && r.parsed.ncmds === 2 && r.parsed.sects.length === 1
    && r.parsed.sects[0].sectname === '__text' && r.parsed.entry === 0x100,
    JSON.stringify(r.parsed && { n: r.parsed.ncmds, s: r.parsed.sects, e: r.parsed.entry }));
  check('Mach-O flag 与尾部', r.findings.some(f => f.type === 'macho_flag' && f.actual === 'flag{macho_section}')
    && r.findings.some(f => f.type === 'macho_trailer'), JSON.stringify(r.findings.map(f => f.type)));
  const an = M.analyze(mo, 'hello.macho', {});
  check('Mach-O 进入分析链', M.flags(an).indexOf('flag{macho_section}') >= 0 && M.flags(an).indexOf('flag{macho_tail}') >= 0, M.flags(an).join(' '));
  const bss = fs.readFileSync(path.join(__dirname, 'fixtures', 'bss.macho'));
  const rb = M.auditMachO(bss, 'bss.macho');
  const bsec = rb.parsed && rb.parsed.sects.find(s => s.sectname === '__bss');
  check('Mach-O 零填充节不算文件尾', !!bsec && bsec.flags === 1
    && rb.findings.some(f => f.type === 'macho_trailer' && f.offset === 0x400),
    JSON.stringify({ bss: bsec, tail: rb.findings.filter(f => f.type === 'macho_trailer') }));
  const be = fs.readFileSync(path.join(__dirname, 'fixtures', 'be64.macho'));
  const rbe = M.auditMachO(be, 'be64.macho');
  check('Mach-O 大端 64 位字段', !!rbe.parsed && rbe.parsed.is64 && rbe.parsed.segs[0].filesize === 0x400
    && rbe.parsed.entry === 0x200 && rbe.parsed.sects[0].size === Buffer.byteLength('flag{macho_be64}')
    && rbe.findings.some(f => f.type === 'macho_trailer' && f.offset === 0x400),
    JSON.stringify(rbe.parsed && { s: rbe.parsed.segs, e: rbe.parsed.entry, sec: rbe.parsed.sects }));
  const fat = fs.readFileSync(path.join(__dirname, 'fixtures', 'fat64.macho'));
  const rf = M.auditMachO(fat, 'fat64.macho');
  check('Mach-O fat_arch_64 切片', M.detectType(fat, 'x').format === 'MACHO' && !!rf.parsed && rf.parsed.fat
    && rf.parsed.fat.length === 1 && rf.parsed.fat[0].offset === 0x100
    && rf.artifacts.some(a => /^macho-slice-/.test(a.name)),
    JSON.stringify(rf.parsed && rf.parsed.fat));
}
console.log('\n== XZ / LZMA2 ==');
{
  const rd = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const x = rd('text.xz');
  check('XZ 类型识别', M.detectType(x, 'x.xz').format === 'XZ', M.detectType(x, 'x.xz').format);
  const z = M.xzDecompress(x);
  check('XZ LZMA2 解压', !z.error && !!z.out && Buffer.from(z.out).toString('latin1').indexOf('flag{xz_stream}') === 0,
    z.error || ('len ' + (z.out && z.out.length)));
  const r = M.auditXZ(x, 'text.xz');
  check('XZ 审计与产物', r.findings.some(f => f.type === 'xz') && r.artifacts.some(a => a.name === 'xz-out.bin' && a.bytes.length === 800),
    JSON.stringify(r.artifacts.map(a => a.name)));
  const an = M.analyze(x, 'text.xz', {});
  check('XZ 进入分析链', M.flags(an).indexOf('flag{xz_stream}') >= 0, M.flags(an).join(' '));
  check('XZ CRC32 校验通过', !M.xzDecompress(rd('crc32.xz')).error);
  const dz = M.xzDecompress(rd('delta.xz'));
  check('XZ Delta 过滤还原', !!dz.out && Buffer.from(dz.out).toString('latin1').indexOf('flag{xz_delta_filter}') >= 0);
  const bcj = M.xzDecompress(rd('bcj.xz'));
  check('XZ BCJ(x86) 文本解码', !!bcj.out && Buffer.from(bcj.out).toString('latin1').indexOf('flag{xz_bcj_unsupported}') >= 0,
    bcj.error || ('len ' + (bcj.out && bcj.out.length)));
  const raw = rd('bcj_raw.bin');
  const bcjBin = M.xzDecompress(rd('bcj_bin.xz'));
  check('XZ BCJ(x86) 二进制逐字节还原', !!bcjBin.out && Buffer.from(bcjBin.out).equals(raw),
    bcjBin.error || ('len ' + (bcjBin.out && bcjBin.out.length) + '/' + raw.length));
  const wrapped = Buffer.concat([Buffer.alloc(64), x]);
  const an2 = M.analyze(wrapped, 'wrapped.bin', {});
  check('文件中间的 XZ 流会被解压', M.flags(an2).indexOf('flag{xz_stream}') >= 0, M.flags(an2).join(' '));
  const multi = M.xzDecompress(rd('multi.xz'));
  check('XZ 多块流', !multi.error && multi.blocks >= 1 && Buffer.from(multi.out).toString('latin1').indexOf('flag{xz_block_two}') >= 0,
    multi.error || ('blocks ' + multi.blocks));
  const concat = M.xzDecompress(rd('concat.xz'));
  const cs = Buffer.from(concat.out || []).toString('latin1');
  check('XZ 连接流与 padding', !concat.error && concat.streams === 2 && cs.indexOf('flag{xz_first}') >= 0 && cs.indexOf('flag{xz_second}') >= 0,
    concat.error || ('streams ' + concat.streams));
  const d1 = M.xzDecompress(rd('delta1.xz'));
  check('XZ Delta 距离 1', !d1.error && Buffer.from(d1.out || []).toString('latin1').indexOf('flag{xz_delta_one}') === 0,
    d1.error || ('len ' + (d1.out && d1.out.length)));
  const chain = M.xzDecompress(rd('chain.xz'));
  const chainWant = Buffer.concat([raw, Buffer.from('flag{xz_chain}')]);
  check('XZ 过滤器链按逆序解码（x86 + Delta）', !chain.error && Buffer.from(chain.out || []).equals(chainWant),
    chain.error || ('len ' + (chain.out && chain.out.length) + '/' + chainWant.length));
  check('XZ CRC64 校验通过', z.checkType === 4 && z.verifiedChecks === 1 && !(z.warnings || []).length,
    JSON.stringify({ c: z.checkType, v: z.verifiedChecks, w: z.warnings }));
  const sh = M.xzDecompress(rd('sha.xz'));
  check('XZ SHA-256 校验通过', !sh.error && sh.checkType === 10 && sh.verifiedChecks === 1 && !(sh.warnings || []).length,
    JSON.stringify({ c: sh.checkType, v: sh.verifiedChecks, w: sh.warnings }));
  const bad = Buffer.from(x);
  const footer = bad.length - 12;
  const idxSize = (bad.readUInt32LE(footer + 4) + 1) * 4;
  bad[footer - idxSize - 8] ^= 0x01;   // 只改 CRC64 字段，数据本身仍可解码
  const bz = M.xzDecompress(bad);
  check('XZ CRC64 不匹配会告警', (bz.warnings || []).some(w => /CRC64/.test(w)), JSON.stringify({ e: bz.error, w: bz.warnings }));
  const trunc = M.xzDecompress(x.subarray(0, x.length - 20));
  check('XZ 截断的 index/footer 会报错', !!trunc.error, trunc.error || '无错误');
  const em = M.auditXZ(rd('empty.xz'), 'empty.xz');
  check('XZ 空流合法', !em.parsed.error && em.parsed.out.length === 0, JSON.stringify({ e: em.parsed.error, n: em.parsed.out.length }));
  const armAn = M.analyze(rd('arm_wrapped.bin'), 'arm_wrapped.bin', {});
  check('内嵌 XZ 不支持的过滤器会报告', armAn.findings.some(f => f.type === 'xz'), JSON.stringify(armAn.findings.map(f => f.type)));
  const tailZ = M.xzDecompress(rd('tail.xz'));
  const tailR = M.auditXZ(rd('tail.xz'), 'tail.xz');
  check('XZ 尾部附加数据被切出', !tailZ.error && !!tailZ.tail
    && Buffer.from(tailZ.tail).toString('latin1') === 'flag{xz_tail}'
    && tailR.findings.some(f => f.type === 'xz_tail')
    && tailR.artifacts.some(a => a.name === 'xz-tail.bin'), JSON.stringify({ e: tailZ.error, t: tailZ.tail && Buffer.from(tailZ.tail).toString() }));
}
console.log('\n== PDF LZW ==');
{
  const p = fs.readFileSync(path.join(__dirname, 'fixtures', 'lzw.pdf'));
  const r = M.auditPDF(p, 'lzw.pdf');
  check('PDF LZWDecode 解出内嵌文件', r.findings.some(f => f.type === 'pdf_embedded')
    && findingText(r).indexOf('flag{pdf_lzw_stream}') >= 0, findingText(r).slice(0, 200));
}
console.log('\n== TIFF 像素 ==');
{
  const lzw = fs.readFileSync(path.join(__dirname, 'fixtures', 'lzw.tif'));
  const r = M.auditTIFF(lzw, 'lzw.tif');
  check('TIFF LZW 像素解码', !!r.image && r.image.width === 16 && r.image.channels.R[85] === 255
    && r.image.channels.G[85] === 0 && r.image.channels.B[85] === 0,
    r.image ? JSON.stringify({ r: r.image.channels.R[85], g: r.image.channels.G[85], b: r.image.channels.B[85] }) : 'no image');
  check('TIFF 尾部可打印数据', r.findings.some(f => f.type === 'tiff_trailer'), JSON.stringify(r.findings.map(f => f.type)));
  const pb = fs.readFileSync(path.join(__dirname, 'fixtures', 'packbits.tif'));
  const rp = M.auditTIFF(pb, 'packbits.tif');
  check('TIFF PackBits 像素解码', !!rp.image && rp.image.channels.R[85] === 255,
    rp.image ? JSON.stringify({ r: rp.image.channels.R[85], meta: rp.parsed.pixels }) : (rp.findings.map(f => f.title).join(' | ')));
  const defl = fs.readFileSync(path.join(__dirname, 'fixtures', 'deflate.tif'));
  const rd = M.auditTIFF(defl, 'deflate.tif');
  check('TIFF Deflate 像素解码', !!rd.image && rd.parsed.pixels.compression === 8 && rd.image.channels.R[85] === 255,
    rd.image ? JSON.stringify(rd.parsed.pixels) : rd.findings.map(f => f.title).join(' | '));
  const g16 = fs.readFileSync(path.join(__dirname, 'fixtures', 'gray16.tif'));
  const rg = M.auditTIFF(g16, 'gray16.tif');
  check('TIFF 16 位灰度取高字节', !!rg.image && rg.parsed.pixels.bits === 16 && rg.image.channels.R[85] === 0x12,
    rg.image ? String(rg.image.channels.R[85]) : 'no image');
  const pal = fs.readFileSync(path.join(__dirname, 'fixtures', 'palette.tif'));
  check('TIFF 8 位调色板', M.auditTIFF(pal, 'palette.tif').image.channels.R[85] === 255);
  const pal4 = fs.readFileSync(path.join(__dirname, 'fixtures', 'pal4.tif'));
  check('TIFF 4 位调色板', M.auditTIFF(pal4, 'pal4.tif').image.channels.R[85] === 255);
  const pred = fs.readFileSync(path.join(__dirname, 'fixtures', 'pred2.tif'));
  const rpred = M.auditTIFF(pred, 'pred2.tif');
  check('TIFF predictor 2', !!rpred.image && rpred.parsed.pixels.predictor === 2 && rpred.image.channels.R[85] === 255);
  const multi = fs.readFileSync(path.join(__dirname, 'fixtures', 'multistrip.tif'));
  const rm = M.auditTIFF(multi, 'multistrip.tif');
  check('TIFF 40 条带全部解码', !!rm.image && rm.parsed.pixels.strips === 40 && rm.image.channels.R[39 * 4] === (39 * 3) % 256,
    rm.image ? JSON.stringify({ strips: rm.parsed.pixels.strips, row39: rm.image.channels.R[39 * 4] }) : 'no image');
  const gp = fs.readFileSync(path.join(__dirname, 'fixtures', 'g16pred.tif'));
  const rgp = M.auditTIFF(gp, 'g16pred.tif');
  check('TIFF 16 位 predictor 2', !!rgp.image && rgp.parsed.pixels.predictor === 2 && rgp.parsed.pixels.bits === 16 && rgp.image.channels.R[85] === 0x12,
    rgp.image ? String(rgp.image.channels.R[85]) : 'no image');
  const bh = Buffer.alloc(8); bh.write('II', 0, 'latin1'); bh.writeUInt16LE(42, 2); bh.writeUInt32LE(8, 4);
  const bi = Buffer.alloc(18); bi.writeUInt16LE(1, 0); bi.writeUInt16LE(256, 2); bi.writeUInt16LE(3, 4); bi.writeUInt32LE(1, 6); bi.writeUInt16LE(65535, 10);
  let bombOk = true, bombRes = null;
  try { bombRes = M.auditTIFF(Buffer.concat([bh, bi]), 'bomb.tif'); } catch (e) { bombOk = false; }
  check('TIFF 头部炸弹不抛异常', bombOk && !!bombRes && bombRes.findings.some(f => f.type === 'tiff_pixels_skip'),
    bombRes ? bombRes.findings.map(f => f.type).join(',') : 'threw');
  const an = M.analyze(lzw, 'lzw.tif', {});
  check('TIFF 进入图像扫描链', findingText(an).indexOf('flag{tiff_tail}') >= 0, findingText(an).slice(0, 160));
}
console.log('\n== PCX ==');
{
  const pcx = fs.readFileSync(path.join(__dirname, 'fixtures', 'tiny.pcx'));
  check('PCX 类型识别', M.detectType(pcx, 'x.pcx').format === 'PCX', M.detectType(pcx, 'x.pcx').format);
  const dec = M.decodePCX(pcx);
  check('PCX 8 位调色板像素', !dec.error && dec.width === 16 && dec.channels.R[5 + 5 * 16] === 255 && dec.channels.B[0] === 0,
    dec.error || JSON.stringify({ r: dec.channels.R[85], b: dec.channels.B[0] }));
  const r = M.auditPCX(pcx, 'tiny.pcx');
  check('PCX 尾部被捞出', r.findings.some(f => f.type === 'pcx_trailer'), JSON.stringify(r.findings.map(f => f.type)));
  const an = M.analyze(pcx, 'tiny.pcx', {});
  check('PCX 进入分析链', findingText(an).indexOf('flag{pcx_tail}') >= 0, findingText(an).slice(0, 160));
  const v3 = fs.readFileSync(path.join(__dirname, 'fixtures', 'v3.pcx'));
  const d3 = M.decodePCX(v3);
  check('PCX v3 1bpp 也能识别和解码', M.detectType(v3, 'x.pcx').format === 'PCX' && !d3.error && d3.channels.R[0] === 255 && d3.channels.R[8] === 0,
    JSON.stringify({ fmt: M.detectType(v3, 'x.pcx').format, r0: d3.channels && d3.channels.R[0] }));
}
console.log('\n== Java class ==');
{
  const j = fs.readFileSync(path.join(__dirname, 'fixtures', 'Hello.class'));
  check('Java class 类型识别', M.detectType(j, 'x.class').format === 'JAVA', M.detectType(j, 'x.class').format);
  const r = M.auditJavaClass(j, 'Hello.class');
  check('Java 常量池字符串与 flag', !!r.parsed && r.parsed.utf8s.indexOf('flag{java_cp}') >= 0
    && r.findings.some(f => f.type === 'java_flag' && f.actual === 'flag{java_cp}')
    && (r.artifacts || []).some(a => a.name === 'java-strings.txt'),
    JSON.stringify(r.parsed && r.parsed.utf8s));
  const an = M.analyze(j, 'Hello.class', {});
  check('Java class 进入分析链', findingText(an).indexOf('flag{java_cp}') >= 0, findingText(an).slice(0, 160));
}
console.log('\n== MP4 ==');
{
  const m = fs.readFileSync(path.join(__dirname, 'fixtures', 'clip.mp4'));
  check('MP4 类型识别', M.detectType(m, 'x.mp4').format === 'MP4', M.detectType(m, 'x.mp4').format);
  const r = M.auditMP4(m, 'clip.mp4');
  const p = r.parsed;
  check('MP4 box 树与元数据', !!p && p.boxes.length >= 8 && p.meta.length === 2
    && p.meta.some(x => x.text === 'flag{mp4_meta}') && p.meta.some(x => x.text === 'flag{mp4_comment}'),
    JSON.stringify(p && p.meta));
  check('MP4 free 与尾部被捞出', r.findings.some(f => f.type === 'mp4_free') && r.findings.some(f => f.type === 'mp4_trailer')
    && (r.artifacts || []).some(a => a.name === 'mp4-trailer.bin'), JSON.stringify(r.findings.map(f => f.type)));
  const an = M.analyze(m, 'clip.mp4', {});
  check('MP4 进入分析链', findingText(an).indexOf('flag{mp4_meta}') >= 0 && findingText(an).indexOf('flag{mp4_free}') >= 0, findingText(an).slice(0, 160));
  const mbox = (t, payload) => { const h = Buffer.alloc(8); h.writeUInt32BE(8 + payload.length, 0); h.write(t, 4, 'latin1'); return Buffer.concat([h, payload]); };
  let deep = Buffer.from('x');
  for (let k = 0; k < 40000; k++) deep = mbox('moov', deep);
  const rDeep = M.auditMP4(deep, 'deep.mp4');
  check('MP4 深嵌套不炸栈', rDeep.findings.some(f => f.type === 'mp4_limit'), rDeep.findings.map(f => f.type).join(','));
  check('MP4 元数据标签名可读', r.parsed.meta.some(x => x.label === 'title') && r.parsed.meta.some(x => x.label === 'comment'), JSON.stringify(r.parsed.meta.map(x => x.label)));
  const ftypSize = m.readUInt32BE(0);
  const noFtyp = m.subarray(ftypSize);
  check('无 ftyp 的 MOV 也能识别', M.detectType(noFtyp, 'x.mov').format === 'MP4' && M.auditMP4(noFtyp, 'x.mov').parsed.meta.length === 2,
    M.detectType(noFtyp, 'x.mov').format);
  const mkBox = (t, payload, mode) => {
    if (mode === 1) {
      const h = Buffer.alloc(16); h.writeUInt32BE(1, 0); h.write(t, 4, 'latin1'); h.writeUInt32BE(16 + payload.length, 12);
      return Buffer.concat([h, payload]);
    }
    const h = Buffer.alloc(8); h.writeUInt32BE(mode === 0 ? 0 : 8 + payload.length, 0); h.write(t, 4, 'latin1');
    return Buffer.concat([h, payload]);
  };
  const mvhd1 = Buffer.alloc(32); mvhd1[0] = 1; mvhd1.writeUInt32BE(1000, 20); mvhd1.writeUInt32BE(9000, 28);
  const f2 = Buffer.concat([
    mkBox('ftyp', Buffer.from('isomiso2mp41', 'latin1')),
    mkBox('moov', mkBox('mvhd', mvhd1)),
    mkBox('free', Buffer.from('flag{mp4_large}', 'latin1'), 1),
    mkBox('mdat', Buffer.alloc(4), 0),
  ]);
  const r2 = M.auditMP4(f2, 'v.mp4');
  const t2 = r2.findings.map(f => (f.title || '') + ' ' + (f.actual || '')).join('\n');
  check('MP4 size=1/size=0 与 mvhd v1', t2.indexOf('flag{mp4_large}') >= 0 && t2.indexOf('9.00 秒') >= 0,
    t2.slice(0, 200));
}
console.log('\n== ISO9660 ==');
{
  const iso = fs.readFileSync(path.join(__dirname, 'fixtures', 'flagdisk.iso'));
  check('ISO 类型识别', M.detectType(iso, 'x.iso').format === 'ISO', M.detectType(iso, 'x.iso').format);
  const r = M.auditISO(iso, 'x.iso');
  const p = r.parsed;
  check('ISO 卷标与文件表', !!p && p.volId === 'FLAGDISK' && p.files.length === 2 && p.files[0].path === 'FLAG.TXT',
    JSON.stringify(p && p.files));
  const art = (r.artifacts || []).find(a => /^iso-FLAG/.test(a.name));
  check('ISO 文件内容与尾部', r.findings.some(f => f.type === 'iso_flag' && f.actual === 'flag{iso9660_file}')
    && r.findings.some(f => f.type === 'iso_trailer') && !!art && Buffer.from(art.bytes).toString('latin1') === 'flag{iso9660_file}\n',
    JSON.stringify({ arts: (r.artifacts || []).map(a => a.name), types: r.findings.map(f => f.type) }));
  const an = M.analyze(iso, 'flagdisk.iso', {});
  check('ISO 进入分析链', findingText(an).indexOf('flag{iso9660_file}') >= 0, findingText(an).slice(0, 160));
  const wrapped = zlib.deflateSync(iso);
  const rw = M.analyze(wrapped, 'wrapped.bin', {});
  check('解压出的 ISO 会被识别并递归', findingText(rw).indexOf('flag{iso9660_file}') >= 0, findingText(rw).slice(0, 160));
  const badIso = Buffer.from(iso);
  badIso.writeUInt32BE(999, 16 * 2048 + 156 + 6);
  check('ISO LE/BE 副本不一致被点名', M.auditISO(badIso, 'bad.iso').findings.some(f => f.type === 'iso_be'));
}
console.log('\n== Unicode 不可见字符 ==');
{
  const u = fs.readFileSync(path.join(__dirname, 'fixtures', 'unicode_tag.txt'));
  const r = M.analyze(u, 'unicode_tag.txt', {});
  const txt = r.findings.map(f => (f.type || '') + ':' + (f.actual || '') + ' ' + (f.title || '')).join('\n');
  check('Unicode Tag 隐写还原', txt.indexOf('flag{unicode_tag_stego}') >= 0 && r.findings.some(f => f.type === 'unicode_tag'), txt.slice(0, 240));
  check('变体选择符隐写还原', txt.indexOf('flag{vs_stego}') >= 0 && r.findings.some(f => f.type === 'unicode_vs'), txt.slice(0, 240));
  check('不可见字符产物', (r.artifacts || []).some(a => a.name === 'unicode-tag.txt') && (r.artifacts || []).some(a => a.name === 'variation-selector.bin'),
    JSON.stringify((r.artifacts || []).map(a => a.name)));
}
console.log('\n== FLAC ==');
{
  const f = fs.readFileSync(path.join(__dirname, 'fixtures', 'tagged.flac'));
  check('FLAC 类型识别', M.detectType(f, 'x.flac').format === 'FLAC', M.detectType(f, 'x.flac').format);
  const r = M.auditFLAC(f, 'tagged.flac');
  const si = r.parsed && r.parsed.streaminfo;
  check('FLAC STREAMINFO', !!si && si.sr === 44100 && si.ch === 2 && si.bits === 16, JSON.stringify(si));
  const txt = r.findings.map(x => (x.type || '') + ':' + (x.actual || '') + ' ' + (x.title || '') + ' ' + (x.preview || '')).join('\n');
  check('FLAC Vorbis/PADDING/图片都被解出', txt.indexOf('flag{flac_vorbis}') >= 0 && txt.indexOf('flag{flac_padding}') >= 0
    && txt.indexOf('flag{flac_app}') >= 0 && txt.indexOf('内嵌图片') >= 0, txt.slice(0, 300));
  check('FLAC 产物含图片与 padding', (r.artifacts || []).some(a => /^flac-picture-/.test(a.name))
    && (r.artifacts || []).some(a => a.name === 'flac-padding.bin'), JSON.stringify((r.artifacts || []).map(a => a.name)));
  const an = M.analyze(f, 'tagged.flac', {});
  check('FLAC 进入分析链', findingText(an).indexOf('flag{flac_vorbis}') >= 0, findingText(an).slice(0, 160));
}
console.log('\n== Git 对象 ==');
{
  const blob = fs.readFileSync(path.join(__dirname, 'fixtures', 'git_blob.obj'));
  const r = M.auditGitObject(blob, 'git_blob.obj');
  check('Git 松散对象解出 blob', !!r && r.findings.some(f => /Git blob 对象/.test(f.title))
    && r.findings.some(f => f.actual === 'flag{git_loose_blob}'),
    JSON.stringify(r && r.findings.map(f => f.type + ':' + (f.actual || f.title)).slice(0, 4)));
  const an = M.analyze(blob, 'git_blob.obj', {});
  check('Git 松散对象进入分析链', findingText(an).indexOf('flag{git_loose_blob}') >= 0, findingText(an).slice(0, 160));
  const pack = fs.readFileSync(path.join(__dirname, 'fixtures', 'repo.pack'));
  check('Git pack 类型识别', M.detectType(pack, 'x.pack').format === 'GIT', M.detectType(pack, 'x.pack').format);
  const p = M.auditGitPack(pack, 'repo.pack');
  const txt = p.findings.map(f => (f.title || '') + ' ' + (f.actual || '') + ' ' + (f.preview || '')).join('\n');
  check('Git pack 对象与 OFS_DELTA 还原', txt.indexOf('flag{git_pack_blob}') >= 0
    && txt.indexOf('flag{git_pack_delta}') >= 0 && txt.indexOf('flag{git_pack_commit}') >= 0, txt.slice(0, 300));
  check('Git pack 产出对象产物', (p.artifacts || []).some(a => /^git-pack-/.test(a.name)),
    JSON.stringify((p.artifacts || []).map(a => a.name)));
  check('SHA-1 实现向量', M.sha1(Buffer.from('abc')) === 'a9993e364706816aba3e25717850c26c9cd0d89d', M.sha1(Buffer.from('abc')));
  const refPack = fs.readFileSync(path.join(__dirname, 'fixtures', 'ref.pack'));
  const rp = M.auditGitPack(refPack, 'ref.pack');
  const rtxt = rp.findings.map(f => (f.title || '') + ' ' + (f.actual || '') + ' ' + (f.preview || '')).join('\n');
  check('Git REF_DELTA 基底后置回填', rtxt.indexOf('flag{git_ref_base}') >= 0 && rtxt.indexOf('flag{git_ref_delta}') >= 0
    && !rp.findings.some(f => f.type === 'git_delta_skip'), rtxt.slice(0, 300));
  const chainPack = fs.readFileSync(path.join(__dirname, 'fixtures', 'refchain.pack'));
  const rc = M.auditGitPack(chainPack, 'refchain.pack');
  const ctxt = rc.findings.map(f => (f.title || '') + ' ' + (f.actual || '') + ' ' + (f.preview || '')).join('\n');
  check('Git OFS_DELTA 基底为后置 REF_DELTA', ctxt.indexOf('flag{git_ref_mid}') >= 0
    && ctxt.indexOf('flag{ofs_after_ref}') >= 0 && !rc.findings.some(f => f.type === 'git_delta_skip'), ctxt.slice(0, 300));
}
console.log('\n== SQLite 行扫描 ==');
{
  const db = fs.readFileSync(path.join(__dirname, 'fixtures', 'rows.db'));
  const r = M.auditSQLite(db);
  const card = r.findings.find(f => f.type === 'sqlite_rows');
  check('SQLite 逐行扫描读出行文本', !!card && card.title.indexOf('4 行') >= 0
    && r.findings.some(f => f.type === 'sqlite_row_flag' && f.actual === 'flag{sqlite_row_data}'),
    JSON.stringify(r.findings.map(f => f.type + ':' + (f.actual || f.title)).slice(0, 6)));
  check('SQLite 溢出页里的 flag 也能捞出', r.findings.some(f => f.type === 'sqlite_row_flag' && f.actual === 'flag{sqlite_overflow}'),
    JSON.stringify(r.findings.map(f => f.actual).filter(Boolean)));
  check('SQLite 行文本导出产物', r.artifacts.some(a => a.name === 'sqlite-rows.txt' && a.bytes.length > 100),
    JSON.stringify(r.artifacts.map(a => a.name)));
  const u16 = fs.readFileSync(path.join(__dirname, 'fixtures', 'utf16.db'));
  const r2 = M.auditSQLite(u16);
  check('SQLite UTF-16 库行扫描', r2.findings.some(f => f.actual === 'flag{sqlite_utf16}'),
    JSON.stringify(r2.findings.map(f => f.type + ':' + (f.actual || f.title)).slice(0, 6)));
  const an = M.analyze(db, 'rows.db', {});
  check('SQLite 进入分析链', M.flags(an).indexOf('flag{sqlite_row_data}') >= 0, M.flags(an).join(' '));
}
console.log('\n== PSD ==');
{
  const p = fs.readFileSync(path.join(__dirname, 'fixtures', 'layered.psd'));
  check('PSD 类型识别', M.detectType(p, 'x.psd').format === 'PSD', M.detectType(p, 'x.psd').format);
  const parsed = M.parsePSD(p);
  check('PSD 图层名与隐藏标记', !parsed.error && parsed.layers.length === 2 && parsed.layers[1].visible === false
    && parsed.layers[1].name.indexOf('flag{psd_hidden_layer}') >= 0,
    JSON.stringify((parsed.layers || []).map(l => ({ n: l.name, v: l.visible }))));
  const r = M.auditPSD(p, 'x.psd');
  const ch = r.image && r.image.channels;
  check('PSD 合成图像素正确（ZIP）', !!ch && r.info.compression === 2 && r.image.width === 16 && ch.R[5 + 5 * 16] === 80 && ch.G[5 + 5 * 16] === 80 && ch.B[0] === 0x40,
    ch ? JSON.stringify({ comp: r.info.compression, r: ch.R[85], g: ch.G[85], b: ch.B[0] }) : 'no image');
  check('PSD 解出隐藏图层预览', (r.images || []).length === 2 && r.images.some(x => x.name.indexOf('隐藏') >= 0),
    JSON.stringify((r.images || []).map(x => x.name)));
  check('PSD 导出隐藏层 BMP', (r.artifacts || []).some(a => /^psd-hidden-/.test(a.name)), JSON.stringify((r.artifacts || []).map(a => a.name)));
  const tail = (r.findings || []).find(f => f.type === 'psd_trailer');
  check('PSD 合成图尾部被检出', !!tail && tail.title.indexOf('合成图像') >= 0, JSON.stringify((r.findings || []).map(f => f.title)));
  const txt = findingText(M.analyze(p, 'layered.psd', {}));
  check('PSD 进入分析链并捞出 flag', txt.indexOf('flag{psd_hidden_layer}') >= 0 && txt.indexOf('flag{psd_tail}') >= 0, txt.slice(0, 200));
}
console.log('\n== 编码工具箱 ==');
{
  const rt = (label, op, text, encOp, opts) => {
    const e = M.codecApply(encOp || (op + '-encode'), text, opts);
    const d = M.codecApply(op + '-decode', e.text || '', opts);
    check(label + ' 往返', e.ok && d.ok && d.text === text, (e.ok ? e.text : e.error) + ' → ' + (d.ok ? d.text : d.error));
  };
  rt('hex', 'hex', 'flag{hex_rt}');
  rt('base64url', 'base64url', 'flag{url_rt}');
  rt('base32', 'base32', 'flag{b32_rt}');
  rt('base58', 'base58', 'flag{b58_rt}');
  rt('base62', 'base62', 'flag{b62_rt}');
  rt('base85', 'base85', 'flag{ascii85_roundtrip!}');
  rt('base91', 'base91', 'flag{b91_roundtrip!}');
  rt('base92', 'base92', 'flag{b92_roundtrip!}');
  rt('base100', 'base100', 'flag{b100_roundtrip} 中文😀');
  rt('base36', 'base36', 'flag{b36_roundtrip}');
  rt('base45', 'base45', 'flag{b45_roundtrip}');
  rt('base58check', 'base58check', 'flag{b58check_roundtrip}');
  rt('base85ipv6', 'base85ipv6', 'flag{rfc1924_roundtrip}');
  rt('z85', 'z85', 'abcdEFGH1234');
  check('Base45 RFC 9285 向量', M.codecApply('base45-encode', 'AB').text === 'BB8'
    && M.codecApply('base45-decode', 'BB8').text === 'AB'
    && M.codecApply('base45-encode', 'Hello!!').text === '%69 VD92EX0',
    M.codecApply('base45-encode', 'AB').text);
  check('Z85 参考向量', Buffer.from(M.z85Decode('HelloWorld')).equals(Buffer.from([0x86, 0x4f, 0xd2, 0x6f, 0xb5, 0x59, 0xf7, 0x5b]))
    && M.z85Encode(Uint8Array.from([0x86, 0x4f, 0xd2, 0x6f, 0xb5, 0x59, 0xf7, 0x5b])).text === 'HelloWorld');
  check('Base58Check 拒绝坏校验和', !M.codecApply('base58check-decode', M.codecApply('base58-encode', 'flag').text).ok);
  check('Base92 参考向量', M.codecApply('base92-encode', 'hello').text === 'Fc_$aOB'
    && M.codecApply('base92-decode', 'Fc_$aOB').text === 'hello'
    && M.codecApply('base92-encode', '').text === '~', M.codecApply('base92-encode', 'hello').text);
  {
    const emo = M.codecApply('base100-encode', 'flag{emoji_chain}').text;
    const cp = Array.from(emo).map(c => c.codePointAt(0));
    const chain = M.decodeOnce(emo);
    check('Base100 码点映射与自动识别', cp[0] === 0x1F3F7 + 0x66 && cp.length === 17
      && chain.some(r => r.kind === 'base100' && r.text.indexOf('flag{emoji_chain}') >= 0),
      JSON.stringify({ first: cp[0], n: cp.length, kinds: chain.map(r => r.kind) }));
  }
  rt('qp', 'qp', 'flag=qp_rt?\r\n第二行 raw bytes');
  rt('uuencode', 'uuencode', 'flag{uu_rt} + binary-ish bytes 00 01');
  const table = 'QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbnm0123456789+/';
  const ce = M.codecApply('custom-encode', 'flag{custom_table}', { alphabet: table });
  const cd = M.codecApply('custom-decode', ce.text || '', { alphabet: table });
  check('自定义 Base 表往返', ce.ok && cd.ok && cd.text === 'flag{custom_table}', ce.text + ' → ' + (cd.text || cd.error));
  check('自定义 Base 表拒绝重复字符', !M.codecApply('custom-encode', 'x', { alphabet: 'aabcd' }).ok);
  check('摩斯往返', M.morseDecode(M.morseEncode('SOS FLAG')) === 'SOS FLAG', M.morseEncode('SOS FLAG'));
  check('培根往返', M.baconDecode(M.baconEncode('FLAG')) === 'FLAG', M.baconEncode('FLAG'));
  check('A1Z26 往返', M.a1z26Decode(M.a1z26Encode('FLAG')) === 'FLAG', M.a1z26Encode('FLAG'));
  {
    const fb = new TextEncoder().encode('flag');
    check('二/八/十进制往返', M.binDecode(M.binEncode(fb)).length === 4 && M.decDecode(M.decEncode(fb)).length === 4 && M.octDecode(M.octEncode(fb)).length === 4);
  }
  check('Unicode 转义往返', M.unicodeDecode(M.unicodeEncode('flag{中文}')) === 'flag{中文}', M.unicodeEncode('flag{中文}'));
  const unimplemented = [];
  for (const g of M.CODEC_OPS) for (const it of g.items) {
    const r = M.codecApply(it.id, 'abc', { alphabet: '0123456789abcdef' });
    if (!r.ok && /未知操作/.test(r.error || '')) unimplemented.push(it.id);
  }
  check('编码工具每个界面操作都有实现', unimplemented.length === 0, unimplemented.join(', '));
  const b64 = M.codecApply('base64-encode', 'flag{brute_b64}').text;
  const hits = M.bruteDecode(b64);
  check('编码爆破命中 base64 里的 flag', hits.length > 0 && hits.some(h => h.text.indexOf('flag{brute_b64}') >= 0),
    JSON.stringify(hits.slice(0, 3).map(h => ({ k: h.kind, s: h.score }))));
  const encText = Buffer.from('note ' + Buffer.from('flag{encoding_pair}').toString('base64') + ' end', 'latin1');
  const re = M.analyze(encText, 'enc.txt', {});
  const ef = re.findings.find(x => x.type === 'encoding');
  check('编码发现同时显示原文与解码', !!ef && ef.preview.indexOf('原文:') >= 0 && ef.preview.indexOf('flag{encoding_pair}') >= 0,
    ef ? ef.preview.slice(0, 160) : 'no encoding finding');
  const rot = M.bruteDecode(M.rotN('flag{rot_rot}', 13));
  check('编码爆破命中 ROT13', rot.some(h => h.text.indexOf('flag{rot_rot}') >= 0), JSON.stringify(rot.slice(0, 3).map(h => h.kind)));
  const digitFirst = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/';
  const ct = M.codecApply('custom-encode', 'flag{custom_brute}', { alphabet: digitFirst }).text;
  const cb = M.bruteDecode(ct);
  check('编码爆破能试常见换表 Base', cb.some(h => h.text.indexOf('flag{custom_brute}') >= 0 && /自定义Base/.test(h.kind)),
    JSON.stringify(cb.slice(0, 4).map(h => [h.kind, h.text.slice(0, 30)])));
  const qpB64 = M.codecApply('base64-encode', M.qpEncode('flag{qp_chain}=x')).text;
  const chainHits = M.bruteDecode(qpB64);
  check('编码爆破两层组合（Base64 → QP）', chainHits.some(h => h.text === 'flag{qp_chain}=x' && h.path.length >= 2),
    JSON.stringify(chainHits.slice(0, 5).map(h => [h.path.join('→'), h.text.slice(0, 30)])));
}
console.log('\n== LZMA 探针回归 ==');
{
  // 0e82023: 截断/畸形数据里的假 LZMA 流声明长度很大，直接全解会烧几秒。
  // 现在先用 64KB 探针，只有解出的前段像文本/图片/含 flag 才继续全解。
  const rd = n => fs.readFileSync(path.join(__dirname, 'fixtures', n));
  const origLz = M.lzmaDecompressAlone;
  const run = file => {
    const calls = [];
    M.lzmaDecompressAlone = (buf, opts) => { calls.push(opts && opts.maxOut); return origLz(buf, opts); };
    try { return { calls, r: M.analyze(rd(file), file, {}) }; }
    finally { M.lzmaDecompressAlone = origLz; }
  };
  const bin = run('lzma_unknown_binary.bin');
  check('非文本 LZMA 只做 64KB 探针，不全解', bin.calls.length === 1 && bin.calls[0] === 64 * 1024, JSON.stringify(bin.calls));
  check('探针拒绝后保留原始流载荷', !bin.r.findings.some(f => /已解压/.test(f.title)) && bin.r.artifacts.some(a => /\.lzma$/.test(a.name)),
    bin.r.findings.map(f => f.title).join(' | '));
  const txt = run('lzma_unknown_text.bin');
  check('文本 LZMA 探针通过后全解', txt.calls.length === 2 && txt.calls[0] === 64 * 1024 && txt.calls[1] > 64 * 1024, JSON.stringify(txt.calls));
  check('全解后 flag 被收录', M.flags(txt.r).indexOf('flag{lzma_probe_full_decode}') >= 0, M.flags(txt.r).join(','));
}

console.log('\n== Crypto 工具箱 ==');
{
  // BigInt 数学
  check('bmodPow 2^10 mod 1000', M.bmodPow(2n, 10n, 1000n) === 24n);
  {
    const eg = M.begcd(48n, 18n);
    check('bgcd / begcd', M.bgcd(48n, 18n) === 6n && eg.g === 6n && 48n * eg.x + 18n * eg.y === 6n);
  }
  check('bmodInv', M.bmodInv(17n, 3120n) === 2753n && M.bmodInv(2n, 4n) === null);
  check('bisqrt', M.bisqrt(0n) === 0n && M.bisqrt(15n) === 3n && M.bisqrt(16n) === 4n && M.bisqrt(1000000016000000063n) === 1000000007n);
  check('biroot', M.biroot(27n, 3) === 3n && M.biroot(26n, 3) === 2n && M.biroot(16n, 4) === 2n && M.biroot(15n, 4) === 1n);
  check('bisProbablePrime', M.bisProbablePrime(1000003n) && !M.bisProbablePrime(1000001n) && M.bisProbablePrime(2n) && !M.bisProbablePrime(1n));
  check('parseBigInt', M.parseBigInt(' 1_000 ') === 1000n && M.parseBigInt('0x10') === 16n && M.parseBigInt('') === null);
  let badInt = false;
  try { M.parseBigInt('12x', 'n'); } catch (e) { badInt = true; }
  check('parseBigInt 拒绝非法字符', badInt);

  // RSA 单组自动求解
  const rs1 = M.rsaSolve({ n: '3233', e: '17', c: '2790' });
  check('RSA 自动求解：小 n 试除', rs1.ok && rs1.found.m === '65' && rs1.found.d === '2753' && rs1.found.text === 'A'
    && new Set([rs1.found.p, rs1.found.q]).has('53') && new Set([rs1.found.p, rs1.found.q]).has('61'),
    JSON.stringify(rs1.found));
  const rsHex = M.rsaSolve({ n: '0xCA1', e: '0x11', c: '0xAE6' });
  check('RSA 自动求解：hex 输入', rsHex.ok && rsHex.found.m === '65');
  const rsFermat = M.rsaSolve({ n: '1000000016000000063', e: '65537', c: '314174733759806643' });
  check('RSA Fermat 分解', rsFermat.ok && rsFermat.found.m === '123456789' && rsFermat.found.p === '1000000007'
    && rsFermat.found.d === '648946405777194593', JSON.stringify(rsFermat.found));
  const rsKnown = M.rsaSolve({ n: '3233', e: '17', p: '61', c: '2790' });
  check('RSA 已知 p 求 d', rsKnown.ok && rsKnown.found.m === '65' && rsKnown.found.q === '53');
  const rsBadP = M.rsaSolve({ n: '3233', e: '17', p: '7' });
  check('RSA 错误 p 会明确报失败', rsBadP.attempts.some(a => a.id === 'known-pq' && a.status === 'failed'));
  const rsDp = M.rsaSolve({
    n: '5316911983141458378260344254683063767', e: '65537', dp: '1528808008245013601',
    c: '3457899157136708053277358249324713488'
  });
  check('RSA dp 泄露', rsDp.ok && rsDp.found.m === '31337' && rsDp.found.p === '2305843009213694569', JSON.stringify(rsDp.found));
  const rsSmallE = M.rsaSolve({
    n: '3351951982485649274893506249551461531869841455148098344430890360930441007791887658979009428132200523513028802896045216493681482964185455913299224461489611',
    e: '3',
    c: '710289350683834719036028385119422721350412272214915004540951281088411529843883985989661904061166871875668248521493961827189197157'
  });
  check('RSA 小 e 开方', rsSmallE.ok && rsSmallE.found.text === 'flag{small_e_root}');
  const rsWiener = M.rsaSolve({
    n: '5316911983141997839455721847115074713', e: '4915251078894031873731741915962964601',
    c: '4081827804387168539481967566588157152'
  });
  check('RSA Wiener', rsWiener.ok && rsWiener.found.d === '268447801' && rsWiener.found.m === '424242');
  const rsPrime = M.rsaSolve({ n: '1000003', e: '65537', c: '891708' });
  check('RSA n 为素数', rsPrime.ok && rsPrime.found.d === '310085' && rsPrime.found.m === '12345');

  // PEM
  const pem = name => fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8');
  const pkSpki = M.rsaParsePem(pem('rsa_spki_public.pem'));
  check('PEM SPKI 公钥', pkSpki.kind === 'spki' && pkSpki.n === '1000000016000000063' && pkSpki.e === '65537');
  const pkPub = M.rsaParsePem(pem('rsa_pkcs1_public.pem'));
  check('PEM PKCS#1 公钥', pkPub.kind === 'pkcs1-public' && pkPub.n === '1000000016000000063');
  const pkPriv = M.rsaParsePem(pem('rsa_pkcs1_private.pem'));
  check('PEM PKCS#1 私钥', pkPriv.kind === 'pkcs1-private' && pkPriv.d === '648946405777194593' && pkPriv.p === '1000000007');
  const pk8 = M.rsaParsePem(pem('rsa_pkcs8_private.pem'));
  check('PEM PKCS#8 私钥', pk8.kind === 'pkcs8' && pk8.d === '648946405777194593');
  const rsPem = M.rsaSolve({ pem: pem('rsa_pkcs1_private.pem'), c: '314174733759806643' });
  check('RSA 从 PEM 私钥解密', rsPem.ok && rsPem.found.m === '123456789', JSON.stringify(rsPem.found));
  let encPemBad = false;
  try { M.rsaParsePem('-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----'); } catch (e) { encPemBad = /加密/.test(e.message); }
  check('加密 PEM 明确拒绝', encPemBad);
  let badPem = false;
  try { M.rsaParsePem('not a pem'); } catch (e) { badPem = true; }
  check('非 PEM 明确报错', badPem);

  // 多组攻击
  const multiCommon = M.rsaMultiSolve([
    '28948022309329048855892746252171977035457357953649095264099812777513143250111 3 103538137880769142555857637236917479218920095760919834251354689190433344',
    '28948022309329048855892746252171977035457357953649095264099812777513143250111 17 21026836168661430920858471451193203764621314544711617981425756802987832337125'
  ].join('\n'));
  check('RSA 共模攻击', multiCommon.found.length === 2 && multiCommon.found[0].text === 'common_mod'
    && multiCommon.attempts.some(a => a.id === 'common' && a.status === 'success'));
  const multiBroadcast = M.rsaMultiSolve([
    '28948022309329048855892746252342118162771236643425936096358886657028388350301 3 18118514959394118433076083582747591889391802545150537836959485022713478846792',
    '28948022309329048855892746626486537315058712933597054456728801109490097997003 3 14347354525548313116496135168996131296623951975963209472746030995119936491515',
    '28948022309329048855893129376227334654722203512864806280658891256018630680749 3 17158076811255336624043873376605645007139786493638079891819726361762567904994'
  ].join('\n'));
  check('RSA 广播攻击', multiBroadcast.found.length === 3 && multiBroadcast.found[0].text === 'broadcast_attack!');
  const multiShared = M.rsaMultiSolve([
    '5316911983139666134111316800014783781 65537 4016613420952193710340161698076292248',
    '5316911983139668518352988326974469739 65537 1509570048553636381504327131281057792'
  ].join('\n'));
  check('RSA 共享素因子', multiShared.found.length === 2 && multiShared.found[0].m === '999'
    && multiShared.found[0].p === '2305843009213694087');

  // 古典求解
  const vigCT = 'Tx iof elq prdx at gtqqg, ve amg gsi icedx at gtqqg, ve amg gsi mur zj iwfosy, wg hee hup ess bq jacytwtbrdw, uh jlw fvr ptaqu zj nsytir, wg hee hup ibcps sr wanvqrhwmfm, ve amg gsi esndsz cs Wmsvg, tx iof elq grlwab bq Hmfxyieg, ve amg gsi edetrs cs ssbs, ve amg gsi iwaeid cs oiedntv.';
  const vigRes = M.classicSolve('vigenere', { text: vigCT });
  check('维吉尼亚自动求解', vigRes.candidates[0].key === 'LEMON' && vigRes.candidates[0].text.startsWith('It was the best of times'),
    vigRes.candidates[0].key + ' ' + vigRes.candidates[0].text.slice(0, 30));
  const subCT = 'PE IQY EKT MTYE XG EPBTY, PE IQY EKT IXRYE XG EPBTY, PE IQY EKT QFT XG IPYZXB, PE IQY EKT QFT XG GXXSPYKOTYY, PE IQY EKT TNXJK XG MTSPTG, PE IQY EKT TNXJK XG POJRTZVSPED, PE IQY EKT YTQYXO XG SPFKE, PE IQY EKT YTQYXO XG ZQRLOTYY, PE IQY EKT YNRPOF XG KXNT, PE IQY EKT IPOETR XG ZTYNQPR.';
  const subTrue = 'IT WAS THE BEST OF TIMES, IT WAS THE WORST OF TIMES, IT WAS THE AGE OF WISDOM, IT WAS THE AGE OF FOOLISHNESS, IT WAS THE EPOCH OF BELIEF, IT WAS THE EPOCH OF INCREDULITY, IT WAS THE SEASON OF LIGHT, IT WAS THE SEASON OF DARKNESS, IT WAS THE SPRING OF HOPE, IT WAS THE WINTER OF DESPAIR.';
  const subRes = M.classicSolve('substitution', { text: subCT });
  check('单表替换爬山', subRes.candidates[0].text === subTrue, subRes.candidates[0].text.slice(0, 60));
  const caeRes = M.classicSolve('caesar', { text: 'PA DHZ AOL ILZA VM APTLZ' });
  check('凯撒穷举', caeRes.candidates[0].key === '7' && caeRes.candidates[0].text === 'IT WAS THE BEST OF TIMES');
  const affRes = M.classicSolve('affine', { text: 'WZ OIU ZRC NCUZ AH ZWQCU, WZ OIU ZRC OAPUZ AH ZWQCU' });
  check('仿射穷举', affRes.candidates[0].key === '5,8' && affRes.candidates[0].text.startsWith('IT WAS THE BEST OF TIMES'));
  const railCT = 'Iaheoi,   sfm wtaoimtsee ln,   cfl,   cfcuytsea Lttsea Dn,   ioo wtwefsrtwstebs ftms twstewrto ie,i a h g fwso,i a h g ffoihes twsteeoho eif twsteeoho nrdlt,i a h esno ih,i a h esno akes twstesrn fhp,i a h itro epi.   t eiaho tstsee d wtaoossiahp beiahp iei wtsofg wtsofrsiahpg etsen da';
  const railRes = M.classicSolve('rail-fence', { text: railCT });
  check('栅栏穷举', railRes.candidates[0].key === '3' && railRes.candidates[0].text.startsWith('It was the best of times'),
    railRes.candidates[0].key + ' ' + railRes.candidates[0].text.slice(0, 40));
  let shortVig = false;
  try { M.classicSolve('vigenere', { text: 'ab' }); } catch (e) { shortVig = true; }
  check('维吉尼亚拒绝过短密文', shortVig);

  // XOR
  const pt = 'It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of foolishness.';
  const xb = new TextEncoder().encode(pt);
  const xs = M.xorSolve('single', { bytes: Uint8Array.from(xb, b => b ^ 0x42) });
  check('XOR 单字节自动', xs.candidates[0].key === 0x42 && xs.candidates[0].text === pt);
  const rk = [0x49, 0x43, 0x45];
  const xr = M.xorSolve('repeating', { bytes: Uint8Array.from(xb, (b, i) => b ^ rk[i % 3]) });
  check('XOR 重复密钥自动', xr.candidates[0].keyHex === '494345' && xr.candidates[0].text === pt,
    xr.candidates[0].keyHex + ' ' + xr.candidates[0].text.slice(0, 20));
  const xfk = 'flag{xor_single_byte_test}';
  const xf = M.xorSolve('single', { bytes: Uint8Array.from(new TextEncoder().encode(xfk), b => b ^ 0x5a) });
  check('XOR 单字节命中 flag', xf.candidates[0].key === 0x5a && xf.candidates[0].text === xfk);
  const xk = new TextEncoder().encode('SECRET');
  const xct = Uint8Array.from(xb, (b, i) => b ^ xk[i % xk.length]);
  const xc = M.xorSolve('crib', { bytes: xct, crib: 'the best' });
  check('XOR crib-drag', xc.candidates.some(c => c.keyAscii === 'SECRET' && c.text.startsWith('It was the best')),
    JSON.stringify(xc.candidates.slice(0, 2).map(c => [c.offset, c.keyAscii])));
  const xh = M.xorSolve('single', { text: Buffer.from(Uint8Array.from(xb, b => b ^ 0x42)).toString('hex'), format: 'hex' });
  const xb64 = M.xorSolve('single', { text: Buffer.from(Uint8Array.from(xb, b => b ^ 0x42)).toString('base64'), format: 'base64' });
  check('XOR 支持 Hex / Base64 输入', xh.candidates[0].key === 0x42 && xb64.candidates[0].key === 0x42);
  let shortCrib = false;
  try { M.xorSolve('crib', { bytes: xct, crib: 'x' }); } catch (e) { shortCrib = true; }
  check('crib 过短报错', shortCrib);

  // 对抗审查回归（v1.3 审查修掉的坑）
  check('BPSW 拒绝强伪素数', !M.bisProbablePrime(1543267864443420616877677640751301n));
  const rsPseudo = M.rsaSolve({ n: '1543267864443420616877677640751301', e: '65537', c: '123456789' });
  check('伪素数不再冒充素数 n', !rsPseudo.ok && !rsPseudo.attempts.some(a => a.id === 'prime-n'));
  const e3pem = '-----BEGIN PUBLIC KEY-----\nMCEwDQYJKoZIhvcNAQEBBQADEAAwDQIIDeC2y95GEqcCAQM=\n-----END PUBLIC KEY-----';
  const rsPemE = M.rsaSolve({ pem: e3pem, e: '65537', c: '274625' });
  check('PEM 的 e 覆盖表单默认 65537', rsPemE.ok && rsPemE.found.m === '65' && rsPemE.attempts.some(a => a.id === 'pem-e'));
  const rs105 = M.rsaSolve({ n: '105', e: '65537', c: '32' });
  check('多素因子 n 的 φ 按 ∏ pᵏ⁻¹(p−1)', rs105.ok && rs105.found.m === '2' && rs105.found.phi === '48');
  const rsSq = M.rsaSolve({ n: '1000000014000000049', e: '65537', c: '750518391898168928' });
  check('p=q 的平方 n：φ = p(p−1)', rsSq.ok && rsSq.found.phi === '1000000013000000042' && !!rsSq.found.m);
  const rsWrongD = M.rsaSolve({ n: '3233', e: '17', d: '12345', c: '2790' });
  check('错误 d 不屏蔽后续攻击', rsWrongD.ok && rsWrongD.found.m === '65');
  const rsPqSwap = M.rsaSolve({ n: '1329227995787144829884882617100142491', e: '65537', p: '35184372088891', q: '37778931862957161709603', c: '844415487486190931545073899559481155' });
  check('p、q 乘积不对时退回单因子', rsPqSwap.ok && rsPqSwap.found.m === '637101512092176953351952590203296288');
  let rsP0 = null;
  try { rsP0 = M.rsaSolve({ n: '3233', p: '0' }); } catch (e) { rsP0 = null; }
  check('p=0 不再抛 RangeError', !!rsP0 && rsP0.attempts.some(a => a.id === 'known-pq' && a.status === 'failed'));
  let negD = false;
  try { M.rsaSolve({ n: '3233', e: '17', d: '-2753', c: '2790' }); } catch (e) { negD = /负数/.test(e.message); }
  check('负数参数明确报错', negD);
  let negInt = false;
  try { M.rsaParsePem('-----BEGIN RSA PUBLIC KEY-----\nMAYCAYECAQM=\n-----END RSA PUBLIC KEY-----'); } catch (e) { negInt = /负整数/.test(e.message); }
  check('DER 负 INTEGER 明确报错', negInt);
  let encTradition = false;
  try { M.rsaParsePem('-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011\n\nAAAA\n-----END RSA PRIVATE KEY-----'); } catch (e) { encTradition = /加密/.test(e.message); }
  check('Proc-Type 加密 PEM 明确拒绝', encTradition);
  const m105 = M.rsaMultiSolve('105 13 2\n33 13 31');
  check('多组：多素因子行正确解密', m105.found.some(f => f.line === 1 && f.m === '2') && m105.found.some(f => f.line === 2 && f.m === '4'));
  const mShared = M.rsaMultiSolve('5 17 2\n35 17 32');
  check('多组：较小模数整除较大模数也能分解', mShared.found.some(f => f.line === 2 && f.m === '2'));
  const xk23 = new TextEncoder().encode('KEY'.repeat(7) + 'KE');
  const xp23 = 'The quick brown fox jumps over the lazy dog. Pack my box with five dozen liquor jugs. How vexingly quick daft zebras jump! '.repeat(10);
  const xb23 = new TextEncoder().encode(xp23);
  const xr23 = M.xorSolve('repeating', { bytes: Uint8Array.from(xb23, (b, i) => b ^ xk23[i % 23]) });
  check('XOR 重复密钥不截断非约数周期', xr23.candidates[0].keyLength === 23 && xr23.candidates[0].text === xp23, xr23.candidates[0].keyLength + '');
  const tpt = 'It was the best of times, it was the worst of times.';
  const tkey = new TextEncoder().encode('TEST');
  const tct = Uint8Array.from(new TextEncoder().encode(tpt), (b, i) => b ^ tkey[i % 4]);
  const tcrib = M.xorSolve('crib', { bytes: tct, crib: 'It w' });
  check('XOR crib 不把单字节巧合当周期', tcrib.candidates.some(c => c.keyAscii === 'TEST' && c.text === tpt));
  const xOne = M.xorSolve('single', { bytes: Uint8Array.of(0x03) });
  check('XOR 单字节短输入真钥仍在候选', xOne.candidates.some(c => c.key === 0x42));
  const xDigits = M.xorSolve('single', { bytes: Uint8Array.from(new TextEncoder().encode('12345678'), b => b ^ 0x42) });
  check('XOR 纯数字明文不被 -1e9 拖死', xDigits.candidates[0].key === 0x42 && xDigits.candidates[0].text === '12345678');
}

async function checkAsyncFeatures() {
  console.log('\n== PNG 产物与密码工具 ==');
  const query = Buffer.from('ABAB');
  const haystack = Buffer.from('xxABABABx');
  check('字节搜索支持重叠匹配和范围终点', M.findByteSequence(haystack, query) === 2 && M.findByteSequence(haystack, query, 3) === 4 && M.findByteSequence(haystack, query, 0, 5) === -1);
  check('字节偏移拒绝负数、尾随字符与不安全整数', M.readByteOffset('0x100') === 256 && M.readByteOffset('256') === 256 && ['-1', '1x', '0xffffffffffffffff'].every(s => M.readByteOffset(s) === null));
  const img = { width: 1, height: 1, channels: {
    R: Uint16Array.of(0x1234), G: Uint16Array.of(0x5678), B: Uint16Array.of(0x9abc), A: Uint16Array.of(0)
  } };
  const decoded = M.decodePNG(await M.encodeImagePNG(img), {});
  check('PNG 产物导出保留 16 位像素及透明像素 RGB', !decoded.error && decoded.bitDepth === 16 && Object.keys(img.channels).every(k => decoded.channels[k][0] === img.channels[k][0]));
  const vectors = [
    ['caesar', '-29', 'AbZ 中文!', 'XyW 中文!'],
    ['vigenere', 'LEMON', 'Attack at dawn!', 'Lxfopv ef rnhr!'],
    ['affine', '5,8', 'AFFINE CIPHER', 'IHHWVC SWFRCP'],
    ['rail-fence', '3', 'WEAREDISCOVEREDFLEEATONCE', 'WECRLTEERDSOEEFEAOCAIVDEN'],
    ['columnar', 'ZEB', 'ABCDEFg', 'CFBEADg'],
    ['hill', '3,3,2,5', 'HELP', 'HIAT'],
    ['beaufort', 'FORTIFICATION', 'DEFENDTHEEASTWALLOFTHECASTLE', 'CKMPVCPVWPIWUJOGIUAPVWRIWUUK'],
    ['autokey', 'QUEENLY', 'ATTACKATDAWN', 'QNXEPVYTWTWP']
  ];
  for (const [algorithm, key, text, ciphertext] of vectors) {
    const enc = await M.cipherApply({ algorithm, key, text, direction: 'encrypt' });
    const dec = await M.cipherApply({ algorithm, key, text: ciphertext, direction: 'decrypt' });
    check(`${algorithm} 固定向量及往返`, enc.text === ciphertext && dec.text === text);
  }
  const hill3 = '6,24,1,13,16,10,20,17,15';
  const hill3Enc = await M.cipherApply({ algorithm: 'hill', key: hill3, text: 'ACT', direction: 'encrypt' });
  const hill3Dec = await M.cipherApply({ algorithm: 'hill', key: hill3, text: 'POH', direction: 'decrypt' });
  const hill3Long = await M.cipherApply({ algorithm: 'hill', key: hill3, text: 'HELLOWORLD', direction: 'encrypt' });
  const hill3Back = await M.cipherApply({ algorithm: 'hill', key: hill3, text: hill3Long.text, direction: 'decrypt' });
  check('希尔 3×3 固定向量与往返', hill3Enc.text === 'POH' && hill3Dec.text === 'ACT' && hill3Back.text.startsWith('HELLOWORLD'),
    hill3Enc.text + ' / ' + hill3Dec.text + ' / ' + hill3Back.text);
  check('railFence 已导出', typeof M.railFence === 'function' && M.railFence('WECRLTEERDSOEEFEAOCAIVDEN', 3, true) === 'WEAREDISCOVEREDFLEEATONCE');
  const hillBad = await M.cipherApply({ algorithm: 'hill', key: '1,1,1,1', text: 'HELP', direction: 'encrypt' }).then(() => false, () => true);
  check('希尔奇异矩阵拒绝加密', hillBad);
  const playfair = { algorithm: 'playfair', key: 'PLAYFAIR EXAMPLE' };
  const playfairEncrypted = await M.cipherApply({ ...playfair, direction: 'encrypt', text: 'Hide the gold in the tree stump' });
  const playfairDecrypted = await M.cipherApply({ ...playfair, direction: 'decrypt', text: 'BMODZBXDNABEKUDMUIXMMOUVIF' });
  check('Playfair 固定向量保留解密后的填充字母', playfairEncrypted.text === 'BMODZBXDNABEKUDMUIXMMOUVIF' && playfairDecrypted.text === 'HIDETHEGOLDINTHETREXESTUMP');
  const stats = M.letterStatistics('aAAb中文');
  check('字母频率和重合指数按英文字母统计', stats.total === 4 && stats.counts[0] === 3 && stats.index === 0.5 && M.letterStatistics('x').index === null);
  const xor = await M.cipherApply({ algorithm: 'xor', key: 'aa 0f', text: '00ff55', direction: 'encrypt', format: 'hex' });
  check('XOR 循环密钥固定向量', eq(xor.bytes, [0xaa, 0xf0, 0xff]));
  const { createCipheriv, pbkdf2Sync } = require('node:crypto');
  for (const algorithm of M.AES_MODES) {
    const input = Buffer.from([1, 3, 5, 9, 0, 0, 255, 247]);
    const rawKey = Buffer.alloc(16, 0xfa);
    const iv = Buffer.alloc(algorithm === 'AES-GCM' ? 12 : 16, 0x11);
    const reference = createCipheriv(algorithm.replace('AES-', 'aes-128-').toLowerCase(), rawKey, iv);
    const aad = Buffer.from('abc');
    if (algorithm === 'AES-GCM') reference.setAAD(aad);
    const expected = Buffer.concat([reference.update(input), reference.final(), ...(algorithm === 'AES-GCM' ? [reference.getAuthTag()] : [])]);
    const params = { algorithm, key: rawKey.toString('hex'), parameter: iv.toString('hex'), aad: aad.toString('hex') };
    const enc = await M.cipherApply({ ...params, input, direction: 'encrypt' });
    const dec = await M.cipherApply({ ...params, input: expected, direction: 'decrypt' });
    check(`${algorithm} 与 Node 原生密码模块对拍`, eq(enc.bytes, expected) && eq(dec.bytes, input));
    if (algorithm === 'AES-GCM') {
      const raw = expected.subarray(0, -16);
      const tag = expected.subarray(-16).toString('hex');
      const detached = await M.cipherApply({ ...params, input: raw, tag, direction: 'decrypt' });
      check('AES-GCM 可拆分 Tag，组合模式结果相同', enc.tag === tag && eq(detached.bytes, input));
      const shortTag = await M.cipherApply({ ...params, input: raw, tag: '00', direction: 'decrypt' }).then(() => false, () => true);
      check('AES-GCM 拒绝长度不符的独立 Tag', shortTag);
      expected[0] ^= 1;
      const rejected = await M.cipherApply({ ...params, input: expected, direction: 'decrypt' }).then(() => false, () => true);
      check('AES-GCM 拒绝篡改后的密文', rejected);
    }
  }
  for (const [algorithm, hash, saltHex] of [['AES-CBC', 'SHA-512', '1122334455667788'], ['AES-CTR', 'SHA-256', '11223344556677889900aabbccddeeff']]) {
    const salt = Buffer.from(saltHex, 'hex'), plain = Buffer.from('openssL \x00 payload');
    const key = ' test pass ', encWidth = 192, iterations = 1000;
    const derived = pbkdf2Sync(key, salt, iterations, 40, hash.replace('-', '').toLowerCase());
    const reference = createCipheriv(algorithm.replace('AES-', 'aes-192-').toLowerCase(), derived.subarray(0, 24), derived.subarray(24));
    const raw = Buffer.concat([reference.update(plain), reference.final()]);
    const wrapped = Buffer.concat([Buffer.from('Salted__'), salt, raw]);
    const params = { algorithm, key, keySource: 'openssl', encWidth, saltBytes: salt.length, encHash: hash, iterations };
    const decoded = await M.cipherApply({ ...params, input: wrapped, direction: 'decrypt' });
    const detached = await M.cipherApply({ ...params, input: raw, direction: 'decrypt', salt: saltHex, encEnvelope: 'raw' });
    const encoded = await M.cipherApply({ ...params, input: plain, direction: 'encrypt', salt: saltHex });
    check(`OpenSSL enc PBKDF2 ${algorithm} 与独立派生对拍`, eq(decoded.bytes, plain) && eq(detached.bytes, plain) && eq(encoded.bytes, wrapped));
    const truncated = await M.cipherApply({ ...params, input: wrapped.subarray(0, 9), direction: 'decrypt' }).then(() => false, () => true);
    check(`OpenSSL enc ${algorithm} 拒绝截断盐`, truncated);
  }
  const invalid = await M.cipherApply({ algorithm: 'xor', key: 'aa', text: '001z', direction: 'decrypt', format: 'hex' }).then(() => false, () => true);
  check('密码工具拒绝不完整或含非法字符的 Hex', invalid);
  // companion 扫描客户端：路径、URL 编码、请求头（桩 fetch）
  const seenFetch = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    seenFetch.push({ url: url, method: init && init.method, headers: init && init.headers, body: init && init.body });
    return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true, id: 'J 1', state: 'running', results: [] }) };
  };
  try {
    const started = await M.companionScanStart('http://127.0.0.1:8765/', 'tok123', { kind: 'dir', params: { url: 'http://x/' } });
    await M.companionScanStatus('http://127.0.0.1:8765', 'tok123', 'a b/c');
    await M.companionScanStop('http://127.0.0.1:8765', 'tok123', 'J 1');
    check('companionScanStart 走 /api/scan/start + token 头 + JSON body',
      started.id === 'J 1' && seenFetch[0].url === 'http://127.0.0.1:8765/api/scan/start' && seenFetch[0].method === 'POST' &&
      seenFetch[0].headers['X-MDZ-Token'] === 'tok123' && JSON.parse(seenFetch[0].body).kind === 'dir');
    check('companionScanStatus 对 id 做 URL 编码',
      seenFetch[1].url === 'http://127.0.0.1:8765/api/scan/status?id=a%20b%2Fc' && seenFetch[1].method === 'GET' && seenFetch[1].headers['X-MDZ-Token'] === 'tok123');
    check('companionScanStop 走 /api/scan/stop',
      seenFetch[2].url === 'http://127.0.0.1:8765/api/scan/stop' && seenFetch[2].method === 'POST' && JSON.parse(seenFetch[2].body).id === 'J 1');
    await M.companionWordlists('http://127.0.0.1:8765', 'tok123');
    await M.companionWordlist('http://127.0.0.1:8765', 'tok123', 'pinyin_all', 500);
    check('companionWordlists / companionWordlist 路径与参数编码',
      seenFetch[3].url === 'http://127.0.0.1:8765/api/wordlists' && seenFetch[3].headers['X-MDZ-Token'] === 'tok123' &&
      seenFetch[4].url === 'http://127.0.0.1:8765/api/wordlist?name=pinyin_all&limit=500' && seenFetch[4].method === 'GET');
    const noKind = await Promise.resolve().then(() => M.companionScanStart('http://127.0.0.1:8765', 'tok123', { params: {} })).then(() => false, () => true);
    const nonLoop = await M.companionScanStatus('http://example.com', 'tok123', 'x').then(() => false, () => true);
    check('扫描客户端拒绝缺 kind 与非回环地址', noKind && nonLoop);
  } finally {
    globalThis.fetch = realFetch;
  }
  console.log('\n== 求解台（异步） ==');
  {
    const aesFx = fs.readFileSync(path.join(__dirname, 'fixtures', 'solver_aes.bin'));
    const ar = await M.solverAesDecrypt(aesFx, ['wrong', '123456']);
    check('求解台 OpenSSL enc 自动解密（PBKDF2-SHA256/10000）', ar.ok && ar.salted && ar.candidates.some(c => c.password === '123456' && c.flags.includes('flag{aes_openssl_cdp}')), JSON.stringify({ salted: ar.salted, tried: ar.tried, c: ar.candidates.map(c => c.label) }));
    const arBad = await M.solverAesDecrypt(aesFx, ['nope', 'nope2']);
    check('求解台 OpenSSL enc 错口令不误报', arBad.candidates.length === 0 && arBad.salted === true && arBad.tried === 2, JSON.stringify(arBad));
    const arNo = await M.solverAesDecrypt(Buffer.from('plain text'), ['123456']);
    check('求解台 非 Salted__ 不尝试', arNo.salted === false && arNo.candidates.length === 0);
    const salt = Buffer.from('0011223344556677', 'hex');
    const pass = 'legacy42';
    const md5b = buf => crypto.createHash('md5').update(buf).digest();
    const passBytes = Buffer.from(pass, 'utf8');
    let d = Buffer.alloc(0), prev = Buffer.alloc(0);
    while (d.length < 48) { prev = md5b(Buffer.concat([prev, passBytes, salt])); d = Buffer.concat([d, prev]); }
    const c = crypto.createCipheriv('aes-256-cbc', d.subarray(0, 32), d.subarray(32, 48));
    const raw = Buffer.concat([c.update(Buffer.from('flag{legacy_openssl_ok}')), c.final()]);
    const wrapped = Buffer.concat([Buffer.from('Salted__'), salt, raw]);
    const arLegacy = await M.solverAesDecrypt(wrapped, ['bad', pass]);
    check('求解台 OpenSSL enc 旧版 MD5/1 自动解密', arLegacy.candidates.some(c => c.password === pass && c.flags.includes('flag{legacy_openssl_ok}')), JSON.stringify(arLegacy.candidates.map(c => c.label)));
    const arEmbed = await M.solverAesDecrypt(Buffer.concat([Buffer.from('xx'), aesFx, Buffer.from(' trailing')]), ['123456']);
    check('求解台 OpenSSL enc 嵌入密文 + 尾部数据可截断解出', arEmbed.candidates.some(c => c.flags.includes('flag{aes_openssl_cdp}')), JSON.stringify(arEmbed.candidates.map(c => c.label)));
    const arLabel = await M.solverAesDecrypt({ text: 'cipher: ' + aesFx.toString('base64') + ' end' }, ['123456']);
    check('求解台 OpenSSL enc 从带标签文本里提取 Base64', arLabel.candidates.some(c => c.flags.includes('flag{aes_openssl_cdp}')));
    const arHexLabel = await M.solverAesDecrypt({ text: 'hex = ' + aesFx.toString('hex') + ' #' }, ['123456']);
    check('求解台 OpenSSL enc 从带标签文本里提取 Hex', arHexLabel.candidates.some(c => c.flags.includes('flag{aes_openssl_cdp}')));
    for (const extra of [16, 17]) {
      const tr = Buffer.concat([aesFx, Buffer.alloc(extra, 0x58)]);
      const arr = await M.solverAesDecrypt(tr, ['123456']);
      check('求解台 OpenSSL enc 尾部多 ' + extra + ' 字节也能截回', arr.candidates.some(c => c.flags.includes('flag{aes_openssl_cdp}')), JSON.stringify(arr.candidates.map(c => c.label)));
    }
    const longPlain = 'flag{wrapped_lines_ok}\n' + 'B'.repeat(120);
    const encLong = await M.cipherApply({ algorithm: 'AES-CBC', direction: 'encrypt', key: '123456', keySource: 'openssl', encWidth: 256, encHash: 'SHA-256', iterations: 10000, saltBytes: 8, salt: '0011223344556677', input: new TextEncoder().encode(longPlain) });
    const b64wrapped = Buffer.from(encLong.bytes).toString('base64');
    const wrappedText = '密文：\n' + b64wrapped.replace(/(.{64})/g, '$1\n');
    const arWrap = await M.solverAesDecrypt({ text: wrappedText }, ['123456']);
    check('求解台 OpenSSL enc 带标签的折行 Base64 也能解', arWrap.candidates.some(c => c.flags.includes('flag{wrapped_lines_ok}')), JSON.stringify(arWrap.candidates.map(c => c.label)));
    const hexWrapped = 'hex:\n' + Buffer.from(encLong.bytes).toString('hex').replace(/(.{64})/g, '$1\n');
    const arHexWrap = await M.solverAesDecrypt({ text: hexWrapped }, ['123456']);
    check('求解台 OpenSSL enc 带标签的折行 Hex 也能解', arHexWrap.candidates.some(c => c.flags.includes('flag{wrapped_lines_ok}')));
    const arSmall = await M.solverAesDecrypt(aesFx, ['123456'], { maxBytes: 32 });
    check('求解台 OpenSSL enc 超大密文跳过并提示', arSmall.candidates.length === 0 && String(arSmall.note || '').includes('跳过'), JSON.stringify(arSmall));
    const arB64 = await M.solverAesDecrypt({ text: aesFx.toString('base64') }, ['123456']);
    check('求解台 OpenSSL enc 支持 Base64 文本输入', arB64.candidates.some(c => c.flags.includes('flag{aes_openssl_cdp}')));
    const h = await M.solverHashes('abc');
    check('求解台 SHA-512 哈希向量', h.sha512 === 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f');
  }
}

checkAsyncFeatures().catch(e => check('异步功能回归', false, e.stack || e.message)).then(() => {
  console.log(`\n结果：${pass} 通过 / ${fail} 失败`);
  if (fail) { console.log('失败项：\n - ' + failures.join('\n - ')); process.exitCode = 1; }
});
