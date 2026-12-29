#!/usr/bin/env node
/* 浏览器冒烟：自检 → 上传 fixture → 结果面板。需要本机 Edge。 */
'use strict';
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { pathToFileURL } = require('url');

const ROOT = path.resolve(__dirname, '..');
const EDGE = process.env.EDGE || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const PORT = parseInt(process.env.CDP_PORT || '9366', 10);
const PAGE = pathToFileURL(process.env.PAGE_FILE || path.join(ROOT, 'misc-dashouzi.html')).href + '?selftest=1';
const FIX = process.env.FIX || path.join(ROOT, 'tests', 'fixtures', 'second_stream.png');
const EXPECT = process.env.EXPECT || '';
const PROFILE = fs.mkdtempSync(path.join(os.tmpdir(), 'mdz-cdp-'));
const sleep = ms => new Promise(r => setTimeout(r, ms));

function zeroBmp() {
  const b = Buffer.alloc(54);
  b.write('BM', 0);
  b.writeUInt32LE(54, 2);
  b.writeUInt32LE(54, 10);
  b.writeUInt32LE(40, 14);
  b.writeInt32LE(0, 18);
  b.writeInt32LE(1, 22);
  b.writeUInt16LE(1, 26);
  b.writeUInt16LE(24, 28);
  return b;
}

(async () => {
  if (!fs.existsSync(EDGE)) throw new Error('找不到 Edge：' + EDGE);
  if (!fs.existsSync(FIX)) throw new Error('缺少 fixture，请先 python build.py');
  const proc = spawn(EDGE, ['--headless=new', `--remote-debugging-port=${PORT}`, `--user-data-dir=${PROFILE}`,
    '--no-first-run', '--no-default-browser-check', '--disable-extensions', 'about:blank'], { stdio: 'ignore' });
  try {
    let ver = null;
    for (let i = 0; i < 120; i++) {
      try { ver = await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json(); break; } catch (e) { await sleep(150); }
    }
    if (!ver) throw new Error('Edge 未启动');
    const ws = new WebSocket(ver.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
    let seq = 0; const pending = new Map();
    ws.onmessage = ev => {
      const m = JSON.parse(ev.data);
      if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.rej(new Error(m.error.message)) : p.res(m.result); }
    };
    const send = (method, params = {}, sessionId) => new Promise((res, rej) => {
      const id = ++seq; pending.set(id, { res, rej }); ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId: S } = await send('Target.attachToTarget', { targetId, flatten: true });
    await send('Page.enable', {}, S); await send('Runtime.enable', {}, S); await send('DOM.enable', {}, S);
    // 固定成桌面视口：默认无头窗口只有 750×485，右侧「当前图像」栏会被窄屏规则隐藏
    await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false }, S);
    const ev = async (expression) => {
      const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, S);
      if (r.exceptionDetails) throw new Error((r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text);
      return r.result.value;
    };
    const waitFor = async (expr, timeout = 15000) => {
      const t = Date.now();
      while (Date.now() - t < timeout) { if (await ev(`!!(${expr})`)) return true; await sleep(100); }
      return false;
    };
    await send('Page.navigate', { url: PAGE }, S);
    let diagSelf = null;
    if (!await waitFor(`document.querySelector('#selftest') && document.querySelector('#selftest').textContent.includes('自检')`)) throw new Error('自检未完成');
    const st = await ev(`document.querySelector('#selftest').textContent.match(/自检 — (\\d+) 通过 \\/ (\\d+) 失败/)`);
    if (!st || st[2] !== '0') throw new Error('自检失败：' + JSON.stringify(st));
    diagSelf = { pass: +st[1], fail: +st[2] };
    await ev(`(() => {
      const post = Worker.prototype.postMessage;
      window.supplementJobs = [];
      Worker.prototype.postMessage = function (job, ...args) {
        if (job.kind) supplementJobs.push({ kind: job.kind, hasAsset: !!job.asset });
        return post.call(this, job, ...args);
      };
    })()`);
    const { root } = await send('DOM.getDocument', {}, S);
    const { nodeId } = await send('DOM.querySelector', { nodeId: root.nodeId, selector: '#file' }, S);
    await send('DOM.setFileInputFiles', { files: [FIX], nodeId }, S);
    if (!await waitFor(`document.querySelector('#status').textContent.includes('完成')`)) throw new Error('上传后分析未完成：' + await ev(`document.querySelector('#status').textContent`));
    const diag = await ev(`(() => ({
      status: document.querySelector('#status').textContent,
      hasResult: !!document.querySelector('#result') && document.querySelector('#result').style.display !== 'none',
      selftestHidden: document.querySelector('#selftest').style.display === 'none',
      findings: document.querySelectorAll('.finding').length,
      worker: (window.MDZ_DIAG || {}).worker || 'none',
      err: document.querySelector('#status').textContent.includes('失败')
    }))()`);
    if (diag.err || !diag.hasResult || !diag.selftestHidden || diag.findings < 1) throw new Error('UI 状态异常：' + JSON.stringify(diag));
    // Worker 是「大文件不卡死」的关键路径，必须真的跑起来（file:// 下 blob worker 可用）
    if (diag.worker !== 'on') throw new Error('分析没走 Worker：' + diag.worker);
    if (EXPECT) {
      const body = await ev(`document.querySelector('#result').innerText`);
      if (body.indexOf(EXPECT) < 0) throw new Error('结果中未找到 ' + EXPECT);
    }

    // 位平面缩放
    const zoom = await ev(`(() => {
      const b = document.querySelector('#v-zin');
      if (!b) return null;
      const cv = document.querySelector('#v-canvas');
      const before = cv.style.width;
      b.click();
      return { before, after: cv.style.width, label: document.querySelector('#v-zoom').textContent };
    })()`);
    if (zoom && zoom.after === zoom.before) throw new Error('位平面缩放未生效：' + JSON.stringify(zoom));

    const lsbFixture = path.join(ROOT, 'tests', 'fixtures', 'second_stream.png');
    if (path.resolve(FIX) !== lsbFixture) {
      await ev(`document.querySelector('#status').textContent = ''`);
      await send('DOM.setFileInputFiles', { files: [lsbFixture], nodeId }, S);
      if (!await waitFor(`document.querySelector('#status').textContent.startsWith('完成：')`)) throw new Error('LSB 测试图未载入');
    }

    await ev(`(() => {
      document.querySelector('#v-lsb').click();
      const dialog = document.querySelector('.lsb-dialog');
      dialog.querySelector('[name="channels"]').value = 'BRG';
      dialog.querySelector('[data-lsb-channel="B"][value="2"]').click();
      dialog.querySelector('[type="submit"]').click();
    })()`);
    if (!await waitFor(`document.querySelector('[data-lsb-hex]')?.textContent.startsWith('0000')`)) throw new Error('手选 LSB 没有生成十六进制预览');
    await ev(`(() => {
      const original = HTMLAnchorElement.prototype.click;
      HTMLAnchorElement.prototype.click = function () { document.querySelector('.lsb-dialog').dataset.downloadName = this.download; HTMLAnchorElement.prototype.click = original; };
      document.querySelector('[data-lsb-action="binary"]').click();
    })()`);
    if (!await waitFor(`document.querySelector('.lsb-dialog')?.dataset.downloadName?.endsWith('.bin')`)) throw new Error('手选 LSB 二进制导出失败');
    await ev(`document.querySelector('[data-lsb-action="analyze"]').click()`);
    if (!await waitFor(`document.querySelector('#branch-parent') && document.querySelector('#fileinfo').textContent.includes('lsb-') && !document.querySelector('#analyze').disabled`)) throw new Error('手选 LSB 结果未进入分析分支');
    await ev(`document.querySelector('#branch-parent').click(); document.querySelector('#v-lsb').click()`);
    await ev(`document.querySelector('[data-lsb-close]').click()`);
    if (!await waitFor(`!document.querySelector('.lsb-dialog')`)) throw new Error('LSB 弹窗未关闭');
    const lsbAssets = await ev(`supplementJobs.filter(j => j.kind === 'lsb').map(j => j.hasAsset)`);
    if (lsbAssets.length < 3 || lsbAssets.filter(Boolean).length !== 1) throw new Error('LSB 同一图像重复拷贝到 Worker');
    const hexStart = await ev(`(() => {
      const offset = document.querySelector('[data-hex-offset]');
      if (!offset) throw new Error('缺少可点击的发现偏移');
      offset.click();
      return Number(document.querySelector('#hex-go').value) === Number(offset.dataset.hexOffset);
    })()`);
    if (!hexStart) throw new Error('Hex 从发现偏移打开失败');
    await ev(`(() => {
      document.querySelector('#hex-mode').value = 'ASCII';
      document.querySelector('#hex-query').value = 'IHDR';
      document.querySelector('#hex-find').click();
    })()`);
    if (!await waitFor(`document.querySelector('#hex-status').textContent.includes('匹配 0xc') && document.querySelectorAll('.hex-table .selected').length === 4`)) throw new Error('Hex ASCII 搜索或选区失败');
    await ev(`(() => {
      document.querySelector('#hex-mode').value = 'Hex';
      document.querySelector('#hex-query').value = '89 50 4e 47';
      document.querySelector('#hex-find').click();
    })()`);
    if (!await waitFor(`document.querySelector('#hex-go').value === '0x0' && document.querySelector('#hex-status').textContent.includes('匹配 0x0')`)) throw new Error('Hex 查找没有从文件开头续搜');
    await ev(`document.querySelector('#hex-find').click()`);
    if (!await waitFor(`document.querySelector('#hex-status').textContent.includes('没有更多匹配')`)) throw new Error('Hex 唯一匹配续搜没有停下');
    await ev(`document.querySelector('#hex-next').click(); document.querySelector('#hex-prev').click(); document.querySelector('#hex-branch').click()`);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('slice-0x0-0x4.bin') && document.querySelector('#branch-parent') && !document.querySelector('#analyze').disabled`)) throw new Error('Hex 选区未进入分析分支');
    await ev(`document.querySelector('#branch-parent').click()`);
    const opaqueMode = await ev(`(() => {
      const mode = document.querySelector('#v-rgb-opaque');
      const bits = document.querySelector('#v-bit');
      mode.click();
      const enabled = mode.checked && bits.disabled;
      mode.click();
      return enabled && !bits.disabled;
    })()`);
    if (!opaqueMode) throw new Error('忽略透明度预览与位平面无法切换');
    await ev(`Array.from(document.querySelectorAll('.art')).find(x => x.querySelector('.n').textContent.startsWith('png-second-stream-image-')).querySelector('[data-art-action="analyze"]').click()`);
    if (!await waitFor(`document.querySelector('#branch-parent') && document.querySelector('#fileinfo').textContent.includes('png-second-stream-image-') && !document.querySelector('#analyze').disabled && document.querySelector('#v-canvas')?.width > 1`)) throw new Error('从解码后的像素生成 PNG 分支失败');

    // 一个原图可以分出 PNG 和 ZIP，切换分支时保留原分析。
    const branchFile = path.join(PROFILE, 'branch-root.png');
    fs.writeFileSync(branchFile, Buffer.concat(['nested_png.png', 'zip_plain.zip'].map(f => fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', f)))));
    await send('DOM.setFileInputFiles', { files: [branchFile], nodeId }, S);
    if (!await waitFor(`document.querySelector('#status').textContent.startsWith('完成：') && document.querySelector('#result').textContent.includes('branch-root.png')`)) throw new Error('分支测试未加载原图');
    await ev(`(() => {
      window.clickBranchArtifact = (suffix, action) => {
        const card = Array.from(document.querySelectorAll('.art')).find(x => x.querySelector('.n').textContent.endsWith(suffix));
        if (!card) throw new Error('缺少分支产物 ' + suffix);
        card.querySelector('[data-art-action="' + action + '"]').click();
      };
      clickBranchArtifact('.png', 'analyze');
    })()`);
    if (!await waitFor(`document.querySelector('#branch-parent') && document.querySelector('#fileinfo').textContent.includes('carved-') && !document.querySelector('#analyze').disabled`)) throw new Error('图片产物未进入分析分支');
    await ev(`document.querySelector('#branch-parent').click()`);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('branch-root.png')`)) throw new Error('无法恢复父节点');
    const branchDownload = await ev(`(() => {
      const click = HTMLAnchorElement.prototype.click;
      let saved = '';
      try { HTMLAnchorElement.prototype.click = function () { saved = this.download; }; clickBranchArtifact('.zip', 'both'); }
      finally { HTMLAnchorElement.prototype.click = click; }
      return saved;
    })()`);
    if (!branchDownload.endsWith('.zip') || !await waitFor(`document.querySelector('#fileinfo').textContent.includes('.zip') && !document.querySelector('#analyze').disabled`)) throw new Error('压缩包未下载并继续分析');
    await ev(`document.querySelector('#open-branches').click()`);
    const branches = await ev(`(() => {
      const root = document.querySelector('#branch-graph > ul > li');
      const children = Array.from(root.querySelectorAll(':scope > ul > li > button'));
      root.querySelector('button').click();
      return { names: children.map(b => b.querySelector('b').textContent), rootRestored: document.querySelector('#fileinfo').textContent.includes('branch-root.png') };
    })()`);
    if (branches.names.length !== 2 || !branches.names.some(n => n.endsWith('.png')) || !branches.names.some(n => n.endsWith('.zip')) || !branches.rootRestored) throw new Error('分支图或导航异常：' + JSON.stringify(branches));
    await ev(`document.querySelector('#open-branches').click(); document.querySelector('#branch-graph > ul > li > ul > li > button').click()`);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('carved-') && document.querySelector('#content').style.display !== 'none'`)) throw new Error('从分支图打开子节点失败');

    // 批量：两个同尺寸图 → 批量列表 + 双图对比
    const FIX2 = process.env.FIX2 || path.join(ROOT, 'tests', 'fixtures', 'deep_lsb.png');
    if (!fs.existsSync(FIX2)) throw new Error('缺少批量 fixture：' + FIX2);
    await send('DOM.setFileInputFiles', { files: [FIX, FIX2], nodeId }, S);
    if (!await waitFor(`document.querySelectorAll('.batch-row').length === 2 && document.querySelector('#status').textContent.includes('批量完成：2 个文件')`, 30000)) {
      throw new Error('批量分析未完成：' + await ev(`document.querySelector('#status').textContent`));
    }
    const bd = await ev(`(() => ({
      rows: document.querySelectorAll('.batch-row').length,
      on: document.querySelectorAll('.batch-row.on').length,
      diff: !!document.querySelector('#d-a') && !!document.querySelector('#d-b'),
      diffW: document.querySelector('#d-canvas') ? document.querySelector('#d-canvas').width : 0,
      diffH: document.querySelector('#d-canvas') ? document.querySelector('#d-canvas').height : 0,
      diffNote: document.querySelector('#d-note') ? document.querySelector('#d-note').textContent : '',
      status: document.querySelector('#status').textContent
    }))()`);
    if (bd.rows !== 2 || bd.on !== 1) throw new Error('批量列表异常：' + JSON.stringify(bd));
    // 默认 fixture 是 64x32 同尺寸图，必须真的画出来，而不是 canvas 的默认 300x150
    if (!process.env.FIX) {
      if (!bd.diff || bd.diffW !== 64 || bd.diffH !== 32 || !/^XOR · 64x32 · 变化 \d+ 像素/.test(bd.diffNote)) {
        throw new Error('默认 fixture 双图对比异常：' + JSON.stringify(bd));
      }
    } else if (bd.diff && !(bd.diffW >= 2 || /尺寸不同/.test(bd.diffNote))) {
      // 真实样本同尺寸时可画图；尺寸不一致时必须给出明确提示
      throw new Error('双图对比异常：' + JSON.stringify(bd));
    }
    await ev(`document.querySelectorAll('.batch-row')[1].click()`);
    await sleep(200);
    const active = await ev(`({ title: document.querySelector('#result h2').textContent, on: document.querySelectorAll('.batch-row.on').length })`);
    if (active.title.indexOf(path.basename(FIX2)) < 0 || active.on !== 1) throw new Error('批量行切换异常：' + JSON.stringify(active));

    // 若当前真实样本没有可对比的图，再用两个内置同尺寸 fixture 验一次双图对比
    let diffDiag = bd;
    if (!bd.diff) {
      const A = path.join(ROOT, 'tests', 'fixtures', 'second_stream.png');
      const B = path.join(ROOT, 'tests', 'fixtures', 'deep_lsb.png');
      await ev(`document.querySelector('#status').textContent = ''`);
      await send('DOM.setFileInputFiles', { files: [A, B], nodeId }, S);
      if (!await waitFor(`document.querySelectorAll('.batch-row').length === 2 && document.querySelector('#status').textContent.includes('批量完成：2 个文件')`, 30000)) {
        throw new Error('对比用批量分析未完成：' + await ev(`document.querySelector('#status').textContent`));
      }
      diffDiag = await ev(`(() => ({
        diff: !!document.querySelector('#d-a') && !!document.querySelector('#d-b'),
        diffW: document.querySelector('#d-canvas') ? document.querySelector('#d-canvas').width : 0,
        diffH: document.querySelector('#d-canvas') ? document.querySelector('#d-canvas').height : 0,
        diffNote: document.querySelector('#d-note') ? document.querySelector('#d-note').textContent : ''
      }))()`);
      if (!diffDiag.diff || diffDiag.diffW !== 64 || diffDiag.diffH !== 32 || !/^XOR · 64x32 · 变化 \d+ 像素/.test(diffDiag.diffNote)) {
        throw new Error('双图对比异常：' + JSON.stringify(diffDiag));
      }
    }

    const diffMode = await ev(`(() => {
      const s = document.querySelector('#d-mode');
      if (!s) return null;
      s.value = 'abs';
      s.dispatchEvent(new Event('change'));
      return document.querySelector('#d-note').textContent;
    })()`);
    if (diffDiag.diff && diffDiag.diffW >= 2 && (!diffMode || diffMode.indexOf('绝对差') < 0)) throw new Error('对比模式切换异常：' + JSON.stringify(diffMode));

    // 零尺寸 BMP：单张不能崩，整批不能被一个渲染异常卡死
    const zdir = fs.mkdtempSync(path.join(os.tmpdir(), 'mdz-zero-'));
    const z1 = path.join(zdir, 'zero-1.bmp');
    const z2 = path.join(zdir, 'zero-2.bmp');
    fs.writeFileSync(z1, zeroBmp());
    fs.writeFileSync(z2, zeroBmp());
    await ev(`document.querySelector('#status').textContent = ''`);
    await send('DOM.setFileInputFiles', { files: [z1, z2], nodeId }, S);
    if (!await waitFor(`document.querySelectorAll('.batch-row').length === 2 && document.querySelector('#status').textContent.includes('批量完成：2 个文件')`, 30000)) {
      throw new Error('零尺寸批量未完成：' + await ev(`document.querySelector('#status').textContent`));
    }
    const zd = await ev(`(() => ({
      rows: document.querySelectorAll('.batch-row').length,
      done: document.querySelectorAll('.batch-row.done').length,
      disabled: document.querySelector('#analyze').disabled,
      resultShown: document.querySelector('#result').style.display !== 'none',
      status: document.querySelector('#status').textContent
    }))()`);
    if (zd.rows !== 2 || zd.done !== 2 || zd.disabled || !zd.resultShown || /异步错误|渲染失败/.test(zd.status)) {
      throw new Error('零尺寸图把界面卡死：' + JSON.stringify(zd));
    }

    // 50 文件上限
    const cdir = fs.mkdtempSync(path.join(os.tmpdir(), 'mdz-cap-'));
    const capFiles = [];
    for (let i = 0; i < 51; i++) {
      const p = path.join(cdir, `f${String(i).padStart(2, '0')}.txt`);
      fs.writeFileSync(p, `sample ${i}\n` + 'x'.repeat(200));
      capFiles.push(p);
    }
    await ev(`document.querySelector('#status').textContent = ''`);
    await send('DOM.setFileInputFiles', { files: capFiles, nodeId }, S);
    if (!await waitFor(`document.querySelectorAll('.batch-row').length === 50 && document.querySelector('#status').textContent.includes('批量完成：50 个文件')`, 60000)) {
      throw new Error('批量上限分析未完成：' + await ev(`document.querySelector('#status').textContent`));
    }
    const cd = await ev(`(() => ({
      rows: document.querySelectorAll('.batch-row').length,
      info: document.querySelector('#fileinfo').innerText,
      head: document.querySelector('.batch-head').innerText,
      disabled: document.querySelector('#analyze').disabled,
      status: document.querySelector('#status').textContent
    }))()`);
    if (cd.rows !== 50 || cd.disabled || !/已忽略 1 个/.test(cd.info) || !/已忽略 1 个/.test(cd.head) || !/50 个文件/.test(cd.status)) {
      throw new Error('批量上限提示异常：' + JSON.stringify(cd));
    }

    // 音频 / pcap 视图
    const media = {};
    const mediaFiles = [
      ['wav', 'wav_morse.wav'],
      ['stereo', 'wav_stereo_lsb.wav'],
      ['pcap', 'pcap_http.pcap'],
      ['pcapng', 'pcap_ng.pcapng']
    ];
    for (const [key, file] of mediaFiles) {
      const p = path.join(ROOT, 'tests', 'fixtures', file);
      if (!fs.existsSync(p)) throw new Error('缺少媒体 fixture：' + p);
      await ev(`document.querySelector('#status').textContent = ''`);
      await send('DOM.setFileInputFiles', { files: [p], nodeId }, S);
      if (!await waitFor(`document.querySelector('#status').textContent.includes('完成')`, 30000)) {
        throw new Error(key + ' 分析未完成：' + await ev(`document.querySelector('#status').textContent`));
      }
      if (key === 'wav') {
        if (!await waitFor(`document.querySelector('#a-spec-note').textContent.includes('Hz')`)) throw new Error('WAV 频谱 Worker 未完成');
        const w = await ev(`({
          waveW: document.querySelector('#a-wave') ? document.querySelector('#a-wave').width : 0,
          specW: document.querySelector('#a-spec') ? document.querySelector('#a-spec').width : 0,
          note: document.querySelector('#a-spec-note') ? document.querySelector('#a-spec-note').textContent : '',
          specDl: !!document.querySelector('#a-spec-dl'),
          text: document.querySelector('#result').innerText
        })`);
        if (!w.waveW || !w.specW || !/Hz/.test(w.note) || w.text.indexOf('Morse: SOS') < 0) throw new Error('WAV 视图异常：' + JSON.stringify(w));
        if (!w.specDl) throw new Error('WAV 缺少频谱下载按钮');
        await ev(`(() => { const fft = document.querySelector('#a-fft'); fft.value = '512'; fft.dispatchEvent(new Event('change')); fft.value = '2048'; fft.dispatchEvent(new Event('change')); })()`);
        if (!await waitFor(`document.querySelector('#a-spec').height === 1024 && !document.querySelector('#a-spec-dl').disabled`)) throw new Error('WAV 快速切换 FFT 后显示过期结果');
        media.wav = { waveW: w.waveW, specW: w.specW, note: w.note };
      } else if (key === 'stereo') {
        await ev(`document.querySelector('#xy-panel').open = true`);
        if (!await waitFor(`document.querySelector('#xy-note').textContent.includes('X 左声道') && !document.querySelector('#xy-dl').disabled`)) throw new Error('双声道 WAV 示波器没有绘制或无法导出');
        media.xy = true;
      } else if (key === 'pcap') {
        const p = await ev(`({
          rows: document.querySelectorAll('.pcap-table tbody tr').length,
          text: document.querySelector('#result').innerText
        })`);
        if (p.rows < 3 || p.text.indexOf('flag{pcap_http}') < 0 || p.text.indexOf('flag{pcap_order}') < 0 || p.text.indexOf('flag.example.com') < 0) {
          throw new Error('PCAP 视图异常：' + JSON.stringify({ rows: p.rows, text: p.text.slice(0, 300) }));
        }
        media.pcap = { rows: p.rows };
      } else {
        const t = await ev(`document.querySelector('#result').innerText`);
        if (t.indexOf('PCAPNG') < 0 || t.indexOf('flag{pcapng}') < 0) throw new Error('PCAPNG 视图异常：' + t.slice(0, 300));
        media.pcapng = true;
      }
    }

    // 新面板：PNG CRC / GIF 逐帧 / BMP / JPEG / 节点编辑器
    const extra = {};
    async function loadPath(p, label, expectText) {
      if (!fs.existsSync(p)) throw new Error('缺少文件：' + p);
      await ev(`document.querySelector('#status').textContent = ''`);
      await send('DOM.setFileInputFiles', { files: [p], nodeId }, S);
      if (!await waitFor(`document.querySelector('#status').textContent.includes('完成')`, 30000)) {
        throw new Error(label + ' 分析未完成：' + await ev(`document.querySelector('#status').textContent`));
      }
      if (expectText) {
        const body = await ev(`document.querySelector('#result').innerText`);
        if (body.indexOf(expectText) < 0) throw new Error(label + ' 结果缺少 ' + expectText);
      }
    }
    async function loadFixture(file, expectText) {
      await loadPath(path.join(ROOT, 'tests', 'fixtures', file), file, expectText);
    }

    // 产物按内容识别出真实格式时，除了原名还要给一个「另存 .xxx」
    await loadFixture('unused_data.png', '未消费数据');
    const altNames = await ev(`[...document.querySelectorAll('[data-adl-as]')].map(b => b.dataset.adlAs)`);
    if (altNames.indexOf('png-idat-rest.txt') < 0) throw new Error('产物另存名未渲染：' + JSON.stringify(altNames));
    extra.altNames = altNames;

    await loadFixture('bad_crc_height.png', '校验 · 修复 · PNG');
    extra.png = await ev(`(() => {
      const t = document.querySelector('#crc-text');
      t.value = '123456789';
      document.querySelector('[data-crc-calc]').click();
      return {
        dims: !!document.querySelector('#png-w') && !!document.querySelector('#png-h'),
        custom: !!document.querySelector('[data-fix-custom]'),
        table: document.querySelectorAll('.crctable tr').length,
        crc: document.querySelector('#crc-text-out').textContent
      };
    })()`);
    if (!extra.png.dims || !extra.png.custom || extra.png.table < 2 || extra.png.crc !== '0xcbf43926') {
      throw new Error('PNG CRC 面板异常：' + JSON.stringify(extra.png));
    }

    await loadFixture('gif_lzw.gif', 'GIF 逐帧分析');
    extra.gif = await ev(`(() => ({
      rows: document.querySelectorAll('.giftable tr').length,
      thumbs: Array.from(document.querySelectorAll('canvas[data-gif-thumb]')).filter(c => c.width > 1).length,
      hasLsb: !!document.querySelector('[data-gif-lsb]'),
      hasPng: !!document.querySelector('[data-gif-png]')
    }))()`);
    if (extra.gif.rows < 3 || extra.gif.thumbs < 2 || !extra.gif.hasLsb || !extra.gif.hasPng) {
      throw new Error('GIF 逐帧面板异常：' + JSON.stringify(extra.gif));
    }
    await ev(`document.querySelector('[data-gif-lsb]').click()`);
    if (!await waitFor(`document.querySelector('#gif-scan') && /第 \\d+ 帧：/.test(document.querySelector('#gif-scan').textContent)`, 15000)) {
      throw new Error('GIF 单帧 LSB 扫描未完成：' + await ev(`document.querySelector('#gif-scan').textContent`));
    }

    await loadFixture('bmp_1bit_lsb.bmp', 'BMP 处理');
    extra.bmp = await ev(`({
      dims: !!document.querySelector('#bmp-w') && !!document.querySelector('#bmp-h'),
      swatches: document.querySelectorAll('.sw').length,
      exportBtn: !!document.querySelector('[data-bmp-export]'),
      text: document.querySelector('#result').innerText.slice(0, 400)
    })`);
    if (!extra.bmp.dims || !extra.bmp.exportBtn) throw new Error('BMP 面板异常：' + JSON.stringify(extra.bmp));

    // 当前图像预览：分析出图后显示，改宽高实时重画（BMP 改头不会破坏像素数据，解码最稳）
    extra.preview = await ev(`(async () => {
      const cv = document.querySelector('#pv-canvas');
      const snap = () => cv ? { d: getComputedStyle(cv).display, w: cv.width, h: cv.height, meta: (document.querySelector('#pv-meta') || {}).textContent } : null;
      const first = snap();
      const inp = document.querySelector('#bmp-w');
      let second = null;
      if (inp) {
        inp.value = String(Math.max(2, Number(inp.value) + 6));
        inp.dispatchEvent(new Event('input', { bubbles: true }));
        await new Promise(r => setTimeout(r, 700));
        second = snap();
      }
      return { first, second, foot: (document.querySelector('#pv-foot') || {}).textContent || '' };
    })()`);
    if (!extra.preview.first || extra.preview.first.d === 'none' || extra.preview.first.w < 2 ||
        !extra.preview.second || extra.preview.second.w === extra.preview.first.w ||
        extra.preview.foot.indexOf('实时预览') < 0) {
      throw new Error('当前图像预览异常：' + JSON.stringify(extra.preview));
    }

    await loadFixture('jpeg_multi_exif.jpg', '校验 · 修复 · JPEG');
    extra.jpeg = await ev(`({
      dims: !!document.querySelector('#jpeg-w') && !!document.querySelector('#jpeg-h'),
      custom: !!document.querySelector('[data-jpeg-custom]'),
      text: document.querySelector('#result').innerText
    })`);
    if (!extra.jpeg.dims || !extra.jpeg.custom || extra.jpeg.text.indexOf('熵数据自检') < 0) {
      throw new Error('JPEG 面板异常：' + JSON.stringify({ dims: extra.jpeg.dims, custom: extra.jpeg.custom }));
    }

    await loadFixture('deep_lsb.png', '');
    await ev(`document.querySelector('#viewtabs [data-view="nodes"]').click()`);
    await sleep(200);
    extra.nodes = await ev(`(() => {
      const pane = document.querySelector('#pane-nodes');
      const cv = document.querySelector('canvas[data-out-canvas]');
      return {
        shown: pane ? pane.style.display : '',
        count: document.querySelectorAll('.gnode').length,
        wires: document.querySelectorAll('#node-wires path').length,
        outW: cv ? cv.width : 0,
        outH: cv ? cv.height : 0,
        outBtns: document.querySelectorAll('[data-out-png], [data-out-bmp]').length
      };
    })()`);
    if (extra.nodes.shown !== 'flex' || extra.nodes.count !== 2 || extra.nodes.wires !== 1 ||
        extra.nodes.outW < 2 || extra.nodes.outBtns !== 2) {
      throw new Error('节点编辑器初始图异常：' + JSON.stringify(extra.nodes));
    }
    await ev(`(() => {
      const s = document.querySelector('#node-add');
      s.value = 'channel';
      document.querySelector('#node-add-btn').click();
    })()`);
    extra.nodes.added = await ev(`document.querySelectorAll('.gnode').length`);
    if (extra.nodes.added !== 3) throw new Error('节点添加失败：' + extra.nodes.added);
    extra.nodes.link = await ev(`(() => {
      const gn = Array.from(document.querySelectorAll('.gnode'));
      const src = document.querySelector('.gnode.source');
      const out = document.querySelector('.gnode.outnode');
      const ch = gn.find(n => n.querySelector('.gn') && n.querySelector('.gn').textContent === '通道');
      // 摆成横排，保证端口在可视区内且互不遮挡（只改 DOM，不动内部坐标）
      src.style.left = '10px'; src.style.top = '20px';
      ch.style.left = '240px'; ch.style.top = '20px';
      out.style.left = '470px'; out.style.top = '20px';
      void src.offsetWidth;
      const center = el => { const r = el.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; };
      const fire = (el, type, p) => el.dispatchEvent(new PointerEvent(type, { bubbles: true, clientX: p.x, clientY: p.y, pointerId: 1 }));
      const cv = document.querySelector('canvas[data-out-canvas]');
      const hash = () => {
        const d = cv.getContext('2d').getImageData(0, 0, cv.width, cv.height).data;
        let h = 0;
        for (let i = 0; i < d.length; i += 7) h = (h * 31 + d[i]) >>> 0;
        return h;
      };
      const before = hash();
      // 断开默认的 source → output
      const outIn = out.querySelector('[data-in="0"]');
      fire(outIn, 'pointerdown', center(outIn));
      const wires0 = document.querySelectorAll('#node-wires path').length;
      // 连接 source → 通道 → output
      const so = src.querySelector('.gport.out');
      fire(so, 'pointerdown', center(so));
      const ci = ch.querySelector('[data-in="0"]');
      document.dispatchEvent(new PointerEvent('pointerup', { bubbles: true, clientX: center(ci).x, clientY: center(ci).y, pointerId: 1 }));
      const co = ch.querySelector('.gport.out');
      fire(co, 'pointerdown', center(co));
      document.dispatchEvent(new PointerEvent('pointerup', { bubbles: true, clientX: center(outIn).x, clientY: center(outIn).y, pointerId: 1 }));
      const after = hash();
      return { before, after, wires0, wires: document.querySelectorAll('#node-wires path').length, outW: cv.width };
    })()`);
    if (extra.nodes.link.wires0 !== 0 || extra.nodes.link.wires !== 2 ||
        extra.nodes.link.outW < 2 || extra.nodes.link.before === extra.nodes.link.after) {
      throw new Error('节点连线/求值异常：' + JSON.stringify(extra.nodes.link));
    }
    extra.nodes.drag = await ev(`(() => {
      const ch = Array.from(document.querySelectorAll('.gnode')).find(n => n.querySelector('.gn') && n.querySelector('.gn').textContent === '通道');
      const head = ch.querySelector('.gnode-head');
      const r = head.getBoundingClientRect();
      const x0 = ch.style.left;
      head.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, clientX: r.left + 20, clientY: r.top + 10, pointerId: 1 }));
      document.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, clientX: r.left + 90, clientY: r.top + 70, pointerId: 1 }));
      document.dispatchEvent(new PointerEvent('pointerup', { bubbles: true, clientX: r.left + 90, clientY: r.top + 70, pointerId: 1 }));
      return { x0, x1: ch.style.left, wires: document.querySelectorAll('#node-wires path').length };
    })()`);
    if (extra.nodes.drag.x0 === extra.nodes.drag.x1 || extra.nodes.drag.wires !== 2) {
      throw new Error('节点拖动异常：' + JSON.stringify(extra.nodes.drag));
    }
    await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click()`);
    extra.nodes.back = await ev(`document.querySelector('#content').style.display !== 'none'`);

    // 文件头被削：发现里要有「修复并分析」，点了能识别回 PNG
    await loadFixture('cut_png.png', '文件头疑似被削');
    extra.header = await ev(`(() => ({ hasBtn: !!document.querySelector('[data-repair]') }))()`);
    if (!extra.header.hasBtn) throw new Error('文件头修复按钮缺失');
    await ev(`document.querySelector('[data-repair]').click()`);
    if (!await waitFor(`document.querySelector('#result h2') && document.querySelector('#result h2').textContent.indexOf('PNG') >= 0`, 20000)) {
      throw new Error('文件头修复后没识别成 PNG');
    }
    extra.header.fixedTitle = await ev(`document.querySelector('#result h2').textContent`);

    // MP3：浏览器解码 PCM 后应画出频谱
    await loadFixture('mp3_frames.mp3', '音频 · MP3');
    extra.mp3 = await ev(`(async () => {
      const t0 = Date.now();
      while (Date.now() - t0 < 10000) {
        const spec = document.querySelector('#a-spec');
        if (spec && spec.width > 1) return { w: spec.width, h: spec.height };
        await new Promise(r => setTimeout(r, 200));
      }
      return { w: (document.querySelector('#a-spec') || {}).width || 0, note: (document.querySelector('#a-spec-note') || {}).textContent || '' };
    })()`);
    if (!(extra.mp3.w > 1)) throw new Error('MP3 频谱没画出来：' + JSON.stringify(extra.mp3));

    // 版本说明页
    await ev(`document.querySelector('#viewtabs [data-view="about"]').click()`);
    extra.about = await ev(`(() => {
      const p = document.querySelector('#pane-about');
      return {
        shown: getComputedStyle(p).display !== 'none',
        cards: p.querySelectorAll('.vercard').length,
        caps: p.querySelectorAll('.capbox').length,
        h1: (p.querySelector('h1') || {}).textContent || ''
      };
    })()`);
    if (!extra.about.shown || extra.about.cards < 10 || extra.about.caps < 3
      || extra.about.h1.indexOf((fs.readFileSync(path.join(ROOT, 'src', '00-util.js'), 'utf8').match(/const VERSION = '([^']+)'/) || [])[1] || '?') < 0) {
      throw new Error('版本说明页异常：' + JSON.stringify(extra.about));
    }
    // 编码工具页：切页 + Base64 解码 + 自定义 Base 表 + 爆破
    await ev(`document.querySelector('#viewtabs [data-view="codec"]').click()`);
    extra.codec = await ev(`(() => {
      const pane = document.querySelector('#pane-codec');
      const sel = document.querySelector('#codec-op');
      const inp = document.querySelector('#codec-in');
      const out = document.querySelector('#codec-out');
      const alpha = document.querySelector('#codec-alpha');
      const run = () => document.querySelector('#codec-run').click();
      const defaultOp = sel.value;
      const hasB92 = !!sel.querySelector('option[value="base92-decode"]');
      const hasB100 = !!sel.querySelector('option[value="base100-decode"]');
      sel.value = 'base64-decode'; inp.value = 'ZmxhZ3tjb2RlY19jZHB9'; run();
      const b64 = out.value;
      const table = 'QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbnm0123456789+/';
      alpha.value = table;
      sel.value = 'custom-encode'; inp.value = 'flag{custom_cdp}'; run();
      const enc = out.value;
      sel.value = 'custom-decode'; inp.value = enc; run();
      const custom = out.value;
      inp.value = 'ZmxhZ3ticnV0ZV9jZHB9';
      document.querySelector('#codec-brute').click();
      return { shown: getComputedStyle(pane).display !== 'none', b64, custom, alphaShown: alpha.style.display !== 'none', defaultOp, hasB92, hasB100 };
    })()`);
    if (!await waitFor(`document.querySelectorAll('.codec-hit').length > 0 && !document.querySelector('#codec-brute').disabled`)) throw new Error('编码爆破 Worker 没有返回候选');
    extra.codec.hits = await ev(`document.querySelectorAll('.codec-hit').length`);
    if (!extra.codec.shown || extra.codec.b64 !== 'flag{codec_cdp}' || extra.codec.custom !== 'flag{custom_cdp}'
      || extra.codec.hits < 1 || !extra.codec.alphaShown
      || extra.codec.defaultOp !== 'base64-decode' || !extra.codec.hasB92 || !extra.codec.hasB100) {
      throw new Error('编码工具页异常：' + JSON.stringify(extra.codec));
    }
    await ev(`(() => {
      document.querySelector('#codec-mode-cipher').click();
      const alg = document.querySelector('#cipher-algorithm');
      alg.value = 'AES-GCM';
      alg.dispatchEvent(new Event('change'));
      document.querySelector('#cipher-key').value = '00'.repeat(16);
      document.querySelector('#cipher-parameter').value = '00'.repeat(12);
      document.querySelector('#cipher-format').value = 'hex';
      document.querySelector('#cipher-in').value = '00'.repeat(16);
      document.querySelector('#cipher-run').click();
    })()`);
    const gcmExample = '0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf';
    if (!await waitFor(`document.querySelector('#cipher-out').value.toLowerCase() === ${JSON.stringify(gcmExample)}`)) throw new Error('file:// AES-GCM 加密失败：' + await ev(`document.querySelector('#cipher-note').textContent`));
    await ev(`(() => {
      document.querySelector('#cipher-detach').click();
      document.querySelector('#cipher-use-parameter').click();
      document.querySelector('#cipher-in').value = document.querySelector('#cipher-out').value;
      document.querySelector('#cipher-tag').value = document.querySelector('#cipher-tag-value').value;
      document.querySelector('#cipher-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#cipher-out').value === '00'.repeat(16)`)) throw new Error('file:// AES-GCM 解密失败：' + await ev(`document.querySelector('#cipher-note').textContent`));
    await ev(`(() => {
      const alg = document.querySelector('#cipher-algorithm');
      alg.value = 'caesar'; alg.dispatchEvent(new Event('change'));
      const dir = document.querySelector('#cipher-direction');
      dir.value = 'encrypt'; dir.dispatchEvent(new Event('change'));
      const fmt = document.querySelector('#cipher-format');
      fmt.value = 'utf8'; fmt.dispatchEvent(new Event('change'));
      document.querySelector('#cipher-key').value = '3';
      document.querySelector('#cipher-in').value = 'abc';
      document.querySelector('#cipher-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#cipher-out').value === 'def'`)) throw new Error('凯撒表单加密失败：' + await ev(`document.querySelector('#cipher-note').textContent`));
    await ev(`(() => { const alg = document.querySelector('#cipher-algorithm'); alg.value = 'columnar'; alg.dispatchEvent(new Event('change')); })()`);
    if (!await ev(`document.querySelector('#cipher-hint').textContent.includes('空格')`)) throw new Error('古典密码没有标注非字母处理');
    const dispatched = await ev(`supplementJobs.map(j => j.kind)`);
    if (!['audio-spectrum', 'brute-codec', 'hex-search'].every(k => dispatched.includes(k))) throw new Error('缺少 Worker 任务：' + JSON.stringify(dispatched));
    // Crypto 求解：第三模式 + RSA / 古典 / XOR 三个子页
    await ev(`(() => {
      document.querySelector('#codec-mode-crypto').click();
      document.querySelector('#rsa-n').value = '3233';
      document.querySelector('#rsa-e').value = '17';
      document.querySelector('#rsa-c').value = '2790';
      document.querySelector('#rsa-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#rsa-results .rsa-found') && document.querySelector('#rsa-results').textContent.includes('65')`)) {
      throw new Error('Crypto RSA 求解失败：' + await ev(`document.querySelector('#rsa-note').textContent`));
    }
    const rsaState = await ev(`({
      shown: getComputedStyle(document.querySelector('#codec-crypto')).display !== 'none',
      text: document.querySelector('#rsa-results').textContent
    })`);
    if (!rsaState.shown || !rsaState.text.includes('2753')) throw new Error('Crypto RSA 面板异常：' + JSON.stringify(rsaState));
    await ev(`(() => {
      document.querySelector('#crypto-sub-classic').click();
      document.querySelector('#classic-method').value = 'caesar';
      document.querySelector('#classic-in').value = 'PA DHZ AOL ILZA VM APTLZ';
      document.querySelector('#classic-run').click();
    })()`);
    if (!await waitFor(`document.querySelectorAll('#classic-results .codec-hit').length > 0`)) {
      throw new Error('Crypto 古典求解失败：' + await ev(`document.querySelector('#classic-note').textContent`));
    }
    await ev(`document.querySelector('#classic-results .codec-hit').click()`);
    if (!await ev(`document.querySelector('#classic-out').value === 'IT WAS THE BEST OF TIMES'`)) throw new Error('Crypto 古典候选载入失败');
    await ev(`(() => {
      document.querySelector('#crypto-sub-xor').click();
      document.querySelector('#xor-mode').value = 'single';
      document.querySelector('#xor-format').value = 'hex';
      const bytes = new TextEncoder().encode('It was the best of times, it was the worst of times.');
      document.querySelector('#xor-in').value = Array.from(bytes, b => (b ^ 0x42).toString(16).padStart(2, '0')).join('');
      document.querySelector('#xor-run').click();
    })()`);
    if (!await waitFor(`document.querySelectorAll('#xor-results .codec-hit').length > 0`)) {
      throw new Error('Crypto XOR 求解失败：' + await ev(`document.querySelector('#xor-note').textContent`));
    }
    await ev(`document.querySelector('#xor-results .codec-hit').click()`);
    if (!await ev(`document.querySelector('#xor-out').value.startsWith('It was the best of times')`)) throw new Error('Crypto XOR 候选载入失败');
    const cryptoDispatched = await ev(`supplementJobs.map(j => j.kind)`);
    extra.crypto = await ev(`({
      rsaNote: document.querySelector('#rsa-note').textContent,
      classicKey: document.querySelector('#classic-results .codec-hit .kind').textContent,
      xorHead: document.querySelector('#xor-out').value.slice(0, 24)
    })`);
    extra.crypto.dispatched = cryptoDispatched.filter(k => k.indexOf('crypto-') === 0);
    if (extra.crypto.classicKey !== '7' || !extra.crypto.xorHead.startsWith('It was the')
      || !['crypto-rsa', 'crypto-classic', 'crypto-xor'].every(k => cryptoDispatched.includes(k))) {
      throw new Error('Crypto 结果或 Worker 分派异常：' + JSON.stringify(extra.crypto));
    }
    await ev(`document.querySelector('#codec-mode-encoding').click()`);
    // Web 扫描：标签 / 子页切换 / 字典自定义区；未连 companion 时给提示（不真的联网）
    await ev(`document.querySelector('#viewtabs [data-view="web"]').click()`);
    const webState = await ev(`(() => {
      const pane = document.querySelector('#pane-web');
      const visible = getComputedStyle(pane).display !== 'none';
      document.querySelector('#web-sub-port').click();
      const portShown = !document.querySelector('#web-port').hidden && document.querySelector('#web-dir').hidden;
      document.querySelector('#web-sub-dir').click();
      const dirShown = !document.querySelector('#web-dir').hidden && document.querySelector('#web-port').hidden;
      const dd = document.querySelector('#web-dir-dict');
      dd.value = 'custom';
      dd.dispatchEvent(new Event('change'));
      const customShown = !document.querySelector('#web-dir-custom').hidden;
      const pp = document.querySelector('#web-port-preset');
      pp.value = 'custom';
      pp.dispatchEvent(new Event('change'));
      const portCustomShown = !document.querySelector('#web-port-custom').hidden;
      return { visible: visible, portShown: portShown, dirShown: dirShown, customShown: customShown, portCustomShown: portCustomShown, pvHidden: getComputedStyle(document.querySelector('#pv')).display === 'none' };
    })()`);
    if (!webState.visible || !webState.portShown || !webState.dirShown || !webState.customShown || !webState.portCustomShown || !webState.pvHidden) {
      throw new Error('Web 扫描面板异常：' + JSON.stringify(webState));
    }
    await ev(`(() => {
      document.querySelector('#web-dir-url').value = 'http://127.0.0.1:9/';
      const dd = document.querySelector('#web-dir-dict');
      dd.value = 'common';
      dd.dispatchEvent(new Event('change'));
      document.querySelector('#web-dir-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#web-dir-note').textContent.length > 0 && document.querySelector('#web-dir-run').disabled === false`, 8000)) {
      throw new Error('Web 扫描未连 companion 时没有提示：' + await ev(`document.querySelector('#web-dir-note').textContent`));
    }
    // Web 扫描（桩 companion）：连接 → 目录扫描 running→done（HTML 元字符转义）→ 轮询失败重试 → 端口扫描停止
    await ev(`(() => {
      const M = window.MDZ;
      window.__webOrig = { status: M.companionStatus, start: M.companionScanStart, stat: M.companionScanStatus, stop: M.companionScanStop };
      const calls = window.__webCalls = { status: 0, start: [], stat: 0, stop: [] };
      window.__webMode = 'dir1';
      window.__portStopped = false;
      window.__xss = undefined;
      M.companionStatus = async (url, token) => {
        calls.status++;
        return { ok: true, version: '0.7.0', tools: {}, actions: [], scan: { common_ports: [80], wordlists: { common: 10, full: { path: 'x/dicc.txt', count: 42 } } },
          archive_wordlists: { available: true, dir: 'stub', files: [{ id: 'pinyin_all', name: 'pinyin_all.txt', label: '拼音全量（pinyin_all）', bytes: 1024 }] } };
      };
      M.companionScanStart = async (url, token, payload) => {
        calls.start.push({ url: url, token: token, payload: payload });
        return { ok: true, id: payload.kind === 'dir' ? (window.__webMode === 'dir2' ? 'J2' : 'J1') : 'P1', kind: payload.kind };
      };
      M.companionScanStatus = async (url, token, id) => {
        calls.stat++;
        if (id === 'J1') {
          if (calls.dir1) return { ok: true, id: id, kind: 'dir', state: 'done', error: null, done: 2, total: 2, hits: 2, truncated: false, elapsed_ms: 1200,
            results: [
              { path: '/<img src=x onerror=window.__xss=1>', code: 200, size: 9, ms: 2, location: '"><img src=x onerror=window.__xss=2>' },
              { path: '/ok', code: 403, size: 3, ms: 1, location: '' }
            ], extra: { errors: 0 } };
          calls.dir1 = true;
          return { ok: true, id: id, kind: 'dir', state: 'running', error: null, done: 1, total: 2, hits: 1, truncated: false, results: [{ path: '/x', code: 200, size: 1, ms: 1, location: '' }], extra: { dict: { label: '常用字典', count: 2 }, baseline: { status: 404, length: 12 } } };
        }
        if (id === 'J2') {
          if (calls.dir2fail) return { ok: true, id: id, kind: 'dir', state: 'done', error: null, done: 1, total: 1, hits: 1, truncated: false, elapsed_ms: 50, results: [{ path: '/a', code: 200, size: 1, ms: 1, location: '' }], extra: {} };
          calls.dir2fail = true;
          throw new Error('stub 网络抖动');
        }
        if (id === 'P1') {
          return window.__portStopped
            ? { ok: true, id: id, kind: 'port', state: 'stopped', error: null, done: 3, total: 100, hits: 1, truncated: false, results: [{ port: 22, service: 'ssh', banner: 'SSH-2.0-OpenSSH' }], extra: { address: '127.0.0.1', errors: 0 }, elapsed_ms: 900 }
            : { ok: true, id: id, kind: 'port', state: 'running', error: null, done: 3, total: 100, hits: 0, truncated: false, results: [], extra: { address: '127.0.0.1' }, elapsed_ms: 300 };
        }
        throw new Error('unknown id ' + id);
      };
      M.companionScanStop = async (url, token, id) => {
        calls.stop.push({ url: url, token: token, id: id });
        await new Promise(r => setTimeout(r, 500));
        window.__portStopped = true;
        return { ok: true, id: id, stopping: true };
      };
      const tok = document.querySelector('#web-cp-token');
      tok.value = 'stubtoken'; tok.dispatchEvent(new Event('input'));
      document.querySelector('#web-cp-url').value = 'http://127.0.0.1:8765';
      document.querySelector('#web-cp-connect').click();
    })()`);
    if (!await waitFor(`document.querySelector('#web-cp-state').textContent.includes('已连接 · v0.7.0 · 全部字典 42 条')`)) {
      throw new Error('Web 桩连接失败：' + await ev(`document.querySelector('#web-cp-state').textContent + ' / ' + document.querySelector('#web-cp-note').textContent`));
    }
    // 分析台与 Web 扫描共用连接参数：连接状态要同步到分析台面板
    const cpSync = await ev(`(() => {
      const has = !!document.querySelector('#cp-url');
      return { has: has, url: has ? document.querySelector('#cp-url').value : '', token: has ? document.querySelector('#cp-token').value : '', state: has ? document.querySelector('#cp-state').textContent : '' };
    })()`);
    if (cpSync.has && (cpSync.url !== 'http://127.0.0.1:8765' || cpSync.token !== 'stubtoken' || !cpSync.state.includes('已连接'))) {
      throw new Error('Web 连接未同步到分析台 companion 面板：' + JSON.stringify(cpSync));
    }
    await ev(`(() => {
      document.querySelector('#web-dir-url').value = 'http://stub.local/';
      const dd = document.querySelector('#web-dir-dict'); dd.value = 'common'; dd.dispatchEvent(new Event('change'));
      document.querySelector('#web-dir-filter').checked = true;
      document.querySelector('#web-dir-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#web-dir-note').textContent.includes('完成 · 2 条 · 命中 2 条')`, 8000)) {
      throw new Error('Web 目录扫描（桩）未完成：' + await ev(`document.querySelector('#web-dir-note').textContent`));
    }
    const webDir = await ev(`(() => {
      const res = document.querySelector('#web-dir-results');
      return {
        text: res.textContent,
        injected: res.querySelector('img') !== null,
        xss: window.__xss === undefined,
        runEnabled: !document.querySelector('#web-dir-run').disabled,
        stopDisabled: document.querySelector('#web-dir-stop').disabled,
        stat: window.__webCalls.stat,
        start: window.__webCalls.start.length
      };
    })()`);
    if (!webDir.text.includes('/<img src=x onerror=window.__xss=1>') || webDir.injected || !webDir.xss || !webDir.runEnabled || !webDir.stopDisabled || webDir.stat !== 2 || webDir.start !== 1) {
      throw new Error('Web 目录扫描结果异常：' + JSON.stringify(webDir));
    }
    await ev(`(() => { window.__webMode = 'dir2'; document.querySelector('#web-dir-run').click(); })()`);
    if (!await waitFor(`document.querySelector('#web-dir-note').textContent.includes('完成 · 1 条 · 命中 1 条')`, 8000)) {
      throw new Error('Web 轮询失败后未重试恢复：' + await ev(`document.querySelector('#web-dir-note').textContent`));
    }
    await ev(`(() => {
      document.querySelector('#web-sub-port').click();
      document.querySelector('#web-port-host').value = '127.0.0.1';
      const pp = document.querySelector('#web-port-preset'); pp.value = 'custom'; pp.dispatchEvent(new Event('change'));
      document.querySelector('#web-port-custom').value = '22';
      document.querySelector('#web-port-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#web-port-note').textContent.includes('扫描中')`, 8000)) {
      throw new Error('Web 端口扫描（桩）未开始：' + await ev(`document.querySelector('#web-port-note').textContent`));
    }
    await ev(`document.querySelector('#web-port-stop').click()`);
    await sleep(450);
    const portStopping = await ev(`document.querySelector('#web-port-note').textContent`);
    if (!portStopping.includes('正在停止')) throw new Error('停止中的提示被轮询覆盖：' + portStopping);
    if (!await waitFor(`document.querySelector('#web-port-note').textContent.includes('已停止 · 3/100 · 开放 1 个')`, 8000)) {
      throw new Error('Web 端口扫描停止未收敛：' + await ev(`document.querySelector('#web-port-note').textContent`));
    }
    const webPort = await ev(`(() => ({
      stopCalls: window.__webCalls.stop,
      stopDisabled: document.querySelector('#web-port-stop').disabled,
      runEnabled: !document.querySelector('#web-port-run').disabled,
      results: document.querySelector('#web-port-results').textContent
    }))()`);
    if (webPort.stopCalls.length !== 1 || webPort.stopCalls[0].id !== 'P1' || webPort.stopCalls[0].token !== 'stubtoken' || !webPort.stopDisabled || !webPort.runEnabled || !webPort.results.includes('SSH-2.0-OpenSSH')) {
      throw new Error('Web 端口扫描停止异常：' + JSON.stringify(webPort));
    }
    await ev(`(() => { const M = window.MDZ, o = window.__webOrig; M.companionStatus = o.status; M.companionScanStart = o.start; M.companionScanStatus = o.stat; M.companionScanStop = o.stop; })()`);
    extra.webScan = Object.assign({}, webState, { dirStat: webDir.stat, portStop: webPort.stopCalls.length, cpSync: cpSync.has });
    await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click()`);

    // 可选：对真实赛题跑一遍「候选尺寸 → 修复 → 重新分析」
    const CDIR = process.env.CHALLENGE_DIR;
    if (CDIR) {
      const ch = {};
      async function clickFix(sel, expectName, expectText) {
        await ev(`document.querySelector('#status').textContent = ''`);
        const ok = await ev(`(() => { const b = document.querySelector('${sel}'); if (!b) return false; b.click(); return true; })()`);
        if (!ok) throw new Error('缺少按钮 ' + sel);
        if (!await waitFor(`document.querySelector('#status').textContent.includes('完成') && document.querySelector('#result h2') && document.querySelector('#result h2').textContent.indexOf('${expectName}') >= 0`, 30000)) {
          throw new Error('修复后分析未完成 ' + sel + '：' + await ev(`document.querySelector('#status').textContent + ' / ' + (document.querySelector('#result h2') || {}).textContent`));
        }
        const body = await ev(`document.querySelector('#result').innerText`);
        if (expectText && body.indexOf(expectText) < 0) throw new Error(sel + ' 结果缺少 ' + expectText);
      }
      await loadPath(path.join(CDIR, 'misc24', 'misc24.bmp'), 'misc24');
      await clickFix('[data-bmp-cand="900,250"]', 'fixed-900x250-', '900 × 250');
      ch.misc24 = true;
      await loadPath(path.join(CDIR, 'misc25', 'misc25.png'), 'misc25');
      await clickFix('[data-fix-dims="900,250"]', 'fixed-900x250-', '900 × 250');
      ch.misc25 = true;
      await loadPath(path.join(CDIR, 'misc28', 'misc28.gif'), 'misc28');
      await clickFix('[data-gif-full="0"]', 'fixed-gif-frame0-900x250.gif', '900×250');
      ch.misc28 = true;
      await loadPath(path.join(CDIR, 'misc35', 'misc35.jpg'), 'misc35');
      await clickFix('[data-jpeg-cand="1000,504"]', 'fixed-1000x504-', '1000 × 504');
      ch.misc35 = true;
      extra.challenge = ch;
    }

    // 单文件在派发前取消，重新开始后只有新一轮可以提交任务。
    await ev(`(() => {
      window.analysisTestJobs = [];
      const post = Worker.prototype.postMessage;
      window.restoreAnalysisTestWorker = () => { Worker.prototype.postMessage = post; };
      Worker.prototype.postMessage = function (job, ...args) {
        analysisTestJobs.push({ name: job.name, maxScanPixels: job.opts.maxScanPixels });
        if (job.name !== window.analysisTestHold) return post.call(this, job, ...args);
      };
      const cancel = document.querySelector('#cancel');
      const observer = new MutationObserver(() => {
        if (cancel.style.display === 'none') return;
        observer.disconnect();
        cancel.click();
      });
      observer.observe(cancel, { attributes: true, attributeFilter: ['style'] });
    })()`);
    await send('DOM.setFileInputFiles', { files: [FIX], nodeId }, S);
    if (!await waitFor(`document.querySelector('#status').textContent === '已取消'`)) throw new Error('单文件提前取消未生效');
    await ev(`document.querySelector('#analyze').click()`);
    if (!await waitFor(`document.querySelector('#status').textContent.startsWith('完成：')`)) throw new Error('单文件取消后无法重跑');
    const singleJobs = await ev('analysisTestJobs.length');
    if (singleJobs !== 1) throw new Error('单文件取消后仍派发任务：' + singleJobs);

    // 阻住第二个任务的 Worker 回包，验证批量取消只保留已完成结果。
    await ev(`analysisTestJobs.length = 0; window.analysisTestHold = 'f01.txt';`);
    await send('DOM.setFileInputFiles', { files: capFiles.slice(0, 50), nodeId }, S);
    if (!await waitFor(`analysisTestJobs.some(job => job.name === 'f01.txt')
      && document.querySelectorAll('.batch-row.done').length === 1`)) throw new Error('批量取消探针未到达第二项');
    if (!await ev(`getComputedStyle(document.querySelector('#cancel')).display !== 'none'`)) throw new Error('批量中未显示取消按钮');
    await ev(`document.querySelector('#cancel').click()`);
    const stopped = await ev(`(() => {
      const completed = document.querySelectorAll('.batch-row.done');
      const result = {
        status: document.querySelector('#status').textContent,
        completed: completed.length,
        canceled: [...document.querySelectorAll('.batch-row .bst')].filter(el => el.textContent === '已取消').length,
        submitted: analysisTestJobs.length,
        restart: !document.querySelector('#analyze').disabled,
        exportable: !document.querySelector('#report').disabled
      };
      if (completed[0]) completed[0].click();
      result.viewable = document.querySelector('#result h2')?.textContent.includes('f00.txt');
      delete window.analysisTestHold;
      return result;
    })()`);
    if (stopped.status !== '已取消' || stopped.completed !== 1 || stopped.canceled !== 49
        || stopped.submitted !== 2 || !stopped.restart || !stopped.exportable || !stopped.viewable) {
      throw new Error('批量取消状态异常：' + JSON.stringify(stopped));
    }
    extra.cancel = { singleJobs, ...stopped };

    // 改像素上限必须重算整个批量，详情和实际导出的报告都读这次结果。
    const settingsFiles = ['second_stream.png', 'deep_lsb.png'].map(f => path.join(ROOT, 'tests', 'fixtures', f));
    await ev(`(() => {
      const select = document.querySelector('#maxpx');
      window.analysisTestDefaultLimit = select.value;
      select.add(new Option('测试用像素上限', '1'));
      window.changeAnalysisTestLimit = (value, notify = true) => {
        select.value = value;
        if (notify) select.dispatchEvent(new Event('change', { bubbles: true }));
      };
    })()`);
    await send('DOM.setFileInputFiles', { files: settingsFiles, nodeId }, S);
    if (!await waitFor(`document.querySelector('#status').textContent.startsWith('批量完成：2 个文件')`)) throw new Error('参数测试批量初次分析未完成');
    await ev(`document.querySelector('[data-batch="1"]').click(); analysisTestJobs.length = 0; changeAnalysisTestLimit('1');`);
    if (!await waitFor(`analysisTestJobs.length > 0 && !document.querySelector('#analyze').disabled`)) throw new Error('批量参数变更没有启动重算');
    const settingsJobs = await ev('analysisTestJobs');
    if (settingsJobs.length !== settingsFiles.length
        || settingsJobs.some((job, i) => job.name !== path.basename(settingsFiles[i]) || job.maxScanPixels !== 1)) {
      throw new Error('批量参数变更只更新了部分任务：' + JSON.stringify(settingsJobs));
    }
    const reports = await ev(`(async () => {
      for (const row of document.querySelectorAll('.batch-row.done')) {
        // 切换行会刷新列表，按编号取当前的按钮。
        document.querySelector('[data-batch="' + row.dataset.batch + '"]').click();
        if (!document.querySelector('#result').textContent.includes('跳过 LSB 扫描')) throw new Error('批量详情仍显示旧参数结果');
      }
      const select = document.querySelector('#report-tpl');
      const previousTemplate = select.value;
      const createURL = URL.createObjectURL;
      const click = HTMLAnchorElement.prototype.click;
      let markdown;
      try {
        URL.createObjectURL = function (blob) {
          if (blob.type === 'text/markdown') markdown = blob;
          return createURL.call(this, blob);
        };
        HTMLAnchorElement.prototype.click = function () {};
        const exports = {};
        for (const template of ['brief', 'wp']) {
          select.value = template;
          markdown = null;
          document.querySelector('#report').click();
          exports[template] = markdown ? await markdown.text() : '';
        }
        return exports;
      } finally {
        HTMLAnchorElement.prototype.click = click;
        URL.createObjectURL = createURL;
        select.value = previousTemplate;
      }
    })()`);
    const reportCounts = {};
    for (const { template, title, suffix } of [
      { template: 'brief', title: '速报', suffix: ' — misc 速报' },
      { template: 'wp', title: 'WP 框架', suffix: '' }
    ]) {
      const report = reports[template];
      const sections = report.split('\n\n---\n\n');
      reportCounts[template] = report.startsWith(`# misc大手子 批量报告（${title}）\n`)
        ? settingsFiles.filter(file => sections.some(section =>
          section.startsWith(`# ${path.basename(file)}${suffix}\n`)
          && section.includes('跳过 LSB 扫描')
          && section.includes('像素数超过上限 1；'))).length
        : 0;
    }
    if (Object.values(reportCounts).some(count => count !== settingsFiles.length)) {
      throw new Error('批量报告没有导出两项的新参数结果：' + JSON.stringify(reportCounts));
    }

    // 单文件计算期间改参数，旧任务尚无结果时也要能重算。
    await ev(`changeAnalysisTestLimit(analysisTestDefaultLimit, false);
      analysisTestJobs.length = 0; window.analysisTestHold = 'deep_lsb.png';`);
    await send('DOM.setFileInputFiles', { files: [settingsFiles[1]], nodeId }, S);
    if (!await waitFor(`analysisTestJobs.length === 1`)) throw new Error('单文件参数测试没有进入分析');
    await ev(`delete window.analysisTestHold; changeAnalysisTestLimit('1');`);
    if (!await waitFor(`document.querySelector('#status').textContent.startsWith('完成：')
      && document.querySelector('#result').textContent.includes('跳过 LSB 扫描')`)) throw new Error('单文件分析中改参数未重算');
    const singleSettings = await ev('analysisTestJobs.map(job => job.maxScanPixels)');
    if (singleSettings.length !== 2 || singleSettings[0] <= 1 || singleSettings[1] !== 1) {
      throw new Error('单文件参数未更新：' + JSON.stringify(singleSettings));
    }
    await ev(`changeAnalysisTestLimit(analysisTestDefaultLimit, false);
      document.querySelector('#maxpx option[value="1"]').remove(); restoreAnalysisTestWorker();`);
    extra.settings = { batch: settingsJobs.length, single: singleSettings, reports: reportCounts };

    // 把 Worker 的下一项握在测试端，等界面完成切换后再放行。
    const holdBatchJob = name => ev(`(() => {
      const post = Worker.prototype.postMessage;
      delete window.releaseBatchJob;
      Worker.prototype.postMessage = function (job, ...args) {
        if (job.name !== ${JSON.stringify(name)}) return post.call(this, job, ...args);
        Worker.prototype.postMessage = post;
        window.releaseBatchJob = () => post.call(this, job, ...args);
      };
    })()`);

    const repairFiles = ['bad_crc_height.png', 'deep_lsb.png'].map(f => path.join(ROOT, 'tests', 'fixtures', f));
    await ev(`document.querySelector('#status').textContent = ''`);
    await send('DOM.setFileInputFiles', { files: repairFiles, nodeId }, S);
    if (!await waitFor(`document.querySelector('#status').textContent.startsWith('批量完成：2 个文件')`)) throw new Error('副本测试批量未完成');
    await holdBatchJob('fixed-bad_crc_height.png');
    await ev(`(() => {
      const click = HTMLAnchorElement.prototype.click;
      try {
        HTMLAnchorElement.prototype.click = function () {};
        document.querySelector('[data-fix-crc]').click();
      } finally {
        HTMLAnchorElement.prototype.click = click;
      }
    })()`);
    if (!await waitFor(`typeof releaseBatchJob === 'function'`)) throw new Error('修复副本未进入分析');
    await ev(`document.querySelector('[data-batch="1"]').click()`);
    if (!await ev(`document.querySelector('#result h2').textContent.includes('deep_lsb.png')`)) throw new Error('修复副本覆盖了原批量队列');
    await ev('releaseBatchJob()');
    if (!await waitFor(`!document.querySelector('#analyze').disabled && document.querySelectorAll('.batch-row.done').length === 3`)) {
      throw new Error('原两项与修复副本未同时保留');
    }
    const repair = await ev(`(async () => {
      const stillSelected = document.querySelector('#result h2').textContent.includes('deep_lsb.png');
      document.querySelector('[data-batch="2"]').click();
      const derived = document.querySelector('#result h2').textContent.includes('fixed-bad_crc_height.png');
      const click = HTMLAnchorElement.prototype.click;
      const createURL = URL.createObjectURL;
      const select = document.querySelector('#report-tpl');
      const previousTemplate = select.value;
      let markdown;
      let download;
      try {
        select.value = 'full';
        URL.createObjectURL = function (blob) {
          if (blob.type === 'text/markdown') markdown = blob;
          return createURL.call(this, blob);
        };
        HTMLAnchorElement.prototype.click = function () { download = this.download; };
        document.querySelector('#report').click();
        const report = markdown ? await markdown.text() : '';
        return { stillSelected, derived, download,
          original: report.includes('bad_crc_height.png') && report.includes('deep_lsb.png'),
          includesDerived: report.includes('fixed-bad_crc_height.png') };
      } finally {
        select.value = previousTemplate;
        URL.createObjectURL = createURL;
        HTMLAnchorElement.prototype.click = click;
      }
    })()`);
    if (!repair.stillSelected || !repair.derived || repair.download !== 'batch-misc-report.md' || !repair.original || repair.includesDerived) {
      throw new Error('修复后切换或原批量报告异常：' + JSON.stringify(repair));
    }
    extra.repairBatch = repair;

    // 实际更新进度前后，列表和完成项按钮要保留同一个 DOM 节点。
    await holdBatchJob('f01.txt');
    await send('DOM.setFileInputFiles', { files: capFiles.slice(0, 50), nodeId }, S);
    if (!await waitFor(`typeof releaseBatchJob === 'function' && document.querySelectorAll('.batch-row.done').length === 1`)) {
      throw new Error('批量滚动测试未到达第二项');
    }
    const scrollBefore = await ev(`(() => {
      window.batchTestList = document.querySelector('.batch-list');
      window.batchTestRow = document.querySelector('.batch-row.done');
      batchTestList.scrollTop = 200;
      batchTestRow.focus({ preventScroll: true });
      return batchTestList.scrollTop;
    })()`);
    await ev('releaseBatchJob()');
    if (!await waitFor(`document.querySelector('#status').textContent.startsWith('批量完成：50 个文件')`)) throw new Error('批量滚动测试未完成');
    const scroll = await ev(`({
      top: document.querySelector('.batch-list').scrollTop,
      sameList: document.querySelector('.batch-list') === batchTestList,
      sameRow: document.querySelector('[data-batch="0"]') === batchTestRow,
      focused: document.activeElement === batchTestRow
    })`);
    if (scrollBefore <= 0 || scroll.top !== scrollBefore || !scroll.sameList || !scroll.sameRow || !scroll.focused) {
      throw new Error('批量刷新丢失滚动或焦点：' + JSON.stringify({ before: scrollBefore, ...scroll }));
    }
    extra.batchScroll = { before: scrollBefore, ...scroll };

    // ---- 压缩包破解（ZipCrypto）：去爆破入口 → 掩码 → 解密提取 → 继续分析 → 字典 / 停止 / 伪加密 ----
    const zipFix = path.join(ROOT, 'tests', 'fixtures', 'zipcrypto_stored.zip');
    await send('DOM.setFileInputFiles', { files: [zipFix], nodeId }, S);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('zipcrypto_stored.zip') && document.querySelector('#status').textContent.startsWith('完成：')`)) {
      throw new Error('加密 ZIP 未完成分析：' + await ev(`document.querySelector('#status').textContent`));
    }
    const crackBtn = await ev(`(() => { const b = document.querySelector('[data-crack-entry]'); if (!b) return false; b.click(); return true; })()`);
    if (!crackBtn) throw new Error('加密 ZIP 发现里没有「去爆破」按钮');
    if (!await waitFor(`getComputedStyle(document.querySelector('#pane-crack')).display !== 'none' && document.querySelector('#crack-file-note').textContent.includes('zipcrypto_stored.zip') && !document.querySelector('#crack-run').disabled`)) {
      throw new Error('去爆破未载入破解页：' + await ev(`document.querySelector('#crack-file-note').textContent + ' / ' + document.querySelector('#crack-archive-note').textContent`));
    }
    extra.crackLoaded = await ev(`({ entry: document.querySelector('#crack-entry').value, note: document.querySelector('#crack-archive-note').textContent, pvHidden: getComputedStyle(document.querySelector('#pv')).display === 'none' })`);
    await ev(`(() => {
      document.querySelector('#crack-mode-mask').click();
      const mi = document.querySelector('#crack-mask-input');
      mi.value = '????'; mi.dispatchEvent(new Event('input'));
    })()`);
    if (!await waitFor(`document.querySelector('#crack-mask-note').textContent.includes('10,000')`)) {
      throw new Error('掩码预计候选数异常：' + await ev(`document.querySelector('#crack-mask-note').textContent`));
    }
    const maskUi = await ev(`(() => {
      const sels = Array.from(document.querySelectorAll('#crack-mask-type-list select'));
      if (sels.length !== 4) return { n: sels.length };
      const all = document.querySelector('#crack-mask-type-all');
      all.value = 'h'; all.dispatchEvent(new Event('change'));
      return { n: sels.length, vals: Array.from(document.querySelectorAll('#crack-mask-type-list select')).map(s => s.value),
        note: document.querySelector('#crack-mask-note').textContent };
    })()`);
    if (maskUi.n !== 4 || maskUi.vals.some(v => v !== 'h') || !maskUi.note.includes('65,536')) {
      throw new Error('掩码占位符类型下拉异常：' + JSON.stringify(maskUi));
    }
    extra.crackMaskUi = maskUi;
    await ev(`document.querySelector('#crack-run').click()`);
    if (!await waitFor(`document.querySelector('#crack-results [data-crack-pw]') && document.querySelector('#crack-results [data-crack-pw]').textContent === '1234'`, 20000)) {
      throw new Error('掩码爆破未找到 1234：' + await ev(`document.querySelector('#crack-status').textContent + ' / ' + document.querySelector('#crack-results').textContent`));
    }
    const crackMask = await ev(`({ diag: (window.MDZ_DIAG || {}).crack || 'none', status: document.querySelector('#crack-status').textContent, stopDisabled: document.querySelector('#crack-stop').disabled, runEnabled: !document.querySelector('#crack-run').disabled })`);
    if (crackMask.diag !== 'on' || crackMask.stopDisabled !== true || crackMask.runEnabled !== true) throw new Error('掩码爆破状态异常：' + JSON.stringify(crackMask));
    extra.crackMask = crackMask;
    await ev(`document.querySelector('[data-crack-act="decrypt"]').click()`);
    if (!await waitFor(`document.querySelectorAll('#crack-decrypted .webrow').length >= 1 && document.querySelector('#crack-decrypted').textContent.includes('flag.txt')`)) {
      throw new Error('解密提取失败：' + await ev(`document.querySelector('#crack-decrypted').textContent`));
    }
    await ev(`document.querySelector('[data-crack-act="an"]').click()`);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('flag.txt') && document.querySelector('#status').textContent.startsWith('完成：') && document.querySelector('#result').textContent.includes('flag{zipcrypto_stored}')`, 15000)) {
      throw new Error('解密后的条目未进入分析台或未解出 flag：' + await ev(`document.querySelector('#fileinfo').textContent + ' / ' + document.querySelector('#status').textContent`));
    }
    extra.crackDecrypt = true;
    await ev(`document.querySelector('#viewtabs [data-view="crack"]').click()`);
    const crackFileNode = await send('DOM.querySelector', { nodeId: root.nodeId, selector: '#crack-file' }, S);
    await send('DOM.setFileInputFiles', { files: [zipFix], nodeId: crackFileNode.nodeId }, S);
    if (!await waitFor(`document.querySelector('#crack-file-note').textContent.includes('zipcrypto_stored.zip') && !document.querySelector('#crack-run').disabled`)) {
      throw new Error('破解页重新载入 ZIP 失败');
    }
    await ev(`(() => {
      document.querySelector('#crack-mode-dict').click();
      const dt = document.querySelector('#crack-dict-text');
      dt.value = 'nope\\n1234\\nalso-nope'; dt.dispatchEvent(new Event('input'));
      document.querySelector('#crack-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#crack-results [data-crack-pw]') && document.querySelector('#crack-results [data-crack-pw]').textContent === '1234'`, 15000)) {
      throw new Error('字典爆破未找到 1234：' + await ev(`document.querySelector('#crack-status').textContent`));
    }
    const crackDictUi = await ev(`(() => {
      document.querySelector('#crack-dict-builtin').click();
      return { filled: document.querySelector('#crack-dict-text').value.includes('123456') };
    })()`);
    if (!crackDictUi.filled) throw new Error('内置弱口令未填入字典');
    extra.crackDict = crackDictUi;
    // 本机 ARCHPR 字典（桩 companion 下拉 + 桩字典型客户端）
    const crackLocal = await ev(`(async () => {
      const sel = document.querySelector('#crack-dict-local');
      const hasOpt = sel.value === 'pinyin_all' && sel.textContent.includes('拼音全量');
      const orig = window.MDZ.companionWordlist;
      window.MDZ.companionWordlist = async (url, token, name, limit) => {
        if (name !== 'pinyin_all' || limit !== 600000) throw new Error('参数不对');
        return { ok: true, name: 'pinyin_all.txt', lines: ['woaini', '1234'], truncated: true };
      };
      try {
        document.querySelector('#crack-dict-local-load').click();
        for (let i = 0; i < 100; i++) {
          if (document.querySelector('#crack-dict-note').textContent.includes('pinyin_all.txt')) break;
          await new Promise(r => setTimeout(r, 30));
        }
        return { hasOpt, note: document.querySelector('#crack-dict-note').textContent, clearShown: !document.querySelector('#crack-dict-clear-cache').hidden };
      } finally {
        window.MDZ.companionWordlist = orig;
      }
    })()`);
    if (!crackLocal.hasOpt || !crackLocal.note.includes('pinyin_all.txt') || !crackLocal.note.includes('2 条') || !crackLocal.clearShown) {
      throw new Error('本机 ARCHPR 字典 UI 异常：' + JSON.stringify(crackLocal));
    }
    extra.crackLocal = crackLocal;
    await ev(`(() => {
      document.querySelector('#crack-mode-mask').click();
      const mi = document.querySelector('#crack-mask-input');
      mi.value = '?l?l?l?l?l?l'; mi.dispatchEvent(new Event('input'));
      document.querySelector('#crack-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#crack-status').textContent.includes('已尝试')`, 10000)) throw new Error('大掩码未开始');
    await ev(`document.querySelector('#crack-stop').click()`);
    if (!await waitFor(`document.querySelector('#crack-status').textContent.includes('已停止') && !document.querySelector('#crack-run').disabled && document.querySelector('#crack-stop').disabled`)) {
      throw new Error('停止破解异常：' + await ev(`document.querySelector('#crack-status').textContent`));
    }
    extra.crackStop = true;
    const pseudoFixFile = path.join(ROOT, 'tests', 'fixtures', 'zip_pseudo.zip');
    await send('DOM.setFileInputFiles', { files: [pseudoFixFile], nodeId }, S);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('zip_pseudo.zip') && document.querySelector('#status').textContent.startsWith('完成：')`)) {
      throw new Error('伪加密 ZIP 未完成分析');
    }
    await ev(`document.querySelector('#viewtabs [data-view="crack"]').click()`);
    await ev(`document.querySelector('#crack-use-current').click()`);
    if (!await waitFor(`!document.querySelector('#crack-pseudo-bar').hidden`)) throw new Error('破解页未提示伪加密');
    await ev(`document.querySelector('#crack-pseudo-fix').click()`);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('-pseudo.zip') && document.querySelector('#status').textContent.startsWith('完成：') && document.querySelector('#result').textContent.includes('flag{zip_pseudo}')`, 15000)) {
      throw new Error('伪加密一键修复未分析出 flag：' + await ev(`document.querySelector('#status').textContent`));
    }
    extra.crackPseudo = true;
    await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click()`);

    // ---- 逆向分析：PE 结构 / 反汇编 / 引用 / UPX 识别与脱壳（桩 companion） ----
    const rePeB64 = fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', 're_pe.exe')).toString('base64');
    const rePeFile = path.join(ROOT, 'tests', 'fixtures', 're_pe.exe');
    const reUpxFile = path.join(ROOT, 'tests', 'fixtures', 're_pe_upx.exe');
    const capDl = async (clickCode) => ev(`(async () => {
      let blob = null, name = '';
      const origCreate = URL.createObjectURL, origClick = HTMLAnchorElement.prototype.click;
      URL.createObjectURL = function (b) { blob = b; return origCreate.call(URL, b); };
      HTMLAnchorElement.prototype.click = function () { name = this.download; };
      try {
        ${clickCode}
        if (!blob) return { name, b64: '', note: document.querySelector('#re-export-note').textContent };
        const u = new Uint8Array(await blob.arrayBuffer());
        let s = ''; for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
        return { name, b64: btoa(s), note: document.querySelector('#re-export-note').textContent };
      } finally { URL.createObjectURL = origCreate; HTMLAnchorElement.prototype.click = origClick; }
    })()`);
    await ev(`document.querySelector('#status').textContent = ''`);
    await send('DOM.setFileInputFiles', { files: [rePeFile], nodeId }, S);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('re_pe.exe') && document.querySelector('#status').textContent.startsWith('完成：') && document.querySelector('#result').textContent.includes('PE · 2 个节')`)) {
      throw new Error('re_pe.exe 未完成分析：' + await ev(`document.querySelector('#status').textContent`));
    }
    const reBtnClicked = await ev(`(() => { const b = document.querySelector('[data-re-open]'); if (!b) return false; b.click(); return true; })()`);
    if (!reBtnClicked) throw new Error('PE 发现里没有「逆向分析」按钮');
    if (!await waitFor(`getComputedStyle(document.querySelector('#pane-re')).display !== 'none' && document.querySelector('#re-file-note').textContent.includes('re_pe.exe') && document.querySelector('#re-summary').textContent.includes('PE32+')`)) {
      throw new Error('逆向分析页未载入 PE：' + await ev(`document.querySelector('#re-file-note').textContent + ' / ' + document.querySelector('#re-summary').textContent`));
    }
    const reOverview = await ev(`({
      rows: document.querySelectorAll('#re-sections tbody tr').length,
      text: document.querySelector('#re-view-overview').textContent,
      upxHidden: document.querySelector('#re-upx-card').hidden,
      pvHidden: getComputedStyle(document.querySelector('#pv')).display === 'none',
      imports: document.querySelector('#re-imports').textContent,
      exports: document.querySelector('#re-exports').textContent,
      summary: document.querySelector('#re-summary').textContent
    })`);
    if (reOverview.rows !== 2 || !reOverview.text.includes('ExitProcess') || !reOverview.exports.includes('re_export') ||
        !reOverview.upxHidden || !reOverview.pvHidden || !reOverview.summary.includes('入口点=VA 0x140001000') && !reOverview.summary.includes('0x140001000')) {
      throw new Error('逆向概览异常：' + JSON.stringify(reOverview));
    }
    extra.reOverview = { rows: reOverview.rows, upxHidden: reOverview.upxHidden };
    // 导出当前文件（脱壳前）：按钮可用，下载字节与输入一致
    const exportInit = await ev(`({ label: document.querySelector('#re-export').textContent, disabled: document.querySelector('#re-export').disabled })`);
    if (exportInit.disabled || exportInit.label !== '导出当前文件') {
      throw new Error('RE 导出按钮初始状态异常：' + JSON.stringify(exportInit));
    }
    const reExportNormal = await capDl(`document.querySelector('#re-export').click();`);
    if (reExportNormal.name !== 're_pe.exe' || reExportNormal.b64 !== rePeB64 || !reExportNormal.note.includes('已导出 re_pe.exe') || !reExportNormal.note.includes('IDA')) {
      throw new Error('RE 导出当前文件异常：' + JSON.stringify({ name: reExportNormal.name, len: reExportNormal.b64.length, note: reExportNormal.note }));
    }
    // 字符串 → 找引用 → 反汇编
    await ev(`(() => {
      document.querySelector('#re-sub-strings').click();
      const f = document.querySelector('#re-str-filter'); f.value = 're_pe_ok'; f.dispatchEvent(new Event('input'));
    })()`);
    if (!await waitFor(`document.querySelector('#re-str-list').textContent.includes('flag{re_pe_ok}')`)) {
      throw new Error('RE 字符串过滤未命中：' + await ev(`document.querySelector('#re-str-list').textContent`));
    }
    await ev(`(() => {
      const b = Array.from(document.querySelectorAll('#re-str-list [data-re-xref]')).find(x => (x.dataset.reLabel || '').includes('re_pe_ok'));
      if (!b) throw new Error('no xref button');
      b.click();
    })()`);
    if (!await waitFor(`document.querySelector('#re-xrefs').textContent.includes('引用 1 处') && document.querySelector('#re-dis-list').textContent.includes('lea rdi, [rip+0x1131]') && document.querySelector('#re-dis-list .re-cmt') && document.querySelector('#re-dis-list .re-cmt').textContent.includes('flag{re_pe_ok}')`)) {
      throw new Error('RE 字符串引用/反汇编异常：' + await ev(`document.querySelector('#re-xrefs').textContent + ' / ' + document.querySelector('#re-dis-list').textContent.slice(0, 160)`));
    }
    // 跳到导出地址（VA 与 RVA 两种输入）
    await ev(`(() => { const el = document.querySelector('#re-dis-start'); el.value = '0x140001030'; document.querySelector('#re-dis-go').click(); })()`);
    if (!await waitFor(`document.querySelector('#re-dis-list').textContent.includes('xor rax, rax') && document.querySelector('#re-dis-list').textContent.includes('inc rax')`)) {
      throw new Error('RE 跳转导出地址失败：' + await ev(`document.querySelector('#re-dis-list').textContent.slice(0, 160)`));
    }
    await ev(`(() => { const el = document.querySelector('#re-dis-start'); el.value = '0x1030'; document.querySelector('#re-dis-go').click(); })()`);
    if (!await waitFor(`document.querySelector('#re-dis-list').textContent.includes('inc rax') && document.querySelector('#re-dis-note').textContent.includes('0x140001030')`)) {
      throw new Error('RE RVA 输入未归一到 VA：' + await ev(`document.querySelector('#re-dis-note').textContent`));
    }
    await ev(`document.querySelector('#re-dis-entry').click()`);
    if (!await waitFor(`document.querySelector('#re-dis-list').textContent.includes('lea rdi, [rip+0x1131]')`)) throw new Error('RE 回入口点失败');
    const reImpCmt = await ev(`(() => {
      const rows = Array.from(document.querySelectorAll('#re-dis-list .re-ins'));
      const r = rows.find(x => x.textContent.includes('call qword ptr [rip+0x10ab]'));
      return r ? (r.querySelector('.re-cmt') ? r.querySelector('.re-cmt').textContent : '') : '';
    })()`);
    if (!reImpCmt.includes('KERNEL32.dll!ExitProcess')) throw new Error('RE 导入标注缺失：' + reImpCmt);
    extra.reDisasm = { refs: true, jump: true, impCmt: reImpCmt };

    // UPX：识别 → 桩 companion 脱壳 → 自动载入 + 送分析台
    await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click()`);
    await ev(`document.querySelector('#status').textContent = ''`);
    await send('DOM.setFileInputFiles', { files: [reUpxFile], nodeId }, S);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('re_pe_upx.exe') && document.querySelector('#status').textContent.startsWith('完成：') && document.querySelector('#result').textContent.includes('re_pe_upx.exe')`)) {
      throw new Error('re_pe_upx.exe 未完成分析');
    }
    await ev(`(() => { const b = document.querySelector('[data-re-open]'); if (!b) throw new Error('no re btn'); b.click(); })()`);
    if (!await waitFor(`!document.querySelector('#re-upx-card').hidden && document.querySelector('#re-upx-title').textContent.includes('UPX 5.00')`)) {
      throw new Error('RE UPX 卡片异常：' + await ev(`JSON.stringify({ title: document.querySelector('#re-upx-title').textContent, fileNote: document.querySelector('#re-file-note').textContent, fileinfo: document.querySelector('#fileinfo').textContent, status: document.querySelector('#status').textContent.slice(0, 60), reBtns: document.querySelectorAll('[data-re-open]').length, hidden: document.querySelector('#re-upx-card').hidden })`));
    }
    extra.reUpxDetect = await ev(`({ title: document.querySelector('#re-upx-title').textContent, detail: document.querySelector('#re-upx-detail').textContent, manual: document.querySelector('#re-upx-manual').textContent })`);
    if (!extra.reUpxDetect.detail.includes('UPX0') || !extra.reUpxDetect.manual.includes('upx -d -o unpacked.bin')) {
      throw new Error('RE UPX 卡片内容异常：' + JSON.stringify(extra.reUpxDetect));
    }
    await ev(`(() => {
      window.__upxCalls = [];
      window.__origCompanionRun = window.MDZ.companionRun;
      window.MDZ.companionRun = async (url, token, payload) => {
        window.__upxCalls.push({ url: url, token: token, tool: payload.tool, action: payload.action, name: payload.name, b64len: (payload.data_b64 || '').length });
        return { ok: true, exit: 0, stdout: 'Unpacked 1 file.', stderr: '', artifacts: [{ name: 'upx-unpacked.bin', size: 1554, b64: ${JSON.stringify(rePeB64)} }] };
      };
      document.querySelector('#re-upx-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#re-action-note').textContent.includes('脱壳成功') && document.querySelector('#re-file-note').textContent.includes('unpacked-re_pe_upx.exe') && document.querySelector('#re-upx-card').hidden`, 15000)) {
      throw new Error('RE UPX 脱壳流程异常：' + await ev(`document.querySelector('#re-action-note').textContent + ' / ' + document.querySelector('#re-upx-note').textContent + ' / ' + document.querySelector('#re-file-note').textContent`));
    }
    const reUpxDone = await ev(`({
      calls: window.__upxCalls,
      note: document.querySelector('#re-action-note').textContent,
      summary: document.querySelector('#re-summary').textContent,
      imports: document.querySelector('#re-imports').textContent,
      upxHidden: document.querySelector('#re-upx-card').hidden
    })`);
    if (reUpxDone.calls.length !== 1 || reUpxDone.calls[0].tool !== 'upx' || reUpxDone.calls[0].action !== 'upx.unpack' ||
        reUpxDone.calls[0].name !== 're_pe_upx.exe' || reUpxDone.calls[0].b64len < 100 ||
        !reUpxDone.note.includes('OEP 0x140001000') || !reUpxDone.summary.includes('PE32+') || !reUpxDone.imports.includes('ExitProcess')) {
      throw new Error('RE UPX 脱壳结果异常：' + JSON.stringify(reUpxDone));
    }
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('unpacked-re_pe_upx.exe') && document.querySelector('#status').textContent.startsWith('完成：') && document.querySelector('#result').textContent.includes('flag{re_pe_ok}')`, 15000)) {
      throw new Error('RE 脱壳产物未送分析台：' + await ev(`document.querySelector('#fileinfo').textContent + ' / ' + document.querySelector('#status').textContent`));
    }
    extra.reUpxUnpack = { calls: reUpxDone.calls, note: reUpxDone.note };
    // 脱壳导出：按钮变为「导出脱壳文件（给 IDA）」且高亮，下载的正是解壳产物
    const exportUnpacked = await ev(`({ label: document.querySelector('#re-export').textContent, disabled: document.querySelector('#re-export').disabled, cls: document.querySelector('#re-export').className, action: document.querySelector('#re-action-note').textContent })`);
    if (exportUnpacked.disabled || !exportUnpacked.label.includes('导出脱壳文件') || !exportUnpacked.label.includes('IDA') ||
        !exportUnpacked.cls.split(/\s+/).includes('primary') || !exportUnpacked.action.includes('导出脱壳文件')) {
      throw new Error('RE 脱壳导出按钮状态异常：' + JSON.stringify(exportUnpacked));
    }
    const reExportUnpacked = await capDl(`document.querySelector('#re-export').click();`);
    const expActionAfter = await ev(`document.querySelector('#re-action-note').textContent`);
    if (reExportUnpacked.name !== 'unpacked-re_pe_upx.exe' || reExportUnpacked.b64 !== rePeB64 ||
        !reExportUnpacked.note.includes('已导出 unpacked-re_pe_upx.exe') || !reExportUnpacked.note.includes('IDA') || !expActionAfter.includes('脱壳成功')) {
      throw new Error('RE 脱壳导出异常：' + JSON.stringify({ name: reExportUnpacked.name, len: reExportUnpacked.b64.length, note: reExportUnpacked.note, action: expActionAfter }));
    }
    extra.reExport = { normal: reExportNormal.name, unpacked: reExportUnpacked.name, note: reExportUnpacked.note };
    // UPX 失败路径：CantUnpackException 中文提示
    await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click()`);
    await ev(`document.querySelector('#status').textContent = ''`);
    await send('DOM.setFileInputFiles', { files: [reUpxFile], nodeId }, S);
    if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('re_pe_upx.exe') && document.querySelector('#status').textContent.startsWith('完成：') && document.querySelector('#result').textContent.includes('re_pe_upx.exe')`)) {
      throw new Error('re_pe_upx.exe 二次分析失败');
    }
    await ev(`(() => { const b = document.querySelector('[data-re-open]'); if (!b) throw new Error('no re btn'); b.click(); })()`);
    if (!await waitFor(`!document.querySelector('#re-upx-card').hidden && document.querySelector('#re-upx-title').textContent.includes('UPX 5.00')`)) {
      throw new Error('RE UPX 二次识别失败');
    }
    await ev(`(() => {
      window.MDZ.companionRun = async () => ({ ok: true, exit: 1, stdout: 'Unpacked 0 files.', stderr: 'upx: re_pe_upx.exe: CantUnpackException: file is possibly modified/hacked/protected; take care!\\n', artifacts: [] });
      document.querySelector('#re-upx-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#re-upx-note').textContent.includes('CantUnpackException') && document.querySelector('#re-upx-note').textContent.includes('魔改') && !document.querySelector('#re-upx-run').disabled`, 10000)) {
      throw new Error('RE UPX 失败提示异常：' + await ev(`document.querySelector('#re-upx-note').textContent`));
    }
    extra.reUpxFail = await ev(`document.querySelector('#re-upx-note').textContent`);
    await ev(`window.MDZ.companionRun = window.__origCompanionRun; document.querySelector('#viewtabs [data-view="analysis"]').click()`);

    // ---- 求解台：一键求解 / 自动解码 / 自动解密 / 运行计算 / 自动校验循环 / 魔改 UPX 修复 ----
    {
      const solverAesFile = path.join(ROOT, 'tests', 'fixtures', 'solver_aes.bin');
      const solverCheckFile = path.join(ROOT, 'tests', 'fixtures', 'solver_check.exe');
      const reHznFile = path.join(ROOT, 'tests', 'fixtures', 're_pe_hzn.exe');
      const xorHex = Buffer.from('flag{xor_cdp_ok}', 'utf8').map(b => b ^ 0x5a).toString('hex');
      const caesarCt = 'flag{caesar_cdp_ok}'.replace(/[a-z]/g, c => String.fromCharCode((c.charCodeAt(0) - 97 + 3) % 26 + 97));
      const setSolverText = (text) => ev(`(() => { const el = document.querySelector('#solver-input'); el.value = ${JSON.stringify(text)}; el.dispatchEvent(new Event('input')); })()`);
      await ev(`document.querySelector('#viewtabs [data-view="solver"]').click()`);
      if (!await waitFor(`getComputedStyle(document.querySelector('#pane-solver')).display !== 'none'`)) throw new Error('求解台未显示');

      // 1) 一键求解：base64 里藏的 flag → flag 汇总 + 解码候选
      await setSolverText('look: ' + Buffer.from('flag{solver_cdp}').toString('base64') + ' end');
      await ev(`document.querySelector('#solver-run-all').click()`);
      if (!await waitFor(`document.querySelector('#solver-status').textContent.startsWith('完成：') && document.querySelector('#solver-flags').textContent.includes('flag{solver_cdp}') && document.querySelector('#solver-decode-results').textContent.includes('flag{solver_cdp}')`, 20000)) {
        throw new Error('求解台一键求解失败：' + await ev(`document.querySelector('#solver-status').textContent + ' / ' + document.querySelector('#solver-flags').textContent + ' / ' + document.querySelector('#solver-decode-note').textContent + ' / ' + document.querySelector('#solver-decode-results').textContent.slice(0, 160)`));
      }
      const solverDecode = await ev(`({
        flags: document.querySelector('#solver-flags').textContent,
        note: document.querySelector('#solver-decode-note').textContent,
        hits: document.querySelectorAll('#solver-decode-results [data-solver-dec]').length,
        status: document.querySelector('#solver-status').textContent
      })`);
      if (solverDecode.hits < 1 || !solverDecode.flags.includes('解码') || !solverDecode.note.includes('候选')) {
        throw new Error('求解台解码结果异常：' + JSON.stringify(solverDecode));
      }

      // 1b) 通用前缀开关：关闭时不把 XYZ{...} 当 flag，打开后能命中
      const genericB64 = Buffer.from('XYZ{generic_cdp}').toString('base64');
      await ev(`(() => { const g = document.querySelector('#solver-generic-flag'); g.checked = false; g.dispatchEvent(new Event('change')); })()`);
      await setSolverText('data: ' + genericB64);
      await ev(`document.querySelector('#solver-run-all').click()`);
      if (!await waitFor(`document.querySelector('#solver-status').textContent.startsWith('完成：')`, 20000)) throw new Error('generic 关闭求解未完成');
      const genericOff = await ev(`({ status: document.querySelector('#solver-status').textContent, flags: document.querySelector('#solver-flags').textContent, dec: document.querySelector('#solver-decode-results').textContent })`);
      if (genericOff.flags.includes('XYZ{generic_cdp}') || !genericOff.dec.includes('XYZ{generic_cdp}') || !genericOff.status.includes('没找到 flag')) {
        throw new Error('generic 关闭时仍把疑似前缀当 flag：' + JSON.stringify(genericOff));
      }
      await ev(`(() => { const g = document.querySelector('#solver-generic-flag'); g.checked = true; g.dispatchEvent(new Event('change')); document.querySelector('#solver-run-all').click(); })()`);
      if (!await waitFor(`document.querySelector('#solver-status').textContent.startsWith('完成：') && document.querySelector('#solver-flags').textContent.includes('XYZ{generic_cdp}')`, 20000)) {
        throw new Error('generic 打开时未命中通用前缀：' + await ev(`document.querySelector('#solver-status').textContent + ' / ' + document.querySelector('#solver-flags').textContent`));
      }
      extra.solverGeneric = { offStatus: genericOff.status, onFlags: await ev(`document.querySelector('#solver-flags').textContent.slice(0, 80)`) };

      // 2) 自动解密：单字节 XOR（Hex 输入）
      await setSolverText(xorHex);
      await ev(`document.querySelector('#solver-run-decrypt').click()`);
      if (!await waitFor(`document.querySelector('#solver-status').textContent.startsWith('完成：') && document.querySelector('#solver-flags').textContent.includes('flag{xor_cdp_ok}') && document.querySelector('#solver-decrypt-results').textContent.includes('flag{xor_cdp_ok}')`, 20000)) {
        throw new Error('求解台 XOR 自动解密失败：' + await ev(`document.querySelector('#solver-status').textContent + ' / ' + document.querySelector('#solver-decrypt-note').textContent + ' / ' + document.querySelector('#solver-decrypt-results').textContent.slice(0, 200)`));
      }
      const solverXor = await ev(`({ note: document.querySelector('#solver-decrypt-note').textContent, hits: document.querySelectorAll('#solver-decrypt-results [data-solver-decrypt-hit]').length, decryptShown: !document.querySelector('#solver-view-decrypt').hidden })`);
      if (!solverXor.note.includes('XOR ') || solverXor.hits < 1 || !solverXor.decryptShown) {
        throw new Error('求解台 XOR 结果异常：' + JSON.stringify(solverXor));
      }

      // 3) 自动解密：凯撒
      await setSolverText(caesarCt);
      await ev(`document.querySelector('#solver-run-decrypt').click()`);
      if (!await waitFor(`document.querySelector('#solver-status').textContent.startsWith('完成：') && document.querySelector('#solver-flags').textContent.includes('flag{caesar_cdp_ok}')`, 20000)) {
        throw new Error('求解台凯撒自动解密失败：' + await ev(`document.querySelector('#solver-status').textContent + ' / ' + document.querySelector('#solver-decrypt-note').textContent`));
      }
      const solverCaesar = await ev(`({ note: document.querySelector('#solver-decrypt-note').textContent, flags: document.querySelector('#solver-flags').textContent })`);
      if (!solverCaesar.note.includes('古典 ') || !solverCaesar.flags.includes('凯撒')) {
        throw new Error('求解台凯撒结果异常：' + JSON.stringify(solverCaesar));
      }

      // 4) 自动解密：OpenSSL enc（Salted__ fixture，内置弱口令 123456）
      const solverFileNode = await send('DOM.querySelector', { nodeId: root.nodeId, selector: '#solver-file' }, S);
      await send('DOM.setFileInputFiles', { files: [solverAesFile], nodeId: solverFileNode.nodeId }, S);
      if (!await waitFor(`document.querySelector('#solver-source-note').textContent.includes('solver_aes.bin') && document.querySelector('#solver-source-note').textContent.includes('二进制')`)) {
        throw new Error('求解台载入 AES fixture 失败：' + await ev(`document.querySelector('#solver-source-note').textContent`));
      }
      await ev(`document.querySelector('#solver-run-all').click()`);
      if (!await waitFor(`document.querySelector('#solver-status').textContent.startsWith('完成：') && document.querySelector('#solver-flags').textContent.includes('flag{aes_openssl_cdp}') && document.querySelector('#solver-decrypt-results').textContent.includes('OpenSSL enc')`, 30000)) {
        throw new Error('求解台 OpenSSL enc 自动解密失败：' + await ev(`document.querySelector('#solver-status').textContent + ' / ' + document.querySelector('#solver-decrypt-note').textContent + ' / ' + document.querySelector('#solver-flags').textContent`));
      }
      extra.solverAes = await ev(`({ note: document.querySelector('#solver-decrypt-note').textContent, flags: document.querySelector('#solver-flags').textContent })`);

      // 5) 静态校验循环自动求 flag（solver_check.exe fixture）
      await send('DOM.setFileInputFiles', { files: [solverCheckFile], nodeId: solverFileNode.nodeId }, S);
      if (!await waitFor(`document.querySelector('#solver-source-note').textContent.includes('solver_check.exe') && document.querySelector('#solver-source-note').textContent.includes('二进制')`)) {
        throw new Error('求解台载入校验 fixture 失败');
      }
      await ev(`document.querySelector('#solver-run-all').click()`);
      if (!await waitFor(`document.querySelector('#solver-status').textContent.startsWith('完成：') && document.querySelector('#solver-flags').textContent.includes('flag{auto_loop_ok}') && document.querySelector('#solver-decode-results').textContent.includes('校验循环自动求解')`, 20000)) {
        throw new Error('求解台校验循环自动求解失败：' + await ev(`document.querySelector('#solver-status').textContent + ' / ' + document.querySelector('#solver-decode-note').textContent + ' / ' + document.querySelector('#solver-flags').textContent`));
      }
      const solverLoop = await ev(`({
        card: document.querySelector('#solver-decode-results .re-card') ? document.querySelector('#solver-decode-results .re-card').textContent : '',
        flags: document.querySelector('#solver-flags').textContent,
        status: document.querySelector('#solver-status').textContent
      })`);
      if (!solverLoop.card.includes('0x140002140') || !solverLoop.card.includes('x + 0x15') || !solverLoop.status.includes('校验循环 1') || !solverLoop.flags.includes('校验循环')) {
        throw new Error('求解台校验循环展示异常：' + JSON.stringify(solverLoop));
      }
      extra.solverDecode = solverDecode;
      extra.solverXor = solverXor;
      extra.solverCaesar = solverCaesar;
      extra.solverLoop = { status: solverLoop.status, card: solverLoop.card.slice(0, 120) };

      // 6) 逆向页：魔改 UPX（HZN）检测 → 自动修复 → 桩 companion 脱壳
      await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click(); document.querySelector('#status').textContent = ''`);
      await send('DOM.setFileInputFiles', { files: [reHznFile], nodeId }, S);
      if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('re_pe_hzn.exe') && document.querySelector('#status').textContent.startsWith('完成：') && document.querySelector('#result').textContent.includes('re_pe_hzn.exe')`)) {
        throw new Error('re_pe_hzn.exe 未完成分析');
      }
      await ev(`(() => { const b = document.querySelector('[data-re-open]'); if (!b) throw new Error('no re btn'); b.click(); })()`);
      if (!await waitFor(`getComputedStyle(document.querySelector('#pane-re')).display !== 'none' && !document.querySelector('#re-upx-card').hidden && document.querySelector('#re-upx-title').textContent.includes('魔改 UPX') && document.querySelector('#re-upx-run').textContent.includes('修复 UPX 头并脱壳')`)) {
        throw new Error('RE 魔改 UPX 卡片异常：' + await ev(`JSON.stringify({ title: document.querySelector('#re-upx-title').textContent, detail: document.querySelector('#re-upx-detail').textContent, run: document.querySelector('#re-upx-run').textContent, fileNote: document.querySelector('#re-file-note').textContent, hidden: document.querySelector('#re-upx-card').hidden })`));
      }
      const reHznDetect = await ev(`({ title: document.querySelector('#re-upx-title').textContent, detail: document.querySelector('#re-upx-detail').textContent, autoHidden: document.querySelector('#re-auto-card').hidden })`);
      if (!reHznDetect.detail.includes('HZN!') || !reHznDetect.detail.includes('HZN0') || !reHznDetect.autoHidden) {
        throw new Error('RE 魔改 UPX 内容异常：' + JSON.stringify(reHznDetect));
      }
      await ev(`(() => {
        window.__hznCalls = [];
        const orig = window.MDZ.companionRun;
        window.__hznOrig = orig;
        window.MDZ.companionRun = async (url, token, payload) => {
          window.__hznCalls.push({ tool: payload.tool, action: payload.action, name: payload.name, data_b64: payload.data_b64 });
          return { ok: true, exit: 0, stdout: 'Unpacked 1 file.', stderr: '', artifacts: [{ name: 'upx-unpacked.bin', size: 1554, b64: ${JSON.stringify(rePeB64)} }] };
        };
        document.querySelector('#re-upx-run').click();
      })()`);
      if (!await waitFor(`document.querySelector('#re-action-note').textContent.includes('脱壳成功') && document.querySelector('#re-action-note').textContent.includes('已自动修复') && document.querySelector('#re-file-note').textContent.includes('unpacked-re_pe_hzn.exe')`, 15000)) {
        throw new Error('RE 魔改 UPX 修复脱壳失败：' + await ev(`document.querySelector('#re-action-note').textContent + ' / ' + document.querySelector('#re-upx-note').textContent + ' / ' + document.querySelector('#re-file-note').textContent`));
      }
      const hznDone = await ev(`({ calls: window.__hznCalls, note: document.querySelector('#re-action-note').textContent, fileNote: document.querySelector('#re-file-note').textContent })`);
      const hznSent = Buffer.from(hznDone.calls[0].data_b64 || '', 'base64');
      const hznText = hznSent.toString('latin1');
      if (hznDone.calls.length !== 1 || hznDone.calls[0].tool !== 'upx' || hznDone.calls[0].name !== 're_pe_hzn.exe' ||
          !hznText.includes('5.00\x00UPX!') || !hznText.includes('UPX0') || !hznText.includes('UPX1') || hznText.includes('HZN!') ||
          !hznDone.note.includes('OEP 0x140001000') || !hznDone.note.includes('HZN! → UPX!')) {
        throw new Error('RE 魔改 UPX 修复结果异常：' + JSON.stringify({ calls: hznDone.calls.map(c => ({ tool: c.tool, name: c.name, len: (c.data_b64 || '').length })), note: hznDone.note, hasUpx: hznText.includes('UPX!') }));
      }
      extra.reHznFix = { note: hznDone.note, sentBytes: hznSent.length };
      await ev(`window.MDZ.companionRun = window.__hznOrig`);

      // 7) 逆向页：校验循环自动识别卡片 → 「去求解台」
      await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click(); document.querySelector('#status').textContent = ''`);
      await send('DOM.setFileInputFiles', { files: [solverCheckFile], nodeId }, S);
      if (!await waitFor(`document.querySelector('#fileinfo').textContent.includes('solver_check.exe') && document.querySelector('#status').textContent.startsWith('完成：')`)) {
        throw new Error('solver_check.exe 未完成分析');
      }
      await ev(`(() => { const b = document.querySelector('[data-re-open]'); if (!b) throw new Error('no re btn'); b.click(); })()`);
      if (!await waitFor(`!document.querySelector('#re-auto-card').hidden && document.querySelector('#re-auto-result').textContent.includes('flag{auto_loop_ok}') && document.querySelector('#re-auto-detail').textContent.includes('校验循环')`)) {
        throw new Error('RE 自动校验循环卡片异常：' + await ev(`JSON.stringify({ hidden: document.querySelector('#re-auto-card').hidden, detail: document.querySelector('#re-auto-detail').textContent, result: document.querySelector('#re-auto-result').textContent, summary: document.querySelector('#re-summary').textContent.slice(0, 100) })`));
      }
      const reAuto = await ev(`document.querySelector('#re-auto-result').textContent`);
      if (!reAuto.includes('0x140002140') || !reAuto.includes('x + 0x15')) throw new Error('RE 自动卡片内容异常：' + reAuto);
      await ev(`document.querySelector('#re-auto-to-solver').click()`);
      if (!await waitFor(`getComputedStyle(document.querySelector('#pane-solver')).display !== 'none' && document.querySelector('#solver-source-note').textContent.includes('solver_check.exe')`)) {
        throw new Error('RE 去求解台联动失败：' + await ev(`document.querySelector('#solver-source-note').textContent`));
      }
      extra.reAuto = { card: reAuto.slice(0, 120) };

      // 8) 运行计算：JS 片段（离线 Worker）
      await ev(`(() => {
        document.querySelector('#solver-sub-run').click();
        const rm = document.querySelector('#solver-run-mode'); rm.value = 'js'; rm.dispatchEvent(new Event('change'));
        document.querySelector('#solver-code').value = "console.log('flag{js_run_cdp}'); 6*7";
        document.querySelector('#solver-code-run').click();
      })()`);
      if (!await waitFor(`document.querySelector('#solver-output').textContent.includes('flag{js_run_cdp}') && document.querySelector('#solver-output').textContent.includes('=> 42') && document.querySelector('#solver-flags').textContent.includes('flag{js_run_cdp}') && document.querySelector('#solver-code-note').textContent.includes('运行完成')`, 15000)) {
        throw new Error('求解台 JS 运行失败：' + await ev(`document.querySelector('#solver-output').textContent + ' / ' + document.querySelector('#solver-code-note').textContent + ' / ' + document.querySelector('#solver-output-note').textContent`));
      }
      const jsRun = await ev(`({ out: document.querySelector('#solver-output').textContent, note: document.querySelector('#solver-code-note').textContent, outputNote: document.querySelector('#solver-output-note').textContent, flags: document.querySelector('#solver-flags').textContent })`);
      if (!jsRun.outputNote.includes('JS Worker') || !jsRun.flags.includes('运行输出')) throw new Error('JS 运行展示异常：' + JSON.stringify(jsRun));
      extra.solverJs = { out: jsRun.out.slice(0, 80), outputNote: jsRun.outputNote };
      // JS 运行期 SyntaxError 不重跑（副作用只执行一次）
      await ev(`(() => { document.querySelector('#solver-code').value = "console.log('once_marker'); JSON.parse('{bad')"; document.querySelector('#solver-code-run').click(); })()`);
      if (!await waitFor(`document.querySelector('#solver-code-note').textContent.includes('运行失败') && document.querySelector('#solver-output').textContent.includes('once_marker')`, 15000)) {
        throw new Error('JS 运行期语法错误未走失败路径：' + await ev(`document.querySelector('#solver-output').textContent + ' / ' + document.querySelector('#solver-code-note').textContent`));
      }
      const jsOnce = await ev(`({ out: document.querySelector('#solver-output').textContent, hits: (document.querySelector('#solver-output').textContent.match(/once_marker/g) || []).length })`);
      if (jsOnce.hits !== 1) throw new Error('JS 运行期 SyntaxError 被执行了多次：' + JSON.stringify(jsOnce));

      // 9) 运行计算：Python 片段（桩 companion）
      await ev(`(() => {
        const rm = document.querySelector('#solver-run-mode'); rm.value = 'python'; rm.dispatchEvent(new Event('change'));
        document.querySelector('#solver-code').value = "print('flag{py_run_cdp}')";
        window.__pyOrig = window.MDZ.companionRun;
        window.__pyCalls = [];
        window.MDZ.companionRun = async (url, token, payload) => {
          window.__pyCalls.push({ tool: payload.tool, action: payload.action, name: payload.name, dataLen: (payload.data_b64 || '').length, stdinLen: (payload.stdin_b64 || '').length, code: payload.fields && payload.fields.code });
          return { ok: true, exit: 0, stdout: 'flag{py_run_cdp}\\n', stderr: '', duration_ms: 5, command: 'python snippet.py', artifacts: [] };
        };
        document.querySelector('#solver-code-run').click();
      })()`);
      if (!await waitFor(`document.querySelector('#solver-output').textContent.includes('flag{py_run_cdp}') && document.querySelector('#solver-flags').textContent.includes('flag{py_run_cdp}') && document.querySelector('#solver-output-note').textContent.includes('Python · exit 0')`, 15000)) {
        throw new Error('求解台 Python 运行失败：' + await ev(`document.querySelector('#solver-output').textContent + ' / ' + document.querySelector('#solver-code-note').textContent + ' / ' + document.querySelector('#solver-output-note').textContent`));
      }
      const pyRun = await ev(`({ calls: window.__pyCalls, note: document.querySelector('#solver-code-note').textContent, outNote: document.querySelector('#solver-output-note').textContent })`);
      if (pyRun.calls.length !== 1 || pyRun.calls[0].tool !== 'builtin' || pyRun.calls[0].action !== 'run.python' ||
          pyRun.calls[0].name !== 'solver_check.exe' || pyRun.calls[0].dataLen < 100 || pyRun.calls[0].stdinLen < 100 || !String(pyRun.calls[0].code).includes("print('flag{py_run_cdp}')")) {
        throw new Error('求解台 Python 调用参数异常：' + JSON.stringify(pyRun.calls));
      }
      await ev(`window.MDZ.companionRun = window.__pyOrig`);
      extra.solverPy = { call: { tool: pyRun.calls[0].tool, action: pyRun.calls[0].action, name: pyRun.calls[0].name, dataLen: pyRun.calls[0].dataLen }, outNote: pyRun.outNote };

      // 10) 运行计算：题目文件（桩 companion）+ 输出作为新输入
      await ev(`(() => {
        const rm = document.querySelector('#solver-run-mode'); rm.value = 'file'; rm.dispatchEvent(new Event('change'));
        document.querySelector('#solver-runfile-current').click();
        window.__fileOrig = window.MDZ.companionRun;
        window.__fileCalls = [];
        window.MDZ.companionRun = async (url, token, payload) => {
          window.__fileCalls.push({ tool: payload.tool, action: payload.action, name: payload.name, data_b64: payload.data_b64, stdinLen: (payload.stdin_b64 || '').length });
          return { ok: true, exit: 0, stdout: 'flag{file_run_cdp}\\n', stderr: '', duration_ms: 7, command: 'solver_check.exe', artifacts: [] };
        };
        document.querySelector('#solver-runfile-run').click();
      })()`);
      if (!await waitFor(`document.querySelector('#solver-output').textContent.includes('flag{file_run_cdp}') && document.querySelector('#solver-flags').textContent.includes('flag{file_run_cdp}') && document.querySelector('#solver-output-note').textContent.includes('运行题目文件 · exit 0')`, 15000)) {
        throw new Error('求解台文件运行失败：' + await ev(`document.querySelector('#solver-output').textContent + ' / ' + document.querySelector('#solver-runfile-note').textContent + ' / ' + document.querySelector('#solver-output-note').textContent`));
      }
      const fileRun = await ev(`({ calls: window.__fileCalls.map(c => ({ tool: c.tool, action: c.action, name: c.name, data_b64: c.data_b64, stdinLen: c.stdinLen })), note: document.querySelector('#solver-runfile-note').textContent, outNote: document.querySelector('#solver-output-note').textContent })`);
      const fileSent = Buffer.from(fileRun.calls[0].data_b64 || '', 'base64');
      if (fileRun.calls.length !== 1 || fileRun.calls[0].tool !== 'builtin' || fileRun.calls[0].action !== 'run.file' ||
          fileRun.calls[0].name !== 'solver_check.exe' || fileSent.subarray(0, 2).toString('latin1') !== 'MZ' || fileRun.calls[0].stdinLen !== 0) {
        throw new Error('求解台文件运行参数异常：' + JSON.stringify({ call: { tool: fileRun.calls[0].tool, action: fileRun.calls[0].action, name: fileRun.calls[0].name }, head: fileSent.subarray(0, 4).toString('hex') }));
      }
      await ev(`window.MDZ.companionRun = window.__fileOrig`);
      await ev(`(() => { const b = document.querySelector('#solver-output-to-input'); if (b.hidden) throw new Error('output actions hidden'); b.click(); })()`);
      if (!await waitFor(`document.querySelector('#solver-input').value.includes('flag{file_run_cdp}') && document.querySelector('#solver-source-note').textContent.includes('文本输入')`)) {
        throw new Error('求解台 输出作为新输入 失败：' + await ev(`document.querySelector('#solver-source-note').textContent + ' / ' + document.querySelector('#solver-input').value`));
      }
      await ev(`document.querySelector('#solver-run-all').click()`);
      if (!await waitFor(`document.querySelector('#solver-status').textContent.startsWith('完成：') && document.querySelector('#solver-flags').textContent.includes('flag{file_run_cdp}')`, 20000)) {
        throw new Error('求解台 输出重跑失败：' + await ev(`document.querySelector('#solver-status').textContent + ' / ' + document.querySelector('#solver-flags').textContent`));
      }
      extra.solverFile = { action: fileRun.calls[0].action, name: fileRun.calls[0].name, size: fileSent.length, outNote: fileRun.outNote };

      // 11) 算式 / 哈希
      await ev(`(() => {
        const rm = document.querySelector('#solver-run-mode'); rm.value = 'calc'; rm.dispatchEvent(new Event('change'));
        document.querySelector('#solver-calc-expr').value = '0x666c61677b63616c635f6364707d';
        document.querySelector('#solver-calc-run').click();
      })()`);
      if (!await waitFor(`document.querySelector('#solver-calc-results').textContent.includes('flag{calc_cdp}') && document.querySelector('#solver-flags').textContent.includes('flag{calc_cdp}')`, 10000)) {
        throw new Error('求解台算式求值失败：' + await ev(`document.querySelector('#solver-calc-results').textContent + ' / ' + document.querySelector('#solver-calc-note').textContent`));
      }
      await ev(`(() => { document.querySelector('#solver-hash-input').value = 'abc'; document.querySelector('#solver-hash-run').click(); })()`);
      if (!await waitFor(`document.querySelector('#solver-hash-results').textContent.includes('900150983cd24fb0d6963f7d28e17f72') && document.querySelector('#solver-hash-results').textContent.includes('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') && document.querySelector('#solver-hash-results').textContent.includes('SHA-512')`, 10000)) {
        throw new Error('求解台哈希计算失败：' + await ev(`document.querySelector('#solver-hash-results').textContent + ' / ' + document.querySelector('#solver-hash-note').textContent`));
      }
      extra.solverCalc = await ev(`({ calc: document.querySelector('#solver-calc-results').textContent.slice(0, 80), hashNote: document.querySelector('#solver-hash-note').textContent })`);
      await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click()`);
    }

    // Worker 异步建不起来（启动失败）时，在飞的任务要用主线程补跑，不能整批失败。
    await send('Page.navigate', { url: PAGE }, S);
    if (!await waitFor(`document.querySelector('#selftest') && document.querySelector('#selftest').textContent.includes('自检')`)) {
      throw new Error('重载后自检未完成');
    }
    await ev(`(() => {
      const Real = window.Worker;
      window.Worker = function (url) {
        const w = new Real(url);
        const post = w.postMessage.bind(w);
        let failed = false;
        w.postMessage = function (job) {
          // 第一次派发后制造异步失败，模拟 Worker 脚本加载/启动失败
          if (!failed) { failed = true; setTimeout(() => w.onerror && w.onerror(new Error('worker bootstrap failed')), 0); return; }
          post(job);
        };
        return w;
      };
    })()`);
    const root2 = (await send('DOM.getDocument', {}, S)).root;
    const { nodeId: nodeId2 } = await send('DOM.querySelector', { nodeId: root2.nodeId, selector: '#file' }, S);
    await send('DOM.setFileInputFiles', { files: [FIX], nodeId: nodeId2 }, S);
    if (!await waitFor(`document.querySelector('#status').textContent.startsWith('完成：')`, 30000)) {
      throw new Error('Worker 异步失败后未补跑：' + await ev(`document.querySelector('#status').textContent`));
    }
    const fallback = await ev(`({ worker: (window.MDZ_DIAG || {}).worker || 'none', findings: document.querySelectorAll('.finding').length })`);
    if (fallback.worker !== 'dead' || fallback.findings < 1) throw new Error('降级补跑异常：' + JSON.stringify(fallback));
    extra.workerFallback = fallback;
    // Worker 已死：Hex 搜索和新密码工具也要走主线程回退
    await ev(`document.querySelector('#open-hex').click()`);
    if (!await waitFor(`!!document.querySelector('.hex-dialog')`)) throw new Error('Worker 不可用时 Hex 查看器打不开');
    await ev(`(() => { document.querySelector('#hex-mode').value = 'ASCII'; document.querySelector('#hex-query').value = 'IHDR'; document.querySelector('#hex-find').click(); })()`);
    if (!await waitFor(`document.querySelector('#hex-status').textContent.includes('匹配')`)) throw new Error('Worker 不可用时 Hex 搜索没有回退主线程');
    await ev(`document.querySelector('#hex-close').click()`);
    await ev(`document.querySelector('#viewtabs [data-view="codec"]').click()`);
    await ev(`(() => {
      document.querySelector('#codec-mode-cipher').click();
      const alg = document.querySelector('#cipher-algorithm');
      alg.value = 'caesar'; alg.dispatchEvent(new Event('change'));
      const dir = document.querySelector('#cipher-direction');
      dir.value = 'encrypt'; dir.dispatchEvent(new Event('change'));
      const fmt = document.querySelector('#cipher-format');
      fmt.value = 'utf8'; fmt.dispatchEvent(new Event('change'));
      document.querySelector('#cipher-key').value = '3';
      document.querySelector('#cipher-in').value = 'abc';
      document.querySelector('#cipher-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#cipher-out').value === 'def'`)) throw new Error('Worker 不可用时密码工具没有回退主线程：' + await ev(`document.querySelector('#cipher-note').textContent`));
    extra.workerFallbackTools = true;
    // Worker 已死：Crypto 求解也要走主线程回退
    await ev(`(() => {
      document.querySelector('#codec-mode-crypto').click();
      document.querySelector('#crypto-sub-rsa').click();
      document.querySelector('#rsa-n').value = '3233';
      document.querySelector('#rsa-e').value = '17';
      document.querySelector('#rsa-c').value = '2790';
      document.querySelector('#rsa-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#rsa-results .rsa-found') && document.querySelector('#rsa-results').textContent.includes('65')`, 10000)) {
      throw new Error('Worker 不可用时 Crypto 没有回退主线程：' + await ev(`document.querySelector('#rsa-note').textContent`));
    }
    extra.workerFallbackCrypto = true;
    // Worker 不可用时压缩包破解走主线程回退
    await ev(`(() => { window.Worker = undefined; document.querySelector('#viewtabs [data-view="crack"]').click(); })()`);
    const crackNode2 = await send('DOM.querySelector', { nodeId: (await send('DOM.getDocument', {}, S)).root.nodeId, selector: '#crack-file' }, S);
    await send('DOM.setFileInputFiles', { files: [path.join(ROOT, 'tests', 'fixtures', 'zipcrypto_desc.zip')], nodeId: crackNode2.nodeId }, S);
    if (!await waitFor(`document.querySelector('#crack-file-note').textContent.includes('zipcrypto_desc.zip') && !document.querySelector('#crack-run').disabled`)) {
      throw new Error('回退测试未载入 ZIP');
    }
    await ev(`(() => {
      document.querySelector('#crack-mode-mask').click();
      const mi = document.querySelector('#crack-mask-input'); mi.value = '?d'; mi.dispatchEvent(new Event('input'));
      document.querySelector('#crack-run').click();
    })()`);
    if (!await waitFor(`document.querySelector('#crack-results [data-crack-pw]') && document.querySelector('#crack-results [data-crack-pw]').textContent === '9'`, 15000)) {
      throw new Error('Worker 不可用时压缩包破解未回退主线程：' + await ev(`document.querySelector('#crack-status').textContent`));
    }
    extra.workerFallbackCrack = await ev(`({ crack: (window.MDZ_DIAG || {}).crack || 'none', status: document.querySelector('#crack-status').textContent })`);
    if (extra.workerFallbackCrack.crack !== 'off') throw new Error('压缩包破解未走主线程回退');
    await ev(`document.querySelector('#viewtabs [data-view="analysis"]').click()`);

    console.log('PASS cdp-smoke:', JSON.stringify(Object.assign({}, diag, { selftest: diagSelf, zoom, batch: bd, active, diff: diffDiag, diffMode, zero: zd, cap: cd, media, extra })));

  } finally {
    proc.kill();
  }
  process.exit(0);
})().catch(e => { console.error('FAIL cdp-smoke:', e.message); process.exit(1); });
