/* misc大手子 — 80 UI */
(function () {
  'use strict';
  const M = globalThis.MDZ;
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));

  // companion 连接参数持久化：token 粘一次，刷新页面不用再粘
  const CP_STORE = 'miscDashouzi.companion';
  function loadCompanionPrefs() {
    try {
      const o = JSON.parse(localStorage.getItem(CP_STORE) || 'null');
      return o && typeof o === 'object' ? o : {};
    } catch (e) { return {}; }
  }
  function saveCompanionPrefs() {
    try {
      localStorage.setItem(CP_STORE, JSON.stringify({ url: state.companion.url, token: state.companion.token }));
    } catch (e) { /* 无痕模式或配额满：静默放弃 */ }
  }
  const cpPrefs = loadCompanionPrefs();

  const state = {
    items: [], activeIdx: -1, file: null, bytes: null, result: null, layer: 'all', viewerIdx: 0, urls: [], busy: false, ignored: 0,
    branches: [], activeBranch: null,
    companion: { url: cpPrefs.url || M.COMPANION_DEFAULT_URL || 'http://127.0.0.1:8765', token: cpPrefs.token || '', status: null, last: null, busy: false, error: '' }
  };
  // 启动脚本用 URL 片段注入 token：不经过网络、不进服务器日志，读完立刻从地址栏抹掉
  let pendingAutoConnect = false;
  (function takeTokenFromHash() {
    const m = /(?:^#|&)t=([^&]*)/.exec(location.hash || '');
    if (!m) return;
    let tok = '';
    try { tok = decodeURIComponent(m[1]); } catch (e) { return; }
    if (!tok) return;
    state.companion.token = tok;
    saveCompanionPrefs();
    pendingAutoConnect = true;
    try { history.replaceState(null, '', location.pathname + location.search); } catch (e) { /* file:// 下可能被拒，忽略 */ }
  })();

  // 页面活着就一直给 companion 发心跳；页面一关就告别，服务跟着收摊。
  // 心跳 20s 一次；后台标签页会被浏览器节流到约 1 次/分，所以服务端空闲阈值要留够。
  let hbTimer = null;
  function startHeartbeat() {
    if (hbTimer || !state.companion.token) return;
    hbTimer = setInterval(() => {
      const c = state.companion;
      if (!c || !c.token) return;
      M.companionStatus(c.url, c.token).catch(() => {});
    }, 20000);
  }
  window.addEventListener('pagehide', () => {
    const c = state.companion;
    if (!c || !c.token) return;
    try { M.companionBye(c.url, c.token).catch(() => {}); } catch (e) { /* unload 阶段失败无所谓 */ }
  });

  if (state.companion.token) startHeartbeat();

  // 分析台与 Web 扫描两处 UI 共用 state.companion：任何一边改了连接参数/状态，
  // 都要刷新另一边的输入框与状态，避免陈旧 DOM 反向覆盖共享 state。
  let webSync = null; // 由 bindWeb 注册：按 state 刷新 Web 侧输入框与连接状态
  let crackSync = null; // 由 bindCrack 注册：companion 状态变化时刷新「本机 ARCHPR 字典」下拉
  function mirrorCompanionInputs() {
    const aUrl = $('#cp-url'), aTok = $('#cp-token');
    if (aUrl) aUrl.value = state.companion.url || '';
    if (aTok) aTok.value = state.companion.token || '';
  }
  function mirrorCompanionToAnalysis() {
    mirrorCompanionInputs();
    if ($('#cp-body')) paintCompanion(renderSeq);
  }
  function syncCompanionUI() {
    mirrorCompanionToAnalysis();
    if (webSync) webSync();
    if (crackSync) crackSync();
  }

  const MAX_BATCH = 50;
  const MAX_BRANCHES = 16, MAX_BRANCH_DEPTH = 8, MAX_BRANCH_INPUT = 32 * 1024 * 1024;
  const BRANCH_CACHE_BYTES = 96 * 1024 * 1024;
  const branchBySource = new WeakMap();
  let crackApi = null; // 由 bindCrack 注册：分析台的「去爆破」按钮用
  let reApi = null;    // 由 bindRe 注册：分析台的「逆向分析」按钮用
  let solverApi = null; // 由 bindSolver 注册：逆向页「去求解台」用
  let solverOnShow = null;
  let loadSeq = 0, analyzeSeq = 0, renderSeq = 0;

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }
  function fmtSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1024 / 1024).toFixed(2) + ' MB';
  }
  function safeName(name) {
    return String(name || 'artifact.bin').replace(/[\\/:*?"<>|]+/g, '_').slice(0, 160);
  }
  // RE 导出名：没有扩展名的 PE 补 .exe，方便拖进 IDA / Ghidra 直接识别
  function execExportName(name, info) {
    const n = String(name || 'input.bin').replace(/^.*[\\/]/, '').trim() || 'input.bin';
    if (/\.[A-Za-z0-9]{1,8}$/.test(n)) return n;
    if (info && info.format === 'PE') return n + '.exe';
    if (info && info.format === 'ELF') return n + '.elf';
    if (info && info.format === 'Mach-O') return n + '.macho';
    return n;
  }
  function dl(name, bytes, mime) {
    try {
      const blob = bytes instanceof Blob ? bytes : new Blob([bytes], { type: mime || 'application/octet-stream' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = safeName(name);
      document.body.appendChild(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      return true;
    } catch (e) {
      setStatus('<span style="color:var(--danger)">下载失败：' + esc(e && e.message || e) + '</span>');
      return false;
    }
  }
  function dlCanvas(canvas, name) {
    if (!canvas || !canvas.toBlob) return;
    canvas.toBlob(blob => { if (blob) dl(name, blob, 'image/png'); }, 'image/png');
  }
  function canvasFromImage(image) {
    if (!image || !(image.width > 0) || !(image.height > 0)) return null;
    const R = M.renderImage(image, 0);
    if (!R) return null;
    const c = document.createElement('canvas');
    c.width = R.width; c.height = R.height;
    c.getContext('2d').putImageData(new ImageData(R.data, R.width, R.height), 0, 0);
    return c;
  }
  function setStatus(html) { $('#status').innerHTML = html; }

  // ---------- 当前图像预览（右栏常驻，随修改实时重画） ----------
  const pv = { seq: 0, url: null, source: '' };
  function pvSetFoot(text) { const el = $('#pv-foot'); if (el) el.textContent = text || ''; }

  function pvBlit(src, sw, sh, label, metaText) {
    const cv = $('#pv-canvas');
    if (!cv || !(sw > 0) || !(sh > 0)) return;
    const paneW = cv.parentElement ? Math.max(80, cv.parentElement.clientWidth - 20) : 280;
    const scale = Math.min(4, paneW / sw);   // 小图放大到看清像素，大图缩到栏宽
    cv.width = Math.max(1, Math.round(sw * scale));
    cv.height = Math.max(1, Math.round(sh * scale));
    const ctx = cv.getContext('2d');
    ctx.clearRect(0, 0, cv.width, cv.height);
    ctx.imageSmoothingEnabled = scale < 1;
    ctx.drawImage(src, 0, 0, cv.width, cv.height);
    cv.style.display = 'block';
    const empty = $('#pv-empty'); if (empty) empty.style.display = 'none';
    const meta = $('#pv-meta');
    if (meta) meta.textContent = metaText || (sw + '×' + sh);
    pvSetFoot(label || '');
  }

  function pvShowImage(image, label) {
    if (!image || !(image.width > 0) || !(image.height > 0)) return;
    const R = M.renderImage(image, 1400);
    if (!R) return;
    const c = document.createElement('canvas');
    c.width = R.width; c.height = R.height;
    c.getContext('2d').putImageData(new ImageData(R.data, R.width, R.height), 0, 0);
    pv.source = label || '';
    pvBlit(c, R.width, R.height, label, image.width + '×' + image.height);
  }

  function pvShowBytes(bytes, mime, label) {
    if (!bytes || !bytes.length) return;
    if (!$('#pv-canvas')) return;
    const token = ++pv.seq;
    try { if (pv.url) URL.revokeObjectURL(pv.url); } catch (e) { /* ignore */ }
    pv.url = URL.createObjectURL(new Blob([bytes], { type: mime || 'application/octet-stream' }));
    const im = new Image();
    im.onload = () => {
      if (token !== pv.seq) return;
      pv.source = label || '';
      pvBlit(im, im.naturalWidth, im.naturalHeight, label);
    };
    im.onerror = () => { if (token === pv.seq) pvSetFoot((label || '') + ' · 浏览器解不开这组字节'); };
    im.src = pv.url;
  }

  function pvShowResult(r) {
    if (!r || !Array.isArray(r.images) || !r.images.length) return;
    const first = r.images.find(x => x && x.image && x.image.width > 0);
    if (first) pvShowImage(first.image, (first.name || r.name || '') + ' · 分析结果');
  }

  // 尺寸输入框改了就直接重算预览：不用先下载再重新拖进来
  let pvDimTimer = null;
  function pvPreviewDims(fmt) {
    if (!state.bytes) return;
    clearTimeout(pvDimTimer);
    pvDimTimer = setTimeout(() => {
      const num = id => { const el = $('#' + id); return el ? parseInt(el.value, 10) : NaN; };
      let w, h, res;
      try {
        if (fmt === 'png') {
          w = num('png-w'); h = num('png-h');
          if (!(w > 0 && h > 0)) return;
          res = M.repairPNG(state.bytes, { width: w, height: h });
        } else if (fmt === 'jpeg') {
          w = num('jpeg-w'); h = num('jpeg-h');
          if (!(w > 0 && h > 0)) return;
          res = M.editJPEGDims(state.bytes, w, h);
        } else {
          w = num('bmp-w'); h = num('bmp-h');
          if (!(w > 0 && h > 0)) return;
          res = M.editBMPDims(state.bytes, w, h);
        }
      } catch (e) { return; }
      if (!res || res.error || !res.bytes) { pvSetFoot('这个宽高做不到：' + ((res && res.error) || '未知')); return; }
      const mime = fmt === 'png' ? 'image/png' : fmt === 'jpeg' ? 'image/jpeg' : 'image/bmp';
      pvShowBytes(res.bytes, mime, '实时预览 · 改成 ' + w + '×' + h + '（还没写盘）');
    }, 200);
  }
  function bindDimPreview() {
    const map = { 'png-w': 'png', 'png-h': 'png', 'jpeg-w': 'jpeg', 'jpeg-h': 'jpeg', 'bmp-w': 'bmp', 'bmp-h': 'bmp' };
    for (const id of Object.keys(map)) {
      const el = $('#' + id);
      if (el) el.addEventListener('input', () => pvPreviewDims(map[id]));
    }
  }

  // ---------- 文件 ----------
  function bindDrop() {
    const drop = $('#drop'), input = $('#file');
    drop.addEventListener('click', () => input.click());
    drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
    drop.addEventListener('dragleave', () => drop.classList.remove('over'));
    drop.addEventListener('drop', e => {
      e.preventDefault(); drop.classList.remove('over');
      const files = Array.from(e.dataTransfer.files || []);
      if (files.length) loadFiles(files);
    });
    input.addEventListener('change', () => {
      const files = Array.from(input.files || []);
      input.value = '';           // 允许再次选择同一个文件
      if (files.length) loadFiles(files);
    });
  }

  function showEmpty(html) {
    const empty = $('#empty');
    if (!empty) return;
    empty.style.display = '';
    empty.innerHTML = html;
  }

  async function loadFiles(files) {
    const list = Array.from(files || []);
    if (!list.length) return;
    const my = ++loadSeq;
    stopAnalysisJobs();
    renderSeq++;                            // 旧结果区的事件绑带立刻失效
    const use = list.slice(0, MAX_BATCH);
    state.ignored = list.length - use.length;
    state.items = use.map(f => ({ file: f, name: f.name || 'input', bytes: null, result: null, status: '待读取', error: null }));
    state.branches = [];
    state.activeBranch = null;
    renderBranches();
    state.activeIdx = -1;
    state.result = null;
    state.bytes = null;
    state.file = null;
    setAnalysisRunning(false);
    state.companion.last = null;
    state.companion.error = '';
    state.layer = 'all';
    $$('#filters .chip').forEach(x => x.classList.toggle('on', x.dataset.layer === 'all'));
    $('#filters').style.display = 'none';
    const old = $('#result'); if (old) old.style.display = 'none';
    const st = $('#selftest'); if (st) st.style.display = 'none';
    const content = $('#content'); if (content) content.scrollTop = 0;
    const batch = $('#batch'); if (batch) { batch.style.display = 'none'; batch.innerHTML = ''; }
    $('#report').disabled = true;
    $('#analyze').disabled = true;
    const info = $('#fileinfo');
    info.classList.add('show');
    if (state.items.length === 1) {
      info.innerHTML = `<b>${esc(state.items[0].name)}</b><br>读取中…`;
      showEmpty('<div class="g">◌</div><div><span class="spinner"></span>读取文件…</div><div style="font-size:12px">' + esc(state.items[0].name) + '</div>');
    } else {
      const total = state.items.reduce((a, x) => a + (x.file.size || 0), 0);
      info.innerHTML = `<b>${state.items.length} 个文件（批量）</b><br>${fmtSize(total)}` +
        (state.ignored ? `<br><span style="color:var(--warn)">已忽略 ${state.ignored} 个（上限 ${MAX_BATCH}）</span>` : '');
      $('#empty').style.display = 'none';
      renderBatch();
      if (state.ignored) setStatus(`一次最多 ${MAX_BATCH} 个文件，已忽略 ${state.ignored} 个`);
    }
    if (state.items.length === 1) {
      const it = state.items[0];
      let buf;
      try {
        buf = await it.file.arrayBuffer();
      } catch (e) {
        if (my !== loadSeq) return;
        it.status = '失败'; it.error = String(e && e.message || e);
        setStatus('<span style="color:var(--danger)">读取失败：' + esc(it.error) + '</span>');
        showEmpty('<div class="g">⚠</div><div>读取文件失败</div><div style="font-size:12px">' + esc(it.error) + '</div>');
        $('#analyze').disabled = true;
        return;
      }
      if (my !== loadSeq) return;              // 期间又拖入了新文件
      it.bytes = new Uint8Array(buf);
      it.status = '待分析';
      state.bytes = it.bytes;
      state.file = it.file;
      info.innerHTML = `<b>${esc(it.name)}</b><br>${fmtSize(it.bytes.length)}`;
      $('#analyze').disabled = false;
      runAnalysis();
      return;
    }
    await runBatchAnalysis();
  }

  // ---------- 分析 ----------
  const FLAGFMT_KEY = 'mdz.flagfmt';
  function refreshFlagHint() {
    const el = $('#flagfmt'), hint = $('#flagfmt-hint');
    if (!el || !hint) return;
    const v = el.value.trim();
    // 没写 {} 就只会按字面量匹配，直接把说明标红提醒
    hint.classList.toggle('bad', !!v && v.indexOf('{}') < 0 && v.toLowerCase() !== 'default');
  }
  function applyFlagFormat() {
    const el = $('#flagfmt');
    const fmt = M.setFlagFormat(el ? el.value : '');
    try { localStorage.setItem(FLAGFMT_KEY, fmt); } catch (e) { /* 隐私模式写不进去，忽略 */ }
    refreshFlagHint();
    return fmt;
  }

  // ---------- 分析执行器：Worker 优先，建不起来就退回主线程 ----------
  // 分析是同步的重活（20MB 要 1.8 秒、深度扫描更久），放在 Worker 里页面才不会假死。
  let worker = null, workerDead = false, jobSeq = 0;
  const jobs = new Map();
  let assetSeq = 0;
  const assetIds = new WeakMap(), workerAssets = new Map();

  function coreSource() {
    const el = document.getElementById('core-src');
    return window.MDZ_CORE_SRC || (el && el.textContent) || '';
  }

  function ensureWorker() {
    if (worker || workerDead) return worker;
    try {
      // 函数没法结构化克隆（pcm.value），Worker 里先剔掉再回传，主线程按同样的规则重建
      const boot = [
        'var assets=new Map();function cached(d){if(d.asset)assets.set(d.kind,{id:d.assetId,value:d.asset});',
        'var a=assets.get(d.kind);if(!a||a.id!==d.assetId)throw new Error("工作数据已失效，请重试");return a.value;}',
        'function strip(o,d){if(!o||typeof o!=="object"||d>6)return o;',
        'if(ArrayBuffer.isView(o)||o instanceof ArrayBuffer)return o;',
        'for(var k in o){var v=o[k];if(typeof v==="function"){delete o[k];continue;}',
        'if(v&&typeof v==="object")strip(v,d+1);}return o;}',
        'self.onmessage=async function(e){var d=e.data;',
        'try{if(d.kind==="lsb"){var x=MDZ.extractSelectedBits(cached(d),d.options);',
        'if(d.text)x.text=new Blob([new TextDecoder().decode(x.bytes)],{type:"text/plain;charset=utf-8"});',
        'self.postMessage({id:d.id,ok:true,result:x},[x.bytes.buffer]);return;}',
        'if(d.kind==="image-artifact"){var png=await MDZ.encodeImagePNG(d.image);',
        'self.postMessage({id:d.id,ok:true,result:png},[png.buffer]);return;}',
        'if(d.kind==="cipher"){var c=await MDZ.cipherApply(d.params);',
        'self.postMessage({id:d.id,ok:true,result:c},c.bytes?[c.bytes.buffer]:[]);return;}',
        'if(d.kind==="cipher-stats"){self.postMessage({id:d.id,ok:true,result:MDZ.letterStatistics(d.text)});return;}',
        'if(d.kind==="crypto-rsa"){self.postMessage({id:d.id,ok:true,result:MDZ.rsaSolve(d.params)});return;}',
        'if(d.kind==="crypto-rsa-multi"){self.postMessage({id:d.id,ok:true,result:MDZ.rsaMultiSolve(d.text)});return;}',
        'if(d.kind==="crypto-classic"){self.postMessage({id:d.id,ok:true,result:MDZ.classicSolve(d.method,d.params)});return;}',
        'if(d.kind==="crypto-xor"){self.postMessage({id:d.id,ok:true,result:MDZ.xorSolve(d.mode,d.params)});return;}',
        'if(d.kind==="brute-codec"){var flag=MDZ.getFlagFormat();MDZ.setFlagFormat(d.flagFormat);',
        'try{self.postMessage({id:d.id,ok:true,result:MDZ.bruteDecode(d.text)});}finally{MDZ.setFlagFormat(flag);}return;}',
        'if(d.kind==="solver-decode"){var sff=MDZ.getFlagFormat();MDZ.setFlagFormat(d.flagFormat||"flag{}");',
        'try{self.postMessage({id:d.id,ok:true,result:MDZ.solverAutoDecode(d.input,{limit:40,generic:d.generic})});}finally{MDZ.setFlagFormat(sff);}return;}',
        'if(d.kind==="solver-decrypt"){var dff=MDZ.getFlagFormat();MDZ.setFlagFormat(d.flagFormat||"flag{}");',
        'try{self.postMessage({id:d.id,ok:true,result:MDZ.solverDecryptSync(d.input,{generic:d.generic})});}finally{MDZ.setFlagFormat(dff);}return;}',
        'if(d.kind==="solver-check"){var cff=MDZ.getFlagFormat();MDZ.setFlagFormat(d.flagFormat||"flag{}");',
        'try{self.postMessage({id:d.id,ok:true,result:MDZ.solverCheckLoop(d.bytes,{generic:d.generic})});}finally{MDZ.setFlagFormat(cff);}return;}',
        'if(d.kind==="solver-calc"){try{self.postMessage({id:d.id,ok:true,result:MDZ.solverCalc(d.expr)});}catch(err){self.postMessage({id:d.id,ok:false,error:String(err&&err.message||err)});}return;}',
        'if(d.kind==="solver-hashes"){MDZ.solverHashes(d.bytes).then(function(r){self.postMessage({id:d.id,ok:true,result:r});},function(err){self.postMessage({id:d.id,ok:false,error:String(err&&err.message||err)});});return;}',
        'if(d.kind==="audio-spectrum"){var pcm=cached(d);pcm.value=pcm.value||MDZ.audioPCMValue(pcm);',
        'var sp=MDZ.spectrogramPixels(MDZ.spectrogram(pcm,{fftSize:d.fftSize}));',
        'if(d.wave)sp.wave=MDZ.waveform(pcm,1200);self.postMessage({id:d.id,ok:true,result:sp},[sp.pixels.buffer]);return;}',
        'if(d.kind==="hex-search"){var b=cached(d);var pos=MDZ.findByteSequence(b,d.needle,d.start);',
        'var wrapped=pos<0&&d.start>0;if(wrapped)pos=MDZ.findByteSequence(b,d.needle,0,Math.min(b.length,d.start+d.needle.length-1));',
        'self.postMessage({id:d.id,ok:true,result:{pos:pos,wrapped:wrapped}});return;}',
        'var r=strip(MDZ.analyze(d.bytes,d.name,d.opts),0);',
        'if(d.kind==="branch"){var size=MDZ.analysisCacheSize(r,d.limit);',
        'if(size<0)throw new Error("分支结果超过会话缓存上限");r={data:r,size:size};}',
        'self.postMessage({id:d.id,ok:true,result:r});}',
        'catch(err){self.postMessage({id:d.id,ok:false,error:String(err&&err.message||err)});}};'
      ].join('');
      const url = URL.createObjectURL(new Blob([coreSource(), '\n;\n', boot], { type: 'text/javascript' }));
      worker = new Worker(url);
      worker.onmessage = (e) => {
        const d = e.data || {};
        const job = jobs.get(d.id);
        if (!job) return;
        jobs.delete(d.id);
        clearTimeout(job.timer);
        if (d.ok) job.resolve(d.result); else job.reject(new Error(d.error || 'Worker 分析失败'));
      };
      worker.onerror = () => {
        workerDead = true;
        worker = null;
        workerAssets.clear();
        globalThis.MDZ_DIAG = globalThis.MDZ_DIAG || {};
        globalThis.MDZ_DIAG.worker = 'dead';
        // Worker 异步建不起来（脚本加载/启动失败）时，在飞的任务当场用主线程补跑，
        // 不要让整批跟着失败
        const pending = Array.from(jobs.values());
        jobs.clear();
        for (const job of pending) {
          clearTimeout(job.timer);
          try { if (job.fallback) job.resolve(job.fallback()); else job.reject(new Error('Worker 未启动')); }
          catch (e) { job.reject(e); }
        }
      };
    } catch (e) {
      workerDead = true;
      worker = null;
    }
    return worker;
  }

  function abortWorkerJobs(reason) {
    if (worker && jobs.size) {
      try { worker.terminate(); } catch (_) { /* ignore */ }
      worker = null;
      workerAssets.clear();
    }
    for (const job of jobs.values()) {
      clearTimeout(job.timer);
      job.reject(new Error(reason));
    }
    jobs.clear();
  }

  function stopAnalysisJobs() {
    analyzeSeq++;
    abortWorkerJobs('已取消');
  }

  function setAnalysisRunning(running) {
    state.busy = running;
    $('#analyze').disabled = running || !(state.bytes || state.items.length > 1);
    const cancel = $('#cancel');
    if (cancel) cancel.style.display = running ? '' : 'none';
  }

  function cancelAnalysis() {
    if (!state.busy) return;
    stopAnalysisJobs();
    setAnalysisRunning(false);
    if (state.items.length > 1) {
      for (const item of state.items) {
        if (!item.result && item.status !== '失败') item.status = '已取消';
      }
      renderBatch();
    }
    if (!state.result) {
      showEmpty('<div class="g">◌</div><div>已取消</div><div style="font-size:12px">改完设置再点「开始分析」</div>');
    }
    setStatus('已取消');
  }

  function submitWorker(worker, message, fallback, timeLimit) {
    return new Promise((resolve, reject) => {
      if (!worker) {
        if (fallback) resolve(fallback()); else reject(new Error('当前浏览器无法启动 Worker'));
        return;
      }
      const id = ++jobSeq;
      const timer = timeLimit && setTimeout(() => abortWorkerJobs('处理超时，请缩小输入或降低扫描范围'), timeLimit);
      jobs.set(id, { resolve, reject, fallback, timer });
      try { worker.postMessage({ id, ...message }); }
      catch (error) {
        jobs.delete(id);
        clearTimeout(timer);
        if (fallback) resolve(fallback()); else reject(error);
      }
    });
  }

  function submitWithAsset(kind, source, prepare, message, timeLimit, fallback) {
    const w = ensureWorker();
    if (!w) return fallback ? Promise.resolve().then(fallback) : Promise.reject(new Error('当前浏览器无法启动 Worker'));
    if (!assetIds.has(source)) assetIds.set(source, ++assetSeq);
    const assetId = assetIds.get(source);
    const payload = { ...message, kind, assetId };
    if (workerAssets.get(kind) !== assetId) {
      payload.asset = prepare(source);
      workerAssets.set(kind, assetId);
    }
    return submitWorker(w, payload, fallback, timeLimit).catch(error => {
      if (workerAssets.get(kind) === assetId) workerAssets.delete(kind);
      throw error;
    });
  }

  function analyzeAsync(bytes, name, opts) {
    const w = ensureWorker();
    // 模板在派发时固化：之后改设置不会串到这一轮，Worker 和主线程路径拿到同一份
    const o = Object.assign({}, opts, { flagFormat: M.getFlagFormat() });
    // 给冒烟测试看的：Worker 到底有没有真的跑起来
    globalThis.MDZ_DIAG = globalThis.MDZ_DIAG || {};
    globalThis.MDZ_DIAG.worker = w ? 'on' : 'off';
    return submitWorker(w, { bytes, name, opts: o }, () => M.analyze(bytes, name, o)).then(restorePCM);
  }

  function restorePCM(r) {
    if (r?.audio?.pcm && !r.audio.pcm.value) r.audio.pcm.value = M.audioPCMValue(r.audio.pcm);
    return r;
  }

  // 把修复副本直接放回分析台，省去「下载 → 再拖进来」一步
  function analyzeBytes(bytes, name) {
    if (!bytes || !bytes.length) return;
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const label = name || 'fixed.bin';
    if (state.activeBranch || (state.items.length === 1 && state.branches.length)) {
      openBranch(b, label, activeAnalysis());
      return;
    }
    // 批量进行中：副本作为派生项追加到队尾，原队列和原批量报告都保留
    if (state.items.length > 1) {
      const item = { file: { name: label, size: b.length }, derived: true, name: label, bytes: b, result: null, status: '待分析', error: null };
      state.items.push(item);
      renderBatch();
      runDerivedAnalysis(item);
      return;
    }
    state.bytes = b;
    state.file = { name: label };
    state.items = [{ file: null, name: label, bytes: b, result: null, status: '待分析', error: null }];
    state.activeIdx = 0;
    state.busy = false;
    state.layer = 'all';
    const info = $('#fileinfo');
    if (info) {
      info.classList.add('show');
      info.innerHTML = `<b>${esc(state.file.name)}</b><br>${fmtSize(b.length)} <span style="color:var(--muted)">（修复副本）</span>`;
    }
    runAnalysis();
  }

  // 派生项只跑自己，不重跑整个批量；跑完只多一行，不抢走当前查看位置
  async function runDerivedAnalysis(item) {
    const my = ++analyzeSeq;
    const deep = $('#deep').checked;
    const maxScanPixels = parseInt($('#maxpx').value, 10) || 6000000;
    item.status = '分析中';
    renderBatch();
    setAnalysisRunning(true);
    try {
      const r = await analyzeAsync(item.bytes, item.name, { deep, maxScanPixels });
      if (my !== analyzeSeq) return;
      item.result = r;
      item.flagCount = M.flags(r).length;
      item.status = '完成';
      renderBatch();
      setStatus(`修复副本就绪：${esc(item.name)} · ${r.findings.length} 条发现 · ${r.stats.elapsed} ms（点批量列表最后一行查看）`);
    } catch (e) {
      if (my !== analyzeSeq) return;
      item.status = '失败';
      item.error = String(e && e.message || e);
      renderBatch();
      setStatus('<span style="color:var(--danger)">修复副本失败：' + esc(item.error) + '</span>');
    } finally {
      if (my === analyzeSeq) setAnalysisRunning(false);
    }
  }

  function runCurrentAnalysis() {
    if (state.activeBranch) runBranchAnalysis(state.activeBranch);
    else if (state.items.length > 1) runBatchAnalysis();
    else runAnalysis();
  }

  function runAnalysis() {
    if (!state.bytes) return;
    applyFlagFormat();
    const my = ++analyzeSeq;
    const bytes = state.bytes;
    const name = state.file ? state.file.name : 'input';
    const deep = $('#deep').checked;
    const maxScanPixels = parseInt($('#maxpx').value, 10) || 6000000;
    setAnalysisRunning(true);
    state.result = null;
    // 新文件重置层过滤，否则会出现“芯片选着 L4、结果全是 L1→列表空白”
    state.layer = 'all';
    $$('#filters .chip').forEach(x => x.classList.toggle('on', x.dataset.layer === 'all'));
    $('#report').disabled = true;
    $('#filters').style.display = 'none';
    const st = $('#selftest'); if (st) st.style.display = 'none';
    // 立刻清掉上一份结果，避免分析期间点到旧面板
    $('#result').style.display = 'none';
    const empty = $('#empty');
    if (empty) {
      empty.style.display = '';
      empty.innerHTML = '<div class="g">◌</div><div><span class="spinner"></span>分析中…</div><div style="font-size:12px">' + esc(state.file ? state.file.name : '') + '</div>';
    }
    setStatus('<span class="spinner"></span>分析中…');
    $('#content').scrollTop = 0;
    setTimeout(async () => {
      if (my !== analyzeSeq) return;
      try {
        const r = await analyzeAsync(bytes, name, { deep, maxScanPixels });
        if (my !== analyzeSeq) return;
        state.result = r;
        if (state.items.length === 1) { state.items[0].result = r; state.items[0].status = '完成'; state.items[0].flagCount = M.flags(r).length; }
        render(r);
        setStatus(`完成：${r.findings.length} 条发现 · ${r.artifacts.length} 个产物 · ${r.stats.elapsed} ms`);
        $('#report').disabled = false;
        $('#filters').style.display = '';
      } catch (e) {
        if (my !== analyzeSeq) return;
        if (state.items.length === 1) { state.items[0].status = '失败'; state.items[0].error = String(e && e.message || e); }
        $('#result').style.display = 'none';
        setStatus('<span style="color:var(--danger)">分析失败：' + esc(e && e.message || e) + '</span>');
        if (empty) empty.innerHTML = '<div class="g">⚠</div><div>分析失败</div><div style="font-size:12px">' + esc(e && e.message || e) + '</div>';
      } finally {
        if (my === analyzeSeq) setAnalysisRunning(false);
      }
    }, 30);
  }

  function now() { return (typeof performance !== 'undefined' ? performance.now() : Date.now()); }

  async function runBatchAnalysis() {
    if (state.items.length < 2) return;
    applyFlagFormat();
    const my = ++analyzeSeq;
    const deep = $('#deep').checked;
    const maxScanPixels = parseInt($('#maxpx').value, 10) || 6000000;
    setAnalysisRunning(true);
    state.result = null;
    state.activeIdx = -1;
    state.layer = 'all';
    $$('#filters .chip').forEach(x => x.classList.toggle('on', x.dataset.layer === 'all'));
    $('#report').disabled = true;
    $('#filters').style.display = 'none';
    $('#result').style.display = 'none';
    $('#empty').style.display = 'none';
    const content = $('#content'); if (content) content.scrollTop = 0;
    const st = $('#selftest'); if (st) st.style.display = 'none';
    for (const it of state.items) {
      it.result = null;
      it.flagCount = 0;
      it.status = it.bytes ? '待分析' : '待读取';
      it.error = null;
    }
    renderBatch();
    const t0 = now();
    let firstShown = false;
    for (let i = 0; i < state.items.length; i++) {
      if (my !== analyzeSeq) return;
      const it = state.items[i];
      if (!it.bytes) {
        it.status = '读取中'; renderBatch();
        setStatus(`<span class="spinner"></span>批量读取 ${i + 1}/${state.items.length}：${esc(it.name)}`);
        try {
          const buf = await it.file.arrayBuffer();
          if (my !== analyzeSeq) return;
          it.bytes = new Uint8Array(buf);
        } catch (e) {
          if (my !== analyzeSeq) return;
          it.status = '失败'; it.error = String(e && e.message || e);
          renderBatch();
          continue;
        }
      }
      it.status = '分析中'; renderBatch();
      setStatus(`<span class="spinner"></span>批量分析 ${i + 1}/${state.items.length}：${esc(it.name)}`);
      await new Promise(r => setTimeout(r, 12));
      if (my !== analyzeSeq) return;
      try {
        const result = await analyzeAsync(it.bytes, it.name, { deep, maxScanPixels });
        if (my !== analyzeSeq) return;
        it.result = result;
        it.flagCount = M.flags(it.result).length;
        it.status = '完成';
      } catch (e) {
        if (my !== analyzeSeq) return;
        it.status = '失败'; it.error = String(e && e.message || e);
      }
      renderBatch();
      if (!firstShown && it.result) { firstShown = true; activate(i); }
    }
    if (my !== analyzeSeq) return;
    setAnalysisRunning(false);
    const done = state.items.filter(x => x.result);
    const failed = state.items.filter(x => x.status === '失败').length;
    const total = done.reduce((a, x) => a + x.result.findings.length, 0);
    $('#report').disabled = !done.length;
    $('#filters').style.display = done.length ? '' : 'none';
    renderBatch();
    if (state.activeIdx >= 0 && state.items[state.activeIdx] && state.items[state.activeIdx].result) activate(state.activeIdx);
    setStatus(`批量完成：${done.length} 个文件 · ${total} 条发现 · ${Math.round(now() - t0)} ms` + (failed ? ` · ${failed} 个失败` : ''));
  }

  // 批量列表的 DOM 引用：行数不变时只改文字和 class，不重建节点，
  // 否则每完成一项都会把滚动位置和键盘焦点一起丢掉。
  let batchDom = null;

  function renderBatch() {
    const box = $('#batch');
    if (!box) return;
    if (state.items.length < 2) { box.style.display = 'none'; box.innerHTML = ''; batchDom = null; return; }
    box.style.display = '';
    if (batchDom && batchDom.rows.length === state.items.length && box.contains(batchDom.list)) {
      patchBatch();
      return;
    }
    const rows = state.items.map((it, i) => `<button class="batch-row" data-batch="${i}">
        <span class="bi">${i + 1}</span><span class="bn"></span><span class="bf"></span>
        <span class="bs"></span><span class="bc"></span><span class="bfl"></span><span class="bst"></span>
      </button>`).join('');
    box.innerHTML = `<div class="batch-head"><b>批量</b><span></span></div><div class="batch-list">${rows}</div>`;
    const list = box.querySelector('.batch-list');
    batchDom = { box, list, rows: Array.prototype.slice.call(list.children), head: box.querySelector('.batch-head span'), errs: null };
    batchDom.rows.forEach((el, i) => el.addEventListener('click', () => {
      if (!el.disabled) activate(i);
    }));
    patchBatch();
  }

  function patchBatch() {
    const ref = batchDom;
    let done = 0, total = 0, flagCount = 0;
    state.items.forEach((it, i) => {
      const r = it.result;
      const el = ref.rows[i];
      const bad = it.status === '失败';
      if (r) { done++; total += r.findings.length; }
      flagCount += it.flagCount || 0;
      el.className = 'batch-row' + (i === state.activeIdx ? ' on' : '') + (r ? ' done' : '');
      el.disabled = !r;
      el.title = it.error || it.name;
      el.children[1].textContent = it.name;
      el.children[2].textContent = r && r.type ? r.type.format : '—';
      el.children[3].textContent = it.bytes ? fmtSize(it.bytes.length) : (it.file && it.file.size ? fmtSize(it.file.size) : '—');
      el.children[4].textContent = r ? r.findings.length : '·';
      el.children[5].textContent = r && it.flagCount ? it.flagCount : '';
      el.children[6].textContent = bad ? '失败' : (it.status || '');
      el.children[6].className = 'bst' + (bad ? ' bad' : '');
    });
    ref.head.textContent = `${state.items.length} 个文件 · ${done} 完成 · ${total} 条发现`
      + (flagCount ? ' · ' + flagCount + ' 个 flag' : '')
      + (state.ignored ? ` · 已忽略 ${state.ignored} 个（上限 ${MAX_BATCH}）` : '');
    // 失败原因不能只藏在 disabled 按钮的 title 里（鼠标移上去才有，键盘还够不着）
    const errs = state.items.map((it, i) => it.error ? `<div class="batch-err"><b>${i + 1}. ${esc(it.name)}</b>：${esc(it.error)}</div>` : '').join('');
    if (errs && !ref.errs) {
      ref.errs = document.createElement('div');
      ref.errs.className = 'batch-errs';
      ref.box.appendChild(ref.errs);
    }
    if (ref.errs) {
      if (!errs) { ref.errs.remove(); ref.errs = null; }
      else if (ref.errs.innerHTML !== errs) ref.errs.innerHTML = errs;
    }
  }

  function activate(i) {
    const it = state.items[i];
    if (!it || !it.result) return;
    state.activeIdx = i;
    state.activeBranch = null;
    showAnalysisItem(it);
    renderBatch();
  }

  function showAnalysisItem(it) {
    state.result = it.result;
    state.bytes = it.bytes;
    state.file = it.file;
    state.companion.last = null;
    state.companion.error = '';
    state.layer = 'all';
    $$('#filters .chip').forEach(x => x.classList.toggle('on', x.dataset.layer === 'all'));
    $('#filters').style.display = '';
    $('#report').disabled = false;
    if (state.items.length === 1) $('#fileinfo').innerHTML = `<b>${esc(it.name)}</b><br>${fmtSize(it.bytes.length)}`;
    let rendered = true;
    try {
      render(it.result);
    } catch (e) {
      rendered = false;
      $('#result').style.display = 'none';
      setStatus('<span style="color:var(--danger)">结果渲染失败：' + esc(e && e.message || e) + '</span>');
    }
    if (rendered) setStatus(`查看：${esc(it.name)} · ${it.result.findings.length} 条发现 · ${it.result.stats.elapsed} ms`);
  }

  function activeAnalysis() {
    return state.activeBranch || state.items[state.activeIdx] || state.items[0];
  }

  function showBranchItem(it) {
    if (it.parent) {
      state.activeBranch = it;
      showAnalysisItem(it);
    } else {
      activate(state.items.indexOf(it));
    }
  }

  function branchError(message) {
    setStatus(`<span style="color:var(--danger)">${esc(message)}</span>`);
  }

  function openBranch(bytes, name, parent, source) {
    if (state.busy || !parent?.result) return;
    if (!bytes?.length || bytes.length > MAX_BRANCH_INPUT) return branchError('分支需有数据，且文件不能超过 32 MiB');
    const existing = source && branchBySource.get(source);
    if (existing?.parent === parent) { showBranchItem(existing); return; }
    const depth = (parent.depth || 0) + 1;
    if (depth > MAX_BRANCH_DEPTH || state.branches.length >= MAX_BRANCHES) return branchError('已到会话的分支数量或深度上限');
    runBranchAnalysis({ bytes, file: { name }, name, parent, depth, cacheSize: 0, result: null }, source);
  }

  async function runBranchAnalysis(item, source) {
    applyFlagFormat();
    const my = ++analyzeSeq;
    const start = activeAnalysis();
    const remaining = BRANCH_CACHE_BYTES - state.branches.reduce((sum, it) => sum + it.cacheSize, 0) + item.cacheSize;
    if (remaining <= item.bytes.length) {
      setAnalysisRunning(false);
      branchError('分支缓存已满，重新打开原文件可开启新会话');
      return;
    }
    const opts = { deep: $('#deep').checked, maxScanPixels: parseInt($('#maxpx').value, 10) || 6000000, flagFormat: M.getFlagFormat() };
    setAnalysisRunning(true);
    setStatus(`<span class="spinner"></span>分析分支 ${esc(item.name)}…`);
    try {
      const limit = remaining - item.bytes.length;
      const fallback = () => {
        const data = M.analyze(item.bytes, item.name, opts);
        const size = M.analysisCacheSize(data, limit);
        if (size < 0) throw new Error('分支结果超过会话缓存上限');
        return { data, size };
      };
      const result = await submitWorker(ensureWorker(), { kind: 'branch', bytes: item.bytes, name: item.name, opts, limit }, fallback, 20000);
      if (my !== analyzeSeq) return;
      item.cacheSize = result.size + item.bytes.length;
      if (!item.result) state.branches.push(item);
      item.result = restorePCM(result.data);
      if (source) branchBySource.set(source, item);
      if (activeAnalysis() === start) showBranchItem(item);
      else setStatus(`分支完成：${esc(item.name)}`);
      renderBranches();
    } catch (e) {
      if (my === analyzeSeq) branchError('分支分析失败：' + (e.message || e));
    } finally {
      if (my === analyzeSeq) setAnalysisRunning(false);
    }
  }

  function branchItems() {
    return state.items.concat(state.branches).filter(it => it.result);
  }

  function renderBranches() {
    const box = $('#branch-graph');
    if (!box) return;
    const items = branchItems();
    const children = new Map();
    items.forEach((it, index) => {
      const parent = it.parent || null;
      if (!children.has(parent)) children.set(parent, []);
      children.get(parent).push({ it, index });
    });
    const active = activeAnalysis();
    const draw = entries => `<ul>${entries.map(({ it, index }) => `<li>
      <button class="branch-item" type="button" data-branch-index="${index}" ${it === active ? 'aria-current="true"' : ''}>
        <b>${esc(it.name)}</b><small>${esc(it.result.type?.format || 'unknown')} · ${fmtSize(it.bytes.length)}</small>
      </button>${children.has(it) ? draw(children.get(it)) : ''}</li>`).join('')}</ul>`;
    box.innerHTML = items.length ? draw(children.get(null) || []) : '<p class="cp-note">打开文件并分析产物后，分支会显示在这里。</p>';
  }

  function renderBranchNavigation() {
    if (!state.branches.length) return '';
    return `<nav class="branch-nav" aria-label="分析分支">
      ${state.activeBranch?.parent ? `<button type="button" class="mini" id="branch-parent">返回 ${esc(state.activeBranch.parent.name)}</button>` : ''}
      <button type="button" class="mini" id="open-branches">查看分析分支</button>
    </nav>`;
  }

  // ---------- 渲染 ----------
  function render(r) {
    $('.lsb-dialog[open]')?.close();
    $('.hex-dialog[open]')?.close();
    for (const u of state.urls) { try { URL.revokeObjectURL(u); } catch (_) { /* ignore */ } }
    state.urls = [];
    const st = $('#selftest'); if (st) st.style.display = 'none';
    $('#empty').style.display = 'none';
    const root = $('#result');
    root.style.display = '';
    root.innerHTML = renderBranchNavigation() + renderSummary(r) + renderRepair(r) + renderFormatPanels(r) + renderTree(r) + renderAudio(r) + renderPCAP(r) + renderFindings(r) + renderArtifacts(r) + renderViewer(r) + renderDiff() + renderTools();
    bindResultEvents(++renderSeq);
    applyFilter();
    pvShowResult(r);
    bindDimPreview();
  }

  function renderSummary(r) {
    const t = r.type || {};
    const flags = M.flags(r);
    const mism = t.extMismatch ? `<span class="badge warn">扩展名 .${esc(t.ext)} ≠ 真身</span>` : '';
    return `
      <div class="summary">
        <h2>${esc(r.name)} <span class="badge">${esc(t.format || '未知')}</span>${mism}</h2>
        ${state.bytes?.length ? '<button class="mini hex-launch" id="open-hex" type="button">Hex 查看器</button>' : ''}
        <div class="kv">
          <div class="k">大小</div><div class="v">${r.size} 字节（${fmtSize(r.size)}）</div>
          <div class="k">SHA-256</div><div class="v">${esc(r.sha256)}</div>
          <div class="k">真身</div><div class="v">${esc(t.mime || '')}</div>
          <div class="k">规模</div><div class="v">${r.stats.files} 个文件 · ${r.stats.scanned} 张图扫描 · ${r.stats.findings} 条发现 · ${r.stats.elapsed} ms</div>
        </div>
        ${flags.length ? `<div class="flags">${flags.map(f => `<div class="flagbox">${esc(f)}</div>`).join('')}</div>` : ''}
      </div>`;
  }

  // ---------- 校验 / 修复 / 格式面板 ----------
  function hex8(n) { return '0x' + (n >>> 0).toString(16).padStart(8, '0'); }
  function hexPad(n, w) { return (n >>> 0).toString(16).padStart(w || 2, '0'); }

  function pngChunkTable(bytes) {
    let p;
    try { p = M.parseChunks(bytes); } catch (e) { return ''; }
    if (!p.ok) return '';
    const bad = p.chunks.filter(c => !c.crcOk);
    const show = (bad.length ? bad : p.chunks.slice(0, 16));
    if (!show.length) return '';
    const rows = show.map(c => `<tr class="${c.crcOk ? '' : 'bad'}">
      <td>${esc(c.type)}</td><td>0x${hexPad(c.offset, 6)}</td><td>${c.length}</td>
      <td>${hex8(c.crcStored)}</td><td>${hex8(c.crcCalc)}</td><td>${c.crcOk ? '✓' : '✗ 不匹配'}</td>
    </tr>`).join('');
    const more = !bad.length && p.chunks.length > show.length
      ? `<div class="cp-note">只显示前 ${show.length} 块，共 ${p.chunks.length} 块</div>` : '';
    return `<div class="crctable"><table>
      <tr><th>类型</th><th>偏移</th><th>数据长度</th><th>文件中的 CRC</th><th>应为</th><th>结果</th></tr>
      ${rows}</table></div>${more}`;
  }

  function renderPNGRepair(rep) {
    const all = rep.candidates || [];
    const cur = rep.ihdr ? (rep.ihdr.width + 'x' + rep.ihdr.height) : '';
    const notCurrent = c => (c.width + 'x' + c.height) !== cur;
    const verified = all.filter(c => (c.crcOk || /CRC/.test(c.how || '')) && notCurrent(c));
    const byIdat = all.filter(c => c.plausible && !c.crcOk && notCurrent(c));
    let cands = verified.concat(byIdat).slice(0, 8);
    if (!cands.length) cands = all.filter(c => c.plausible).slice(0, 8);
    const list = cands.map(c => {
      const rec = /CRC/.test(c.how || '') || c.crcOk;
      return `<button class="mini" data-fix-dims="${c.width},${c.height}" title="${esc(c.how || '')}">${rec ? '★ ' : ''}${c.width}x${c.height}${rec ? '（CRC 验证）' : ''}</button>`;
    }).join(' ');
    const w = rep.ihdr ? rep.ihdr.width : 1;
    const h = rep.ihdr ? rep.ihdr.height : 1;
    const table = state.bytes ? pngChunkTable(state.bytes) : '';
    const badCount = state.bytes ? M.parseChunks(state.bytes).chunks.filter(c => !c.crcOk).length : 0;
    return `<div class="section"><h3>校验 · 修复 · PNG</h3>
      <div class="crcbox">
        <div class="kv">
          <div class="k">IHDR</div><div class="v">${rep.ihdr ? `${rep.ihdr.width} × ${rep.ihdr.height} · 位深 ${rep.ihdr.bitDepth} · 色彩类型 ${rep.ihdr.colorType}${rep.ihdr.interlace ? ' · 隔行' : ''}` : '—'}</div>
          <div class="k">CRC</div><div class="v">${badCount ? `<span style="color:var(--danger)">${badCount} 块不匹配</span>` : (table ? '全部通过' : '—')}</div>
        </div>
        <div class="cp-note">「重算 CRC」只让文件变合法；若宽高被改过，画面仍是残缺的，优先用 ★ 尺寸候选或自定义宽高。</div>
        <div class="row">
          <button class="mini" data-fix-crc="1">重算 CRC（保持尺寸）</button>
          ${list || '<span style="color:var(--muted);font-size:12px">没有可用的尺寸候选</span>'}
        </div>
        <div class="dims">
          <span>自定义宽高</span>
          <input id="png-w" type="number" min="1" max="1000000" value="${w}"> ×
          <input id="png-h" type="number" min="1" max="1000000" value="${h}">
          <button class="mini" data-fix-custom="png">应用并分析</button>
          <span>只改 IHDR 并重算 CRC，IDAT 原样保留（拉高可露出被藏起来的行）</span>
        </div>
        ${table}
      </div>
    </div>`;
  }

  function renderJPEGRepair(bytes) {
    let p = null, ent = null, rec = null;
    try { p = M.parseSegments(bytes); ent = M.analyzeJPEGEntropy(bytes); rec = M.recoverJPEGDims(bytes); } catch (e) { /* ignore */ }
    if (!p || !p.ok) return '';
    const sof = p.segs.find(s => s.marker >= 0xC0 && s.marker <= 0xCF &&
      s.marker !== 0xC4 && s.marker !== 0xC8 && s.marker !== 0xCC && s.data && s.data.length >= 5);
    const dims = sof ? { w: (sof.data[3] << 8) | sof.data[4], h: (sof.data[1] << 8) | sof.data[2] } : null;
    let verdict = '';
    let fixBtn = '';
    if (!ent || !ent.supported) {
      verdict = `<div class="cp-note">熵数据自检：跳过（${esc((ent && ent.reason) || '数据不足')}）</div>`;
    } else if (!ent.ok) {
      verdict = `<div class="cp-note" style="color:var(--danger)">熵数据自检：${esc(ent.reason)}</div>`;
    } else if (ent.leftover > 8) {
      if (ent.extraErr) {
        verdict = `<div class="cp-note" style="color:var(--warn)">扫描数据比声明的 ${ent.declaredW}×${ent.declaredH} 多出 ${ent.leftover} 字节，但多出来的不是合法图像数据——可能是追加载荷。</div>`;
      } else {
        verdict = `<div class="cp-note" style="color:var(--danger)">扫描数据比声明的 ${ent.declaredW}×${ent.declaredH} 多出 ${ent.leftover} 字节（足够再解 ${ent.extra} 个 MCU）。宽或高被改小过，被裁掉的画面还在文件里。</div>`;
        if (ent.suggestedH > ent.declaredH) {
          fixBtn = `<button class="mini" data-jpeg-h="${ent.suggestedH}">把高度改为 ${ent.suggestedH} 并分析</button>`;
        }
      }
    } else {
      verdict = `<div class="cp-note">熵数据自检通过：${ent.declared} 个 MCU 恰好用完扫描数据（剩余 ${ent.leftover} 字节）</div>`;
    }
    let cands = '';
    if (rec && !rec.error && rec.candidates && rec.candidates.length) {
      cands = `<div class="cp-note" style="margin-top:8px">按 ${esc(rec.source)}（${rec.total} 个 MCU）反推的候选尺寸，点一个直接分析修复图：</div>
        <div class="row">${rec.candidates.map(c =>
          `<button class="mini" data-jpeg-cand="${c.width},${c.height}" title="${esc(c.how)}">${c.width}×${c.height}</button>`).join(' ')}</div>
        <div class="cp-note">末行可能是部分 MCU，真实高度可能比候选小 1~${Math.max(0, rec.mcuH - 1)} 像素；可用下面的自定义宽高微调。</div>`;
    }
    const segRows = p.segs.slice(0, 40).map(s => `<tr><td>0x${hexPad(s.offset, 6)}</td><td>${esc(M.jpegMarkerName(s.marker))}</td><td>${s.length || 0}</td></tr>`).join('');
    return `<div class="section"><h3>校验 · 修复 · JPEG</h3>
      <div class="crcbox">
        <div class="kv">
          <div class="k">结构</div><div class="v">${p.eoi >= 0 ? 'SOI → EOI 完整' : '缺少 EOI（可能被截断）'} · ${p.segs.length} 段${p.errors.length ? ` · ${p.errors.length} 处异常` : ''}</div>
          <div class="k">尺寸</div><div class="v">${dims ? dims.w + ' × ' + dims.h : '—'}</div>
        </div>
        <div class="cp-note">JPEG 没有 CRC 字段，用「熵数据 MCU 计数」当校验：按声明尺寸解完所有 MCU 后，扫描数据应当正好用完。</div>
        ${verdict}
        <div class="row">${fixBtn}</div>
        ${cands}
        <div class="dims">
          <span>自定义宽高</span>
          <input id="jpeg-w" type="number" min="1" max="65535" value="${dims ? dims.w : 1}"> ×
          <input id="jpeg-h" type="number" min="1" max="65535" value="${dims ? dims.h : 1}">
          <button class="mini" data-jpeg-custom="1">应用并分析</button>
          <span>只改 SOF 字段，不重编码像素</span>
        </div>
        <details style="margin-top:8px"><summary class="cp-note">全部 ${p.segs.length} 段</summary>
          <div class="crctable"><table><tr><th>偏移</th><th>标记</th><th>长度</th></tr>${segRows}</table></div>
        </details>
        ${p.trailer && p.trailer.length ? `<div class="cp-note">EOI 之后还有 ${p.trailer.length} 字节（见产物/尾挂发现）</div>` : ''}
      </div>
    </div>`;
  }

  function renderRepair(r) {
    const rep = r.repair;
    if (!rep) return '';
    if (rep.format === 'JPEG') return renderJPEGRepair(state.bytes);
    return renderPNGRepair(rep);
  }

  function renderBMPPanel(r) {
    if (!state.bytes || !r || !r.type || r.type.format !== 'BMP') return '';
    let info;
    try { info = M.parseBMP(state.bytes); } catch (e) { return ''; }
    if (!info || info.error) return '';
    const b = state.bytes;
    let palette = '';
    if (info.paletteCount) {
      const sw = [];
      const n = Math.min(info.paletteCount, 256);
      for (let i = 0; i < n; i++) {
        const p = info.paletteStart + i * info.paletteEntry;
        if (p + 2 >= b.length) break;
        const R = b[p + 2], G = b[p + 1], B = b[p];
        sw.push(`<span class="sw" title="#${i} rgb(${R},${G},${B})" style="background:rgb(${R},${G},${B})"></span>`);
      }
      palette = `<div class="k">调色板</div><div class="v">${info.paletteCount} 项${info.paletteClamped ? '（声明越界，已收敛）' : ''}<div class="swatches">${sw.join('')}</div></div>`;
    }
    const gap = info.bfOffBits - info.paletteEnd;
    const tail = b.length - info.pixelEnd;
    let cands = '';
    try {
      const rec = M.recoverBMPDims(b);
      if (rec && !rec.error) {
        const group = (title, list) => list.length
          ? `<div class="cp-note" style="margin-top:8px">${title}</div><div class="row">${list.map(c =>
              `<button class="mini" data-bmp-cand="${c.width},${c.height}" title="${esc(c.how)}">${c.width}×${c.height}</button>`).join(' ')}</div>`
          : '';
        const groups = group('只改高度（宽度声明可信）', rec.widthFixed) +
          group('只改宽度（高度声明可信）', rec.heightFixed) +
          group('宽高都可能被改', rec.other);
        if (groups) cands = `<div class="cp-note" style="margin-top:10px">按像素区实际长度反推的候选尺寸（点一个直接分析修复图）：</div>${groups}`;
      }
    } catch (e) { /* ignore */ }
    return `<div class="section"><h3>BMP 处理</h3><div class="crcbox">
      <div class="kv">
        <div class="k">文件头</div><div class="v">bfSize ${info.bfSize} / 实际 ${b.length}${info.bfSize !== b.length ? '（不符）' : ''} · bfOffBits ${info.bfOffBits}</div>
        <div class="k">DIB 头</div><div class="v">${info.dibSize} 字节 · ${info.width} × ${info.absH}${info.topDown ? '（高度为负，自下而上）' : ''} · ${info.bpp} bpp · 压缩 ${info.compression}</div>
        <div class="k">像素</div><div class="v">行字节 ${info.rowSize} · 像素区 0x${hexPad(info.bfOffBits, 6)}–0x${hexPad(info.pixelEnd, 6)} · 尾挂 ${tail > 0 ? tail + ' 字节' : '无'}</div>
        <div class="k">夹缝</div><div class="v">调色板尾 → bfOffBits：${gap > 0 ? gap + ' 字节' : '无'}</div>
        ${palette}
      </div>
      ${cands}
      <div class="dims">
        <span>自定义宽高</span>
        <input id="bmp-w" type="number" min="1" value="${info.width}"> ×
        <input id="bmp-h" type="number" min="1" value="${info.absH}">
        <button class="mini" data-bmp-custom="1">改文件头并分析</button>
        <span>只改 biWidth / biHeight，像素数组原样保留</span>
      </div>
      <div class="row"><button class="mini" data-bmp-export="1">把解码像素导出为 24-bit BMP</button></div>
    </div></div>`;
  }

  function renderGIFPanel(r) {
    const g = r.gif;
    if (!g) return '';
    const rows = g.frames.map(f => {
      const delay = f.delay * 10;
      const disp = ['未指定', '保留', '恢复背景', '恢复上一帧'][f.disposal] || ('#' + f.disposal);
      const thumb = f.image ? `<canvas class="thum" data-gif-thumb="${f.i}"></canvas>` : '<span class="cp-note">未解码</span>';
      const extra = f.extraRows > 0 ? `<span style="color:var(--warn)"> +${f.extraRows} 行</span>` : '';
      return `<tr>
        <td>${f.i}</td>
        <td>${thumb}</td>
        <td>0x${hexPad(f.offset, 6)}</td>
        <td>${f.width}×${f.height}${extra} @(${f.left},${f.top})${f.interlace ? ' · 隔行' : ''}</td>
        <td>${delay} ms</td>
        <td>${disp}</td>
        <td>${f.transparent ? '索引 ' + f.transparentIndex : '—'}</td>
        <td>${f.localPalette ? '本地' : '全局'}</td>
        <td><div class="gact">
          <button class="mini" data-gif-view="${f.i}" ${f.image ? '' : 'disabled'}>查看</button>
          ${f.extraRows > 0 ? `<button class="mini" data-gif-full="${f.i}">完整帧</button>` : ''}
          <button class="mini" data-gif-png="${f.i}" ${f.image ? '' : 'disabled'}>PNG</button>
          <button class="mini" data-gif-bmp="${f.i}" ${f.image ? '' : 'disabled'}>BMP</button>
          <button class="mini" data-gif-lsb="${f.i}" ${f.image ? '' : 'disabled'}>LSB</button>
        </div></td>
      </tr>`;
    }).join('');
    return `<div class="section"><h3>GIF 逐帧分析</h3><div class="crcbox">
      <div class="kv">
        <div class="k">画布</div><div class="v">${g.width} × ${g.height} · ${g.frames.length} 帧</div>
        <div class="k">调色板</div><div class="v">${g.hasGCT ? `全局 ${Math.floor(g.gctSize / 3)} 色` : '无全局调色板'}</div>
      </div>
      <div class="cp-note">每帧已自动进入 LSB 扫描队列；「LSB」按钮对单帧做一次快速扫描。带「+N 行」的帧表示 LZW 里还压着下面的画面，点「完整帧」会修复 GIF 并直接分析。</div>
      <div class="giftable"><table>
        <tr><th>帧</th><th>缩略图</th><th>偏移</th><th>位置 · 尺寸</th><th>延时</th><th>处置</th><th>透明</th><th>调色板</th><th>操作</th></tr>
        ${rows}
      </table></div>
      <div class="gifscan" id="gif-scan"></div>
    </div></div>`;
  }

  function renderCRCUtil(r) {
    const fileCrc = state.bytes ? hex8(M.crc32(state.bytes)) : '—';
    return `<div class="section"><h3>CRC32 工具</h3><div class="crcbox">
      <div class="row">
        <span>当前文件</span><code class="mono">${fileCrc}</code>
        <span style="color:var(--muted)">（按字节算，同 zlib.crc32）</span>
      </div>
      <div class="row">
        <span>文本 → CRC32</span>
        <input id="crc-text" type="text" placeholder="要计算的文本" style="min-width:200px">
        <button class="mini" data-crc-calc="1">计算</button>
        <code class="mono" id="crc-text-out"></code>
      </div>
      <div class="row">
        <span>CRC 反查</span>
        <input id="crc-target" type="text" placeholder="0x1a2b3c4d 或十进制" style="width:150px">
        <span>长度 ≤</span>
        <select id="crc-len"><option>1</option><option>2</option><option>3</option><option selected>4</option></select>
        <input id="crc-charset" type="text" value="abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ!-@_{}" style="min-width:260px" title="候选字符集">
        <button class="mini" data-crc-brute="1">爆破</button>
        <span class="cp-note" id="crc-brute-note"></span>
      </div>
      <div class="cp-note">反查默认最多 4 位、15 秒上限；字符集越短越快。5 位以上的全量枚举会非常慢。</div>
      <div class="mono" id="crc-brute-out" style="margin-top:6px"></div>
    </div></div>`;
  }

  function renderFormatPanels(r) {
    return renderBMPPanel(r) + renderGIFPanel(r) + renderCRCUtil(r);
  }


  function renderTree(r) {
    const files = (r.files || []).slice();
    if (files.length < 2) return '';
    const ids = new Set(files.map(f => f.id));
    const byParent = new Map();
    for (const f of files) {
      const p = f.parentId === null || f.parentId === undefined || !ids.has(f.parentId) ? 'root' : f.parentId;
      if (!byParent.has(p)) byParent.set(p, []);
      byParent.get(p).push(f);
    }
    const lines = [];
    const seen = new Set();
    function walk(f, prefix, last) {
      if (seen.has(f.id)) return;
      seen.add(f.id);
      lines.push(prefix + (last ? '└─ ' : '├─ ') + `${f.name}  [${f.format || '?'}] ${fmtSize(f.size)}`);
      const kids = (byParent.get(f.id) || []).filter(k => !seen.has(k.id));
      kids.forEach((k, i) => walk(k, prefix + (last ? '   ' : '│  '), i === kids.length - 1));
    }
    const roots = byParent.get('root') || [];
    roots.forEach((f, i) => walk(f, '', i === roots.length - 1));
    for (const f of files) if (!seen.has(f.id)) walk(f, '', false);
    const maxDepth = Math.max(...files.map(f => f.depth || 0));
    return `<div class="section"><h3>递归树 · ${files.length} 个文件 · 最大深度 ${maxDepth}</h3><pre class="tree">${esc(lines.join('\n'))}</pre></div>`;
  }

  function renderAudio(r) {
    const a = r.audio;
    if (!a) return '';
    if (a.format === 'WAV') {
      const f = a.parsed && a.parsed.fmt;
      const info = (a.parsed && a.parsed.info) || [];
      const morse = a.morse && a.morse.text ? `<div class="flagbox">Morse: ${esc(a.morse.text)}</div>` : '';
      return `<div class="section"><h3>音频 · WAV</h3><div class="audio">
        <div class="kv">
          <div class="k">PCM</div><div class="v">${f ? `${f.channels} ch · ${f.sampleRate} Hz · ${f.bits} bit` : '无法解码'}</div>
          <div class="k">时长</div><div class="v">${a.duration ? a.duration.toFixed(3) + ' s' : '—'}</div>
          <div class="k">chunks</div><div class="v">${a.parsed ? a.parsed.chunks.length : 0} 个 · data ${a.parsed ? a.parsed.dataChunks.length : 0} 个${a.parsed && a.parsed.trailing ? ' · 有尾挂' : ''}</div>
          ${info.length ? `<div class="k">INFO</div><div class="v">${esc(info.slice(0, 8).map(x => x.id + '=' + x.text).join(' · '))}</div>` : ''}
        </div>
        ${morse}
        <div class="row"><audio id="a-play" controls preload="none"></audio><span class="cp-note">原文件播放（本地 Blob）</span></div>
        ${a.pcm ? `<div class="row" style="margin-top:8px">
          <span>频谱 FFT</span><select id="a-fft"><option value="512">512</option><option value="1024" selected>1024</option><option value="2048">2048</option></select>
          <button class="mini" id="a-redraw">重绘</button><button class="mini" id="a-spec-dl">下载频谱 PNG</button><span id="a-spec-note" class="mono" style="margin-left:auto"></span>
        </div><canvas id="a-wave" class="wave" width="1200" height="120"></canvas>
        <canvas id="a-spec" class="spec" width="1" height="1"></canvas>` : '<div class="cp-note">当前格式只解析元数据，不做波形/频谱。</div>'}
        ${a.pcm?.channels === 2 ? `<details id="xy-panel" class="xy-panel"><summary>XY 示波器</summary>
          <div class="row">
            <label>起点（秒） <input id="xy-start" type="number" min="0" step="0.01" value="0"></label>
            <label>时间窗 <select id="xy-window"><option value="0">剩余时长</option><option value="0.1">0.1 秒</option><option value="0.5">0.5 秒</option><option value="1">1 秒</option><option value="5">5 秒</option></select></label>
            <label>增益 <select id="xy-gain"><option>1</option><option>2</option><option>4</option><option>8</option></select></label>
            <button class="mini" id="xy-dl" type="button" disabled>下载 PNG</button>
          </div>
          <canvas id="xy-canvas" width="480" height="480" aria-label="左声道 X、右声道 Y 示波器"></canvas>
          <div class="codecnote" id="xy-note" role="status"></div>
        </details>` : ''}
      </div></div>`;
    }
    if (a.format === 'MP3') {
      const tags = (a.tags || []).slice(0, 16);
      const v1 = a.id3v1;
      const rows = tags.map(t => `<div class="kv"><div class="k">${esc(t.id)}</div><div class="v">${esc([t.desc, t.value].filter(Boolean).join(' / '))}</div></div>`).join('');
      const apic = (a.tag && a.tag.frames ? a.tag.frames.filter(f => f.id === 'APIC').length : 0);
      return `<div class="section"><h3>音频 · MP3</h3><div class="audio">
        <div class="kv">
          <div class="k">ID3</div><div class="v">${a.tag ? `v2.${a.tag.version} · ${a.tag.frames.length} 帧 · APIC ${apic}` : '无 ID3v2'}</div>
          <div class="k">数据区</div><div class="v">${a.audioBytes} 字节</div>
        </div>
        <div class="row"><audio id="a-play" controls preload="none"></audio><span class="cp-note">原文件播放（本地 Blob）</span></div>
        ${a.frames ? `<div class="kv"><div class="k">帧表</div><div class="v">${a.frames} 帧${a.xing && a.xing.encoder ? ' · ' + esc(a.xing.encoder) : ''}</div></div>` : ''}
        <div class="row" style="margin-top:8px">
          <span>频谱 FFT</span><select id="a-fft"><option value="512">512</option><option value="1024" selected>1024</option><option value="2048">2048</option></select>
          <button class="mini" id="a-redraw">重绘</button><button class="mini" id="a-spec-dl">下载频谱 PNG</button><span id="a-spec-note" class="mono" style="margin-left:auto">浏览器解码中…</span>
        </div>
        <canvas id="a-wave" class="wave" width="1200" height="120"></canvas>
        <canvas id="a-spec" class="spec" width="1" height="1"></canvas>
        ${rows}
        ${v1 ? `<div class="kv"><div class="k">ID3v1</div><div class="v">${esc([v1.title, v1.artist, v1.album, v1.year, v1.comment].filter(Boolean).join(' · '))}</div></div>` : ''}
      </div></div>`;
    }
    return '';
  }

  function renderPCAP(r) {
    const p = r.pcap;
    if (!p) return '';
    const streams = (p.streams || []).slice(0, 20);
    const rows = streams.map(s => {
      const mark = [s.flag ? 'FLAG' : '', s.http ? 'HTTP' : ''].filter(Boolean).join(' ');
      return `<tr>
        <td class="mono">${esc(s.src)}:${s.sport} → ${esc(s.dst)}:${s.dport}</td>
        <td>${s.bytes}</td><td>${s.packets}</td>
        <td class="mono">${s.ttlMin == null ? '' : s.ttlMin + (s.ttlMax !== s.ttlMin ? '..' + s.ttlMax : '')}</td>
        <td>${mark ? `<span class="badge ${s.flag ? 'warn' : ''}">${mark}</span>` : ''}${s.gaps ? ' gaps' : ''}</td>
        <td class="mono">${esc((s.preview || '').slice(0, 120))}</td>
      </tr>`;
    }).join('');
    const udpRows = (p.udp || []).slice(0, 20).map(u => `<tr>
      <td class="mono">${esc(u.src)}:${u.sport} → ${esc(u.dst)}:${u.dport}</td>
      <td>${u.bytes}</td>
      <td>${u.flag ? '<span class="badge warn">FLAG</span>' : ''}</td>
      <td class="mono">${esc((u.preview || '').slice(0, 120))}</td>
    </tr>`).join('');
    const ttl = (p.ttlAnomalies || []).slice(0, 12).map(x => `<tr><td class="mono">${esc(x.flow)}</td><td>${x.min}</td><td>${x.max}</td><td>${x.count}</td><td class="mono">${esc((x.values || []).join('/'))}</td></tr>`).join('');
    const dns = (p.dns || []).slice(0, 30).map(x => `<div><code>${esc(x.name)}</code> <span class="cp-note">type ${x.type} · ${x.proto}</span></div>`).join('');
    const http = (p.http || []).slice(0, 30).map(x => `<div><code>${esc(x.kind === 'request' ? x.method + ' ' + x.path : 'HTTP ' + x.status)}</code> <span class="cp-note">${esc(x.host || x.src + ':' + x.sport + ' → ' + x.dst + ':' + x.dport)}</span></div>`).join('');
    const conv = (p.conversations || []).slice(0, 12).map(x => `<div><code>${esc(x.a)} ↔ ${esc(x.b)}</code> <span class="cp-note">${x.packets} 包 · ${x.bytes} 字节 · TTL ${x.ttlMin == null ? '—' : x.ttlMin + '..' + x.ttlMax}</span></div>`).join('');
    return `<div class="section"><h3>PCAP · ${esc((p.format || '').toUpperCase())}</h3><div class="pcap">
      <div class="kv">
        <div class="k">包/字节</div><div class="v">${p.packets} 包 · ${p.bytes} 字节 · linktype ${esc((p.linkTypes || []).join(','))}</div>
        <div class="k">TCP/其他</div><div class="v">${(p.streams || []).length} 条流 · ${(p.dns || []).length} DNS · ${(p.http || []).length} HTTP · ${(p.ttlAnomalies || []).length} TTL 异常</div>
        ${p.trailer ? `<div class="k">尾挂</div><div class="v">${p.trailer} 字节</div>` : ''}
      </div>
      ${rows ? `<div class="pcap-table"><table><thead><tr><th>TCP 流</th><th>字节</th><th>包</th><th>TTL</th><th>标记</th><th>预览</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<div class="cp-note">没有可展示的 TCP 载荷。</div>'}
      ${udpRows ? `<div class="pcap-sub"><b>UDP 载荷（Top 20）</b><div class="pcap-table"><table><thead><tr><th>UDP</th><th>字节</th><th>标记</th><th>预览</th></tr></thead><tbody>${udpRows}</tbody></table></div></div>` : ''}
      ${ttl ? `<div class="pcap-sub"><b>TTL 异常</b><div class="pcap-table"><table><thead><tr><th>方向</th><th>min</th><th>max</th><th>包</th><th>值</th></tr></thead><tbody>${ttl}</tbody></table></div></div>` : ''}
      ${dns ? `<div class="pcap-sub"><b>DNS 查询</b>${dns}</div>` : ''}
      ${http ? `<div class="pcap-sub"><b>HTTP</b>${http}</div>` : ''}
      ${conv ? `<details class="pcap-sub"><summary>会话（Top 12）</summary>${conv}</details>` : ''}
      ${(p.warnings || []).length ? `<details class="pcap-sub"><summary>解析告警</summary><pre class="cp-stdout">${esc(p.warnings.join('\n'))}</pre></details>` : ''}
    </div></div>`;
  }

  function layerName(l) {
    return { L0: 'L0 身份', L1: 'L1 结构', L2: 'L2 压缩流', L3: 'L3 元数据', L4: 'L4 像素', L5: 'L5 视觉' }[l] || l;
  }

  function renderFindings(r) {
    if (!r.findings.length) {
      return `<div class="section"><h3>发现</h3><div class="finding"><div class="detail">没有发现明显异常。试试勾选“深度扫描”，或人工看位平面。</div></div></div>`;
    }
    const items = r.findings.map((f, i) => {
      const cls = f.confidence >= 0.85 ? 'hi' : f.confidence >= 0.5 ? 'mid' : '';
      const label = f.offset == null ? '' : '0x' + f.offset.toString(16);
      const link = Number.isSafeInteger(f.offset) && f.offset >= 0 && !f.depth && (!f.file || f.file === r.name) && f.offset < state.bytes?.length;
      const off = !label ? '' : `<span>偏移 ${link ? `<button class="mini hex-offset" type="button" data-hex-offset="${f.offset}">${label}</button>` : `<code>${esc(label)}</code>`}</span>`;
      const decl = f.declared ? `<span>声明 <code>${esc(f.declared)}</code></span>` : '';
      const act = f.actual ? `<span>实际 <code>${esc(f.actual)}</code></span>` : '';
      const file = f.file && f.depth ? `<span>来源 <code>${esc(f.file)}</code></span>` : '';
      const payloadBtn = f.payload && f.payload.bytes
        ? `<button class="mini" data-dl="${i}">下载载荷</button>` : '';
      const repairBtn = f.repair && f.repair.bytes
        ? `<button class="mini primary" data-repair="${i}">修复并分析</button>` : '';
      const crackBtn = f.crack && f.type === 'zip_entry'
        ? `<button class="mini primary" data-crack-entry="${i}">去爆破</button>` : '';
      const reBtn = f.re
        ? `<button class="mini primary" data-re-open="${i}">逆向分析</button>` : '';
      const prev = f.preview ? `<pre>${esc(f.preview)}</pre>` : '';
      const detail = f.detail ? `<div class="detail">${esc(f.detail)}</div>` : '';
      const recipe = f.recipe ? `<pre>复现：${esc(f.recipe)}</pre>` : '';
      return `<div class="finding ${cls}" data-layer="${f.layer}" data-confidence="${f.confidence}">
        <div class="head">
          <span class="badge">${layerName(f.layer)}</span>
          <span class="t">${esc(f.title)}</span>
          <span class="conf">置信度 ${(f.confidence * 100).toFixed(0)}%</span>
        </div>
        <div class="meta">${off}${decl}${act}${file}</div>
        ${detail}${prev}${recipe}
        ${payloadBtn || repairBtn || crackBtn || reBtn ? `<div class="actions">${payloadBtn}${repairBtn}${crackBtn}${reBtn}</div>` : ''}
      </div>`;
    }).join('');
    return `<div class="section"><h3>发现 · ${r.findings.length}</h3>${items}</div>`;
  }

  function renderArtifacts(r) {
    if (!r.artifacts.length) return '';
    const cards = r.artifacts.map((a, i) => {
      let thumb = '<div style="color:var(--muted);font-size:12px">无预览</div>';
      if (a.image) thumb = `<canvas data-art="${i}" width="1" height="1"></canvas>`;
      else if (a.bytes && isImageBytes(a.bytes)) thumb = `<img data-art="${i}" alt="">`;
      const alt = a.bytes ? M.alternateName(a.name, a.bytes) : '';
      const actionable = a.bytes?.length || a.image;
      return `<div class="art">
        <div class="thumb">${thumb}</div>
        <div class="body">
          <div class="n">${esc(a.name)}</div>
          <div class="m">${a.bytes ? fmtSize(a.bytes.length) : ''} ${esc(a.note || '')}</div>
          <div class="actions" style="margin-top:6px">
            ${actionable ? `<button class="mini" data-adl="${i}">下载</button>
              <button class="mini" data-adl="${i}" data-art-action="analyze">直接分析</button>
              <button class="mini" data-adl="${i}" data-art-action="both">下载并分析</button>` : ''}
            ${alt ? `<button class="mini" data-adl="${i}" data-adl-as="${esc(alt)}">另存 .${esc(alt.split('.').pop())}</button>` : ''}
          </div>
        </div>
      </div>`;
    }).join('');
    return `<div class="section"><h3>产物 · ${r.artifacts.length}</h3><div class="artifacts">${cards}</div></div>`;
  }

  async function actOnArtifact(artifact, action, alternate) {
    if (state.busy || !artifact) return;
    const parent = activeAnalysis();
    let bytes = artifact.bytes;
    let name = alternate || artifact.name || 'artifact.bin';
    const cached = branchBySource.get(artifact);
    if (cached?.parent === parent && action === 'analyze') { showBranchItem(cached); return; }
    if (artifact.image && (!bytes?.length || (action !== 'download' && !isImageBytes(bytes)))) {
      name = /\.png$/i.test(name) ? name : name + '.png';
      const { width, height, channels } = artifact.image;
      if (width * height > 4000000) return branchError('图片产物超过 400 万像素，无法导出');
      const my = ++analyzeSeq;
      setAnalysisRunning(true);
      setStatus(`<span class="spinner"></span>正在生成 ${esc(name)}…`);
      try {
        bytes = cached?.bytes || await submitWorker(ensureWorker(), { kind: 'image-artifact', image: { width, height, channels } }, () => M.encodeImagePNG({ width, height, channels }), 12000);
        if (my !== analyzeSeq) return;
        setStatus(`已生成 ${esc(name)}`);
      } catch (e) {
        if (my === analyzeSeq) branchError('图片导出失败：' + (e.message || e));
        return;
      } finally {
        if (my === analyzeSeq) setAnalysisRunning(false);
      }
    }
    if (!bytes?.length) return;
    if (action !== 'analyze') dl(name, bytes);
    if (action !== 'download') openBranch(bytes, name, parent, artifact);
  }

  function isImageBytes(b) {
    if (!b || b.length < 4) return false;
    return (b[0] === 0x89 && b[1] === 0x50) || (b[0] === 0xFF && b[1] === 0xD8) || (b[0] === 0x47 && b[1] === 0x49) || (b[0] === 0x42 && b[1] === 0x4D);
  }

  function openHexViewer(startOffset = 0) {
    const bytes = state.bytes, parent = activeAnalysis();
    if (!bytes?.length || !parent?.result) return;
    const pageSize = 256, columns = 16;
    const offsetLabel = n => '0x' + n.toString(16);
    const dialog = document.createElement('dialog');
    dialog.className = 'hex-dialog';
    dialog.setAttribute('aria-labelledby', 'hex-title');
    dialog.innerHTML = `<header class="lsb-head"><h2 id="hex-title">Hex 查看器</h2><button class="mini" type="button" id="hex-close">关闭</button></header>
      <p class="lsb-source mono">${esc(parent.name)} · ${fmtSize(bytes.length)}</p>
      <div class="hex-controls">
        <form id="hex-nav"><button type="button" class="mini" id="hex-prev" aria-label="前一页">‹</button>
          <button type="button" class="mini" id="hex-next" aria-label="后一页">›</button>
          <label>偏移 <input id="hex-go" type="text" maxlength="24" spellcheck="false" autofocus></label>
          <button class="mini" type="submit">跳转</button></form>
        <form id="hex-search"><select id="hex-mode" aria-label="搜索格式"><option>Hex</option><option>ASCII</option></select>
          <input id="hex-query" type="search" maxlength="768" aria-label="搜索字节" placeholder="89 50 4e 47" spellcheck="false">
          <button class="mini" type="submit" id="hex-find">查找下一个</button></form>
      </div>
      <div class="hex-scroll"><table class="hex-table" aria-label="文件字节"><thead><tr><th>偏移</th>
        ${Array.from({ length: columns }, (_, i) => `<th scope="col">${i.toString(16).toUpperCase()}</th>`).join('')}
        <th>ASCII</th></tr></thead><tbody id="hex-rows"></tbody></table></div>
      <div class="hex-controls">
        <label>起点 <input id="hex-start" type="text" maxlength="24" spellcheck="false"></label>
        <label>终点（不含） <input id="hex-end" type="text" maxlength="24" spellcheck="false"></label>
        <button class="mini" type="button" id="hex-save">下载选区</button>
        <button class="mini" type="button" id="hex-branch">分析选区</button>
        <span class="mono" id="hex-size"></span>
      </div><p class="mono hex-status" id="hex-status" role="status"></p>`;
    const q = id => $('#' + id, dialog);
    const start = q('hex-start'), end = q('hex-end'), go = q('hex-go'), status = q('hex-status');
    const rows = q('hex-rows'), find = q('hex-find'), mode = q('hex-mode'), query = q('hex-query');
    const save = q('hex-save'), branch = q('hex-branch'), prev = q('hex-prev'), next = q('hex-next');
    const gen = renderSeq;
    let cursor = startOffset, anchor = startOffset, lastSearch = null;
    const page = () => Math.floor(cursor / pageSize) * pageSize;
    const range = () => {
      const from = M.readByteOffset(start.value), to = M.readByteOffset(end.value);
      return from !== null && to !== null && from < to && to <= bytes.length ? { from, to } : null;
    };
    function showRange() {
      const selected = range();
      const size = selected ? selected.to - selected.from : 0;
      q('hex-size').textContent = size ? `选中 ${fmtSize(size)}` : '选区无效';
      save.disabled = !selected;
      branch.disabled = !selected || size > MAX_BRANCH_INPUT;
      for (const cell of $$('[data-hex-byte]', rows)) {
        const i = Number(cell.dataset.hexByte);
        cell.classList.toggle('selected', !!selected && i >= selected.from && i < selected.to);
        if (i === cursor) cell.setAttribute('aria-current', 'true');
        else cell.removeAttribute('aria-current');
      }
    }
    function select(from, to) {
      start.value = offsetLabel(from);
      end.value = offsetLabel(to);
      showRange();
    }
    function display(offset) {
      cursor = offset;
      go.value = offsetLabel(offset);
      const base = page();
      const lines = [];
      for (let i = base; i < Math.min(bytes.length, base + pageSize); i += columns) {
        const part = bytes.subarray(i, i + columns);
        const cells = Array.from(part, (b, j) => `<td><button type="button" data-hex-byte="${i + j}" tabindex="-1" title="${offsetLabel(i + j)}">${M.hex(b)}</button></td>`);
        while (cells.length < columns) cells.push('<td></td>');
        const printable = Array.from(part, b => b >= 32 && b <= 126 ? String.fromCharCode(b) : '·').join('');
        lines.push(`<tr><th scope="row">${offsetLabel(i)}</th>${cells.join('')}<td class="hex-ascii">${esc(printable)}</td></tr>`);
      }
      rows.innerHTML = lines.join('');
      prev.disabled = base === 0;
      next.disabled = base + pageSize >= bytes.length;
      showRange();
    }
    q('hex-close').addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => dialog.remove());
    q('hex-nav').addEventListener('submit', e => {
      e.preventDefault();
      const offset = M.readByteOffset(go.value);
      if (offset === null || offset >= bytes.length) { status.textContent = '请输入文件内的十进制或 0x 十六进制偏移。'; return; }
      status.textContent = '';
      lastSearch = null;
      display(offset);
    });
    prev.addEventListener('click', () => { lastSearch = null; display(page() - pageSize); });
    next.addEventListener('click', () => { lastSearch = null; display(page() + pageSize); });
    rows.addEventListener('click', e => {
      const cell = e.target.closest('[data-hex-byte]');
      if (!cell) return;
      cursor = Number(cell.dataset.hexByte);
      go.value = offsetLabel(cursor);
      if (!e.shiftKey) anchor = cursor;
      select(Math.min(anchor, cursor), Math.max(anchor, cursor) + 1);
      lastSearch = null;
    });
    start.addEventListener('input', showRange);
    end.addEventListener('input', showRange);
    const clearSearch = () => { lastSearch = null; status.textContent = ''; };
    query.addEventListener('input', clearSearch);
    mode.addEventListener('change', () => { clearSearch(); query.placeholder = mode.value === 'Hex' ? '89 50 4e 47' : 'PNG'; });
    q('hex-search').addEventListener('submit', async e => {
      e.preventDefault();
      if (find.disabled) return;
      const type = mode.value, value = query.value;
      let needle;
      if (type === 'Hex') {
        const compact = value.replace(/\s/g, '');
        if (!/^(?:[0-9a-f]{2}){1,256}$/i.test(compact)) { status.textContent = 'Hex 搜索请输入 1–256 个完整字节。'; return; }
        needle = M.hexDecode(compact);
      } else {
        if (!/^[\x20-\x7e]{1,256}$/.test(value)) { status.textContent = 'ASCII 搜索请输入 1–256 个可打印字符。'; return; }
        needle = new TextEncoder().encode(value);
      }
      if (bytes.length > M.MAX_BYTE_SEARCH) { status.textContent = '超过 64 MiB 搜索上限。可按偏移查看或切出一段后再搜索。'; return; }
      const from = lastSearch?.type === type && lastSearch.value === value ? lastSearch.pos + 1 : cursor;
      const previous = lastSearch?.type === type && lastSearch.value === value ? lastSearch.pos : null;
      find.disabled = true;
      status.textContent = '搜索中…';
      try {
        const { pos, wrapped } = await submitWithAsset('hex-search', bytes,
          b => b.byteLength === b.buffer.byteLength ? b : b.slice(), { needle, start: from }, 8000, () => {
            let at = M.findByteSequence(bytes, needle, from);
            const didWrap = at < 0 && from > 0;
            if (didWrap) at = M.findByteSequence(bytes, needle, 0, Math.min(bytes.length, from + needle.length - 1));
            return { pos: at, wrapped: didWrap };
          });
        if (!dialog.open || gen !== renderSeq || query.value !== value || mode.value !== type) return;
        if (pos < 0) { status.textContent = '未找到匹配字节。'; return; }
        if (wrapped && pos === previous) { status.textContent = '没有更多匹配。'; return; }
        lastSearch = { type, value, pos };
        anchor = pos;
        display(pos);
        select(pos, pos + needle.length);
        status.textContent = `匹配 ${offsetLabel(pos)}${wrapped ? '（已从文件开头续搜）' : ''}`;
      } catch (error) {
        if (dialog.open) status.textContent = error.message || String(error);
      } finally {
        find.disabled = false;
      }
    });
    const cut = analyze => {
      const selected = range();
      if (!selected || gen !== renderSeq || (analyze && state.busy)) return;
      const { from, to } = selected;
      const name = `slice-${offsetLabel(from)}-${offsetLabel(to)}.bin`;
      if (analyze && to - from <= MAX_BRANCH_INPUT) {
        dialog.close();
        openBranch(bytes.slice(from, to), name, parent);
      } else if (!analyze && dl(name, bytes.subarray(from, to))) {
        status.textContent = `已发起下载 ${name}`;
      }
    };
    save.addEventListener('click', () => cut(false));
    branch.addEventListener('click', () => cut(true));
    select(cursor, cursor + 1);
    display(cursor);
    document.body.appendChild(dialog);
    dialog.showModal();
  }

  function openLsbDialog(entry) {
    const { image } = entry;
    const keys = ['R', 'G', 'B', 'A'].filter(k => image.channels[k]);
    const orders = ['RGB', 'RBG', 'GRB', 'GBR', 'BRG', 'BGR'];
    const dialog = document.createElement('dialog');
    dialog.className = 'lsb-dialog';
    dialog.setAttribute('aria-labelledby', 'lsb-title');
    const rows = keys.map(k => `<tr><th scope="row" class="lsb-ch-${k}">${k}</th>
      <td><input type="checkbox" data-lsb-all="${k}" aria-label="${k} 通道全选"></td>
      ${Array.from({ length: 8 }, (_, i) => `<td><input type="checkbox" data-lsb-channel="${k}" value="${7 - i}" aria-label="${k} bit ${7 - i}" ${k !== 'A' && i === 7 ? 'checked' : ''}></td>`).join('')}</tr>`).join('');
    dialog.innerHTML = `<header class="lsb-head"><h2 id="lsb-title">LSB 组合提取</h2><button class="mini" type="button" data-lsb-close autofocus>关闭</button></header>
      <p class="lsb-source mono">${esc(entry.name)} · ${image.width} × ${image.height}</p>
      <form>
        <fieldset class="lsb-controls" aria-label="提取参数">
          <table class="lsb-bits"><thead><tr><th scope="col">通道</th><th scope="col">全选</th>
            ${Array.from({ length: 8 }, (_, i) => `<th scope="col">${7 - i}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table>
          <div class="lsb-options">
            <label>读取方向 <select name="order"><option value="row">逐行</option><option value="col">逐列</option></select></label>
            <label>字节打包 <select name="packing"><option value="msb">MSB 优先</option><option value="lsb">LSB 优先</option></select></label>
            <label>RGB 顺序 <select name="channels">${orders.map(o => `<option>${o}</option>`).join('')}</select></label>
            ${keys.includes('A') ? '<label>Alpha 位置 <select name="alpha"><option value="last">末尾</option><option value="first">开头</option></select></label>' : ''}
            ${keys.some(k => image.channels[k] instanceof Uint16Array) ? '<label>16 位通道 <select name="byte"><option value="low">低字节</option><option value="high">高字节</option></select></label>' : ''}
          </div>
        </fieldset>
        <div class="lsb-preview" aria-label="提取预览"><div><b>UTF-8</b><pre data-lsb-text>点击「预览」读取开头字节。</pre></div>
          <div><b>Hex</b><pre data-lsb-hex></pre></div></div>
        <div class="lsb-actions"><button class="btn mini" type="submit">预览</button>
          <button class="mini" type="button" data-lsb-action="text">导出文本</button>
          <button class="mini" type="button" data-lsb-action="binary">导出二进制</button>
          <button class="mini" type="button" data-lsb-action="analyze">继续分析</button>
          <span class="mono" role="status" data-lsb-status></span></div>
      </form>`;
    const form = $('form', dialog);
    const status = $('[data-lsb-status]', dialog);
    const text = $('[data-lsb-text]', dialog), hex = $('[data-lsb-hex]', dialog);
    const close = $('[data-lsb-close]', dialog);
    const bitControls = key => $$(`[data-lsb-channel="${key}"]`, dialog);
    const allControls = $$('[data-lsb-all]', dialog);
    const gen = renderSeq;
    let busy = false;
    close.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => dialog.remove());
    form.addEventListener('change', e => {
      if (e.target.dataset.lsbAll) {
        for (const bit of bitControls(e.target.dataset.lsbAll)) bit.checked = e.target.checked;
      }
      for (const all of allControls) {
        const bits = bitControls(all.dataset.lsbAll);
        const selected = bits.filter(b => b.checked).length;
        all.checked = selected === bits.length;
        all.indeterminate = selected > 0 && selected < bits.length;
      }
      text.textContent = '点击「预览」更新结果。';
      hex.textContent = status.textContent = '';
    });
    const run = async action => {
      if (busy || gen !== renderSeq) return;
      if (action === 'analyze' && state.busy) { status.textContent = '请等当前分析结束。'; return; }
      if (image.width * image.height > 8000000) { status.textContent = '图片超过 800 万像素。'; return; }
      const params = new FormData(form);
      let rgb = params.get('channels');
      rgb = params.get('alpha') === 'first' ? 'A' + rgb : rgb + 'A';
      const channels = Array.from(rgb).filter(k => keys.includes(k)).map(k => ({
        key: k + (params.get('byte') === 'high' && image.channels[k] instanceof Uint16Array ? 'hi' : ''),
        bits: bitControls(k).filter(b => b.checked).map(b => Number(b.value))
      })).filter(c => c.bits.length);
      if (!channels.length) { status.textContent = '至少勾选一个位平面。'; return; }
      const preview = action === 'preview';
      busy = true;
      const controls = $$('fieldset, button', form);
      controls.forEach(el => { el.disabled = true; });
      status.textContent = '正在提取…';
      try {
        const options = { channels, order: params.get('order'), packing: params.get('packing'), preview };
        const result = await submitWithAsset('lsb', image, ({ width, height, channels }) => ({ width, height, channels }),
          { options, text: action === 'text' }, 12000, () => {
            const out = M.extractSelectedBits(image, options);
            if (action === 'text') out.text = new Blob([new TextDecoder().decode(out.bytes)], { type: 'text/plain;charset=utf-8' });
            return out;
          });
        if (!dialog.open || gen !== renderSeq) return;
        const { bytes, totalBytes } = result;
        if (!bytes.length) { status.textContent = '所选位不足一个完整字节。'; return; }
        const name = `lsb-${channels.map(c => `${c.key}${c.bits.join('')}`).join('-')}-${options.order}-${options.packing}`;
        status.textContent = preview && bytes.length < totalBytes ? `前 ${fmtSize(bytes.length)} / ${fmtSize(totalBytes)}` : fmtSize(totalBytes);
        if (preview) {
          text.textContent = new TextDecoder().decode(bytes).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '·');
          const lines = [];
          for (let i = 0; i < bytes.length; i += 16) {
            lines.push(`${i.toString(16).padStart(4, '0')}   ${Array.from(bytes.subarray(i, i + 16), b => b.toString(16).padStart(2, '0')).join(' ')}`);
          }
          hex.textContent = lines.join('\n');
        } else if (action === 'analyze') {
          dialog.close();
          openBranch(bytes, name + '.bin', activeAnalysis());
        } else if (action === 'text') {
          dl(name + '.txt', result.text);
        } else {
          dl(name + '.bin', bytes);
        }
      } catch (e) {
        if (dialog.open) status.textContent = e.message || String(e);
      } finally {
        busy = false;
        controls.forEach(el => { el.disabled = false; });
      }
    };
    form.addEventListener('submit', e => { e.preventDefault(); run('preview'); });
    for (const button of $$('[data-lsb-action]', dialog)) button.addEventListener('click', () => run(button.dataset.lsbAction));
    form.dispatchEvent(new Event('change'));
    document.body.appendChild(dialog);
    dialog.showModal();
  }

  function renderViewer(r) {
    const imgs = (r.images || []).filter(x => x.image && x.image.channels && x.image.width > 0 && x.image.height > 0);
    if (!imgs.length) return '';
    const opts = imgs.map((x, i) => `<option value="${i}">${esc(x.name)} · ${x.image.width}x${x.image.height}</option>`).join('');
    return `<div class="section"><h3>位平面查看器</h3>
      <div class="viewer">
        <div class="row">
          <span>图</span><select id="v-img">${opts}</select>
          <span>通道</span><select id="v-ch"></select>
          <span>位</span><select id="v-bit"></select>
          <label class="opt"><input type="checkbox" id="v-inv"> 反色</label>
          <label class="opt"><input type="checkbox" id="v-rgb-opaque"> RGB（忽略透明度）</label>
          <button class="mini" id="v-ref">重绘</button>
          <button class="mini" id="v-lsb">选择组合</button>
        </div>
        <div class="row" style="margin-top:8px">
          <button class="mini" id="v-zout">−</button><span id="v-zoom" class="mono">100%</span><button class="mini" id="v-zin">+</button>
          <button class="mini" id="v-fit">适应</button><button class="mini" id="v-1">1:1</button>
          <span id="v-px" class="mono" style="margin-left:auto"></span>
        </div>
        <div class="vp" id="v-vp"><canvas id="v-canvas"></canvas></div>
      </div>
    </div>`;
  }

  function imagePool() {
    const pool = [], seen = new Set();
    const push = (im, label) => {
      if (!im || !im.image || !im.image.channels || !(im.image.width > 0) || !(im.image.height > 0) || seen.has(im.image)) return;
      seen.add(im.image);
      pool.push({ label, image: im.image });
    };
    for (const it of state.items) {
      if (!it.result) continue;
      for (const im of it.result.images || []) push(im, `${it.name} · ${im.name}`);
    }
    if (state.result) for (const im of state.result.images || []) push(im, im.name);
    return pool;
  }

  function renderDiff() {
    const pool = imagePool();
    if (pool.length < 2) return '';
    // 默认挑一对同尺寸的图；没有就交给用户在面板里看到尺寸不符的提示
    let defA = 0, defB = 1;
    outer: for (let i = 0; i < pool.length; i++) {
      for (let j = i + 1; j < pool.length; j++) {
        if (pool[i].image.width === pool[j].image.width && pool[i].image.height === pool[j].image.height) {
          defA = i; defB = j; break outer;
        }
      }
    }
    const make = sel => pool.map((p, i) => `<option value="${i}"${i === sel ? ' selected' : ''}>${esc(p.label)} · ${p.image.width}x${p.image.height}</option>`).join('');
    const modes = Object.keys(M.DIFF_MODES || {}).map(k => `<option value="${k}">${esc(M.DIFF_MODES[k].label)}</option>`).join('');
    return `<div class="section"><h3>双图对比</h3>
      <div class="diff">
        <div class="row">
          <select id="d-a">${make(defA)}</select><span>vs</span><select id="d-b">${make(defB)}</select>
          <select id="d-mode">${modes}</select>
          <button class="mini" id="d-save">下载 PNG</button>
          <span id="d-note" class="diff-note"></span>
        </div>
        <div class="vp"><canvas id="d-canvas"></canvas></div>
      </div>
    </div>`;
  }

  function renderTools() {
    const c = state.companion;
    const connected = !!c.status;
    const tools = connected && c.status.tools && typeof c.status.tools === 'object' ? Object.values(c.status.tools) : [];
    const ok = tools.filter(x => x && x.ok).length;
    return `<div class="section"><h3>外部工具</h3>
      <div class="tools">
        <div class="cp-head">
          <span class="cp-dot${connected ? ' on' : ''}"></span>
          <span id="cp-state">${connected ? `已连接 · v${esc(c.status.version || '?')} · ${ok}/${tools.length} 工具` : '未连接（可选）'}</span>
          <input id="cp-url" class="cp-in" value="${esc(c.url)}" placeholder="http://127.0.0.1:8765" autocomplete="off" spellcheck="false">
          <input id="cp-token" class="cp-in" type="password" value="${esc(c.token)}" placeholder="companion token" autocomplete="off" spellcheck="false">
          <button class="mini" id="cp-connect">${connected ? '重新连接' : '连接'}</button>
          <button class="mini" id="cp-disconnect" style="${connected ? '' : 'display:none'}">断开</button>
        </div>
        <div id="cp-body">${renderCompanionBody()}</div>
      </div>
    </div>`;
  }

  function renderCompanionBody() {
    const c = state.companion;
    const err = c.error ? `<div class="cp-error">${esc(c.error)}</div>` : '';
    if (!c.status) return err + renderManualCommands(false);
    const st = c.status;
    const toolMap = st.tools && typeof st.tools === 'object' ? st.tools : {};
    const chips = Object.entries(toolMap).map(([name, v]) =>
      `<span class="cp-chip ${v && v.ok ? 'ok' : 'bad'}" title="${esc(v && v.path || '')}">${esc(name)} ${v && v.ok ? '✓' : '✗'}</span>`).join('');
    const actions = (Array.isArray(st.actions) ? st.actions : []).map(renderToolAction).join('');
    return `${err}<div class="cp-tools">${chips}</div><div class="cp-actions">${actions}</div><div id="cp-output">${renderCompanionOutput()}</div>${renderManualCommands(true)}`;
  }

  function renderToolAction(a) {
    a = a || {};
    const st = state.companion.status || {};
    const toolMap = st.tools && typeof st.tools === 'object' ? st.tools : {};
    const tool = toolMap[a.tool] || {};
    // builtin = companion 自带的纯 Python 动作，不依赖外部程序，永远可用
    const toolOk = a.tool === 'builtin' ? true : !!tool.ok;
    const disabled = !toolOk || state.companion.busy;
    const fields = (Array.isArray(a.fields) ? a.fields : []).map(f => {
      f = f || {};
      if (f.type === 'select') {
        const opts = (Array.isArray(f.options) ? f.options : []).map(o => `<option value="${esc(o)}"${o === f.default ? ' selected' : ''}>${esc(o)}</option>`).join('');
        return `<label class="cp-field">${esc(f.label)} <select data-cp-field="${esc(f.name)}">${opts}</select></label>`;
      }
      const max = Number(f.max);
      return `<label class="cp-field">${esc(f.label)} <input data-cp-field="${esc(f.name)}" type="${f.type === 'password' ? 'password' : 'text'}" value="${esc(f.default || '')}"${Number.isFinite(max) && max > 0 ? ` maxlength="${Math.floor(max)}"` : ''}></label>`;
    }).join('');
    const mode = a.mode === 'binary' ? ' · 二进制' : a.mode === 'files' ? ' · 产物' : '';
    return `<div class="cp-action" data-action="${esc(a.id)}">
      <div class="cp-at"><b>${esc(a.label)}</b><span class="cp-tool">${esc(a.tool)}${toolOk ? '' : ' · 未安装'}${mode}</span></div>
      <div class="cp-ar">${fields}<button class="mini" data-cp-run="${esc(a.id)}"${disabled ? ' disabled' : ''}>运行</button></div>
    </div>`;
  }

  function renderCompanionOutput() {
    const last = state.companion.last;
    if (!last) return '<div class="cp-empty">连接后在这里运行；不启动 companion 也可以复制手动命令。</div>';
    const arts = (Array.isArray(last.artifacts) ? last.artifacts : []).map((a, i) => {
      a = a || {};
      return `<div class="cp-art" data-cp-art="${i}">
      <div class="n">${esc(a.name)}</div><div class="m">${fmtSize(Number(a.size) || 0)}</div>
      <div class="actions"><button class="mini" data-cp-dl="${i}">下载</button><button class="mini" data-cp-analyze="${i}">分析</button></div>
      <div class="cp-inline" data-cp-inline="${i}"></div></div>`;
    }).join('');
    const outText = String(last.stdout == null ? '' : last.stdout).slice(0, 200000);
    const errText = String(last.stderr == null ? '' : last.stderr).slice(0, 50000);
    const skipped = Array.isArray(last.skipped) ? last.skipped : [];
    return `<div class="cp-out">
      <div class="cp-oh"><span class="badge">${esc(last.label || last.action)}</span><span>exit ${esc(last.exit)} · ${esc(last.duration_ms)} ms</span><code class="cp-cmd">${esc(last.command || '')}</code></div>
      ${outText ? `<pre class="cp-stdout">${esc(outText)}</pre>` : ''}
      ${errText ? `<pre class="cp-stderr">${esc(errText)}</pre>` : ''}
      ${arts ? `<div class="cp-arts">${arts}</div>` : (last.mode === 'binary' || last.mode === 'files' ? '<div class="cp-note">没有捕获到产物。</div>' : '')}
      ${skipped.length ? `<div class="cp-note">跳过：${esc(skipped.join('；'))}</div>` : ''}
      ${last.truncated && (last.truncated.stdout || last.truncated.stderr) ? '<div class="cp-note">输出已截断</div>' : ''}
    </div>`;
  }

  function renderManualCommands(compact) {
    const cmds = M.manualCommands();
    const groups = [];
    const by = new Map();
    cmds.forEach((x, i) => {
      if (!by.has(x.group)) { by.set(x.group, []); groups.push(x.group); }
      by.get(x.group).push(Object.assign({ i }, x));
    });
    const body = groups.map(g => `<div class="cp-manual-group"><div class="cp-mg">${esc(g)}</div>${by.get(g).map(x =>
      `<div class="cp-cmd-row"><div class="cp-cl">${esc(x.label)}${x.note ? `<span class="cp-note">${esc(x.note)}</span>` : ''}</div><pre>${esc(x.cmd)}</pre><button class="mini" data-cp-copy="${x.i}">复制</button></div>`).join('')}</div>`).join('');
    const hint = '<div class="cp-note">只有 <b>steghide</b> 和 <b>bkcrack</b> 必须靠外部程序；位平面/LSB、流签名递归、元数据、ZIP 结构、LZMA 解压、二维码识别都已内置，不连 companion 也能用。手动命令里的 <code>&lt;FILE&gt;</code> 换成实际路径。</div>';
    if (compact) return `<details class="cp-manual"><summary>手动命令（不连接也能用）</summary>${hint}${body}</details>`;
    return `<div class="cp-manual">${hint}${body}</div>`;
  }

  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return true; } catch (_) { /* fallback */ }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
    ta.remove();
    return ok;
  }

  function paintCompanion(gen) {
    if (gen !== renderSeq) return;
    const body = $('#cp-body');
    if (body) {
      body.innerHTML = renderCompanionBody();
      bindCompanionBody(gen);
    }
    const c = state.companion;
    const st = c.status;
    const stateEl = $('#cp-state');
    if (stateEl) {
      if (c.busy) stateEl.textContent = '运行外部工具…';
      else if (st) {
        const tools = Object.values(st.tools || {});
        stateEl.textContent = `已连接 · v${st.version || '?'} · ${tools.filter(x => x.ok).length}/${tools.length} 工具`;
      } else stateEl.textContent = '未连接（可选）';
    }
    const dot = $('.cp-dot');
    if (dot) dot.classList.toggle('on', !!st);
    const disc = $('#cp-disconnect'); if (disc) disc.style.display = st ? '' : 'none';
    const conn = $('#cp-connect'); if (conn) { conn.disabled = false; conn.textContent = st ? '重新连接' : '连接'; }
  }

  // 启动脚本刚拉起 companion 时页面可能抢在前面：重试几次再放弃
  async function autoConnect(gen) {
    const c = state.companion;
    if (!c || !c.token) return;
    for (let i = 0; i < 6; i++) {
      if (gen !== renderSeq || c.status) return;
      try {
        c.status = await M.companionStatus(c.url, c.token);
        c.last = null;
        c.error = '';
        paintCompanion(gen);
        if (webSync) webSync();
        return;
      } catch (e) {
        if (i === 5) {
          c.error = '自动连接失败（companion 可能还没启动）：' + String(e && e.message || e);
          paintCompanion(gen);
          if (webSync) webSync();
          return;
        }
        await new Promise(r => setTimeout(r, 500));
      }
    }
  }

  function bindCompanion(gen) {
    const connect = $('#cp-connect');
    if (!connect) return;
    const urlEl = $('#cp-url'), tokenEl = $('#cp-token');
    if (urlEl) urlEl.addEventListener('input', () => { state.companion.url = urlEl.value; saveCompanionPrefs(); if (webSync) webSync(); });
    if (tokenEl) tokenEl.addEventListener('input', () => { state.companion.token = tokenEl.value; saveCompanionPrefs(); if (webSync) webSync(); });
    connect.addEventListener('click', async () => {
      if (gen !== renderSeq || state.companion.busy) return;
      const c = state.companion;
      c.url = (($('#cp-url') || {}).value || c.url).trim();
      c.token = (($('#cp-token') || {}).value || '').trim();
      startHeartbeat();
      c.error = '';
      c.status = null;
      connect.disabled = true;
      const stateEl = $('#cp-state'); if (stateEl) stateEl.textContent = '连接中…';
      try {
        const status = await M.companionStatus(c.url, c.token);
        if (gen !== renderSeq) return;
        c.status = status;
        c.last = null;
      } catch (e) {
        if (gen !== renderSeq) return;
        c.error = String(e && e.message || e);
      } finally {
        if (gen === renderSeq) paintCompanion(gen);
        if (webSync) webSync();
      }
    });
    const disc = $('#cp-disconnect');
    if (disc) disc.addEventListener('click', () => {
      if (gen !== renderSeq || state.companion.busy) return;
      state.companion.status = null;
      state.companion.last = null;
      state.companion.error = '';
      paintCompanion(gen);
      if (webSync) webSync();
    });
    bindCompanionBody(gen);
    if (pendingAutoConnect) { pendingAutoConnect = false; autoConnect(gen); }
  }

  function bindCompanionBody(gen) {
    $$('[data-cp-copy]').forEach(b => b.addEventListener('click', async () => {
      if (gen !== renderSeq) return;
      const x = M.manualCommands()[parseInt(b.dataset.cpCopy, 10)];
      if (!x) return;
      const ok = await copyText(x.cmd);
      b.textContent = ok ? '已复制' : '复制失败';
      setTimeout(() => { if (b.isConnected) b.textContent = '复制'; }, 1200);
    }));
    $$('[data-cp-run]').forEach(b => b.addEventListener('click', () => runCompanionAction(b, gen)));
    $$('[data-cp-dl]').forEach(b => b.addEventListener('click', () => {
      if (gen !== renderSeq) return;
      const arts = (state.companion.last && state.companion.last.artifacts) || [];
      const a = arts[parseInt(b.dataset.cpDl, 10)];
      if (a && a.bytes) dl(a.name || 'tool-artifact.bin', a.bytes);
    }));
    $$('[data-cp-analyze]').forEach(b => b.addEventListener('click', () => {
      if (gen !== renderSeq) return;
      analyzeToolArtifact(parseInt(b.dataset.cpAnalyze, 10));
    }));
  }

  function analyzeToolArtifact(i) {
    const arts = (state.companion.last && state.companion.last.artifacts) || [];
    const a = arts[i];
    const box = document.querySelector(`[data-cp-inline="${i}"]`);
    if (!a || !a.bytes || !box) return;
    try {
      const r = M.analyze(a.bytes, a.name, { maxScanPixels: 6000000 });
      const fl = M.flags(r);
      const top = r.findings.slice(0, 4).map(f => `<li>[${(f.confidence * 100).toFixed(0)}%] ${esc(f.title)}</li>`).join('');
      box.innerHTML = `<div class="cp-inline-in">${fl.length ? `<div class="flagbox">${esc(fl[0])}</div>` : ''}<div>${esc((r.type || {}).format || '?')} · ${r.findings.length} 条发现 · ${r.artifacts.length} 个产物</div><ul>${top}</ul></div>`;
    } catch (e) {
      box.innerHTML = `<div class="cp-error">${esc(e && e.message || e)}</div>`;
    }
  }

  async function runCompanionAction(button, gen) {
    const c = state.companion;
    if (c.busy || gen !== renderSeq || !c.status) return;
    const spec = (Array.isArray(c.status.actions) ? c.status.actions : []).find(a => a && a.id === button.dataset.cpRun);
    if (!spec) return;
    const fileBytes = state.bytes;
    const fileName = state.file ? state.file.name : 'upload.bin';
    if (!fileBytes) { c.error = '没有可发送的文件'; paintCompanion(gen); return; }
    if (fileBytes.length > M.MAX_COMPANION_UPLOAD) {
      c.error = '文件超过 32MB，请改用手动命令';
      paintCompanion(gen);
      return;
    }
    const box = button.closest('.cp-action');
    const fields = {};
    if (box) $$('[data-cp-field]', box).forEach(el => { fields[el.dataset.cpField] = el.value; });
    c.busy = true;
    c.error = '';
    $$('[data-cp-run]').forEach(b => { b.disabled = true; });
    const stateEl = $('#cp-state'); if (stateEl) stateEl.textContent = `运行 ${spec.tool}…`;
    button.textContent = '运行中…';
    try {
      await new Promise(r => setTimeout(r, 20));
      if (gen !== renderSeq) return;
      const data_b64 = await M.b64encodeAsync(fileBytes, p => {
        if (gen !== renderSeq) return;
        const el = $('#cp-state');
        if (el) el.textContent = `编码 ${Math.round(p * 100)}%…`;
      }, () => gen !== renderSeq);
      if (data_b64 === null || gen !== renderSeq) return;
      const res = await M.companionRun(c.url, c.token, {
        tool: spec.tool,
        action: spec.id,
        name: fileName,
        data_b64,
        fields
      });
      if (gen !== renderSeq) return;
      for (const a of res.artifacts || []) {
        try { a.bytes = M.b64decode(a.b64 || ''); } catch (_) { a.bytes = null; }
        delete a.b64;
      }
      c.last = res;
    } catch (e) {
      if (gen !== renderSeq) return;
      c.error = String(e && e.message || e);
    } finally {
      c.busy = false;
      if (gen === renderSeq) paintCompanion(gen);
      else if ($('#cp-body')) paintCompanion(renderSeq);
    }
  }

  function drawWaveform(canvas, wf) {
    const W = Math.max(16, wf.count), H = 120;
    canvas.width = W; canvas.height = H;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#17252a'; ctx.fillRect(0, 0, W, H);
    ctx.strokeStyle = 'rgba(184,74,90,.28)'; ctx.beginPath();
    ctx.moveTo(0, H / 2); ctx.lineTo(W, H / 2); ctx.stroke();
    ctx.strokeStyle = '#c65a68'; ctx.beginPath();
    for (let x = 0; x < W; x++) {
      const lo = wf.mins[x] == null ? 0 : wf.mins[x];
      const hi = wf.maxs[x] == null ? 0 : wf.maxs[x];
      const y1 = H / 2 - hi * (H / 2 - 4);
      const y2 = H / 2 - lo * (H / 2 - 4);
      ctx.moveTo(x + 0.5, y1); ctx.lineTo(x + 0.5, y2);
    }
    ctx.stroke();
  }

  // MP3 的 PCM 交给浏览器解（AudioContext 原生支持 MP3），解出来复用 WAV 的波形/频谱
  function decodeMP3PCM(bytes) {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC || !bytes) return Promise.resolve(null);
    let ctx = null;
    try { ctx = new AC(); } catch (e) { return Promise.resolve(null); }
    const ab = new Uint8Array(bytes).buffer;
    return ctx.decodeAudioData(ab).then(buf => {
      const ch = Math.min(2, buf.numberOfChannels);
      const frames = Math.min(buf.length, 5000000);
      const raw = [];
      for (let c = 0; c < ch; c++) raw.push(buf.getChannelData(c).subarray(0, frames));
      return {
        error: null, format: 3, bits: 32, channels: ch, sampleRate: buf.sampleRate,
        frames, totalFrames: buf.length, blockAlign: ch * 4, raw, data: new Uint8Array(0),
        value: (c, i) => raw[c][i]
      };
    }).catch(() => null).finally(() => { try { ctx.close(); } catch (e) { /* ignore */ } });
  }

  function bindStereoXY(pcm, gen) {
    const panel = $('#xy-panel');
    if (!panel || !pcm) return;
    const canvas = $('#xy-canvas'), note = $('#xy-note'), download = $('#xy-dl');
    const start = $('#xy-start'), windowLength = $('#xy-window'), gain = $('#xy-gain');
    const draw = () => {
      if (!panel.open || gen !== renderSeq) return;
      const sample = M.stereoXY(pcm, Number(start.value), Number(windowLength.value));
      const ctx = canvas.getContext('2d');
      const size = canvas.width, mid = size / 2;
      ctx.fillStyle = '#17252a';
      ctx.fillRect(0, 0, size, size);
      ctx.strokeStyle = '#476169';
      ctx.beginPath();
      ctx.moveTo(0, mid + 0.5); ctx.lineTo(size, mid + 0.5);
      ctx.moveTo(mid + 0.5, 0); ctx.lineTo(mid + 0.5, size);
      ctx.stroke();
      const n = sample ? sample.points.length / 2 : 0;
      download.disabled = !n;
      if (!n) { note.textContent = '这个时间范围内没有可画的双声道采样。'; return; }
      const scale = (mid - 5) * Number(gain.value);
      ctx.fillStyle = '#9bddcd';
      for (let i = 0; i < sample.points.length; i += 2) {
        ctx.fillRect(mid + sample.points[i] * scale, mid - sample.points[i + 1] * scale, 1.5, 1.5);
      }
      note.textContent = `X 左声道 · Y 右声道 · ${n} 点${sample.sampled ? '（均匀抽样）' : ''} · ${(sample.totalFrames / sample.sampleRate).toFixed(2)} 秒`;
    };
    panel.addEventListener('toggle', draw);
    for (const input of [start, windowLength, gain]) input.addEventListener('change', draw);
    download.addEventListener('click', () => {
      if (gen === renderSeq) dlCanvas(canvas, (state.file?.name || 'audio').replace(/\.[^.]+$/, '') + '-xy.png');
    });
  }

  function bindAudio(gen) {
    const r = state.result;
    if (!r || !r.audio) return;
    const a = r.audio;
    bindStereoXY(a.pcm, gen);
    const play = $('#a-play');
    if (play && state.bytes) {
      try {
        const u = URL.createObjectURL(new Blob([state.bytes], { type: a.format === 'MP3' ? 'audio/mpeg' : 'audio/wav' }));
        state.urls.push(u);
        play.src = u;
      } catch (_) { /* ignore */ }
    }
    const paintAudio = pcm => bindSpectrum(pcm, gen);
    if (a.pcm) paintAudio(a.pcm);
    else if (a.format === 'MP3' && state.bytes) {
      const note0 = $('#a-spec-note');
      decodeMP3PCM(state.bytes).then(pcm => {
        if (gen !== renderSeq) return;
        if (!pcm) { const n = $('#a-spec-note'); if (n) n.textContent = '浏览器解不开这段 MP3'; return; }
        a.pcm = pcm;
        paintAudio(pcm);
      }).catch(() => { const n = $('#a-spec-note'); if (n) n.textContent = '浏览器解不开这段 MP3'; });
    }
  }

  function bindSpectrum(pcm, gen) {
    const wave = $('#a-wave'), canvas = $('#a-spec'), fft = $('#a-fft'), note = $('#a-spec-note'), save = $('#a-spec-dl');
    if (!canvas) return;
    // 保留一个工作副本，宽声道音频按总样本数限制内存。
    const frames = Math.min(pcm.frames, Math.floor(16000000 / pcm.channels));
    const prepare = ({ channels, sampleRate, format, bits, raw }) => ({
      channels, sampleRate, format, bits, frames,
      raw: raw.map(a => a.length === frames && a.byteLength === a.buffer.byteLength ? a : a.slice(0, frames))
    });
    let request = 0, working = false, waveReady = false;
    const draw = async () => {
      if (gen !== renderSeq) return;
      request++;
      if (working) return;
      working = true;
      save.disabled = true;
      note.textContent = '计算频谱中…';
      try {
        while (gen === renderSeq) {
          const seq = request;
          const result = await submitWithAsset('audio-spectrum', pcm, prepare, { fftSize: Number(fft.value), wave: !waveReady }, 15000, () => {
            const prepared = prepare(pcm);
            prepared.value = M.audioPCMValue(prepared);
            const sp = M.spectrogramPixels(M.spectrogram(prepared, { fftSize: Number(fft.value) }));
            if (!waveReady) sp.wave = M.waveform(prepared, 1200);
            return sp;
          });
          if (gen !== renderSeq) return;
          if (result.wave && wave) { drawWaveform(wave, result.wave); waveReady = true; }
          if (seq !== request) continue;
          const { width, height, pixels, peak } = result;
          canvas.width = width || 1;
          canvas.height = height || 1;
          if (width && height) canvas.getContext('2d').putImageData(new ImageData(pixels, width, height), 0, 0);
          save.disabled = !(width && height);
          note.textContent = width ? `${width}×${height} · 峰值 ~${Math.round(peak)} Hz` +
            (frames < pcm.frames ? ` · 前 ${(frames / pcm.sampleRate).toFixed(1)} 秒` : '') : '样本不足';
          break;
        }
      } catch (e) {
        if (gen === renderSeq) note.textContent = '频谱失败：' + (e.message || e);
      } finally {
        working = false;
      }
    };
    fft.addEventListener('change', draw);
    $('#a-redraw').addEventListener('click', draw);
    save.addEventListener('click', () => {
      if (gen !== renderSeq || save.disabled) return;
      dlCanvas(canvas, (state.file?.name || 'audio').replace(/\.[^.]+$/, '') + '-spectrum.png');
    });
    draw();
  }

  function bindResultEvents(gen) {
    const r = state.result;
    if (!r) return;
    $('#open-hex')?.addEventListener('click', () => { if (gen === renderSeq) openHexViewer(); });
    for (const b of $$('[data-hex-offset]')) b.addEventListener('click', () => {
      if (gen === renderSeq) openHexViewer(Number(b.dataset.hexOffset));
    });
    $('#branch-parent')?.addEventListener('click', () => {
      if (state.activeBranch?.parent && !state.busy) showBranchItem(state.activeBranch.parent);
    });
    $('#open-branches')?.addEventListener('click', () => {
      $('#viewtabs [data-view="nodes"]').click();
      $('#branch-panel').open = true;
    });
    $$('[data-dl]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || gen !== renderSeq) return;
      const f = r.findings[parseInt(b.dataset.dl, 10)];
      if (f && f.payload && f.payload.bytes) dl(f.payload.name || 'payload.bin', f.payload.bytes);
    }));
    // 通用「修复并分析」：文件头补齐/跳过、以及任何带 repair 字节的发现
    $$('[data-repair]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || gen !== renderSeq) return;
      const f = r.findings[parseInt(b.dataset.repair, 10)];
      if (!f || !f.repair || !f.repair.bytes) return;
      const name = f.repair.name || 'fixed.bin';
      dl(name, f.repair.bytes);
      analyzeBytes(f.repair.bytes, name);
      setStatus(`已修复并重新分析：${esc(name)}`);
    }));
    // 加密 ZIP → 跳到「压缩包破解」页并预载当前文件与目标条目
    $$('[data-crack-entry]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || gen !== renderSeq) return;
      const f = r.findings[parseInt(b.dataset.crackEntry, 10)];
      if (!f || !f.crack || !crackApi || !state.bytes) return;
      crackApi.open(state.bytes, r.name || (state.file && state.file.name) || 'input.zip', f.crack.index);
      $('#viewtabs [data-view="crack"]').click();
    }));
    // PE / ELF / Mach-O 发现 → 跳到「逆向分析」页并载入当前文件
    $$('[data-re-open]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || gen !== renderSeq) return;
      const f = r.findings[parseInt(b.dataset.reOpen, 10)];
      if (!f || !f.re || !reApi || !state.bytes) return;
      reApi.open(state.bytes, r.name || (state.file && state.file.name) || 'input.bin');
      $('#viewtabs [data-view="re"]').click();
    }));
    $$('[data-adl]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || gen !== renderSeq) return;
      const a = r.artifacts[parseInt(b.dataset.adl, 10)];
      actOnArtifact(a, b.dataset.artAction || 'download', b.dataset.adlAs);
    }));
    // PNG 修复
    $$('[data-fix-crc]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const rep = M.repairPNG(state.bytes, {});
        if (rep.error) throw new Error(rep.error);
        dl('fixed-' + (state.file ? state.file.name : 'image.png'), rep.bytes);
        analyzeBytes(rep.bytes, 'fixed-' + (state.file ? state.file.name : 'image.png'));
        setStatus('已生成 CRC 修复副本并重新分析');
      } catch (e) { setStatus('<span style="color:var(--danger)">修复失败：' + esc(e.message || e) + '</span>'); }
    }));
    $$('[data-fix-dims]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const [w, h] = b.dataset.fixDims.split(',').map(Number);
        const rep = M.repairPNG(state.bytes, { width: w, height: h });
        if (rep.error) throw new Error(rep.error);
        dl(`fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.png'), rep.bytes);
        analyzeBytes(rep.bytes, `fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.png'));
        setStatus(`已按 ${w}x${h} 生成修复副本并重新分析`);
      } catch (e) { setStatus('<span style="color:var(--danger)">修复失败：' + esc(e.message || e) + '</span>'); }
    }));
    function dimsFrom(a, b) {
      const w = parseInt($(a) && $(a).value, 10);
      const h = parseInt($(b) && $(b).value, 10);
      if (!(w > 0 && h > 0)) throw new Error('宽高必须是正整数');
      return [w, h];
    }
    $$('[data-fix-custom]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const [w, h] = dimsFrom('#png-w', '#png-h');
        const rep = M.repairPNG(state.bytes, { width: w, height: h });
        if (rep.error) throw new Error(rep.error);
        dl(`fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.png'), rep.bytes);
        analyzeBytes(rep.bytes, `fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.png'));
        setStatus(`已按自定义 ${w}x${h} 改写 IHDR（CRC 已重算）并重新分析`);
      } catch (e) { setStatus('<span style="color:var(--danger)">改写失败：' + esc(e.message || e) + '</span>'); }
    }));
    // JPEG
    $$('[data-jpeg-h]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const w = parseInt($('#jpeg-w') && $('#jpeg-w').value, 10);
        const h = parseInt(b.dataset.jpegH, 10);
        const r2 = M.editJPEGDims(state.bytes, w > 0 ? w : 1, h);
        if (r2.error) throw new Error(r2.error);
        dl(`fixed-h${h}-` + (state.file ? state.file.name : 'image.jpg'), r2.bytes);
        analyzeBytes(r2.bytes, `fixed-h${h}-` + (state.file ? state.file.name : 'image.jpg'));
        setStatus(`已把 JPEG 高度改为 ${h} 并重新分析`);
      } catch (e) { setStatus('<span style="color:var(--danger)">改写失败：' + esc(e.message || e) + '</span>'); }
    }));
    $$('[data-jpeg-cand]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const [w, h] = b.dataset.jpegCand.split(',').map(Number);
        const r2 = M.editJPEGDims(state.bytes, w, h);
        if (r2.error) throw new Error(r2.error);
        dl(`fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.jpg'), r2.bytes);
        analyzeBytes(r2.bytes, `fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.jpg'));
        setStatus(`已按候选 ${w}x${h} 改写 JPEG 并重新分析`);
      } catch (e) { setStatus('<span style="color:var(--danger)">改写失败：' + esc(e.message || e) + '</span>'); }
    }));
    $$('[data-jpeg-custom]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const [w, h] = dimsFrom('#jpeg-w', '#jpeg-h');
        const r2 = M.editJPEGDims(state.bytes, w, h);
        if (r2.error) throw new Error(r2.error);
        dl(`fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.jpg'), r2.bytes);
        analyzeBytes(r2.bytes, `fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.jpg'));
        setStatus(`已按自定义 ${w}x${h} 改写 JPEG SOF 并重新分析`);
      } catch (e) { setStatus('<span style="color:var(--danger)">改写失败：' + esc(e.message || e) + '</span>'); }
    }));
    // BMP
    $$('[data-bmp-custom]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const [w, h] = dimsFrom('#bmp-w', '#bmp-h');
        const r2 = M.editBMPDims(state.bytes, w, h);
        if (r2.error) throw new Error(r2.error);
        dl(`fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.bmp'), r2.bytes);
        analyzeBytes(r2.bytes, `fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.bmp'));
        setStatus(`已按自定义 ${w}x${h} 改写 BMP 文件头并重新分析`);
      } catch (e) { setStatus('<span style="color:var(--danger)">改写失败：' + esc(e.message || e) + '</span>'); }
    }));
    $$('[data-bmp-cand]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const [w, h] = b.dataset.bmpCand.split(',').map(Number);
        const r2 = M.editBMPDims(state.bytes, w, h);
        if (r2.error) throw new Error(r2.error);
        dl(`fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.bmp'), r2.bytes);
        analyzeBytes(r2.bytes, `fixed-${w}x${h}-` + (state.file ? state.file.name : 'image.bmp'));
        setStatus(`已按候选 ${w}x${h} 改写 BMP 并重新分析`);
      } catch (e) { setStatus('<span style="color:var(--danger)">改写失败：' + esc(e.message || e) + '</span>'); }
    }));
    $$('[data-bmp-export]').forEach(b => b.addEventListener('click', () => {
      if (state.busy || !state.bytes || gen !== renderSeq) return;
      try {
        const info = M.parseBMP(state.bytes);
        const img = M.decodeBMP(state.bytes, info);
        if (img.error) throw new Error(img.error);
        const out = M.encodeBMP(img);
        if (!out) throw new Error('编码失败');
        dl((state.file ? state.file.name.replace(/\.[^.]+$/, '') : 'image') + '-24bit.bmp', out);
        setStatus('已导出 24-bit BMP');
      } catch (e) { setStatus('<span style="color:var(--danger)">导出失败：' + esc(e.message || e) + '</span>'); }
    }));
    // GIF 逐帧
    const gif = r.gif;
    if (gif) {
      gif.frames.forEach(f => {
        const cv = document.querySelector(`canvas[data-gif-thumb="${f.i}"]`);
        if (cv && f.image) {
          const R = M.renderImage(f.image, 96);
          if (R) {
            cv.width = R.width; cv.height = R.height;
            cv.getContext('2d').putImageData(new ImageData(R.data, R.width, R.height), 0, 0);
          }
        }
      });
      const frame = i => (gif.frames || []).find(f => f.i === i);
      $$('[data-gif-view]').forEach(b => b.addEventListener('click', () => {
        if (state.busy || gen !== renderSeq) return;
        const i = parseInt(b.dataset.gifView, 10);
        const sel = $('#v-img');
        if (!sel) return;
        const imgs = (r.images || []).filter(x => x.image && x.image.channels && x.image.width > 0);
        const idx = imgs.findIndex(x => x.name === 'gif-frame-' + i);
        if (idx < 0) { setStatus('这一帧没有进入查看器（尺寸过大或解码失败）'); return; }
        sel.value = String(idx);
        sel.dispatchEvent(new Event('change'));
        const viewer = $('.viewer');
        if (viewer) viewer.scrollIntoView({ block: 'center', behavior: 'smooth' });
        setStatus(`位平面查看器：GIF 第 ${i} 帧`);
      }));
      $$('[data-gif-png]').forEach(b => b.addEventListener('click', () => {
        if (state.busy || gen !== renderSeq) return;
        const f = frame(parseInt(b.dataset.gifPng, 10));
        const cv = f && canvasFromImage(f.image);
        if (!cv) { setStatus('这一帧无法导出'); return; }
        dlCanvas(cv, `gif-frame-${f.i}.png`);
        setStatus(`已导出第 ${f.i} 帧 PNG`);
      }));
      $$('[data-gif-bmp]').forEach(b => b.addEventListener('click', () => {
        if (state.busy || gen !== renderSeq) return;
        const f = frame(parseInt(b.dataset.gifBmp, 10));
        const out = f && f.image && M.encodeBMP(f.image);
        if (!out) { setStatus('这一帧无法导出'); return; }
        dl(`gif-frame-${f.i}.bmp`, out);
        setStatus(`已导出第 ${f.i} 帧 BMP`);
      }));
      $$('[data-gif-lsb]').forEach(b => b.addEventListener('click', () => {
        if (state.busy || gen !== renderSeq) return;
        const f = frame(parseInt(b.dataset.gifLsb, 10));
        const out = $('#gif-scan');
        if (!f || !f.image) return;
        if (out) out.textContent = `第 ${f.i} 帧扫描中…`;
        setTimeout(() => {
          if (gen !== renderSeq) return;
          try {
            const scan = M.scanImage(f.image, { deep: false, top: 20 });
            const flags = M.flags({ findings: scan.findings, artifacts: scan.artifacts });
            const titles = scan.findings.slice(0, 6).map(x => `· [${(x.confidence * 100).toFixed(0)}%] ${x.title}`).join('\n');
            if (out) out.textContent = `第 ${f.i} 帧：${scan.findings.length} 条发现${flags.length ? ' · flag：' + flags.join(' / ') : ''}\n${titles || '无显著发现'}`;
          } catch (e) {
            if (out) out.textContent = '扫描失败：' + (e && e.message || e);
          }
        }, 20);
      }));
      $$('[data-gif-full]').forEach(b => b.addEventListener('click', () => {
        if (state.busy || !state.bytes || gen !== renderSeq) return;
        try {
          const i = parseInt(b.dataset.gifFull, 10);
          const f = frame(i);
          if (!f || !f.fullHeight) return;
          const ed = M.editGIFDims(state.bytes, i, f.fullHeight);
          if (ed.error) throw new Error(ed.error);
          const name = `fixed-gif-frame${i}-${f.width}x${f.fullHeight}.gif`;
          dl(name, ed.bytes);
          analyzeBytes(ed.bytes, name);
          setStatus(`已按完整帧 ${f.width}x${f.fullHeight} 修复 GIF 并重新分析`);
        } catch (e) { setStatus('<span style="color:var(--danger)">GIF 修复失败：' + esc(e.message || e) + '</span>'); }
      }));
    }
    $$('[data-crc-calc]').forEach(b => b.addEventListener('click', () => {
      if (gen !== renderSeq) return;
      const t = $('#crc-text');
      const out = $('#crc-text-out');
      if (!t || !out) return;
      out.textContent = hex8(M.crc32(new TextEncoder().encode(t.value)));
    }));
    $$('[data-crc-brute]').forEach(b => b.addEventListener('click', () => {
      if (gen !== renderSeq) return;
      const raw = ($('#crc-target') && $('#crc-target').value || '').trim();
      const note = $('#crc-brute-note'), out = $('#crc-brute-out');
      const target = /^0x/i.test(raw) ? parseInt(raw, 16) : parseInt(raw, 10);
      if (!isFinite(target)) { if (note) note.textContent = '目标 CRC 不合法'; return; }
      const maxLen = parseInt($('#crc-len').value, 10) || 4;
      const charset = $('#crc-charset').value || 'abcdefghijklmnopqrstuvwxyz0123456789';
      if (note) note.textContent = '枚举中…';
      if (out) out.textContent = '';
      setTimeout(() => {
        if (gen !== renderSeq) return;
        try {
          const res = M.crc32Brute(target >>> 0, { charset, maxLen, limitMs: 15000 });
          if (note) note.textContent = `${res.tried} 个候选 · ${res.elapsed} ms${res.truncated ? ' · 已到时间上限，结果可能不全' : ''}`;
          if (out) out.textContent = res.hits.length ? res.hits.map(x => `命中：${x}`).join('\n') : '未命中';
        } catch (e) {
          if (note) note.textContent = '爆破失败：' + (e && e.message || e);
        }
      }, 20);
    }));
    // 产物缩略图
    r.artifacts.forEach((a, i) => {
      const canvas = document.querySelector(`canvas[data-art="${i}"]`);
      const img = document.querySelector(`img[data-art="${i}"]`);
      if (canvas && a.image) {
        const R = M.renderImage(a.image, 360);
        if (!R) return;
        canvas.width = R.width; canvas.height = R.height;
        canvas.getContext('2d').putImageData(new ImageData(R.data, R.width, R.height), 0, 0);
      } else if (img && a.bytes) {
        const u = URL.createObjectURL(new Blob([a.bytes]));
        state.urls.push(u);
        img.src = u;
      }
    });
    // 位平面：缩放 / 平移 / 像素读数
    const selImg = $('#v-img');
    if (selImg) {
      const selCh = $('#v-ch'), selBit = $('#v-bit'), inv = $('#v-inv'), opaque = $('#v-rgb-opaque'), cv = $('#v-canvas');
      const vp = $('#v-vp'), zoomLabel = $('#v-zoom'), pxLabel = $('#v-px');
      let zoom = 1;
      function imagesNow() {
        const rr = state.result;
        return (rr?.images || []).filter(x => x.image && x.image.channels && x.image.width > 0 && x.image.height > 0);
      }
      function fillChannels() {
        if (gen !== renderSeq) return;
        const im = imagesNow()[parseInt(selImg.value, 10)];
        if (!im) return;
        const keys = Object.keys(im.image.channels);
        if (im.image.bitDepth === 16) keys.push(...keys.filter(k => !k.endsWith('hi')).map(k => k + 'hi'));
        selCh.innerHTML = keys.map(k => `<option value="${k}">${k}</option>`).join('');
        selBit.innerHTML = Array.from({ length: 8 }, (_, i) => `<option value="${i}">bit ${i}</option>`).join('');
      }
      function fitZoom() {
        const w = cv.width || 1, h = cv.height || 1;
        const availW = vp.clientWidth || 640;
        return Math.max(0.05, Math.min(1, availW / w, 520 / h));
      }
      function applyZoom() {
        cv.style.width = Math.max(1, Math.round(cv.width * zoom)) + 'px';
        cv.style.height = Math.max(1, Math.round(cv.height * zoom)) + 'px';
        zoomLabel.textContent = Math.round(zoom * 100) + '%';
      }
      function redraw(resetView) {
        if (gen !== renderSeq) return;
        const im = imagesNow()[parseInt(selImg.value, 10)];
        if (!im) return;
        const R = opaque.checked ? M.renderImage(im.image, 1600, { ignoreAlpha: true })
          : M.renderPlane(im.image, selCh.value || 'R', parseInt(selBit.value, 10) || 0, { invert: inv.checked });
        if (!R) return;
        cv.width = R.width; cv.height = R.height;
        cv.getContext('2d').putImageData(new ImageData(R.data, R.width, R.height), 0, 0);
        if (resetView) zoom = fitZoom();
        applyZoom();
        pxLabel.textContent = '';
      }
      selImg.addEventListener('change', () => { fillChannels(); redraw(true); });
      selCh.addEventListener('change', () => redraw(false));
      selBit.addEventListener('change', () => redraw(false));
      inv.addEventListener('change', () => redraw(false));
      opaque.addEventListener('change', () => {
        for (const input of [selCh, selBit, inv]) input.disabled = opaque.checked;
        redraw(true);
      });
      $('#v-ref').addEventListener('click', () => redraw(false));
      $('#v-lsb').addEventListener('click', () => {
        if (gen !== renderSeq) return;
        const entry = imagesNow()[Number(selImg.value)];
        if (entry) openLsbDialog(entry);
      });
      $('#v-zin').addEventListener('click', () => { if (gen === renderSeq) { zoom = Math.min(16, zoom * 1.5); applyZoom(); } });
      $('#v-zout').addEventListener('click', () => { if (gen === renderSeq) { zoom = Math.max(0.05, zoom / 1.5); applyZoom(); } });
      $('#v-fit').addEventListener('click', () => { if (gen === renderSeq) { zoom = fitZoom(); applyZoom(); } });
      $('#v-1').addEventListener('click', () => { if (gen === renderSeq) { zoom = 1; applyZoom(); } });
      vp.addEventListener('wheel', e => {
        if (!e.ctrlKey || gen !== renderSeq) return;
        e.preventDefault();
        zoom = Math.max(0.05, Math.min(16, zoom * (e.deltaY < 0 ? 1.2 : 1 / 1.2)));
        applyZoom();
      }, { passive: false });
      vp.addEventListener('mousemove', e => {
        if (gen !== renderSeq) return;
        const im = imagesNow()[parseInt(selImg.value, 10)];
        if (!im) return;
        const rect = cv.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        const x = Math.floor((e.clientX - rect.left) / rect.width * im.image.width);
        const y = Math.floor((e.clientY - rect.top) / rect.height * im.image.height);
        if (x < 0 || y < 0 || x >= im.image.width || y >= im.image.height) { pxLabel.textContent = ''; return; }
        if (opaque.checked) {
          const index = y * im.image.width + x;
          pxLabel.textContent = `(${x}, ${y}) · ${['R', 'G', 'B', 'A'].map(k => `${k}=${im.image.channels[k]?.[index] ?? '—'}`).join(' · ')}`;
          return;
        }
        const chans = im.image._chans || (im.image._chans = M.channelBytes(im.image));
        const arr = chans[selCh.value];
        const v = arr ? arr[y * im.image.width + x] : '?';
        pxLabel.textContent = `(${x}, ${y}) · ${selCh.value}=${v} · bit${selBit.value}=${arr ? ((v >> parseInt(selBit.value, 10)) & 1) : '?'}`;
      });
      vp.addEventListener('mouseleave', () => { pxLabel.textContent = ''; });
      let drag = null;
      vp.addEventListener('pointerdown', e => {
        if (e.button !== 0) return;
        drag = { x: e.clientX, y: e.clientY, sl: vp.scrollLeft, st: vp.scrollTop };
        try { vp.setPointerCapture(e.pointerId); } catch (_) { /* ignore */ }
        vp.classList.add('drag');
      });
      vp.addEventListener('pointermove', e => {
        if (!drag) return;
        vp.scrollLeft = drag.sl - (e.clientX - drag.x);
        vp.scrollTop = drag.st - (e.clientY - drag.y);
      });
      const endDrag = () => { drag = null; vp.classList.remove('drag'); };
      vp.addEventListener('pointerup', endDrag);
      vp.addEventListener('pointercancel', endDrag);
      fillChannels(); redraw(true);
    }

    // 双图对比
    const dA = $('#d-a');
    if (dA) {
      const dB = $('#d-b'), dMode = $('#d-mode'), dCv = $('#d-canvas'), dNote = $('#d-note');
      let last = null;
      const drawDiff = () => {
        if (gen !== renderSeq) return;
        const pool = imagePool();
        const a = pool[parseInt(dA.value, 10)];
        const b = pool[parseInt(dB.value, 10)];
        if (!a || !b) return;
        const res = M.diffImages(a.image, b.image, { mode: dMode.value });
        if (res.error) {
          last = null; dCv.width = dCv.height = 1;
          dNote.textContent = res.error;
          return;
        }
        dCv.width = res.width; dCv.height = res.height;
        dCv.getContext('2d').putImageData(new ImageData(res.data, res.width, res.height), 0, 0);
        const st = res.stats;
        dNote.textContent = `${(M.DIFF_MODES[res.mode] || {}).label || res.mode} · ${res.width}x${res.height} · 变化 ${st.changed} 像素（${(st.changedRatio * 100).toFixed(1)}%）· 最大差 ${st.maxDiff}`;
        last = res;
      };
      dA.addEventListener('change', drawDiff);
      dB.addEventListener('change', drawDiff);
      dMode.addEventListener('change', drawDiff);
      $('#d-save').addEventListener('click', () => {
        if (state.busy || gen !== renderSeq || !last) return;
        dCv.toBlob(blob => { if (blob) dl(`diff-${last.mode}.png`, blob, 'image/png'); }, 'image/png');
      });
      drawDiff();
    }

    bindAudio(gen);
    bindCompanion(gen);
  }

  // ---------- 过滤 ----------
  function applyFilter() {
    $$('.finding[data-layer]').forEach(el => {
      el.style.display = (state.layer === 'all' || el.dataset.layer === state.layer) ? '' : 'none';
    });
  }
  function bindFilters() {
    $$('#filters .chip').forEach(c => c.addEventListener('click', () => {
      $$('#filters .chip').forEach(x => x.classList.remove('on'));
      c.classList.add('on');
      state.layer = c.dataset.layer;
      applyFilter();
    }));
  }

  // ---------- 自检 ----------
  async function runSelftest() {
    M.setFlagFormat('flag{}');   // 自检按默认格式跑，不受侧栏设置影响
    const S = globalThis.SELFTEST || { units: [], fixtures: [] };
    const lines = [];
    let pass = 0, fail = 0;
    function check(name, ok, detail) {
      if (ok) { pass++; lines.push(`<span class="ok">PASS</span> ${name}`); }
      else { fail++; lines.push(`<span class="bad">FAIL</span> ${name}${detail ? ' — ' + esc(detail) : ''}`); }
    }
    // 单元向量
    check('crc32("123456789") = cbf43926', M.crc32(new TextEncoder().encode('123456789')).toString(16) === 'cbf43926');
    check('sha256("abc") 已知向量', M.sha256(new TextEncoder().encode('abc')) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    check('b64encode("abc")', M.b64encode(new TextEncoder().encode('abc')) === 'YWJj');
    check('companion 只允许回环地址', M.companionUrlAllowed('http://127.0.0.1:8765') && M.companionUrlAllowed('http://localhost:1') && !M.companionUrlAllowed('http://example.com'));
    check('手动命令含 zsteg', M.manualCommands().some(x => x.cmd.indexOf('zsteg -a') >= 0));
    check('Hex 搜索可以从偏移查重叠匹配', M.findByteSequence(Uint8Array.of(1, 2, 1, 2, 1), Uint8Array.of(1, 2, 1), 1) === 2);
    check('字母统计重合指数', M.letterStatistics('AAAB!').index === 0.5);
    {
      const rgb = { width: 2, height: 2, channels: { R: Uint8Array.of(1, 0, 1, 0), G: Uint8Array.of(5, 4, 1, 0), A: new Uint8Array(4) } };
      const bits = M.extractSelectedBits(rgb, { channels: [{ key: 'G', bits: [2, 0] }, { key: 'R', bits: [0] }], order: 'col', packing: 'msb' });
      check('LSB 组合支持分通道选位和逐列', bits.bytes[0] === 0xee);
      check('透明像素 RGB 预览', M.renderImage(rgb, 0).data[3] === 0 && M.renderImage(rgb, 0, { ignoreAlpha: true }).data[3] === 255);
      const xy = M.stereoXY({ frames: 2, sampleRate: 4, bits: 16, raw: [Uint16Array.of(0, 16384), Uint16Array.of(0, 49152)] }, 0.25, 0.25);
      check('XY 保留双声道相位顺序', xy?.points.length === 2 && xy.points[0] === 0.5 && xy.points[1] === -0.5);
    }
    {
      const mk = vals => ({ width: vals.length, height: 1, channels: { R: Uint8Array.from(vals) } });
      const d = M.diffImages(mk([0, 255, 7]), mk([255, 255, 2]), { mode: 'xor' });
      check('双图 XOR', !d.error && d.data[0] === 255 && d.data[4] === 0 && d.data[8] === 5 && d.stats.changed === 2, d.error || JSON.stringify(d.stats));
      check('双图尺寸不符拒绝', !!M.diffImages(mk([0]), mk([0, 1]), {}).error);
      const fake = { name: 't.png', size: 3, sha256: 'x', type: { format: 'PNG', mime: 'image/png' }, findings: [], artifacts: [], files: [], stats: { files: 1, findings: 0, artifacts: 0, elapsed: 0 } };
      check('报告模板区分', M.buildReport(fake, { template: 'brief' }).indexOf('速报') >= 0 && M.buildReport(fake, { template: 'wp' }).indexOf('## 二、分析过程') >= 0 && M.buildReport(fake).indexOf('## 发现') >= 0);
      check('批量报告', M.buildBatchReport([fake, fake]).indexOf('## 汇总') >= 0);
    }
    {
      const src = { width: 4, height: 1, channels: {
        R: Uint8Array.from([0, 10, 20, 30]),
        G: Uint8Array.from([0, 20, 40, 60]),
        B: Uint8Array.from([0, 30, 60, 90]),
        A: Uint8Array.from([255, 255, 255, 255])
      } };
      const ch = M.applyNodeOp('channel', { ch: 'R' }, [src]).image;
      check('节点通道提取', ch.channels.R[1] === 10 && ch.channels.G[1] === 10);
      const g = M.evalNodeGraph(
        [{ id: 1, type: 'source' }, { id: 2, type: 'invert', params: {} }, { id: 3, type: 'output' }],
        [{ from: 1, to: 2, port: 0 }, { from: 2, to: 3, port: 0 }], { 1: src });
      check('节点图链式求值', g.images[3] && g.images[3].channels.R[1] === 245);
      const brute = M.crc32Brute(M.crc32(new TextEncoder().encode('abc')), { charset: 'abc', maxLen: 3 });
      check('CRC 短串反查', brute.hits.indexOf('abc') >= 0, JSON.stringify(brute));
      const zfx = (S.fixtures || []).find(x => x.name === 'zipcrypto_stored.zip');
      if (zfx) {
        const zb = M.b64decode(zfx.b64);
        const zi = M.zipCrackInspect(zb);
        const zp = M.zipCrackPrepare(zb, zi.targets[0]);
        const zsp = M.zipCrackCompileSpace({ kind: 'mask', mask: '?d?d?d?d' });
        const zr = M.zipCrackRange(zp, zsp, 0, zsp.count);
        check('ZIP 口令破解 ?d?d?d?d → 1234', zr.found === '1234' && zr.checked === 1235, JSON.stringify(zr));
        const zhsp = M.zipCrackCompileSpace({ kind: 'mask', mask: '????', bareTypes: ['h', 'h', 'h', 'h'] });
        const zhr = M.zipCrackRange(zp, zhsp, 0, zhsp.count);
        check('ZIP 口令破解 ????（?h 类型）→ 1234', zhr.found === '1234' && zhr.checked === 4661, JSON.stringify(zhr));
        const zu = M.unlockZIP(zb, zr.found);
        check('ZIP 用口令解出条目', zu.ok && zu.okCount === 1 && (M.utf8(zu.entries[0].data) || '').indexOf('flag{zipcrypto_stored}') >= 0);
      }
      const rfx = (S.fixtures || []).find(x => x.name === 're_pe.exe');
      if (rfx) {
        const rb = M.b64decode(rfx.b64);
        const ri = M.reInspect(rb);
        check('RE 解析 PE（节 / 导入 / 导出 / 字符串）', ri.ok && ri.format === 'PE' && ri.sections.length === 2 &&
          ri.imports.some(i => i.name === 'ExitProcess') && ri.exports.some(e => e.name === 're_export') &&
          ri.strings.some(s => s.text === 'flag{re_pe_ok}'));
        const rd = M.reDisasm(rb, ri.entry.offset, ri.entry.va, { count: 4, mode: 64, endOffset: 0x400 });
        check('RE 反汇编入口（RIP 相对 lea）', rd.insns[3] && rd.insns[3].text === 'lea rdi, [rip+0x1131]' && rd.insns[3].memAddr === 0x140002140);
      }
      const ufx = (S.fixtures || []).find(x => x.name === 're_pe_upx.exe');
      if (ufx) {
        const ui = M.reInspect(M.b64decode(ufx.b64));
        check('RE UPX 特征识别', ui.ok && ui.packer.upx.detected && ui.packer.upx.standard && ui.packer.upx.version === '5.00');
      }
      const scfx = (S.fixtures || []).find(x => x.name === 'solver_check.exe');
      if (scfx) {
        const sc = M.solverCheckLoop(M.b64decode(scfx.b64));
        check('求解台 校验循环自动求 flag', sc.ok && sc.patterns.length === 1 && sc.patterns[0].flag === 'flag{auto_loop_ok}');
      }
      const hfx = (S.fixtures || []).find(x => x.name === 're_pe_hzn.exe');
      if (hfx) {
        const hb = M.b64decode(hfx.b64);
        const hi2 = M.reInspect(hb);
        const hf2 = M.repairUpx(hb, hi2);
        check('求解台 魔改 UPX 识别与修复', hi2.packer.upx.detected && hi2.packer.upx.repairable && hf2.ok && hf2.verified);
      }
      check('求解台 MD5 / 算式', M.md5Hex('abc') === '900150983cd24fb0d6963f7d28e17f72' && M.solverCalc('pow(3, 1000, 97)').dec === '36' && M.solverCalc('0x666c61677b63616c637d').flags.includes('flag{calc}'));
      const xctest = M.solverDecryptSync({ text: '', bytes: Uint8Array.from(new TextEncoder().encode('flag{solver_self}'), b => b ^ 0x5a) });
      check('求解台 自动解密单字节 XOR', xctest.candidates.some(c => c.flags.includes('flag{solver_self}')));
      const afx2 = (S.fixtures || []).find(x => x.name === 'solver_aes.bin');
      if (afx2) {
        const ar = await M.solverAesDecrypt(M.b64decode(afx2.b64), ['wrong', '123456']);
        check('求解台 OpenSSL enc 自动解密', ar.ok && ar.candidates.some(c => c.flags.includes('flag{aes_openssl_cdp}')));
      }
      const tiny = { width: 2, height: 1, channels: { R: Uint8Array.from([1, 2]), G: Uint8Array.from([3, 4]), B: Uint8Array.from([5, 6]), A: Uint8Array.from([255, 255]) } };
      const bmp = M.encodeBMP(tiny);
      const ed = M.editBMPDims(bmp, 7, 9);
      const back = M.parseBMP(ed.bytes);
      check('BMP 自定义宽高', !ed.error && back.width === 7 && back.absH === 9);
      // 尺寸反推：2x1 BMP 尾部再压 3 行 → 应得 2x4
      const big = new Uint8Array(bmp.length + 24);
      big.set(bmp);
      const brec = M.recoverBMPDims(big);
      check('BMP 尺寸反推', brec.widthFixed.some(c => c.width === 2 && c.height === 4), JSON.stringify(brec.widthFixed.slice(0, 3)));
      // JPEG 候选
      const jfx = (S.fixtures || []).find(f => /\.jpe?g$/i.test(f.name));
      if (jfx) {
        const jrec = M.recoverJPEGDims(M.b64decode(jfx.b64));
        check('JPEG 尺寸反推', !jrec.error && jrec.candidates.length > 0, jrec.error || '');
      }
      // GIF 多余行：把帧高度改小 4 行，LZW 里仍有多余像素
      const gfx = (S.fixtures || []).find(f => /gif_lzw/.test(f.name));
      if (gfx) {
        const gb = M.b64decode(gfx.b64);
        const gp = M.parseGIF(gb);
        const gf = gp.frames[0];
        const shr = gb.slice();
        shr[gf.offset + 7] = Math.max(2, gf.height - 4) & 255;
        shr[gf.offset + 8] = (Math.max(2, gf.height - 4) >> 8) & 255;
        const rg = M.analyze(shr, 'gif-shrunk.gif', {});
        check('GIF 多余行反推', !!rg.findings.find(x => x.type === 'gif_extra_rows'));
      }
    }
    {
      check('bmodPow / biroot / bisProbablePrime', M.bmodPow(2n, 10n, 1000n) === 24n && M.biroot(27n, 3) === 3n && M.bisProbablePrime(1000003n));
      const rr = M.rsaSolve({ n: '3233', e: '17', c: '2790' });
      check('RSA 自动求解小例', rr.ok && rr.found.m === '65' && rr.found.d === '2753');
      const pemFx = (S.fixtures || []).find(f => f.name === 'rsa_spki_public.pem');
      if (pemFx) {
        const pk = M.rsaParsePem(new TextDecoder().decode(M.b64decode(pemFx.b64)));
        check('RSA PEM 解析', pk.n === '1000000016000000063' && pk.e === '65537');
      }
      const vv = M.classicSolve('vigenere', { text: 'Tx iof elq prdx at gtqqg, ve amg gsi icedx at gtqqg, ve amg gsi mur zj iwfosy, wg hee hup ess bq jacytwtbrdw, uh jlw fvr ptaqu zj nsytir, wg hee hup ibcps sr wanvqrhwmfm, ve amg gsi esndsz cs Wmsvg, tx iof elq grlwab bq Hmfxyieg, ve amg gsi edetrs cs ssbs, ve amg gsi iwaeid cs oiedntv.' });
      check('维吉尼亚自动求解', vv.candidates[0].key === 'LEMON');
      const xs = M.xorSolve('single', { bytes: Uint8Array.from(new TextEncoder().encode('It was the best of times, it was the worst of times.'), b => b ^ 0x42) });
      check('XOR 单字节自动', xs.candidates[0].key === 0x42);
      const h3 = await M.cipherApply({ algorithm: 'hill', key: '6,24,1,13,16,10,20,17,15', text: 'ACT', direction: 'encrypt' });
      const bf = await M.cipherApply({ algorithm: 'beaufort', key: 'FORTIFICATION', text: 'DEFENDTHEEASTWALLOFTHECASTLE', direction: 'encrypt' });
      const ak = await M.cipherApply({ algorithm: 'autokey', key: 'QUEENLY', text: 'ATTACKATDAWN', direction: 'encrypt' });
      check('Hill 3×3 / Beaufort / Autokey', h3.text === 'POH' && bf.text === 'CKMPVCPVWPIWUJOGIUAPVWRIWUUK' && ak.text === 'QNXEPVYTWTWP');
    }
    for (const u of S.units || []) {
      if (u.kind === 'inflate') {
        const comp = M.b64decode(u.comp);
        const z = M.inflateZlib(comp, 0);
        check(`inflate ${u.name}`, !!z.out && !z.error && M.sha256(z.out) === u.sha256, z.error || '长度 ' + (z.out && z.out.length));
      }
    }
    // 文件头修复：拿第一张 PNG 削掉首字节，应当能猜回 PNG
    {
      const f = (S.fixtures || []).find(x => x && /\.png$/i.test(x.name || ''));
      if (f) {
        const b = M.b64decode(f.b64);
        const cands = M.detectDamagedHeader(b.subarray(1));
        check('文件头被削能认出格式', cands.some(c => c.format === 'PNG' && c.mode === 'prepend'));
        const fixed = cands.find(c => c.format === 'PNG' && c.mode === 'prepend');
        check('文件头修复后能再识别', !!fixed && M.detectType(fixed.fixed, '').format === 'PNG');
      }
      check('版本说明含当前版本', (M.CHANGELOG || []).some(v => v.version === M.VERSION));
    }
    // fixture 端到端
    for (const fx of S.fixtures || []) {
      try {
        const bytes = M.b64decode(fx.b64);
        const r = M.analyze(bytes, fx.name, { maxScanPixels: 6000000 });
        const text = r.findings.map(f => [f.title, f.detail, f.preview, f.actual, f.declared, f.recipe].join('\n')).join('\n') + '\n' + M.flags(r).join('\n');
        const missing = (fx.expect || []).filter(x => text.indexOf(x) < 0);
        check(`fixture ${fx.name}`, missing.length === 0, missing.length ? '缺少 ' + missing.join(' / ') : '');
        if (r.findings.length) lines.push('  ' + r.findings.slice(0, 4).map(f => f.title).join(' | '));
      } catch (e) {
        check(`fixture ${fx.name}`, false, e && e.message || e);
      }
    }
    const panel = $('#selftest');
    panel.style.display = '';
    panel.innerHTML = `<b>自检</b> — ${pass} 通过 / ${fail} 失败\n\n${lines.join('\n')}`;
    $('#empty').style.display = 'none';
    $('#result').style.display = 'none';
    setStatus(fail ? `<span style="color:var(--danger)">自检失败 ${fail} 项</span>` : `自检通过 ${pass} 项`);
  }

  // ---------- 节点编辑器 ----------
  const nodeState = {
    nodes: [], links: [], seq: 1,
    sources: {},        // nodeId -> image
    uploads: [],        // { label, image }
    pendingSource: 0,
    drag: null,
    pending: null,      // { from, x, y }
    last: null
  };

  function nodePool() {
    const pool = [], seen = new Set();
    const push = (label, image) => {
      if (!image || !image.channels || !(image.width > 0) || !(image.height > 0) || seen.has(image)) return;
      seen.add(image);
      pool.push({ label, image });
    };
    for (const u of nodeState.uploads) push(u.label, u.image);
    for (const it of state.items) {
      if (!it.result) continue;
      for (const im of it.result.images || []) push(`${it.name} · ${im.name}`, im.image);
    }
    if (state.result) for (const im of state.result.images || []) push(im.name, im.image);
    return pool;
  }

  function nodeById(id) { return nodeState.nodes.find(n => n.id === id); }

  function nodeAdd(type, x, y) {
    const def = M.NODE_OPS[type];
    if (!def) return null;
    const n = {
      id: nodeState.seq++, type, x: Math.round(x), y: Math.round(y),
      params: M.nodeDefaultParams(type)
    };
    nodeState.nodes.push(n);
    return n;
  }

  function nodeEnsureGraph() {
    if (nodeState.nodes.length) {
      const pool = nodePool();
      if (pool.length) {
        for (const n of nodeState.nodes) {
          if (n.type === 'source' && !nodeState.sources[n.id]) nodeState.sources[n.id] = pool[0].image;
        }
      }
      paintNodes();
      return;
    }
    const src = nodeAdd('source', 60, 70);
    const out = nodeAdd('output', 430, 70);
    nodeState.links.push({ from: src.id, to: out.id, port: 0 });
    const pool = nodePool();
    if (pool.length) nodeState.sources[src.id] = pool[0].image;
    paintNodes();
  }

  function nodeParamHTML(n, f) {
    const v = n.params[f.key];
    if (f.type === 'select') {
      const opts = (f.options || []).map(o => `<option value="${esc(o)}"${String(v) === String(o) ? ' selected' : ''}>${esc(o)}</option>`).join('');
      return `<div class="grow"><label>${esc(f.label)}</label><select data-param="${esc(f.key)}" data-node="${n.id}">${opts}</select></div>`;
    }
    if (f.type === 'check') {
      return `<div class="grow"><label>${esc(f.label)}</label><input type="checkbox" data-param="${esc(f.key)}" data-node="${n.id}" ${v ? 'checked' : ''}></div>`;
    }
    const min = f.min === undefined ? '' : ` min="${f.min}"`;
    const max = f.max === undefined ? '' : ` max="${f.max}"`;
    return `<div class="grow"><label>${esc(f.label)}</label><input type="number" data-param="${esc(f.key)}" data-node="${n.id}" value="${esc(v)}"${min}${max}></div>`;
  }

  function nodeHTML(n) {
    const def = M.NODE_OPS[n.type] || { label: n.type, inputs: 1, params: [] };
    const isOut = n.type === 'output';
    let body = '';
    if (n.type === 'source') {
      const pool = nodePool();
      const cur = nodeState.sources[n.id];
      const opts = pool.map((p, i) => `<option value="${i}"${p.image === cur ? ' selected' : ''}>${esc(p.label)}</option>`).join('');
      body += `<div class="grow"><select data-src-select="${n.id}" style="width:100%">${opts || '<option value="">（先分析或载入图片）</option>'}</select></div>
        <div class="grow btns"><button class="gbtn" data-src-file="${n.id}">载入图片…</button><span class="gmeta">${cur ? cur.width + '×' + cur.height : '—'}</span></div>`;
    } else {
      for (let i = 0; i < (def.inputs || 1); i++) {
        body += `<div class="gport-row"><span class="gport in" data-in="${i}" data-node="${n.id}"></span><span class="gl">输入 ${i + 1}</span></div>`;
      }
      for (const f of def.params || []) body += nodeParamHTML(n, f);
      if (isOut) {
        body += `<canvas class="gout-canvas" data-out-canvas="${n.id}" width="1" height="1"></canvas>
          <div class="gerr" data-out-err="${n.id}"></div>
          <div class="grow btns"><button class="gbtn" data-out-png="${n.id}">下载 PNG</button><button class="gbtn" data-out-bmp="${n.id}">下载 BMP</button></div>
          <div class="gmeta" data-out-meta="${n.id}"></div>`;
      }
    }
    const outPort = !isOut
      ? `<span class="gport out" data-out="1" data-node="${n.id}"></span>` : '';
    return `<div class="gnode${n.type === 'source' ? ' source' : ''}${isOut ? ' outnode' : ''}" data-node="${n.id}" style="left:${n.x}px;top:${n.y}px">
      <div class="gnode-head"><span class="gn">${esc(def.label)}</span><button class="gx" data-del="${n.id}" title="删除">×</button></div>
      <div class="gnode-body">${body}</div>${outPort}
    </div>`;
  }

  function paintNodes() {
    const world = $('#node-world');
    if (!world) return;
    for (const el of Array.from(world.querySelectorAll('.gnode'))) el.remove();
    for (const n of nodeState.nodes) world.insertAdjacentHTML('beforeend', nodeHTML(n));
    redrawWires();
  }

  function nodeSocketPos(el) {
    const world = $('#node-world');
    if (!el || !world) return null;
    const r = el.getBoundingClientRect(), w = world.getBoundingClientRect();
    return { x: r.left - w.left + r.width / 2, y: r.top - w.top + r.height / 2 };
  }

  function redrawWires() {
    const svg = $('#node-wires');
    if (!svg) return;
    const parts = [];
    for (const l of nodeState.links) {
      const from = nodeSocketPos(document.querySelector(`.gnode[data-node="${l.from}"] .gport.out`));
      const to = nodeSocketPos(document.querySelector(`.gnode[data-node="${l.to}"] [data-in="${l.port}"]`));
      if (!from || !to) continue;
      const dx = Math.max(40, Math.abs(to.x - from.x) * 0.5);
      parts.push(`<path d="M ${from.x} ${from.y} C ${from.x + dx} ${from.y}, ${to.x - dx} ${to.y}, ${to.x} ${to.y}"/>`);
    }
    if (nodeState.pending) {
      const from = nodeSocketPos(document.querySelector(`.gnode[data-node="${nodeState.pending.from}"] .gport.out`));
      if (from) {
        const dx = Math.max(40, Math.abs(nodeState.pending.x - from.x) * 0.5);
        parts.push(`<path class="pending" d="M ${from.x} ${from.y} C ${from.x + dx} ${from.y}, ${nodeState.pending.x - dx} ${nodeState.pending.y}, ${nodeState.pending.x} ${nodeState.pending.y}"/>`);
      }
    }
    svg.innerHTML = parts.join('');
  }

  function nodeEval() {
    const res = M.evalNodeGraph(nodeState.nodes, nodeState.links, nodeState.sources);
    nodeState.last = res;
    for (const n of nodeState.nodes) {
      if (n.type !== 'output') continue;
      const canvas = document.querySelector(`canvas[data-out-canvas="${n.id}"]`);
      const err = document.querySelector(`[data-out-err="${n.id}"]`);
      const meta = document.querySelector(`[data-out-meta="${n.id}"]`);
      const img = res.images[n.id];
      if (err) err.textContent = res.errors[n.id] || '';
      if (canvas) {
        if (img) {
          const R = M.renderImage(img, 260);
          if (R) {
            canvas.width = R.width; canvas.height = R.height;
            canvas.style.display = '';
            canvas.getContext('2d').putImageData(new ImageData(R.data, R.width, R.height), 0, 0);
          }
        } else {
          canvas.width = 1; canvas.height = 1;
          canvas.style.display = 'none';
        }
      }
      if (meta) meta.textContent = img ? `${img.width} × ${img.height}` : '';
    }
    const shown = nodeState.nodes.find(n => n.type === 'output' && res.images[n.id])
      || nodeState.nodes.find(n => n.type === 'source' && nodeState.sources[n.id]);
    if (shown) {
      const img = res.images[shown.id] || nodeState.sources[shown.id];
      const label = shown.type === 'output' ? '节点输出 #' + shown.id : '节点输入';
      pvShowImage(img, label);
    }
  }

  function nodeConnect(from, to, port) {
    if (from === to) return;
    nodeState.links = nodeState.links.filter(l => !(l.to === to && l.port === port));
    nodeState.links.push({ from, to, port });
    nodeEval();
    redrawWires();
  }

  function nodeDelete(id) {
    nodeState.nodes = nodeState.nodes.filter(n => n.id !== id);
    nodeState.links = nodeState.links.filter(l => l.from !== id && l.to !== id);
    delete nodeState.sources[id];
    paintNodes();
    nodeEval();
  }

  function nodeClear() {
    nodeState.nodes = [];
    nodeState.links = [];
    nodeState.sources = {};
    nodeState.seq = 1;
    nodeState.last = null;
    paintNodes();
    nodeEval();
  }

  function nodeWorldPoint(e) {
    const w = $('#node-world').getBoundingClientRect();
    return { x: e.clientX - w.left, y: e.clientY - w.top };
  }

  function bindNodeEditor() {
    const sel = $('#node-add');
    if (!sel) return;
    sel.innerHTML = Object.keys(M.NODE_OPS).map(k => `<option value="${k}">${esc(M.NODE_OPS[k].label)}</option>`).join('');
    const world = $('#node-world');
    const wrap = $('#node-wrap');

    $('#node-add-btn').addEventListener('click', () => {
      const p = { x: (wrap ? wrap.scrollLeft : 0) + 80, y: (wrap ? wrap.scrollTop : 0) + 60 + (nodeState.nodes.length % 6) * 18 };
      const n = nodeAdd(sel.value, p.x, p.y);
      if (!n) return;
      paintNodes();
      nodeEval();
    });
    $('#node-clear').addEventListener('click', () => nodeClear());

    $('#node-file').addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      e.target.value = '';
      if (!file) return;
      const nodeId = nodeState.pendingSource;
      try {
        let bmp;
        try { bmp = await createImageBitmap(file); }
        catch (_) {
          const img = new Image();
          const url = URL.createObjectURL(file);
          try { await new Promise((res, rej) => { img.onload = res; img.onerror = rej; img.src = url; }); }
          finally { setTimeout(() => URL.revokeObjectURL(url), 1000); }
          bmp = img;
        }
        const W = bmp.width || bmp.naturalWidth, H = bmp.height || bmp.naturalHeight;
        if (!W || !H) throw new Error('图片尺寸为 0');
        const cv = document.createElement('canvas');
        cv.width = W; cv.height = H;
        const ctx = cv.getContext('2d');
        ctx.drawImage(bmp, 0, 0);
        const d = ctx.getImageData(0, 0, W, H).data;
        const n = W * H;
        const R = new Uint8Array(n), G = new Uint8Array(n), B = new Uint8Array(n), A = new Uint8Array(n);
        for (let i = 0; i < n; i++) {
          R[i] = d[i * 4]; G[i] = d[i * 4 + 1]; B[i] = d[i * 4 + 2]; A[i] = d[i * 4 + 3];
        }
        const image = { width: W, height: H, bitDepth: 8, colorType: 'RGBA', channels: { R, G, B, A }, error: null };
        nodeState.uploads.push({ label: file.name, image });
        if (nodeId) nodeState.sources[nodeId] = image;
        paintNodes();
        nodeEval();
        setStatus(`已载入节点图像：${file.name}（${W}×${H}）`);
      } catch (err) {
        setStatus('<span style="color:var(--danger)">载入图片失败：' + esc(err && err.message || err) + '</span>');
      }
    });

    world.addEventListener('pointerdown', (e) => {
      const del = e.target.closest('[data-del]');
      if (del) { e.preventDefault(); nodeDelete(parseInt(del.dataset.del, 10)); return; }
      const inPort = e.target.closest('.gport.in');
      if (inPort) {
        e.preventDefault();
        const to = parseInt(inPort.dataset.node, 10), port = parseInt(inPort.dataset.in, 10);
        nodeState.links = nodeState.links.filter(l => !(l.to === to && l.port === port));
        redrawWires();
        nodeEval();
        return;
      }
      const outPort = e.target.closest('.gport.out');
      if (outPort) {
        e.preventDefault();
        nodeState.pending = { from: parseInt(outPort.dataset.node, 10), x: 0, y: 0 };
        const p = nodeWorldPoint(e);
        nodeState.pending.x = p.x; nodeState.pending.y = p.y;
        redrawWires();
        return;
      }
      const head = e.target.closest('.gnode-head');
      if (head) {
        e.preventDefault();
        const el = head.closest('.gnode');
        const id = parseInt(el.dataset.node, 10);
        const n = nodeById(id);
        if (!n) return;
        const p = nodeWorldPoint(e);
        nodeState.drag = { id, dx: p.x - n.x, dy: p.y - n.y };
        el.classList.add('active');
        document.querySelectorAll('.gnode.active').forEach(x => { if (x !== el) x.classList.remove('active'); });
      }
    });

    document.addEventListener('pointermove', (e) => {
      if (nodeState.pending) {
        const p = nodeWorldPoint(e);
        nodeState.pending.x = p.x;
        nodeState.pending.y = p.y;
        redrawWires();
      } else if (nodeState.drag) {
        const n = nodeById(nodeState.drag.id);
        if (!n) return;
        const p = nodeWorldPoint(e);
        n.x = Math.max(0, Math.round(p.x - nodeState.drag.dx));
        n.y = Math.max(0, Math.round(p.y - nodeState.drag.dy));
        const el = document.querySelector(`.gnode[data-node="${n.id}"]`);
        if (el) { el.style.left = n.x + 'px'; el.style.top = n.y + 'px'; }
        redrawWires();
      }
    });

    document.addEventListener('pointerup', (e) => {
      if (nodeState.pending) {
        const el = document.elementFromPoint(e.clientX, e.clientY);
        const target = el && el.closest ? el.closest('.gport.in') : null;
        const pending = nodeState.pending;
        nodeState.pending = null;
        if (target) {
          nodeConnect(pending.from, parseInt(target.dataset.node, 10), parseInt(target.dataset.in, 10));
        }
        redrawWires();
      }
      if (nodeState.drag) {
        nodeState.drag = null;
        document.querySelectorAll('.gnode.active').forEach(x => x.classList.remove('active'));
      }
    });

    world.addEventListener('change', (e) => {
      const t = e.target;
      if (t.matches('[data-src-select]')) {
        const id = parseInt(t.dataset.srcSelect, 10);
        const pool = nodePool();
        const p = pool[parseInt(t.value, 10)];
        if (p) nodeState.sources[id] = p.image;
        else delete nodeState.sources[id];
        paintNodes();
        nodeEval();
        return;
      }
      if (t.matches('[data-param]')) {
        const n = nodeById(parseInt(t.dataset.node, 10));
        if (!n) return;
        const v = t.type === 'checkbox' ? t.checked : (t.type === 'number' ? t.value : t.value);
        n.params[t.dataset.param] = v;
        nodeEval();
      }
    });
    world.addEventListener('input', (e) => {
      const t = e.target;
      if (t.matches('[data-param]') && t.type === 'number') {
        const n = nodeById(parseInt(t.dataset.node, 10));
        if (n) n.params[t.dataset.param] = t.value;
        nodeEval();
      }
    });
    world.addEventListener('click', (e) => {
      const srcFile = e.target.closest('[data-src-file]');
      if (srcFile) {
        nodeState.pendingSource = parseInt(srcFile.dataset.srcFile, 10);
        $('#node-file').click();
        return;
      }
      const png = e.target.closest('[data-out-png]');
      if (png) {
        const n = nodeById(parseInt(png.dataset.outPng, 10));
        const img = n && nodeState.last && nodeState.last.images[n.id];
        const cv = img && canvasFromImage(img);
        if (cv) dlCanvas(cv, `node-output-${img.width}x${img.height}.png`);
        return;
      }
      const bmp = e.target.closest('[data-out-bmp]');
      if (bmp) {
        const n = nodeById(parseInt(bmp.dataset.outBmp, 10));
        const img = n && nodeState.last && nodeState.last.images[n.id];
        const out = img && M.encodeBMP(img);
        if (out) dl(`node-output-${img.width}x${img.height}.bmp`, out);
      }
    });
  }

  let webOnShow = null, crackOnShow = null, reOnShow = null;

  function bindViews() {
    $('#branch-graph').addEventListener('click', e => {
      const button = e.target.closest('[data-branch-index]');
      if (!button || state.busy) return;
      const item = branchItems()[Number(button.dataset.branchIndex)];
      if (!item) return;
      $('#viewtabs [data-view="analysis"]').click();
      showBranchItem(item);
    });
    $$('#viewtabs .vtab').forEach(b => b.addEventListener('click', () => {
      const view = b.dataset.view || 'analysis';
      $$('#viewtabs .vtab').forEach(x => x.classList.toggle('on', x === b));
      $('#content').style.display = view === 'analysis' ? '' : 'none';
      $('#pane-nodes').style.display = view === 'nodes' ? 'flex' : 'none';
      $('#pane-codec').style.display = view === 'codec' ? 'flex' : 'none';
      $('#pane-web').style.display = view === 'web' ? 'flex' : 'none';
      $('#pane-crack').style.display = view === 'crack' ? 'flex' : 'none';
      $('#pane-re').style.display = view === 're' ? 'flex' : 'none';
      $('#pane-solver').style.display = view === 'solver' ? 'flex' : 'none';
      $('#pane-about').style.display = view === 'about' ? 'block' : 'none';
      $('#pv').style.display = (view === 'about' || view === 'codec' || view === 'web' || view === 'crack' || view === 're' || view === 'solver') ? 'none' : '';
      $('#filters').style.display = (view === 'analysis' && state.items.some(x => x.result)) ? '' : 'none';
      if (view === 'nodes') {
        renderBranches();
        nodeEnsureGraph();
        nodeEval();
      } else if (view === 'about') {
        renderAbout();
      } else if (view === 'web') {
        if (webOnShow) webOnShow();
      } else if (view === 'crack') {
        if (crackOnShow) crackOnShow();
      } else if (view === 're') {
        if (reOnShow) reOnShow();
      } else if (view === 'solver') {
        if (solverOnShow) solverOnShow();
      } else if (view === 'analysis') {
        if (state.result) pvShowResult(state.result);
        mirrorCompanionToAnalysis();
      }
    }));
    const pvToggle = $('#pv-toggle');
    if (pvToggle) pvToggle.addEventListener('click', () => {
      const pane = $('#pv');
      if (!pane) return;
      pane.classList.toggle('collapsed');
      pvToggle.textContent = pane.classList.contains('collapsed') ? '⇤' : '⇥';
      if (!pane.classList.contains('collapsed') && pv.source) {
        // 展开后按新宽度重画
        const r = state.result;
        if (r && $('#pane-nodes') && $('#pane-nodes').style.display !== 'none') nodeEval();
        else if (r) pvShowResult(r);
      }
    });
  }

  // ---------- 编码工具 ----------
  function bindCodec() {
    const pane = $('#pane-codec');
    if (!pane) return;
    const sel = $('#codec-op');
    const alpha = $('#codec-alpha');
    const inp = $('#codec-in');
    const out = $('#codec-out');
    const note = $('#codec-note');
    const results = $('#codec-results');
    sel.innerHTML = (M.CODEC_OPS || []).map(g =>
      `<optgroup label="${esc(g.group)}">${g.items.map(it => `<option value="${it.id}">${esc(it.label)}</option>`).join('')}</optgroup>`
    ).join('');
    sel.value = 'base64-decode';
    const isCustom = () => /^custom-/.test(sel.value);
    const syncAlpha = () => { alpha.style.display = isCustom() ? '' : 'none'; };
    sel.addEventListener('change', syncAlpha);
    syncAlpha();
    const labelById = {};
    for (const g of M.CODEC_OPS || []) for (const it of g.items) labelById[it.id] = it.label;
    const codecLabel = id => {
      if (/^rot\d+$/.test(id)) return id.toUpperCase();
      if (id === 'atbash') return 'Atbash';
      const s = labelById[id + '-decode'] || labelById[id] || id;
      return s.replace(/ 解码$/, '');
    };
    let last = null;
    const setNote = (t, bad) => { note.textContent = t; note.style.color = bad ? 'var(--danger)' : ''; };
    const run = () => {
      syncAlpha();
      const r = M.codecApply(sel.value, inp.value, { alphabet: alpha.value.trim() });
      if (!r.ok) { last = null; out.value = ''; setNote('失败：' + (r.error || '无法解码'), true); return; }
      last = r;
      out.value = r.text;
      setNote(r.binary ? `二进制结果 ${r.bytes.length} 字节，按 hex 显示，可以下载原字节` : `完成 · ${r.text.length} 字符`);
    };
    $('#codec-run').addEventListener('click', run);
    $('#codec-swap').addEventListener('click', () => {
      if (!out.value) return;
      inp.value = out.value; out.value = ''; last = null;
      setNote('已把结果放回输入');
    });
    $('#codec-copy').addEventListener('click', () => {
      if (!out.value) return;
      copyText(out.value).then(ok => setNote(ok ? '已复制' : '复制失败：浏览器不给剪贴板权限', !ok));
    });
    $('#codec-dl').addEventListener('click', () => {
      if (!last || !last.ok) { setNote('还没有结果可下载', true); return; }
      if (last.binary && last.bytes) dl('codec-out.bin', last.bytes);
      else dl('codec-out.txt', new TextEncoder().encode(last.text), 'text/plain');
    });
    $('#codec-load').addEventListener('click', () => {
      const it = state.items.find(x => x.bytes) || (state.bytes ? { bytes: state.bytes } : null);
      if (!it) { setNote('当前没有文件', true); return; }
      const textCap = 1 << 20, binCap = 65536;
      const t = it.bytes.length > textCap * 4
        ? new TextDecoder('utf-8').decode(it.bytes.subarray(0, textCap))
        : M.utf8(it.bytes);
      if (t != null && M.printableRatio(it.bytes.subarray(0, 4096)) > 0.85) {
        inp.value = t.length > textCap ? t.slice(0, textCap) : t;
        setNote(`已读入文本（${Math.min(t.length, textCap)}/${it.bytes.length} 字节）`);
      } else {
        const take = it.bytes.subarray(0, binCap);
        inp.value = M.hexEncode(take);
        setNote(`二进制文件：已读入前 ${take.length}/${it.bytes.length} 字节的 hex`);
      }
    });
    const brute = $('#codec-brute');
    let bruteInputVersion = 0;
    inp.addEventListener('input', () => {
      bruteInputVersion++;
      results._list = null;
      results.replaceChildren();
    });
    brute.addEventListener('click', async () => {
      const input = inp.value, version = bruteInputVersion;
      if (input.length > 16384) { setNote('编码爆破最多处理 16 Ki 字符，请选取可疑片段。', true); return; }
      brute.disabled = true;
      setNote('正在尝试编码…');
      try {
        const flagFormat = M.getFlagFormat();
        const list = await submitWorker(ensureWorker(), { kind: 'brute-codec', text: input, flagFormat }, () => {
          const before = M.getFlagFormat();
          M.setFlagFormat(flagFormat);
          try { return M.bruteDecode(input); } finally { M.setFlagFormat(before); }
        }, 8000);
        if (version !== bruteInputVersion || inp.value !== input) { setNote('输入已更新，可以重新执行。'); return; }
        results._list = list;
        results.innerHTML = list.length ? list.map((r, i) =>
          `<div class="codec-hit" data-hit="${i}"><span class="kind">${esc(r.path ? r.path.map(codecLabel).join(' → ') : codecLabel(r.kind))}</span><span class="score">${r.score.toFixed(1)}</span><pre>${esc(r.text.slice(0, 400))}</pre></div>`
        ).join('') : '<div class="cp-note">没有解出可读结果。可以试试自定义 Base 表，或缩小范围再试。</div>';
        setNote(`爆破 ${list.length} 条候选（按可读性 + flag 命中打分），点一条载入结果`);
      } catch (e) {
        if (version === bruteInputVersion && inp.value === input) setNote(e.message || String(e), true);
      } finally {
        brute.disabled = false;
      }
    });
    results.addEventListener('click', e => {
      const hit = e.target.closest && e.target.closest('.codec-hit');
      if (!hit || !results._list) return;
      const r = results._list[parseInt(hit.dataset.hit, 10)];
      if (!r) return;
      out.value = r.text; last = { ok: true, text: r.text };
      setNote('已载入候选：' + (r.path ? r.path.map(codecLabel).join(' → ') : codecLabel(r.kind)));
    });
  }

  function bindCipher() {
    const form = $('#codec-cipher');
    const encoding = $('#codec-encoding');
    const encodingTab = $('#codec-mode-encoding'), cipherTab = $('#codec-mode-cipher');
    const alg = $('#cipher-algorithm'), key = $('#cipher-key'), format = $('#cipher-format'), input = $('#cipher-in');
    const output = $('#cipher-out'), outputFormat = $('#cipher-output-format'), file = $('#cipher-file');
    const save = $('#cipher-save'), note = $('#cipher-note'), run = $('#cipher-run'), useParameter = $('#cipher-use-parameter');
    const keySource = $('#cipher-key-source'), direction = $('#cipher-direction'), tagInput = $('#cipher-tag');
    const tagValue = $('#cipher-tag-value'), detach = $('#cipher-detach'), stats = $('#cipher-stats'), statsBox = $('#cipher-stats-result');
    const keyFields = {
      caesar: ['位移', '例如 3'], vigenere: ['密钥', '例如 LEMON'], affine: ['密钥 a,b', '例如 5,8'],
      'rail-fence': ['栅栏行数', '例如 3'], xor: ['密钥（Hex）', '例如 1a2b'],
      columnar: ['列置换密钥', '例如 ZEBRAS'], playfair: ['Playfair 密钥', '例如 MONARCHY'],
      hill: ['矩阵（4 或 9 个数）', '例如 3,3,2,5 或 6,24,1,13,16,10,20,17,15'],
      beaufort: ['Beaufort 密钥', '例如 FORTIFICATION'], autokey: ['自动密钥种子', '例如 QUEENLY']
    };
    let last = null;
    let busy = false;
    function view(cipher) {
      form.hidden = !cipher;
      encoding.hidden = cipher;
      encodingTab.setAttribute('aria-pressed', String(!cipher));
      cipherTab.setAttribute('aria-pressed', String(cipher));
      const cryptoTab = $('#codec-mode-crypto'), cryptoPane = $('#codec-crypto');
      if (cryptoPane) cryptoPane.hidden = true;
      if (cryptoTab) cryptoTab.setAttribute('aria-pressed', 'false');
    }
    encodingTab.addEventListener('click', () => view(false));
    cipherTab.addEventListener('click', () => view(true));
    function sync() {
      const aes = M.AES_MODES.includes(alg.value);
      const classic = M.CLASSIC_CIPHERS.includes(alg.value);
      const supportsEnc = aes && alg.value !== 'AES-GCM';
      if (!supportsEnc) keySource.value = 'raw';
      const useEnc = supportsEnc && keySource.value === 'openssl';
      const isFile = !classic && format.value === 'file';
      const [label, placeholder] = useEnc ? ['口令', '按原文件的口令填写'] : keyFields[alg.value] || ['密钥（Hex）', '16、24 或 32 字节'];
      $('#cipher-key-label').textContent = label;
      key.placeholder = placeholder;
      key.type = aes ? 'password' : 'text';
      const show = (selector, enabled) => $$(selector, form).forEach(label => {
        label.hidden = !enabled;
        $('input, select', label).disabled = !enabled;
      });
      show('[data-cipher-key-source]', supportsEnc);
      show('[data-cipher-aes]', aes && !useEnc);
      show('[data-cipher-enc]', useEnc);
      show('[data-cipher-gcm]', alg.value === 'AES-GCM');
      show('[data-cipher-tag-input]', alg.value === 'AES-GCM' && direction.value === 'decrypt');
      show('[data-cipher-ctr]', alg.value === 'AES-CTR' && !useEnc);
      $('#cipher-formats').hidden = classic;
      const hint = $('#cipher-hint');
      if (hint) hint.textContent = ['columnar', 'playfair', 'hill'].includes(alg.value)
        ? '只处理英文字母：空格、数字和标点会被丢弃。'
        : alg.value === 'rail-fence' ? '保留空格、数字和标点。'
        : ['caesar', 'vigenere', 'affine', 'beaufort', 'autokey'].includes(alg.value) ? '只变换英文字母，其他字符原样保留。' : '';
      file.hidden = !isFile;
      input.disabled = isFile;
      stats.disabled = isFile;
      input.placeholder = isFile ? '使用本机文件作为输入' : '输入要处理的内容';
    }
    function displayBytes() {
      if (last.tag && detach.checked) return last.bytes.subarray(0, last.bytes.length - last.tag.length / 2);
      return last.bytes;
    }
    function showResult() {
      $('#cipher-tag-output').hidden = !last?.tag;
      tagValue.value = last?.tag || '';
      if (!last) { output.value = ''; save.disabled = true; useParameter.hidden = true; return; }
      save.disabled = false;
      useParameter.hidden = !last.parameter || !!last.salt;
      if (last.bytes) {
        const cap = 16384;
        const data = displayBytes();
        const bytes = data.subarray(0, cap);
        output.value = outputFormat.value === 'base64' ? M.b64encode(bytes) : outputFormat.value === 'utf8'
          ? new TextDecoder().decode(bytes) : M.hexEncode(bytes);
        note.textContent = `${fmtSize(data.length)}${data.length > cap ? ' · 预览仅显示前 16 KiB，下载保留全部' : ''}`
          + (last.parameter ? ` · IV / Counter ${last.parameter}` : '') + (last.salt ? ` · 盐 ${last.salt}` : '');
      } else {
        output.value = last.text;
        note.textContent = `完成 · ${last.text.length} 字符`;
      }
    }
    const clearKeys = () => {
      key.value = '';
      $('#cipher-parameter').value = '';
      tagInput.value = '';
      detach.checked = false;
      last = null;
      note.textContent = '';
      showResult();
      sync();
    };
    alg.addEventListener('change', clearKeys);
    keySource.addEventListener('change', clearKeys);
    direction.addEventListener('change', sync);
    format.addEventListener('change', sync);
    outputFormat.addEventListener('change', showResult);
    detach.addEventListener('change', showResult);
    $('#cipher-copy-tag').addEventListener('click', () => {
      if (last?.tag) copyText(last.tag).then(ok => { if (ok) note.textContent = '已复制 Tag（Hex）'; });
    });
    save.addEventListener('click', () => {
      if (last?.bytes) dl('cipher-result.bin', displayBytes());
      else if (last) dl('cipher-result.txt', last.text, 'text/plain;charset=utf-8');
    });
    useParameter.addEventListener('click', () => {
      if (!last?.parameter) return;
      $('#cipher-parameter').value = last.parameter;
      direction.value = 'decrypt';
      sync();
    });
    stats.addEventListener('click', async () => {
      const text = input.value;
      if (text.length > 256 * 1024) { note.textContent = '文字统计输入超过 256 Ki 字符'; return; }
      stats.disabled = true;
      try {
        const result = await submitWorker(ensureWorker(), { kind: 'cipher-stats', text }, () => M.letterStatistics(text), 5000);
        if (input.value !== text) return;
        const first = `字母数 ${result.total} · 重合指数 ${result.index === null ? '—' : result.index.toFixed(5)}`;
        const rows = Array.from(result.counts, (n, i) => `${String.fromCharCode(65 + i)}\t${n}\t${result.total ? (100 * n / result.total).toFixed(2) : '0.00'}%`);
        $('#cipher-stats-text').textContent = [first, ...rows].join('\n');
        statsBox.hidden = false;
      } catch (error) {
        note.textContent = error.message || String(error);
      } finally {
        sync();
      }
    });
    input.addEventListener('input', () => { statsBox.hidden = true; });
    $('#cipher-stats-copy').addEventListener('click', () => copyText($('#cipher-stats-text').textContent));
    form.addEventListener('submit', async e => {
      e.preventDefault();
      if (busy) return;
      const params = Object.fromEntries(new FormData(form));
      const controls = $$('fieldset, #cipher-formats select, #cipher-file, #cipher-run', form);
      busy = true;
      controls.forEach(el => { el.disabled = true; });
      last = null;
      showResult();
      note.textContent = '处理中…';
      try {
        const classic = M.CLASSIC_CIPHERS.includes(params.algorithm);
        if (!classic && params.format === 'file') {
          const selected = file.files[0];
          if (!selected) throw new Error('请选择本机输入文件');
          if (selected.size > M.CIPHER_MAX_BYTES + M.CIPHER_MAX_OVERHEAD) throw new Error('输入超过 4 MiB');
          params.input = new Uint8Array(await selected.arrayBuffer());
        } else if ((params.text || '').length > (classic ? 256 * 1024 : 3 * M.CIPHER_MAX_BYTES)) {
          throw new Error('输入超过长度上限');
        }
        last = await submitWorker(ensureWorker(), { kind: 'cipher', params }, () => M.cipherApply(params), 10000);
        showResult();
      } catch (err) {
        note.textContent = err.message || String(err);
      } finally {
        busy = false;
        controls.forEach(el => { el.disabled = false; });
        sync();
      }
    });
    run.disabled = false;
    sync();
  }

  // ---------- Crypto 求解 ----------
  function bindCrypto() {
    const root = $('#codec-crypto');
    if (!root) return;
    const modes = { encoding: $('#codec-mode-encoding'), cipher: $('#codec-mode-cipher'), crypto: $('#codec-mode-crypto') };
    const views = { encoding: $('#codec-encoding'), cipher: $('#codec-cipher'), crypto: root };
    const subs = { rsa: $('#crypto-sub-rsa'), classic: $('#crypto-sub-classic'), xor: $('#crypto-sub-xor') };
    const subViews = { rsa: $('#crypto-rsa'), classic: $('#crypto-classic'), xor: $('#crypto-xor') };
    let curSub = 'rsa';
    function showMode(mode) {
      for (const k of Object.keys(views)) {
        if (views[k]) views[k].hidden = k !== mode;
        if (modes[k]) modes[k].setAttribute('aria-pressed', String(k === mode));
      }
    }
    function showSub(sub) {
      curSub = sub;
      for (const k of Object.keys(subViews)) {
        subViews[k].hidden = k !== sub;
        subs[k].setAttribute('aria-pressed', String(k === sub));
      }
    }
    modes.crypto.addEventListener('click', () => { showMode('crypto'); showSub(curSub); });
    subs.rsa.addEventListener('click', () => showSub('rsa'));
    subs.classic.addEventListener('click', () => showSub('classic'));
    subs.xor.addEventListener('click', () => showSub('xor'));

    const noteSet = (el, text, bad) => { if (!el) return; el.textContent = text || ''; el.style.color = bad ? 'var(--danger)' : ''; };
    const STATUS_ICON = { success: '✓', failed: '✗', skipped: '—' };
    function renderAttempts(list) {
      return (list || []).map(a =>
        `<div class="rsa-attempt ${esc(a.status || '')}"><b>${esc(a.label || a.id || '')}</b> <span class="rsa-status">${STATUS_ICON[a.status] || ''}</span>` +
        (a.detail ? `<pre>${esc(a.detail)}</pre>` : '') + '</div>').join('');
    }
    function copyRow(box, key, value) {
      const idx = box._copy.push(String(value)) - 1;
      return `<div class="rsa-row"><span class="rsa-key">${esc(key)}</span><code>${esc(value)}</code>` +
        `<button class="mini" type="button" data-copy-index="${idx}">复制</button></div>`;
    }
    function renderFound(box, title, fields) {
      const rows = fields.filter(f => f[1] != null && f[1] !== '');
      if (!rows.length) return '';
      return `<div class="rsa-found"><b>${esc(title)}</b>` + rows.map(f => copyRow(box, f[0], f[1])).join('') + '</div>';
    }
    function bindCopy(box, note) {
      box.addEventListener('click', e => {
        const btn = e.target.closest && e.target.closest('[data-copy-index]');
        if (!btn || !box._copy) return;
        const v = box._copy[Number(btn.dataset.copyIndex)];
        if (v != null) copyText(v).then(ok => noteSet(note, ok ? '已复制' : '复制失败：浏览器不给剪贴板权限', !ok));
      });
    }

    // RSA 工具箱
    const rsaForm = $('#crypto-rsa'), rsaNote = $('#rsa-note'), rsaResults = $('#rsa-results');
    let rsaBusy = false;
    bindCopy(rsaResults, rsaNote);
    rsaForm.addEventListener('submit', async e => {
      e.preventDefault();
      if (rsaBusy) return;
      const params = Object.fromEntries(new FormData(rsaForm));
      rsaBusy = true;
      const btn = $('#rsa-run');
      btn.disabled = true;
      noteSet(rsaNote, '求解中…');
      rsaResults._copy = [];
      rsaResults.replaceChildren();
      try {
        const r = await submitWorker(ensureWorker(), { kind: 'crypto-rsa', params }, () => M.rsaSolve(params), 30000);
        rsaResults._copy = [];
        rsaResults.innerHTML = renderAttempts(r.attempts) +
          renderFound(rsaResults, '结果', [['p', r.found.p], ['q', r.found.q], ['d', r.found.d], ['φ(n)', r.found.phi],
            ['m', r.found.m], ['hex', r.found.hex], ['text', r.found.text], ['PKCS#1 v1.5', r.found.pkcs1]]);
        noteSet(rsaNote, r.ok ? '已求解' : '没有解出明文（看下面每条尝试的原因）', !r.ok);
      } catch (err) {
        noteSet(rsaNote, err.message || String(err), true);
      } finally {
        rsaBusy = false;
        btn.disabled = false;
      }
    });

    const multiRun = $('#rsa-multi-run'), multiNote = $('#rsa-multi-note'), multiResults = $('#rsa-multi-results');
    let multiBusy = false;
    bindCopy(multiResults, multiNote);
    multiRun.addEventListener('click', async () => {
      if (multiBusy) return;
      const text = $('#rsa-multi-in').value;
      if (!text.trim()) { noteSet(multiNote, '请填写多组 n e c', true); return; }
      multiBusy = true;
      multiRun.disabled = true;
      noteSet(multiNote, '分析中…');
      multiResults._copy = [];
      multiResults.replaceChildren();
      try {
        const r = await submitWorker(ensureWorker(), { kind: 'crypto-rsa-multi', text }, () => M.rsaMultiSolve(text), 30000);
        multiResults._copy = [];
        const foundHtml = (r.found || []).map(f => renderFound(multiResults, '第 ' + f.line + ' 行', [
          ['text', f.text], ['m', f.m], ['hex', f.hex], ['p', f.p], ['q', f.q], ['d', f.d]
        ])).join('');
        multiResults.innerHTML = renderAttempts(r.attempts) + foundHtml;
        noteSet(multiNote, (r.found || []).length ? `解出 ${r.found.length} 行` : '没有解出明文', !(r.found || []).length);
      } catch (err) {
        noteSet(multiNote, err.message || String(err), true);
      } finally {
        multiBusy = false;
        multiRun.disabled = false;
      }
    });

    // 古典求解
    const classicForm = $('#crypto-classic'), classicNote = $('#classic-note'), classicRes = $('#classic-results');
    const classicIn = $('#classic-in'), classicOut = $('#classic-out');
    let classicBusy = false;
    classicForm.addEventListener('submit', async e => {
      e.preventDefault();
      if (classicBusy) return;
      const method = $('#classic-method').value;
      const text = classicIn.value;
      if (!text.trim()) { noteSet(classicNote, '请粘贴密文', true); return; }
      classicBusy = true;
      $('#classic-run').disabled = true;
      noteSet(classicNote, '求解中…');
      classicRes._list = null;
      classicRes.replaceChildren();
      try {
        const r = await submitWorker(ensureWorker(), { kind: 'crypto-classic', method, params: { text } },
          () => M.classicSolve(method, { text }), 30000);
        const list = r.candidates || [];
        classicRes._list = list;
        classicRes.innerHTML = list.length ? list.map((c, i) =>
          `<div class="codec-hit" data-hit="${i}"><span class="kind">${esc(c.key)}</span>` +
          `<span class="score">${Number(c.score).toFixed(1)}</span><pre>${esc(String(c.text).slice(0, 400))}</pre></div>`
        ).join('') : '<div class="cp-note">没有候选。</div>';
        noteSet(classicNote, `得到 ${list.length} 条候选，点一条填到右边`);
      } catch (err) {
        noteSet(classicNote, err.message || String(err), true);
      } finally {
        classicBusy = false;
        $('#classic-run').disabled = false;
      }
    });
    classicRes.addEventListener('click', e => {
      const hit = e.target.closest && e.target.closest('.codec-hit');
      if (!hit || !classicRes._list) return;
      const c = classicRes._list[Number(hit.dataset.hit)];
      if (!c) return;
      classicOut.value = c.text;
      noteSet(classicNote, '已载入候选：密钥 ' + c.key);
    });

    // XOR 破解
    const xorForm = $('#crypto-xor'), xorNote = $('#xor-note'), xorRes = $('#xor-results');
    const xorIn = $('#xor-in'), xorOut = $('#xor-out'), xorMode = $('#xor-mode'), xorFormat = $('#xor-format');
    const xorCrib = $('#xor-crib'), xorFile = $('#xor-file');
    let xorBytes = null, xorBusy = false;
    function syncXor() {
      const isCrib = xorMode.value === 'crib';
      xorCrib.hidden = !isCrib;
      const isFile = xorFormat.value === 'file';
      xorFile.hidden = !isFile;
      xorIn.disabled = isFile;
      xorIn.placeholder = isFile ? '使用本机文件作为输入' : '粘贴密文……';
    }
    xorMode.addEventListener('change', syncXor);
    xorFormat.addEventListener('change', () => { xorBytes = null; xorFile.value = ''; syncXor(); });
    xorFile.addEventListener('change', async () => {
      const f = xorFile.files[0];
      if (!f) { xorBytes = null; return; }
      try {
        xorBytes = new Uint8Array(await f.arrayBuffer());
        noteSet(xorNote, `已读入 ${xorBytes.length} 字节：${f.name}`);
      } catch (err) { xorBytes = null; noteSet(xorNote, '读取文件失败', true); }
    });
    xorForm.addEventListener('submit', async e => {
      e.preventDefault();
      if (xorBusy) return;
      const mode = xorMode.value;
      const params = { format: xorFormat.value };
      if (xorFormat.value === 'file') {
        if (!xorBytes) { noteSet(xorNote, '请选择本机文件', true); return; }
        params.bytes = xorBytes;
      } else params.text = xorIn.value;
      if (mode === 'crib') params.crib = xorCrib.value;
      xorBusy = true;
      $('#xor-run').disabled = true;
      noteSet(xorNote, '求解中…');
      xorRes._list = null;
      xorRes.replaceChildren();
      try {
        const r = await submitWorker(ensureWorker(), { kind: 'crypto-xor', mode, params },
          () => M.xorSolve(mode, params), 30000);
        const list = r.candidates || [];
        xorRes._list = list;
        const hits = list.map((c, i) => {
          const keyLabel = mode === 'single' ? ('key 0x' + c.keyHex)
            : (c.keyAscii ? ('key ' + c.keyAscii + ' (0x' + c.keyHex + ')') : ('key 0x' + c.keyHex));
          const meta = (c.offset != null ? '偏移 ' + c.offset + ' · ' : '') + keyLabel + (c.keyLength ? ' · 长度 ' + c.keyLength : '');
          return `<div class="codec-hit" data-hit="${i}"><span class="kind">${esc(meta)}</span>` +
            `<span class="score">${Number(c.score).toFixed(1)}</span><pre>${esc(String(c.text || '').slice(0, 400))}</pre></div>`;
        }).join('');
        const frags = (r.fragments || []).map(f =>
          `<div class="codec-hit frag"><span class="kind">偏移 ${f.offset} · 密钥片段 0x${esc(f.keyHex)}` +
          `${f.keyAscii ? ' (' + esc(f.keyAscii) + ')' : ''}</span></div>`).join('');
        xorRes.innerHTML = hits + frags || '<div class="cp-note">没有候选。</div>';
        noteSet(xorNote, `得到 ${list.length} 条候选` + ((r.fragments || []).length ? `、${r.fragments.length} 个密钥片段` : '') + (hits ? '，点一条填到右边' : ''));
      } catch (err) {
        noteSet(xorNote, err.message || String(err), true);
      } finally {
        xorBusy = false;
        $('#xor-run').disabled = false;
      }
    });
    xorRes.addEventListener('click', e => {
      const hit = e.target.closest && e.target.closest('.codec-hit');
      if (!hit || !xorRes._list || hit.dataset.hit == null) return;
      const c = xorRes._list[Number(hit.dataset.hit)];
      if (!c) return;
      xorOut.value = c.text || '';
      noteSet(xorNote, '已载入候选');
    });
    syncXor();
  }

  // ---------- Web 扫描（companion 的目录 / 端口扫描） ----------
  function bindWeb() {
    const pane = $('#pane-web');
    if (!pane) return;
    const cpUrl = $('#web-cp-url'), cpToken = $('#web-cp-token');
    const cpState = $('#web-cp-state'), cpNote = $('#web-cp-note'), cpBtn = $('#web-cp-connect');
    const noteSet = (el, text, bad) => { if (!el) return; el.textContent = text || ''; el.style.color = bad ? 'var(--danger)' : ''; };
    cpUrl.value = state.companion.url || '';
    cpToken.value = state.companion.token || '';
    cpUrl.addEventListener('input', () => { state.companion.url = cpUrl.value; saveCompanionPrefs(); mirrorCompanionInputs(); });
    cpToken.addEventListener('input', () => { state.companion.token = cpToken.value.trim(); saveCompanionPrefs(); mirrorCompanionInputs(); });

    function paintCp() {
      const st = state.companion.status;
      if (st) {
        const scan = st.scan || {};
        const wl = scan.wordlists || {};
        const full = wl.full || {};
        cpState.innerHTML = '<span class="cp-dot on"></span> 已连接 · v' + esc(st.version || '?') +
          (full.path ? ' · 全部字典 ' + esc(full.count) + ' 条' : ' · 未找到本机 dirsearch 字典');
      } else {
        cpState.innerHTML = '<span class="cp-dot"></span> 未连接 companion（扫描由本机 companion 执行，先启动它）';
      }
    }
    // 按共享 state 刷新 Web 侧输入框与状态（分析台连接/断开、切回本页时调用）
    webSync = () => {
      cpUrl.value = state.companion.url || '';
      cpToken.value = state.companion.token || '';
      paintCp();
    };
    let cpPromise = null;
    function connectCp() {
      if (cpPromise) return cpPromise; // 连接进行中：调用方等同一个结果
      cpPromise = (async () => {
        cpBtn.disabled = true;
        noteSet(cpNote, '连接中…');
        const c = state.companion;
        c.url = (cpUrl.value || c.url || '').trim();
        c.token = (cpToken.value || '').trim();
        saveCompanionPrefs();
        startHeartbeat();
        try {
          c.status = await M.companionStatus(c.url, c.token);
          c.error = '';
          noteSet(cpNote, '已连接');
          syncCompanionUI();
          return true;
        } catch (e) {
          c.status = null;
          noteSet(cpNote, String(e && e.message || e), true);
          syncCompanionUI();
          return false;
        } finally {
          cpBtn.disabled = false;
          cpPromise = null;
        }
      })();
      return cpPromise;
    }
    cpBtn.addEventListener('click', connectCp);
    webOnShow = () => {
      webSync();
      if (state.companion.token && !cpPromise) connectCp();
    };
    paintCp();

    const tabs = { dir: $('#web-sub-dir'), port: $('#web-sub-port') };
    const forms = { dir: $('#web-dir'), port: $('#web-port') };
    function showWeb(sub) {
      for (const k of Object.keys(forms)) {
        forms[k].hidden = k !== sub;
        tabs[k].setAttribute('aria-pressed', String(k === sub));
      }
    }
    tabs.dir.addEventListener('click', () => showWeb('dir'));
    tabs.port.addEventListener('click', () => showWeb('port'));

    const statusClass = code => (code >= 200 && code < 300 ? 'c2' : (code >= 300 && code < 400 ? 'c3' : 'c4'));
    const hitCount = st => (typeof st.hits === 'number' ? st.hits : (st.results || []).length);

    // 扫描轮询：串行 setTimeout 链（上一次返回才发下一次，慢响应不会乱序盖掉终态）；
    // 凭据在启动时固化（扫描中改连接栏不影响在跑任务）；查询失败有上限重试并保留停止入口。
    function pollScan(job, api) {
      const tick = async () => {
        if (api.getJob() !== job || job.finished) return;
        try {
          const st = await M.companionScanStatus(job.cred.url, job.cred.token, job.id);
          if (api.getJob() !== job || job.finished) return;
          job.failures = 0;
          api.tick(st);
          if (!job.finished) job.timer = setTimeout(tick, 350);
        } catch (err) {
          if (api.getJob() !== job || job.finished) return;
          job.failures += 1;
          if (job.failures <= 6) {
            if (!job.stopping) noteSet(api.note, '查询进度失败，重试中…（' + (err && err.message || err) + '）', true);
            job.timer = setTimeout(tick, Math.min(2000, 350 * job.failures));
            return;
          }
          job.finished = true;
          job.timer = null;
          api.run.disabled = false;
          api.stop.disabled = true;
          noteSet(api.note, '查询进度失败，已停止跟踪（任务可能仍在 companion 中运行）：' + (err && err.message || err), true);
        }
      };
      job.timer = setTimeout(tick, 0);
    }

    // ---- 目录扫描 ----
    const dirForm = $('#web-dir'), dirNote = $('#web-dir-note'), dirRes = $('#web-dir-results');
    const dirDict = $('#web-dir-dict'), dirCustom = $('#web-dir-custom'), dirCustomText = $('#web-dir-custom-text');
    const dirCustomFile = $('#web-dir-custom-file'), dirCustomLoad = $('#web-dir-custom-load'), dirCustomNote = $('#web-dir-custom-note');
    const dirProgress = $('#web-dir-progress'), dirRun = $('#web-dir-run'), dirStop = $('#web-dir-stop');
    function syncDirCustom() { dirCustom.hidden = dirDict.value !== 'custom'; }
    dirDict.addEventListener('change', syncDirCustom);
    syncDirCustom();
    dirCustomLoad.addEventListener('click', () => dirCustomFile.click());
    let dirFilePending = false;
    dirCustomFile.addEventListener('change', () => {
      const f = dirCustomFile.files[0];
      dirCustomFile.value = ''; // 清空后再次选择同一文件也能触发 change
      if (!f) return;
      dirFilePending = true;
      dirCustomLoad.disabled = true;
      noteSet(dirCustomNote, '读取中…');
      f.text().then(text => {
        dirCustomText.value = text;
        noteSet(dirCustomNote, '已读入 ' + f.name + '（' + text.length + ' 字符）');
      }).catch(() => { noteSet(dirCustomNote, '读取文件失败', true); })
        .finally(() => { dirFilePending = false; dirCustomLoad.disabled = false; });
    });

    let dirJob = null;
    function renderDirResults(list, total) {
      const cap = 1000;
      const hits = typeof total === 'number' ? total : list.length;
      dirRes.innerHTML = list.slice(0, cap).map(r =>
        '<div class="webrow"><span class="code ' + statusClass(r.code) + '">' + esc(r.code) + '</span>' +
        '<span class="path">' + esc(r.path) + '</span>' +
        '<span class="meta">' + (r.truncated ? '≥' : '') + esc(fmtSize(r.size)) + ' · ' + esc(r.ms) + ' ms</span>' +
        (r.location ? '<span class="loc">→ ' + esc(r.location) + '</span>' : '') + '</div>').join('') +
        (hits > cap ? '<div class="cp-note">只显示前 ' + cap + ' 条（共 ' + hits + ' 条命中）</div>' : '');
    }
    function dirTick(st) {
      if (st.total) { dirProgress.hidden = false; dirProgress.max = st.total; dirProgress.value = st.done; }
      const hits = hitCount(st);
      renderDirResults(st.results || [], hits);
      const extra = st.extra || {};
      if (st.state === 'running') {
        if (dirJob && dirJob.stopping) {
          noteSet(dirNote, '正在停止…（等待在途请求结束）');
        } else {
          let note = '扫描中… ' + st.done + '/' + st.total + ' · 命中 ' + hits + ' 条';
          if (extra.dict) note += ' · 字典 ' + extra.dict.label + '（' + extra.dict.count + ' 条）';
          if (extra.baseline) note += ' · 软 404 基准 ' + extra.baseline.status + ' / ' + extra.baseline.length + 'B';
          if (extra.errors) note += ' · 网络错误 ' + extra.errors;
          noteSet(dirNote, note);
        }
      } else {
        if (dirJob) {
          dirJob.stopping = false;
          dirJob.finished = true;
          if (dirJob.timer) { clearTimeout(dirJob.timer); dirJob.timer = null; }
        }
        dirRun.disabled = false;
        dirStop.disabled = true;
        if (st.state === 'error') noteSet(dirNote, st.error || '扫描失败', true);
        else if (st.state === 'stopped') noteSet(dirNote, '已停止 · ' + st.done + '/' + st.total + ' · 命中 ' + hits + ' 条');
        else noteSet(dirNote, '完成 · ' + st.total + ' 条 · 命中 ' + hits + ' 条 · ' + (st.elapsed_ms / 1000).toFixed(1) + ' s' + (extra.errors ? ' · 网络错误 ' + extra.errors : ''));
      }
    }
    function startDirPolling(id, cred) {
      dirJob = { id: id, cred: cred, timer: null, stopping: false, finished: false, failures: 0 };
      dirStop.disabled = false;
      dirProgress.hidden = false; dirProgress.value = 0;
      pollScan(dirJob, { getJob: () => dirJob, note: dirNote, run: dirRun, stop: dirStop, tick: dirTick });
    }
    dirForm.addEventListener('submit', async e => {
      e.preventDefault();
      if (dirRun.disabled) return;
      const url = $('#web-dir-url').value.trim();
      if (!url) { noteSet(dirNote, '请填写目标 URL', true); return; }
      const dict = dirDict.value;
      if (dict === 'custom' && dirFilePending) { noteSet(dirNote, '字典文件还在读取，请稍候', true); return; }
      const params = {
        url: url, dict: dict,
        threads: Number($('#web-dir-threads').value) || 20,
        timeout: Number($('#web-dir-timeout').value) || 5
      };
      const ext = $('#web-dir-ext').value.trim();
      if (ext) params.extensions = ext;
      const cookie = $('#web-dir-cookie').value.trim();
      if (cookie) params.cookie = cookie;
      if (!$('#web-dir-filter').checked) params.filterSoft404 = false;
      if (dict === 'custom') {
        const text = dirCustomText.value;
        if (!text.trim()) { noteSet(dirNote, '自定义字典为空：粘贴路径或读入 .txt', true); return; }
        params.customDict = text;
      }
      dirRun.disabled = true;
      const c = state.companion;
      if (!c.status) {
        noteSet(dirNote, '正在连接 companion…');
        const ok = await connectCp();
        if (!ok) { dirRun.disabled = false; noteSet(dirNote, '未连上 companion：见上方提示', true); return; }
      }
      const cred = { url: c.url, token: c.token };
      dirStop.disabled = true;
      noteSet(dirNote, '正在启动扫描…');
      dirRes.innerHTML = '';
      try {
        const r = await M.companionScanStart(cred.url, cred.token, { kind: 'dir', params: params });
        startDirPolling(r.id, cred);
      } catch (err) {
        dirRun.disabled = false;
        noteSet(dirNote, err.message || String(err), true);
      }
    });
    dirStop.addEventListener('click', async () => {
      const job = dirJob;
      if (!job || job.finished) return;
      job.stopping = true;
      dirStop.disabled = true;
      noteSet(dirNote, '正在停止…');
      try { await M.companionScanStop(job.cred.url, job.cred.token, job.id); }
      catch (err) {
        if (dirJob === job && !job.finished) {
          job.stopping = false;
          dirStop.disabled = false;
          noteSet(dirNote, err.message || String(err), true);
        }
      }
    });

    // ---- 端口扫描 ----
    const portForm = $('#web-port'), portNote = $('#web-port-note'), portRes = $('#web-port-results');
    const portPreset = $('#web-port-preset'), portCustom = $('#web-port-custom');
    const portProgress = $('#web-port-progress'), portRun = $('#web-port-run'), portStop = $('#web-port-stop');
    function syncPortCustom() { portCustom.hidden = portPreset.value !== 'custom'; }
    portPreset.addEventListener('change', syncPortCustom);
    syncPortCustom();
    let portJob = null;
    function renderPortResults(list, total) {
      const cap = 1000;
      const hits = typeof total === 'number' ? total : list.length;
      portRes.innerHTML = list.slice(0, cap).map(r =>
        '<div class="webrow"><span class="code c2">' + esc(r.port) + '</span>' +
        '<span class="path">' + esc(r.service || '—') + '</span>' +
        '<span class="meta">' + esc(r.banner || '') + '</span></div>').join('') +
        (hits > cap ? '<div class="cp-note">只显示前 ' + cap + ' 条（共 ' + hits + ' 个开放端口）</div>' : '');
    }
    function portTick(st) {
      if (st.total) { portProgress.hidden = false; portProgress.max = st.total; portProgress.value = st.done; }
      const hits = hitCount(st);
      renderPortResults(st.results || [], hits);
      const extra = st.extra || {};
      if (st.state === 'running') {
        if (portJob && portJob.stopping) {
          noteSet(portNote, '正在停止…（等待在途连接结束）');
        } else {
          noteSet(portNote, '扫描中… ' + st.done + '/' + st.total + (extra.address ? ' · ' + extra.address : '') +
            ' · 发现 ' + hits + ' 个开放端口' + (extra.errors ? ' · 网络错误 ' + extra.errors : ''));
        }
      } else {
        if (portJob) {
          portJob.stopping = false;
          portJob.finished = true;
          if (portJob.timer) { clearTimeout(portJob.timer); portJob.timer = null; }
        }
        portRun.disabled = false;
        portStop.disabled = true;
        if (st.state === 'error') noteSet(portNote, st.error || '扫描失败', true);
        else if (st.state === 'stopped') noteSet(portNote, '已停止 · ' + st.done + '/' + st.total + ' · 开放 ' + hits + ' 个');
        else noteSet(portNote, '完成 · ' + st.total + ' 个端口 · 开放 ' + hits + ' 个 · ' + (st.elapsed_ms / 1000).toFixed(1) + ' s' + (extra.address ? ' · ' + extra.address : '') + (extra.errors ? ' · 网络错误 ' + extra.errors : ''));
      }
    }
    function startPortPolling(id, cred) {
      portJob = { id: id, cred: cred, timer: null, stopping: false, finished: false, failures: 0 };
      portStop.disabled = false;
      portProgress.hidden = false; portProgress.value = 0;
      pollScan(portJob, { getJob: () => portJob, note: portNote, run: portRun, stop: portStop, tick: portTick });
    }
    portForm.addEventListener('submit', async e => {
      e.preventDefault();
      if (portRun.disabled) return;
      const host = $('#web-port-host').value.trim();
      if (!host) { noteSet(portNote, '请填写主机', true); return; }
      const preset = portPreset.value;
      const params = {
        host: host, preset: preset,
        threads: Number($('#web-port-threads').value) || 200,
        timeout: Number($('#web-port-timeout').value) || 1
      };
      if (preset === 'custom') {
        const ports = portCustom.value.trim();
        if (!ports) { noteSet(portNote, '请填写端口（如 80,443,8000-8100）', true); return; }
        params.ports = ports;
      }
      portRun.disabled = true;
      const c = state.companion;
      if (!c.status) {
        noteSet(portNote, '正在连接 companion…');
        const ok = await connectCp();
        if (!ok) { portRun.disabled = false; noteSet(portNote, '未连上 companion：见上方提示', true); return; }
      }
      const cred = { url: c.url, token: c.token };
      portStop.disabled = true;
      noteSet(portNote, '正在启动扫描…');
      portRes.innerHTML = '';
      try {
        const r = await M.companionScanStart(cred.url, cred.token, { kind: 'port', params: params });
        startPortPolling(r.id, cred);
      } catch (err) {
        portRun.disabled = false;
        noteSet(portNote, err.message || String(err), true);
      }
    });
    portStop.addEventListener('click', async () => {
      const job = portJob;
      if (!job || job.finished) return;
      job.stopping = true;
      portStop.disabled = true;
      noteSet(portNote, '正在停止…');
      try { await M.companionScanStop(job.cred.url, job.cred.token, job.id); }
      catch (err) {
        if (portJob === job && !job.finished) {
          job.stopping = false;
          portStop.disabled = false;
          noteSet(portNote, err.message || String(err), true);
        }
      }
    });
  }

  // ---------- 压缩包破解（ZIP ZipCrypto：字典 / 暴力 / 掩码） ----------
  function bindCrack() {
    const pane = $('#pane-crack');
    if (!pane) return;

    const SYMBOLS = '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~';
    const CRACK_BOOT = [
      'self.onmessage=function(e){var d=e.data||{};if(d.cmd!=="crack")return;',
      'try{',
      'var space=MDZ.zipCrackCompileSpace(d.spec);',
      'if(!space.ok){self.postMessage({id:d.id,type:"error",error:space.error});return;}',
      'var start=d.start||0;',
      'var total=Math.min(space.count,start+(d.count==null?space.count-start:d.count));',
      'var pos=start,checked=0,found=null,last=Date.now();',
      'while(pos<total){',
      'var step=Math.min(65536,total-pos);',
      'var r=MDZ.zipCrackRange(d.prepared,space,pos,step);',
      'checked+=r.checked;pos+=step;',
      'if(r.found!==null){found=r.found;break;}',
      'if(r.checked===0)break;',
      'var now=Date.now();if(now-last>=120){self.postMessage({id:d.id,type:"progress",checked:checked});last=now;}',
      '}',
      'self.postMessage({id:d.id,type:"done",checked:checked,found:found});',
      '}catch(err){self.postMessage({id:d.id,type:"error",error:String(err&&err.message||err)});}',
      '};'
    ].join('');

    const fileNote = $('#crack-file-note'), archiveNote = $('#crack-archive-note'), entrySel = $('#crack-entry');
    const pseudoBar = $('#crack-pseudo-bar'), pseudoNote = $('#crack-pseudo-note'), pseudoFixBtn = $('#crack-pseudo-fix');
    const statusEl = $('#crack-status'), progress = $('#crack-progress');
    const runBtn = $('#crack-run'), stopBtn = $('#crack-stop'), results = $('#crack-results');
    const threadsInput = $('#crack-threads');
    const modeBtns = { dict: $('#crack-mode-dict'), brute: $('#crack-mode-brute'), mask: $('#crack-mode-mask') };
    const modeViews = { dict: $('#crack-dict'), brute: $('#crack-brute'), mask: $('#crack-mask') };
    const dictText = $('#crack-dict-text'), dictNote = $('#crack-dict-note');
    const dictFile = $('#crack-dict-file'), dictFileBtn = $('#crack-dict-file-btn');
    const dictBuiltinBtn = $('#crack-dict-builtin'), dictCluesBtn = $('#crack-dict-clues'), dictClearBtn = $('#crack-dict-clear-cache');
    const dictLocalSel = $('#crack-dict-local'), dictLimit = $('#crack-dict-limit');
    const dictLocalLoad = $('#crack-dict-local-load'), dictCpNote = $('#crack-dict-cp');
    const cs = {
      digits: $('#crack-cs-digits'), lower: $('#crack-cs-lower'), upper: $('#crack-cs-upper'),
      symbols: $('#crack-cs-symbols'), space: $('#crack-cs-space')
    };
    const bruteCustom = $('#crack-brute-custom'), bruteMin = $('#crack-brute-min'), bruteMax = $('#crack-brute-max'), bruteNote = $('#crack-brute-note');
    const maskInput = $('#crack-mask-input'), maskNote = $('#crack-mask-note');
    const maskCustom = [$('#crack-mask-c1'), $('#crack-mask-c2'), $('#crack-mask-c3'), $('#crack-mask-c4')];
    const maskTypesBar = $('#crack-mask-types'), maskTypeAll = $('#crack-mask-type-all');
    const maskTypeList = $('#crack-mask-type-list'), maskTypesNote = $('#crack-mask-types-note');
    const MASK_TYPE_OPTIONS = [
      ['d', '数字 0–9'], ['l', '小写 a–z'], ['u', '大写 A–Z'], ['s', '符号（不含空格）'],
      ['a', '可打印 ASCII（含空格）'], ['h', '小写十六进制 0–9a–f'], ['H', '大写十六进制 0–9A–F'],
      ['1', '自定义 ?1'], ['2', '自定义 ?2'], ['3', '自定义 ?3'], ['4', '自定义 ?4'], ['lit', '字面 ?（固定）']
    ];
    const useCurrentBtn = $('#crack-use-current'), pickBtn = $('#crack-pick'), zipFile = $('#crack-file');

    let zipBytes = null, zipName = '', zipInspect = null, zipTarget = -1;
    let activeMode = 'dict';
    let maskBareTypes = [];          // 裸占位符（?）的类型，按从左到右对应
    let dictCache = null;           // {label, words, truncated}：文件 / companion 载入的大词表（不塞进 textarea）
    let job = null, lastPassword = '', decrypted = null, lastSpeed = 0;
    let crackBlobUrl;               // undefined = 未尝试；null = 不可用

    function setNote(el, text, bad) {
      if (!el) return;
      el.textContent = text || '';
      el.style.color = bad ? 'var(--danger)' : '';
    }
    function setStatusEl(text, bad) { setNote(statusEl, text, bad); }
    function fmtCount(n) { return Math.round(n).toLocaleString('en-US'); }
    function fmtRate(n) {
      if (!(n > 0)) return '0/s';
      if (n >= 1e6) return (n / 1e6).toFixed(2) + 'M/s';
      if (n >= 1e3) return (n / 1e3).toFixed(1) + 'k/s';
      return Math.round(n) + '/s';
    }
    function fmtDur(s) {
      if (!isFinite(s) || s < 0) return '—';
      if (s < 1) return '< 1 秒';
      if (s < 60) return Math.ceil(s) + ' 秒';
      if (s < 3600) return Math.floor(s / 60) + ' 分 ' + Math.ceil(s % 60) + ' 秒';
      if (s < 86400) return (s / 3600).toFixed(1) + ' 小时';
      return (s / 86400).toFixed(1) + ' 天';
    }

    if (typeof navigator !== 'undefined' && navigator.hardwareConcurrency) {
      threadsInput.value = String(Math.max(1, Math.min(8, navigator.hardwareConcurrency)));
    }

    // ---- 攻击方式切换与预计 ----
    function showMode(mode) {
      activeMode = mode;
      for (const k of Object.keys(modeBtns)) {
        modeBtns[k].setAttribute('aria-pressed', String(k === mode));
        modeViews[k].hidden = k !== mode;
      }
      if (mode === 'mask') syncMaskTypeSelectors();
      updateEstimate();
    }
    function bruteSpec() {
      let charset = '';
      if (cs.digits.checked) charset += '0123456789';
      if (cs.lower.checked) charset += 'abcdefghijklmnopqrstuvwxyz';
      if (cs.upper.checked) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
      if (cs.symbols.checked) charset += SYMBOLS;
      if (cs.space.checked) charset += ' ';
      charset += bruteCustom.value;
      return { kind: 'brute', charset, minLen: parseInt(bruteMin.value, 10) || 1, maxLen: parseInt(bruteMax.value, 10) || 1 };
    }
    function maskSpec() {
      const custom = {};
      maskCustom.forEach((el, i) => { if (el.value) custom[String(i + 1)] = el.value; });
      return { kind: 'mask', mask: maskInput.value, custom, bareTypes: maskBareTypes.slice() };
    }
    function estimateText(count) {
      let s = '候选总数 ' + fmtCount(count);
      if (lastSpeed > 0) s += ' · 按上次速度约 ' + fmtDur(count / lastSpeed);
      if (count >= 1e11) s += '（候选数很大，可能需要很久）';
      return s;
    }
    function maskCharsetText() {
      const parts = [];
      maskCustom.forEach((el, i) => {
        const v = el.value;
        if (!v) return;
        const raw = Array.from(v).length, uniq = new Set(Array.from(v)).size;
        parts.push('?' + (i + 1) + '=' + uniq + ' 字符' + (uniq < raw ? '（已去重 ' + raw + '→' + uniq + '）' : ''));
      });
      return parts.length ? '自定义 ' + parts.join(' · ') : '';
    }
    function maskEdgeText(space, last) {
      const pos = (space.variants && space.variants[0] && space.variants[0].positions) || [];
      if (!pos.length || pos.length > 24) return '';
      let edge = '';
      for (const p of pos) {
        if (!p.chars.length) return '';
        edge += last ? p.chars[p.chars.length - 1] : p.chars[0];
      }
      let t = JSON.stringify(edge);
      if (t.length > 90) t = t.slice(0, 86) + '…"';
      return t;
    }
    function fillMaskTypeOptions(sel, blank) {
      if (!sel) return;
      sel.innerHTML = '';
      if (blank) {
        const o = document.createElement('option');
        o.value = ''; o.textContent = '（逐个选择）';
        sel.appendChild(o);
      }
      for (const [value, label] of MASK_TYPE_OPTIONS) {
        const o = document.createElement('option');
        o.value = value; o.textContent = label;
        sel.appendChild(o);
      }
    }
    fillMaskTypeOptions(maskTypeAll, true);
    // 每个裸 ? 生成一个类型下拉；maskBareTypes 按 ? 在掩码里的顺序保存选择
    function syncMaskTypeSelectors() {
      const n = M.maskBareCount(maskInput.value);
      if (maskBareTypes.length > n) maskBareTypes.length = n;
      while (maskBareTypes.length < n) maskBareTypes.push('d');
      if (maskTypesBar) maskTypesBar.hidden = n === 0;
      if (maskTypeList) maskTypeList.hidden = n === 0;
      if (maskTypesNote) maskTypesNote.textContent = n ? ('共 ' + n + ' 个 ?') : '';
      if (!maskTypeList) return;
      maskTypeList.innerHTML = '';
      for (let i = 0; i < n; i++) {
        const lab = document.createElement('label');
        const tag = document.createElement('span');
        tag.className = 'cp-note';
        tag.textContent = '#' + (i + 1);
        const sel = document.createElement('select');
        sel.setAttribute('data-mask-type', String(i));
        sel.setAttribute('aria-label', '第 ' + (i + 1) + ' 个 ? 的类型');
        for (const [value, label] of MASK_TYPE_OPTIONS) {
          const opt = document.createElement('option');
          opt.value = value; opt.textContent = label;
          sel.appendChild(opt);
        }
        sel.value = maskBareTypes[i] || 'd';
        sel.addEventListener('change', () => { maskBareTypes[i] = sel.value; updateEstimate(); });
        lab.appendChild(tag); lab.appendChild(sel);
        maskTypeList.appendChild(lab);
      }
      if (maskTypeAll) maskTypeAll.value = '';
    }
    if (maskTypeAll) {
      maskTypeAll.addEventListener('change', () => {
        const v = maskTypeAll.value;
        if (!v) return;
        for (let i = 0; i < maskBareTypes.length; i++) maskBareTypes[i] = v;
        syncMaskTypeSelectors();
        updateEstimate();
      });
    }
    function updateEstimate() {
      if (activeMode === 'brute') {
        const sp = M.zipCrackCompileSpace(bruteSpec());
        if (!sp.ok) setNote(bruteNote, sp.error || '参数无效', true);
        else setNote(bruteNote, estimateText(sp.count));
      } else if (activeMode === 'mask') {
        if (!maskInput.value) { setNote(maskNote, '输入掩码后这里显示候选总数与首尾候选（例：???? = 4 个占位符，在下方逐个选类型）'); return; }
        const sp = M.zipCrackCompileSpace(maskSpec());
        if (!sp.ok) { setNote(maskNote, sp.error || '掩码无效', true); return; }
        const pos = sp.variants[0].positions;
        const parts = ['长度 ' + pos.length, '可变位 ' + pos.filter(p => p.chars.length > 1).length];
        if (sp.bareCount) parts.push('占位符 ' + sp.bareCount);
        parts.push(estimateText(sp.count));
        const first = maskEdgeText(sp, false), last = maskEdgeText(sp, true);
        if (first && last) parts.push('范围 ' + first + ' → ' + last);
        const csText = maskCharsetText();
        if (csText) parts.push(csText);
        setNote(maskNote, parts.join(' · '));
      }
    }
    modeBtns.dict.addEventListener('click', () => showMode('dict'));
    modeBtns.brute.addEventListener('click', () => showMode('brute'));
    modeBtns.mask.addEventListener('click', () => showMode('mask'));
    [cs.digits, cs.lower, cs.upper, cs.symbols, cs.space].forEach(el => el.addEventListener('change', updateEstimate));
    [bruteCustom, bruteMin, bruteMax].forEach(el => el.addEventListener('input', updateEstimate));
    maskInput.addEventListener('input', () => { syncMaskTypeSelectors(); updateEstimate(); });
    maskCustom.forEach(el => el.addEventListener('input', updateEstimate));
    showMode('dict');

    // ---- 字典来源 ----
    function textLineCount() {
      const t = dictText.value;
      if (!t.trim()) return 0;
      let n = 1;
      for (let i = 0; i < t.length; i++) if (t.charCodeAt(i) === 10) n++;
      return n;
    }
    function dictStateNote() {
      const parts = [];
      if (dictCache) parts.push('已载入 ' + dictCache.label + '：' + fmtCount(dictCache.words.length) + ' 条' + (dictCache.truncated ? '（已截断）' : ''));
      const n = textLineCount();
      if (n) parts.push('文本框约 ' + fmtCount(n) + ' 行');
      setNote(dictNote, parts.length ? parts.join(' · ') : '字典为空：粘贴 / 读入文件 / 填入内置弱口令 / 从分析结果收集线索');
      dictClearBtn.hidden = !dictCache;
    }
    dictText.addEventListener('input', dictStateNote);
    dictFileBtn.addEventListener('click', () => dictFile.click());
    dictFile.addEventListener('change', () => {
      const f = dictFile.files[0];
      dictFile.value = '';
      if (!f) return;
      if (f.size > 64 * 1024 * 1024) {
        setNote(dictNote, '文件太大（>' + fmtSize(64 * 1024 * 1024) + '）：请用 companion 的「本机 ARCHPR 字典」按行截取，或拆小文件', true);
        return;
      }
      setNote(dictNote, '读取 ' + f.name + '…');
      f.text().then(text => {
        const p = M.parseWordlist(text, { maxLines: 1000000 });
        if (!p.count) { setNote(dictNote, '文件里没有可用的口令行', true); return; }
        dictCache = { label: f.name, words: p.words, truncated: p.truncated };
        dictStateNote();
        if (p.truncated) setNote(dictNote, dictNote.textContent + ' · 超过 1,000,000 行，只取前 1,000,000 行');
      }).catch(e => setNote(dictNote, '读取失败：' + (e && e.message || e), true));
    });
    dictBuiltinBtn.addEventListener('click', () => {
      const cur = dictText.value.replace(/\s+$/, '');
      const add = M.BUILTIN_WEAK_PASSWORDS.join('\n');
      dictText.value = cur ? cur + '\n' + add : add;
      dictStateNote();
    });
    dictClearBtn.addEventListener('click', () => { dictCache = null; dictStateNote(); });

    // 从分析结果收集短线索（EXIF / ZIP 注释 / 文件名 / 引号里的值 / 短字符串）
    function collectClues() {
      const r = state.result;
      const out = new Set();
      const add = v => {
        if (typeof v !== 'string') return;
        const s = v.trim();
        if (!s || s.length > 64 || /[\r\n]/.test(s)) return;
        if (/^[0-9a-f]{2}( [0-9a-f]{2})+$/i.test(s)) return;   // 整段 hex，多半不是口令
        out.add(s);
      };
      const quoted = s => {
        const re = /[“"']([^”"']{1,64})[”"']/g;
        let m;
        while ((m = re.exec(String(s || '')))) add(m[1]);
      };
      if (r) {
        for (const f of r.findings || []) {
          const ty = f.type || '';
          if (ty === 'xp_tag' || ty === 'filename') add(f.actual);
          else if (ty === 'zip_comment') String(f.preview || '').split(/\r?\n/).forEach(add);
          else if (ty === 'exif' || ty === 'id3' || ty === 'wav_info') {
            for (const ln of String(f.preview || f.detail || '').split(/\r?\n/)) {
              const m = /^[^:]{1,48}:\s*(.+)$/.exec(ln);
              if (m) add(m[1]);
            }
          } else if (ty === 'strings') {
            for (const ln of String(f.preview || '').split(/\r?\n/).slice(0, 40)) add(ln);
          }
          quoted(f.title);
        }
      }
      return Array.from(out).slice(0, 200);
    }
    dictCluesBtn.addEventListener('click', () => {
      const clues = collectClues();
      if (!clues.length) { setNote(dictNote, '当前没有分析结果（或没有可用的短线索）', true); return; }
      const have = new Set(dictText.value.split(/\r?\n/));
      const fresh = clues.filter(x => !have.has(x));
      if (!fresh.length) { setNote(dictNote, '线索都已在文本框里（' + clues.length + ' 条）'); return; }
      const cur = dictText.value.replace(/\s+$/, '');
      dictText.value = (cur ? cur + '\n' : '') + fresh.join('\n');
      dictStateNote();
      setNote(dictNote, dictNote.textContent + ' · 已加入 ' + fresh.length + ' 条线索：' + fresh.slice(0, 6).join(' / ') + (fresh.length > 6 ? ' …' : ''));
    });

    // 本机 ARCHPR 字典（companion 运行时读取）
    function refreshLocalDicts() {
      const c = state.companion;
      const aw = c.status && c.status.archive_wordlists;
      const files = (aw && aw.files) || [];
      const cur = dictLocalSel.value;
      if (files.length) {
        dictLocalSel.innerHTML = files.map(f => `<option value="${esc(f.id)}">${esc(f.label || f.name)}（${fmtSize(f.bytes)}）</option>`).join('');
        if (files.some(f => f.id === cur)) dictLocalSel.value = cur;
        setNote(dictCpNote, '已连接 companion · ' + files.length + ' 个本机字典');
      } else {
        dictLocalSel.innerHTML = '<option value="">（未连接 companion）</option>';
        setNote(dictCpNote, c.token ? '未发现本机 ARCHPR 字典' : '未连接 companion：可到 Web 扫描页连接，或直接「读入 .txt/.dic」');
      }
    }
    crackSync = refreshLocalDicts;
    refreshLocalDicts();

    dictLocalLoad.addEventListener('click', async () => {
      const c = state.companion;
      const id = dictLocalSel.value;
      if (!id) { setNote(dictNote, '先到 Web 扫描页连接 companion，再选字典', true); return; }
      if (!c.token) { setNote(dictNote, 'companion token 为空', true); return; }
      const limit = Math.max(1, Math.min(1000000, parseInt(dictLimit.value, 10) || 500000));
      dictLocalLoad.disabled = true;
      setNote(dictNote, '读取中…');
      try {
        const r = await M.companionWordlist(c.url, c.token, id, limit);
        if (!Array.isArray(r.lines) || !r.lines.length) throw new Error('字典为空');
        dictCache = { label: r.name || id, words: r.lines, truncated: !!r.truncated };
        dictStateNote();
        if (r.truncated) setNote(dictNote, dictNote.textContent + ' · 可调大「最多行」（上限 1,000,000）');
      } catch (e) {
        setNote(dictNote, '载入失败：' + (e && e.message || e), true);
      } finally {
        dictLocalLoad.disabled = false;
      }
    });

    // ---- ZIP 载入与目标条目 ----
    function kindText(e) {
      if (!e.encrypted) return '未加密';
      if (e.kind === 'aes') return 'WinZip AES';
      if (e.kind === 'strong') return '强加密';
      return e.burstable ? 'ZipCrypto 加密' : ('ZipCrypto · ' + (e.reason || '不可爆破'));
    }
    function refreshArchiveNote() {
      if (!zipInspect || !zipInspect.ok) { archiveNote.textContent = ''; return; }
      const es = zipInspect.entries;
      const encs = es.filter(e => e.encrypted);
      const lines = ['共 ' + es.length + ' 个条目，加密条目 ' + encs.length + ' 个' +
        (zipTarget >= 0 && es[zipTarget] ? '；目标：' + es[zipTarget].name + '（ZipCrypto）' : '')];
      const blocked = encs.filter(e => !e.burstable);
      if (blocked.length) lines.push('不可爆破：' + blocked.map(e => e.name + ' — ' + (e.reason || e.kind)).join('；'));
      if (!zipInspect.targets.length) lines.push('没有可爆破的 ZipCrypto 目标（WinZip AES / RAR / 7z 请用外部 ARCHPR 或 hashcat）');
      archiveNote.textContent = lines.join('\n');
    }
    function loadZip(bytes, name, targetIndex) {
      if (job) stopCrack();
      let b;
      try { b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes); } catch (e) { setStatusEl('无效的文件数据', true); return; }
      zipBytes = b; zipName = name || 'input.zip';
      zipInspect = M.zipCrackInspect(b);
      zipTarget = -1;
      results.innerHTML = ''; decrypted = null; lastPassword = '';
      progress.hidden = true; stopBtn.disabled = true; runBtn.disabled = true;
      pseudoBar.hidden = true;
      fileNote.textContent = zipName + ' · ' + fmtSize(b.length);
      if (!zipInspect.ok) {
        entrySel.innerHTML = '<option value="">（不是 ZIP）</option>';
        archiveNote.textContent = zipInspect.error || '不是 ZIP';
        setStatusEl('载入失败：不是 ZIP 文件', true);
        return;
      }
      entrySel.innerHTML = zipInspect.entries.map(e => `<option value="${e.index}"${e.burstable ? '' : ' disabled'}>${esc(e.name)} · ${esc(kindText(e))}</option>`).join('')
        || '<option value="">（空 ZIP）</option>';
      let pick = -1;
      if (Number.isInteger(targetIndex) && zipInspect.entries[targetIndex] && zipInspect.entries[targetIndex].burstable) pick = targetIndex;
      else if (zipInspect.targets.length) pick = zipInspect.targets[0];
      if (pick >= 0) { zipTarget = pick; entrySel.value = String(pick); runBtn.disabled = false; }
      refreshArchiveNote();
      const ps = zipInspect.pseudo;
      if (ps && ps.fixable && ps.fixable.length) {
        pseudoNote.textContent = `检测到伪加密（${ps.fixable.length} 个条目，数据实际未加密）：不用爆破，清除标志位即可解压。`;
        pseudoBar.hidden = false;
      }
      setStatusEl(pick >= 0 ? '已载入：配置攻击方式后点「开始破解」' : '没有可爆破的 ZipCrypto 条目', pick < 0);
    }
    entrySel.addEventListener('change', () => {
      const i = parseInt(entrySel.value, 10);
      zipTarget = Number.isInteger(i) && zipInspect && zipInspect.entries[i] && zipInspect.entries[i].burstable ? i : -1;
      if (!job) runBtn.disabled = zipTarget < 0;
      refreshArchiveNote();
    });
    pickBtn.addEventListener('click', () => zipFile.click());
    zipFile.addEventListener('change', () => {
      const f = zipFile.files[0];
      zipFile.value = '';
      if (!f) return;
      if (f.size > 64 * 1024 * 1024) { setStatusEl('文件太大（>64MB）', true); return; }
      f.arrayBuffer().then(buf => loadZip(new Uint8Array(buf), f.name)).catch(e => setStatusEl('读取失败：' + (e && e.message || e), true));
    });
    useCurrentBtn.addEventListener('click', () => {
      if (!state.bytes) { setStatusEl('分析台还没有文件', true); return; }
      loadZip(state.bytes, (state.result && state.result.name) || (state.file && state.file.name) || 'input.zip');
    });
    pseudoFixBtn.addEventListener('click', () => {
      if (!zipBytes) return;
      const r = M.repairPseudoZIP(zipBytes);
      if (!r.ok) { setStatusEl(r.error || '修复失败', true); return; }
      const name = zipName.replace(/\.zip$/i, '') + '-pseudo.zip';
      dl(name, r.bytes);
      $('#viewtabs [data-view="analysis"]').click();
      analyzeBytes(r.bytes, name);
      setStatus('已清除伪加密标志并重新分析：' + esc(name));
    });
    crackApi = { open: (bytes, name, idx) => loadZip(bytes, name, idx) };

    // ---- 多 Worker 爆破 ----
    function crackWorkerUrl() {
      if (crackBlobUrl !== undefined) return crackBlobUrl;
      try {
        crackBlobUrl = URL.createObjectURL(new Blob([coreSource(), '\n;\n', CRACK_BOOT], { type: 'text/javascript' }));
      } catch (e) { crackBlobUrl = null; }
      return crackBlobUrl;
    }
    function spawnCrackWorkers(n) {
      const url = crackWorkerUrl();
      if (!url || typeof Worker === 'undefined') return null;
      const list = [];
      for (let i = 0; i < n; i++) {
        try { list.push(new Worker(url)); }
        catch (e) { for (const w of list) { try { w.terminate(); } catch (_) { /* ignore */ } } return null; }
      }
      return list;
    }
    function jobChecked(j) {
      if (!j.fallback) { let s = 0; for (const x of j.ws) s += x.checked; return s; }
      return j.checked;
    }
    function paintCrackProgress(j) {
      if (job !== j) return;
      const checked = jobChecked(j);
      const elapsed = Math.max(0.001, (now() - j.startedAt) / 1000);
      const speed = checked / elapsed;
      lastSpeed = speed;
      progress.value = Math.min(j.total, checked);
      const pct = j.total ? Math.min(100, checked / j.total * 100) : 0;
      setStatusEl(`已尝试 ${fmtCount(checked)} / ${fmtCount(j.total)}（${pct.toFixed(1)}%）· ${fmtRate(speed)} · 剩余约 ${fmtDur(speed > 0 ? (j.total - checked) / speed : Infinity)}${j.fallback ? ' · 主线程回退' : ''}`);
    }
    function cleanupJob(j) {
      if (j.paintTimer) clearInterval(j.paintTimer);
      if (j.fallbackTimer) clearTimeout(j.fallbackTimer);
      for (const w of j.workers) { try { w.terminate(); } catch (_) { /* ignore */ } }
      j.workers = [];
      if (job === j) job = null;
      runBtn.disabled = zipTarget < 0;
      stopBtn.disabled = true;
      entrySel.disabled = false;
      progress.hidden = true;
    }
    function finishJobError(j, msg) {
      if (job !== j) return;
      cleanupJob(j);
      setStatusEl('爆破出错：' + (msg || '未知错误'), true);
    }
    function finishNotFound(j) {
      if (job !== j) return;
      const checked = jobChecked(j);
      const elapsed = Math.max(0.001, (now() - j.startedAt) / 1000);
      cleanupJob(j);
      setStatusEl(`未找到口令：已尝试 ${fmtCount(checked)} 个候选，用时 ${elapsed.toFixed(1)} 秒（${fmtRate(checked / elapsed)}）`, true);
      results.innerHTML = '<div class="codec-note">没有命中。可以换一种攻击方式、扩大范围，或把分析线索加入字典再试。</div>';
    }
    function finishFound(j, pw) {
      if (job !== j) return;
      let ok = false;
      try { ok = M.zipCryptConfirm(j.prepared, new TextEncoder().encode(pw)); } catch (e) { ok = false; }
      if (!ok) { finishJobError(j, '候选确认失败（可能是假阳性）'); return; }
      const checked = jobChecked(j);
      const elapsed = Math.max(0.001, (now() - j.startedAt) / 1000);
      lastSpeed = checked / elapsed;
      cleanupJob(j);
      lastPassword = pw;
      setStatusEl(`已找到口令（试了 ${fmtCount(checked)} 个候选 · ${elapsed.toFixed(2)} 秒 · ${fmtRate(lastSpeed)}）`);
      results.innerHTML = `<div class="rsa-found">
        <div class="rsa-row"><span class="rsa-key">口令</span><code data-crack-pw>${esc(pw)}</code>
          <button class="mini" type="button" data-crack-act="copy">复制</button></div>
        <div class="rsa-row"><span class="rsa-key">操作</span>
          <button class="btn mini primary" type="button" data-crack-act="decrypt">用此口令解密并提取</button>
          <span class="cp-note">解出的条目可下载 / 直接分析 / 下载并分析</span></div>
        <div id="crack-decrypted"></div></div>`;
    }
    function runCrackFallback(j) {
      let si = 0, seg = null, space = null, off = 0;
      const step = () => {
        if (job !== j) return;
        try {
          if (!seg) {
            if (si >= j.segments.length) { finishNotFound(j); return; }
            seg = j.segments[si];
            space = M.zipCrackCompileSpace(seg.spec);
            if (!space.ok) { finishJobError(j, space.error || '候选空间无效'); return; }
            off = 0;
          }
          const t0 = now();
          while (off < seg.count) {
            const chunk = Math.min(8192, seg.count - off);
            const r = M.zipCrackRange(j.prepared, space, seg.start + off, chunk);
            off += r.checked; j.checked += r.checked;
            if (r.found !== null) { finishFound(j, r.found); return; }
            if (r.checked === 0) { off = seg.count; break; }
            if (now() - t0 >= 24) break;
          }
          if (off >= seg.count) { seg = null; si++; }
          j.fallbackTimer = setTimeout(step, 0);
        } catch (e) {
          finishJobError(j, String(e && e.message || e));
        }
      };
      j.fallbackTimer = setTimeout(step, 0);
    }
    function stopCrack() {
      if (!job) return;
      const j = job;
      const checked = jobChecked(j);
      const elapsed = Math.max(0.001, (now() - j.startedAt) / 1000);
      cleanupJob(j);
      setStatusEl(`已停止：已尝试 ${fmtCount(checked)} 个候选，用时 ${elapsed.toFixed(1)} 秒`);
    }
    stopBtn.addEventListener('click', stopCrack);
    window.addEventListener('pagehide', () => { if (job) cleanupJob(job); });

    function startCrack() {
      if (job) return;
      if (!zipBytes || zipTarget < 0) { setStatusEl('先载入一个加密 ZIP 并选择目标条目', true); return; }
      const prep = M.zipCrackPrepare(zipBytes, zipTarget);
      if (!prep.ok) { setStatusEl(prep.error || '无法准备爆破', true); return; }
      let spec, compiled, note = '';
      if (activeMode === 'dict') {
        const parsed = M.parseWordlist(dictText.value, { maxLines: 1000000 });
        let words = (dictCache && dictCache.words.length ? dictCache.words : []).concat(parsed.words);
        if (!words.length) { setStatusEl('字典为空：粘贴 / 读入候选，或点「填入内置弱口令」', true); return; }
        if (words.length > 1) {
          const seen = new Set(), uniq = [];
          for (const w of words) { if (!seen.has(w)) { seen.add(w); uniq.push(w); } }
          words = uniq;
        }
        spec = { kind: 'dict', words };
        compiled = { ok: true, count: words.length };
        if (parsed.truncated) note = '（文本框超过 1,000,000 行，已截断）';
      } else if (activeMode === 'brute') {
        spec = bruteSpec();
        compiled = M.zipCrackCompileSpace(spec);
      } else {
        spec = maskSpec();
        compiled = M.zipCrackCompileSpace(spec);
      }
      if (!compiled.ok) { setStatusEl(compiled.error || '候选空间无效', true); return; }
      const total = compiled.count;
      if (!total) { setStatusEl('候选数为 0', true); return; }
      let n = Math.max(1, Math.min(16, parseInt(threadsInput.value, 10) || 4));
      if (prep.entryData.length > 16 * 1024 * 1024) n = 1;
      const segments = [];
      if (spec.kind === 'dict') {
        const per = Math.max(1, Math.ceil(spec.words.length / n));
        for (let i = 0; i < spec.words.length; i += per) {
          const slice = spec.words.slice(i, i + per);
          segments.push({ spec: { kind: 'dict', words: slice }, start: 0, count: slice.length });
        }
      } else {
        const per = Math.max(1, Math.ceil(total / n));
        for (let i = 0; i < total; i += per) segments.push({ spec, start: i, count: Math.min(per, total - i) });
      }
      results.innerHTML = ''; decrypted = null; lastPassword = '';
      progress.hidden = false; progress.max = total; progress.value = 0;
      runBtn.disabled = true; stopBtn.disabled = false; entrySel.disabled = true;
      const j = {
        total, startedAt: now(), segments, prepared: prep,
        workers: [], ws: [], checked: 0, doneCount: 0, paintTimer: null, fallbackTimer: null, fallback: false
      };
      job = j;
      setStatusEl('爆破中…' + note);
      globalThis.MDZ_DIAG = globalThis.MDZ_DIAG || {};
      const workers = spawnCrackWorkers(segments.length);
      if (workers) {
        j.workers = workers;
        j.ws = segments.map(() => ({ checked: 0, done: false }));
        globalThis.MDZ_DIAG.crack = 'on';
        for (let i = 0; i < workers.length; i++) {
          if (job !== j) break;
          const w = workers[i], seg = segments[i];
          w.onmessage = (ev) => {
            if (job !== j) return;
            const d = ev.data || {};
            if (d.type === 'progress') { j.ws[i].checked = d.checked || 0; return; }
            if (d.type === 'done') {
              j.ws[i].checked = d.checked || 0;
              j.ws[i].done = true;
              j.doneCount++;
              if (d.found != null) { finishFound(j, d.found); return; }
              if (j.doneCount >= j.ws.length) finishNotFound(j);
              return;
            }
            if (d.type === 'error') finishJobError(j, d.error || 'Worker 出错');
          };
          w.onerror = () => { if (job === j) finishJobError(j, 'Worker 运行失败'); };
          try {
            w.postMessage({ cmd: 'crack', id: i, prepared: prep, spec: seg.spec, start: seg.start, count: seg.count });
          } catch (e) { finishJobError(j, String(e && e.message || e)); break; }
        }
      } else {
        j.fallback = true;
        globalThis.MDZ_DIAG.crack = 'off';
        runCrackFallback(j);
      }
      j.paintTimer = setInterval(() => paintCrackProgress(j), 120);
    }
    runBtn.addEventListener('click', startCrack);

    // ---- 结果：解密并提取 ----
    function decryptAndShow() {
      const box = $('#crack-decrypted');
      if (!box) return;
      if (!lastPassword) { box.textContent = '还没有口令'; return; }
      const res = M.unlockZIP(zipBytes, lastPassword);
      if (!res.ok) { box.textContent = '解密失败：' + (res.error || ''); return; }
      decrypted = [];
      const okRows = [], badRows = [];
      for (const e of res.entries) {
        if (e.data) {
          const i = decrypted.length;
          decrypted.push(e);
          okRows.push(`<div class="webrow"><span class="code c2">OK</span><span class="path">${esc(e.name)} · ${fmtSize(e.size)}</span>` +
            `<span class="meta"><button class="mini" type="button" data-crack-act="dl" data-i="${i}">下载</button> ` +
            `<button class="mini" type="button" data-crack-act="an" data-i="${i}">直接分析</button> ` +
            `<button class="mini" type="button" data-crack-act="both" data-i="${i}">下载并分析</button></span></div>`);
        } else {
          badRows.push(`<div class="webrow"><span class="code c4">ERR</span><span class="path">${esc(e.name)} · ${esc(e.error || '解密失败')}</span></div>`);
        }
      }
      box.innerHTML = okRows.concat(badRows).join('') || '<div class="codec-note">没有解出任何条目</div>';
      if (decrypted.length) setStatusEl(`已用口令解出 ${decrypted.length} 个条目`);
    }
    results.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-crack-act]');
      if (!btn) return;
      const act = btn.dataset.crackAct;
      if (act === 'copy') {
        copyText(lastPassword || '').then(ok => { if (ok) setStatusEl('已复制口令'); else setStatusEl('复制失败：浏览器不给剪贴板权限', true); });
        return;
      }
      if (act === 'decrypt') { decryptAndShow(); return; }
      const entry = decrypted && decrypted[Number(btn.dataset.i)];
      if (!entry) return;
      if (act === 'dl' || act === 'both') dl(entry.name, entry.data);
      if (act === 'an' || act === 'both') {
        $('#viewtabs [data-view="analysis"]').click();
        analyzeBytes(entry.data, entry.name);
      }
    });
    dictStateNote();

    crackOnShow = () => {
      refreshLocalDicts();
      if (!zipBytes && state.bytes) {
        const ins = M.zipCrackInspect(state.bytes);
        if (ins.ok) loadZip(state.bytes, (state.result && state.result.name) || (state.file && state.file.name) || 'input.zip');
      }
      const c = state.companion;
      if (c.token && !c.status) {
        M.companionStatus(c.url, c.token).then(st => { c.status = st; c.error = ''; syncCompanionUI(); }).catch(() => {});
      }
    };
  }

  // ---------- 逆向分析（PE / ELF / Mach-O 结构 + x86/x64 反汇编 + UPX 脱壳） ----------
  function bindRe() {
    const pane = $('#pane-re');
    if (!pane) return;
    const ELF_SEG_NAMES = {
      0: 'NULL', 1: 'LOAD', 2: 'DYNAMIC', 3: 'INTERP', 4: 'NOTE', 5: 'SHLIB', 6: 'PHDR', 7: 'TLS',
      0x6474e550: 'GNU_EH_FRAME', 0x6474e551: 'GNU_STACK', 0x6474e552: 'GNU_RELRO', 0x6474e553: 'GNU_PROPERTY'
    };
    const fileNote = $('#re-file-note'), actionNote = $('#re-action-note');
    const upxCard = $('#re-upx-card'), upxTitle = $('#re-upx-title'), upxDetail = $('#re-upx-detail');
    const upxRun = $('#re-upx-run'), upxNote = $('#re-upx-note'), upxManual = $('#re-upx-manual');
    const subBtns = { overview: $('#re-sub-overview'), strings: $('#re-sub-strings'), disasm: $('#re-sub-disasm') };
    const subViews = { overview: $('#re-view-overview'), strings: $('#re-view-strings'), disasm: $('#re-view-disasm') };
    const subNote = $('#re-sub-note'), summaryEl = $('#re-summary');
    const sectionsTable = $('#re-sections'), segmentsWrap = $('#re-segments-wrap'), segmentsTable = $('#re-segments');
    const importsEl = $('#re-imports'), exportsEl = $('#re-exports'), importsNote = $('#re-imports-note'), exportsNote = $('#re-exports-note');
    const strFilter = $('#re-str-filter'), strList = $('#re-str-list'), strNoteEl = $('#re-str-note');
    const disStart = $('#re-dis-start'), disCount = $('#re-dis-count'), disGo = $('#re-dis-go');
    const disEntry = $('#re-dis-entry'), disNext = $('#re-dis-next');
    const disNote = $('#re-dis-note'), disList = $('#re-dis-list'), xrefsEl = $('#re-xrefs');
    const useCurrentBtn = $('#re-use-current'), pickBtn = $('#re-pick'), reFile = $('#re-file');
    const exportBtn = $('#re-export'), exportNote = $('#re-export-note');
    const autoCard = $('#re-auto-card'), autoDetail = $('#re-auto-detail'), autoResult = $('#re-auto-result');
    const autoCopy = $('#re-auto-copy'), autoToSolver = $('#re-auto-to-solver');

    let reBytes = null, reName = '', reInfo = null, reLoaded = false;
    let maps = { symbol: new Map(), importSlot: new Map(), strings: new Map() };
    let lastDis = null, upxBusy = false, autoFlag = '';

    function setNote(el, text, bad) {
      if (!el) return;
      el.textContent = text || '';
      el.style.color = bad ? 'var(--danger)' : '';
    }
    function hx(n) { return n == null ? '—' : '0x' + Number(n).toString(16); }
    function parseAddr(v) {
      const s = String(v || '').trim();
      if (!s) return NaN;
      if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s, 16);
      if (/^[0-9]+$/.test(s)) return parseInt(s, 10);
      return NaN;
    }

    // 静态自动求解：识别「逐字节查表校验循环」反推输入（只针对经典模式，失败静默）
    function runAutoCheck(bytes) {
      autoFlag = '';
      autoCard.hidden = true;
      autoResult.innerHTML = '';
      autoDetail.textContent = '';
      if (!bytes || bytes.length > 16 * 1024 * 1024) return;
      try {
        const r = M.solverCheckLoop(bytes, { maxInsns: 20000, timeMs: 300 });
        const pats = (r && r.ok && r.patterns) || [];
        if (!pats.length) return;
        autoFlag = pats[0].flag || '';
        autoDetail.textContent = '识别到 ' + pats.length + ' 个逐字节查表校验循环 · 可静态反推输入';
        autoResult.innerHTML = pats.slice(0, 4).map((p, i) =>
          `<div><span class="k">flag${i ? ' ' + (i + 1) : ''}</span><span class="v"><b>${esc(p.flag)}</b></span></div>` +
          `<div><span class="k">表地址</span><span class="v">${hx(p.tableVa)} · 循环 ${p.count} 项${p.usedCount > p.count ? '（用表里第 ' + p.usedCount + ' 项补齐）' : ''}</span></div>` +
          `<div><span class="k">变换</span><span class="v">${esc(p.transform)}${p.key ? ' · 密钥 "' + esc(p.key) + '"' : ''}</span></div>` +
          (p.notes && p.notes.length ? `<div><span class="k">备注</span><span class="v">${esc(p.notes.join('；'))}</span></div>` : '')
        ).join('');
        autoCard.hidden = false;
      } catch (e) { /* 自动识别失败不影响逆向页 */ }
    }

    function buildMaps() {
      maps = { symbol: new Map(), importSlot: new Map(), strings: new Map() };
      if (!reInfo || !reInfo.ok) return;
      for (const e of reInfo.exports || []) if (e.va != null) maps.symbol.set(e.va, e.name);
      for (const im of reInfo.imports || []) {
        if (im.iatVa != null) maps.importSlot.set(im.iatVa, (im.library ? im.library + '!' : '') + im.name);
      }
      for (const s of reInfo.strings || []) {
        if (s.va != null && !maps.strings.has(s.va)) maps.strings.set(s.va, s.text);
      }
    }

    function renderSummary() {
      summaryEl.innerHTML = reInfo.summary.map(r =>
        `<div><span class="k">${esc(r.k)}</span><span class="v">${esc(r.v)}</span></div>`).join('');
    }
    function renderSections() {
      const rows = reInfo.sections.map(s => {
        const hi = s.entropy >= 7.2 ? ' class="hi"' : '';
        return `<tr><td>${esc(s.name)}</td><td>${s.va ? hx(s.va) : '—'}</td><td>${hx(s.vsize)}</td>` +
          `<td>${hx(s.rawOffset)}</td><td>${hx(s.rawSize)}</td><td>${esc(s.flags || '')}</td><td${hi}>${Number(s.entropy || 0).toFixed(2)}</td></tr>`;
      }).join('');
      sectionsTable.innerHTML = '<thead><tr><th>名称</th><th>VA</th><th>虚拟大小</th><th>文件偏移</th><th>文件大小</th><th>权限</th><th>熵</th></tr></thead><tbody>' + rows + '</tbody>';
      const segs = reInfo.segments || [];
      if (segs.length) {
        segmentsWrap.hidden = false;
        const segRows = segs.map(s => {
          const t = s.type != null ? (ELF_SEG_NAMES[s.type] || ('type ' + s.type)) : '';
          return `<tr><td>${esc(s.name || t)}</td><td>${s.va ? hx(s.va) : '—'}</td><td>${hx(s.rawOffset)}</td>` +
            `<td>${hx(s.rawSize != null ? s.rawSize : s.filesz)}</td><td>${hx(s.vsize != null ? s.vsize : s.memsz)}</td><td>${esc(s.flagsStr || '')}</td></tr>`;
        }).join('');
        segmentsTable.innerHTML = '<thead><tr><th>段 / 类型</th><th>VA</th><th>文件偏移</th><th>文件大小</th><th>内存大小</th><th>权限</th></tr></thead><tbody>' + segRows + '</tbody>';
      } else {
        segmentsWrap.hidden = true;
        segmentsTable.innerHTML = '';
      }
    }
    function renderImports() {
      const imps = reInfo.imports || [];
      importsNote.textContent = imps.length ? imps.length + ' 个' : '无';
      if (!imps.length) { importsEl.innerHTML = '<div class="re-tag">（没有解析到导入表）</div>'; return; }
      const groups = new Map();
      for (const im of imps) {
        const lib = im.library || '未定义符号 / 动态符号';
        if (!groups.has(lib)) groups.set(lib, []);
        groups.get(lib).push(im);
      }
      let html = '', shown = 0;
      for (const [lib, arr] of groups) {
        html += `<div class="grp">${esc(lib)}（${arr.length}）</div>`;
        for (const im of arr) {
          if (shown >= 600) { html += '<div class="re-tag">……（条目过多，仅显示前 600 条）</div>'; break; }
          shown++;
          const label = (im.library ? im.library + '!' : '') + im.name;
          const xref = im.iatVa != null
            ? `<button class="mini" type="button" data-re-xref="${im.iatVa}" data-re-label="${esc(label)}">找引用</button>` : '';
          html += `<div class="row"><span class="re-row-fill">${esc(im.name)}</span>` +
            (im.iatVa != null ? `<span class="re-tag">${hx(im.iatVa)}</span>` : '') + xref + '</div>';
        }
        if (shown >= 600) break;
      }
      importsEl.innerHTML = html;
    }
    function renderExports() {
      const exps = reInfo.exports || [];
      exportsNote.textContent = exps.length ? exps.length + ' 个' : '无';
      if (!exps.length) { exportsEl.innerHTML = '<div class="re-tag">（没有导出符号）</div>'; return; }
      exportsEl.innerHTML = exps.slice(0, 600).map(e => {
        const jump = e.va != null ? `<button class="mini" type="button" data-re-jump="${e.va}">跳转</button>` : '';
        return `<div class="row"><span class="re-row-fill">${esc(e.name)}${e.forwarder ? ' → ' + esc(e.forwarder) : ''}</span>` +
          (e.va != null ? `<span class="re-tag">${hx(e.va)}</span>` : '') + jump + '</div>';
      }).join('');
    }
    function renderStrings() {
      if (!reInfo || !reInfo.ok) return;
      const q = String(strFilter.value || '').trim().toLowerCase();
      const all = reInfo.strings || [];
      const matched = [];
      for (const s of all) {
        if (q) {
          const t = s.text.toLowerCase();
          const vaTxt = s.va != null ? ('0x' + s.va.toString(16)) : '';
          const offTxt = '0x' + s.offset.toString(16);
          if (t.indexOf(q) < 0 && vaTxt.indexOf(q) < 0 && offTxt.indexOf(q) < 0) continue;
        }
        matched.push(s);
        if (matched.length >= 600) break;
      }
      const show = matched.slice(0, 300);
      strNoteEl.textContent = `显示 ${show.length} / 匹配 ${matched.length >= 600 ? '600+' : matched.length} · 共 ${reInfo.stringsTotal || all.length} 条` +
        (reInfo.stringsTruncated ? '（已截断）' : '');
      strList.innerHTML = show.map(s => {
        const xr = s.va != null
          ? `<button class="mini" type="button" data-re-xref="${s.va}" data-re-label="${esc(s.text.slice(0, 48))}">找引用</button>`
          : '<span class="re-tag">无地址</span>';
        return `<div class="re-str-row"><span class="re-off">${hx(s.offset)}</span><span class="re-va">${s.va != null ? hx(s.va) : '—'}</span>` +
          `<span class="re-str-txt">${esc(s.text)}</span>${xr}</div>`;
      }).join('') || '<div class="re-tag">没有匹配的字符串</div>';
    }

    function modeOf() { return reInfo && reInfo.bits === 32 ? 32 : 64; }
    function commentFor(i) {
      const out = [];
      if (i.target != null) {
        const s = maps.symbol.get(i.target);
        if (s) out.push(s);
      }
      if (i.memAddr != null) {
        if (maps.importSlot.has(i.memAddr)) out.push(maps.importSlot.get(i.memAddr));
        else if (maps.strings.has(i.memAddr)) {
          const t = maps.strings.get(i.memAddr);
          out.push('"' + (t.length > 64 ? t.slice(0, 64) + '…' : t) + '"');
        } else if (maps.symbol.has(i.memAddr)) out.push(maps.symbol.get(i.memAddr));
      }
      return out.join(' · ');
    }
    function startDisasm(offset, addr) {
      if (!reInfo || !reInfo.ok) return;
      const b = reBytes;
      let endOffset = b.length, sec = null;
      for (const s of reInfo.sections || []) {
        if (s.rawSize > 0 && offset >= s.rawOffset && offset < s.rawOffset + s.rawSize) {
          sec = s; endOffset = Math.min(b.length, s.rawOffset + s.rawSize); break;
        }
      }
      const count = parseInt(disCount.value, 10) || 300;
      const r = M.reDisasm(b, offset, addr, { count, mode: modeOf(), endOffset });
      lastDis = { startOffset: offset, startAddr: addr, nextOffset: r.nextOffset, nextAddr: r.nextAddr, done: r.done };
      disNote.textContent = `${hx(addr)} 起 ${r.insns.length} 条` + (sec ? ' · 所在节 ' + sec.name : ' · 不在节内') + ' · 结束于 ' + hx(r.nextAddr);
      disNext.disabled = r.done;
      disStart.value = hx(addr);
      if (!r.insns.length) { disList.innerHTML = '<div class="re-tag">这个地址没有可反汇编的字节</div>'; return; }
      disList.innerHTML = r.insns.map(i => {
        const cmt = commentFor(i);
        const jump = i.target != null ? `<button class="re-link" type="button" data-re-jump="${i.target}">→ ${hx(i.target)}</button>` : '';
        return `<div class="re-ins"><button class="re-addr" type="button" data-re-jump="${i.addr}" title="从这里开始反汇编">${hx(i.addr)}</button>` +
          `<span class="re-bytes">${esc(i.bytes)}</span><span class="re-text">${esc(i.text)}</span>${jump}` +
          (cmt ? `<span class="re-cmt">; ${esc(cmt)}</span>` : '') + '</div>';
      }).join('');
    }
    function jumpToAddr(addr) {
      if (!reInfo || !reInfo.ok || !reBytes) { setNote(disNote, '先载入可执行文件', true); return; }
      let a = addr;
      if (reInfo.format === 'PE' && reInfo.imageBase && a < reInfo.imageBase && M.reAddrToOffset(reInfo, a) != null) a += reInfo.imageBase;
      const off = M.reAddrToOffset(reInfo, a);
      if (off == null) { setNote(disNote, '地址 ' + hx(a) + ' 无法映射到文件偏移（不在任何节内）', true); return; }
      startDisasm(off, a);
    }
    function jumpToEntry() {
      if (!reInfo || !reInfo.ok) return;
      const e = reInfo.entry || {};
      if (e.va != null && e.offset != null) { jumpToAddr(e.va); return; }
      if (e.offset != null) { startDisasm(e.offset, e.va != null ? e.va : e.offset); return; }
      if (e.va != null) { jumpToAddr(e.va); return; }
      setNote(disNote, '没有可用的入口点信息', true);
    }
    function showReView(name) {
      for (const k of Object.keys(subBtns)) {
        subBtns[k].setAttribute('aria-pressed', String(k === name));
        subViews[k].hidden = k !== name;
      }
      if (!reLoaded) return;
      if (name === 'strings') renderStrings();
      else if (name === 'disasm' && !lastDis) jumpToEntry();
    }
    function findXrefs(va, label) {
      if (!reInfo || !reInfo.ok) return;
      const r = M.reFindXrefs(reBytes, reInfo, va, { maxInsns: 200000, timeMs: 1500 });
      showReView('disasm');
      if (!r.ok) { setNote(disNote, r.error || '引用查找失败', true); return; }
      const hits = r.hits || [];
      const head = `「${esc(label || hx(va))}」← 引用 ${hits.length} 处` +
        (r.truncated ? ` · 扫描已截断（已扫 ${r.scanned} 条指令）` : ` · 已扫 ${r.scanned} 条指令`);
      const body = hits.length
        ? hits.slice(0, 80).map(h => `<div class="row"><button class="re-link" type="button" data-re-jump="${h.addr}">${hx(h.addr)}</button> <code>${esc(h.text)}</code></div>`).join('')
        : '<div class="re-tag">没有找到直接引用（可能是间接/偏移访问，或线性扫描未覆盖）</div>';
      xrefsEl.hidden = false;
      xrefsEl.innerHTML = `<div><b>${head}</b> <button class="mini" type="button" data-re-xrefs-close>关闭</button></div>` + body;
      if (hits.length) jumpToAddr(hits[0].addr);
    }

    function reLoad(bytes, name, opts) {
      let b;
      try { b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes); } catch (e) { setNote(actionNote, '无效的文件数据', true); return; }
      const unpacked = !!(opts && opts.unpacked);
      reBytes = b;
      reName = name || 'input.bin';
      reInfo = M.reInspect(b);
      reLoaded = !!(reInfo && reInfo.ok);
      lastDis = null;
      autoFlag = ''; autoCard.hidden = true; autoResult.innerHTML = ''; autoDetail.textContent = '';
      xrefsEl.hidden = true; xrefsEl.innerHTML = '';
      disList.innerHTML = ''; disNote.textContent = ''; disNext.disabled = true; disStart.value = '';
      strFilter.value = '';
      setNote(actionNote, '');
      setNote(upxNote, '');
      setNote(exportNote, '');
      exportBtn.disabled = !(b && b.length);
      exportBtn.textContent = unpacked ? '导出脱壳文件（给 IDA）' : '导出当前文件';
      exportBtn.classList.toggle('btn', unpacked);
      exportBtn.classList.toggle('primary', unpacked);
      upxRun.disabled = false;
      fileNote.textContent = reName + ' · ' + fmtSize(b.length) + (reLoaded ? ` · ${reInfo.format} ${reInfo.arch} ${reInfo.bits}` : '');
      if (!reLoaded) {
        upxCard.hidden = true;
        subNote.textContent = '';
        summaryEl.innerHTML = `<div class="codec-note">${esc((reInfo && reInfo.error) || '不是 PE / ELF / Mach-O 文件')}</div>`;
        sectionsTable.innerHTML = ''; segmentsWrap.hidden = true;
        importsEl.innerHTML = ''; exportsEl.innerHTML = ''; importsNote.textContent = ''; exportsNote.textContent = '';
        strList.innerHTML = ''; strNoteEl.textContent = '';
        subBtns.overview.disabled = false; subBtns.strings.disabled = true; subBtns.disasm.disabled = true;
        showReView('overview');
        return;
      }
      subBtns.overview.disabled = false; subBtns.strings.disabled = false; subBtns.disasm.disabled = false;
      buildMaps();
      renderSummary();
      renderSections();
      renderImports();
      renderExports();
      renderStrings();
      const upx = reInfo.packer && reInfo.packer.upx;
      if (upx && upx.detected) {
        upxCard.hidden = false;
        if (upx.standard) {
          upxTitle.textContent = '检测到 UPX 壳' + (upx.version ? '（UPX ' + upx.version + '）' : '');
          upxDetail.textContent = (upx.evidence || []).join(' · ') + ' · 可按标准 UPX 尝试脱壳';
          upxManual.textContent = '手动命令：upx -d -o unpacked.bin "<文件>"';
          upxRun.textContent = 'UPX 脱壳';
        } else if (upx.repairable) {
          const fm = (upx.fakeMagics && upx.fakeMagics[0]) || null;
          upxTitle.textContent = '检测到魔改 UPX 壳（可自动修复：' + (fm ? fm.token : 'UPX?') + ' → UPX!）';
          upxDetail.textContent = (upx.evidence || []).join(' · ') + ' · 点按钮会先把改名的魔数 / 节名改回 UPX，再调本机 upx -d';
          upxManual.textContent = '手动：先把魔数与节名改回 UPX! / UPX0–UPX2，再执行 upx -d -o unpacked.bin "<文件>"（本页会按检测结果自动修复）';
          upxRun.textContent = '修复 UPX 头并脱壳';
        } else {
          upxTitle.textContent = '疑似 UPX 壳（可能被魔改）';
          upxDetail.textContent = (upx.evidence || []).join(' · ') + ' · 标准 upx -d 可能会失败';
          upxManual.textContent = '手动命令：upx -d -o unpacked.bin "<文件>"（魔改 UPX 需先修复 UPX! 魔数或节名）';
          upxRun.textContent = 'UPX 脱壳';
        }
        setNote(upxNote, state.companion && state.companion.token
          ? (upx.repairable ? 'companion 已配置，可一键修复并脱壳' : 'companion 已配置，可一键脱壳')
          : '一键脱壳需先连接 companion（Web 扫描页 / 分析台）；也可按下面命令手动脱');
      } else {
        upxCard.hidden = true;
      }
      subNote.textContent = reInfo.format + ' · ' + reInfo.bits + ' 位' + (reInfo.entry && reInfo.entry.va != null ? ' · 入口 ' + hx(reInfo.entry.va) : '');
      runAutoCheck(b);
      showReView('overview');
    }

    upxRun.addEventListener('click', async () => {
      if (upxBusy || !reLoaded) return;
      const c = state.companion;
      if (!c.token) {
        setNote(upxNote, '先连接 companion（在 Web 扫描页或分析台填 URL + token）才能调本机 upx.exe；也可以照下面的手动命令自己跑', true);
        return;
      }
      upxBusy = true; upxRun.disabled = true;
      const reqBytes = reBytes, reqName = reName, reqInfo = reInfo;
      const stale = () => reBytes !== reqBytes || reName !== reqName;
      let sendBytes = reqBytes, fixSummary = '';
      try {
        const upxNow = reqInfo && reqInfo.packer && reqInfo.packer.upx;
        if (upxNow && upxNow.modified && upxNow.repairable) {
          const fix = M.repairUpx(reqBytes, reqInfo);
          if (!fix || !fix.ok) {
            setNote(upxNote, 'UPX 头修复失败：' + ((fix && fix.error) || '未知错误'), true);
            return;
          }
          sendBytes = fix.bytes;
          fixSummary = fix.summary || '已修复 UPX 头';
          setNote(upxNote, '已自动修复：' + fixSummary + ' · 准备发送给 companion…');
        } else {
          setNote(upxNote, '准备发送给 companion…');
        }
        const data_b64 = await M.b64encodeAsync(sendBytes, p => { if (!stale()) setNote(upxNote, '编码 ' + Math.round(p * 100) + '%…'); });
        if (data_b64 == null) { if (!stale()) setNote(upxNote, '已取消'); return; }
        if (stale()) return;
        setNote(upxNote, fixSummary ? '已修复并发送，脱壳中…' : '脱壳中…');
        const res = await M.companionRun(c.url, c.token, { tool: 'upx', action: 'upx.unpack', name: reqName, data_b64 });
        if (stale()) return;
        const errTxt = String(res.stderr || res.stdout || '').trim();
        if (res.exit === 0 && res.artifacts && res.artifacts.length) {
          let out = null;
          try { out = M.b64decode(res.artifacts[0].b64 || ''); } catch (e) { out = null; }
          if (!out || !out.length) throw new Error('upx 返回了空产物');
          const beforeVa = reqInfo.entry && reqInfo.entry.va != null ? hx(reqInfo.entry.va) : '?';
          const outName = 'unpacked-' + reqName.replace(/^.*[\\/]/, '');
          reLoad(out, outName, { unpacked: true });
          const newVa = reInfo.ok && reInfo.entry && reInfo.entry.va != null ? hx(reInfo.entry.va) : '?';
          setNote(actionNote, (fixSummary ? '脱壳成功（已自动修复 UPX 头：' + fixSummary + '）：' : '脱壳成功：') +
            `${outName}（原入口点 OEP ${newVa}，脱壳前 ${beforeVa}）· 已载入逆向页并送分析台 · 可点「导出脱壳文件（给 IDA）」保存`);
          try { analyzeBytes(out, outName); } catch (e) { /* ignore */ }
        } else {
          let hint = '脱壳失败（upx 退出码 ' + res.exit + '）';
          if (/CantUnpackException/i.test(errTxt)) hint += '：UPX 拒绝解包——文件可能被魔改/加保护，标准 upx -d 解不了（需手工修复 UPX 头或节名）';
          else if (/NotPackedException/i.test(errTxt)) hint += '：UPX 认为这不是它打包的文件';
          setNote(upxNote, hint + (errTxt ? ' · ' + errTxt.replace(/\s+/g, ' ').slice(-240) : ''), true);
        }
      } catch (e) {
        if (stale()) return;
        let msg = String(e && e.message || e);
        if (/upx/i.test(msg) && /未安装|不在 PATH|未知工具/.test(msg)) msg += ' · 确认本机 upx.exe 在 PATH / companion 同目录，或 companion 已重启到 0.9.0';
        else if (/连不上 companion/i.test(msg)) msg += ' · 先启动 companion 并在 Web 扫描页 / 分析台连接';
        setNote(upxNote, '脱壳失败：' + msg, true);
      } finally {
        upxBusy = false;
        upxRun.disabled = false;
      }
    });

    useCurrentBtn.addEventListener('click', () => {
      if (!state.bytes) { setNote(actionNote, '分析台还没有文件', true); return; }
      reLoad(state.bytes, (state.result && state.result.name) || (state.file && state.file.name) || 'input.bin');
    });
    exportBtn.addEventListener('click', () => {
      if (!reBytes || !reBytes.length) { setNote(exportNote, '还没有可导出的文件', true); return; }
      const name = execExportName(reName, reInfo);
      const ok = dl(name, reBytes);
      if (ok) setNote(exportNote, '已导出 ' + safeName(name) + '（' + fmtSize(reBytes.length) + '）· 可直接拖进 IDA');
      else setNote(exportNote, '导出失败', true);
    });
    pickBtn.addEventListener('click', () => reFile.click());
    reFile.addEventListener('change', () => {
      const f = reFile.files[0];
      reFile.value = '';
      if (!f) return;
      if (f.size > 64 * 1024 * 1024) { setNote(actionNote, '文件太大（>64MB）', true); return; }
      f.arrayBuffer().then(buf => reLoad(new Uint8Array(buf), f.name)).catch(e => setNote(actionNote, '读取失败：' + (e && e.message || e), true));
    });
    subBtns.overview.addEventListener('click', () => showReView('overview'));
    subBtns.strings.addEventListener('click', () => showReView('strings'));
    subBtns.disasm.addEventListener('click', () => showReView('disasm'));
    strFilter.addEventListener('input', () => renderStrings());
    disGo.addEventListener('click', () => {
      const a = parseAddr(disStart.value);
      if (isNaN(a)) { setNote(disNote, '地址格式：0x… 十六进制或十进制', true); return; }
      jumpToAddr(a);
    });
    disStart.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); disGo.click(); } });
    disEntry.addEventListener('click', jumpToEntry);
    disNext.addEventListener('click', () => { if (lastDis && !lastDis.done) jumpToAddr(lastDis.nextAddr); });

    pane.addEventListener('click', (e) => {
      const xrefBtn = e.target.closest('[data-re-xref]');
      if (xrefBtn) { findXrefs(Number(xrefBtn.dataset.reXref), xrefBtn.dataset.reLabel || ''); return; }
      if (e.target.closest('[data-re-xrefs-close]')) { xrefsEl.hidden = true; return; }
      const jumpBtn = e.target.closest('[data-re-jump]');
      if (jumpBtn) { showReView('disasm'); jumpToAddr(Number(jumpBtn.dataset.reJump)); }
    });

    autoCopy.addEventListener('click', async () => {
      if (!autoFlag) return;
      const ok = await copyText(autoFlag);
      autoCopy.textContent = ok ? '已复制' : '复制失败';
      setTimeout(() => { if (autoCopy.isConnected) autoCopy.textContent = '复制 flag'; }, 1200);
    });
    autoToSolver.addEventListener('click', () => {
      if (!reBytes) return;
      if (solverApi && solverApi.load) solverApi.load(reBytes, reName);
      $('#viewtabs [data-view="solver"]').click();
    });

    subBtns.strings.disabled = true;
    subBtns.disasm.disabled = true;
    summaryEl.innerHTML = '<div class="codec-note">还没有载入可执行文件。点「使用当前文件」，或在分析台找到 PE / ELF / Mach-O 后点「逆向分析」。</div>';
    reApi = { open: (bytes, name) => reLoad(bytes, name) };
    reOnShow = () => {
      if (!reBytes && state.bytes) {
        const info = M.reInspect(state.bytes);
        if (info && info.ok) reLoad(state.bytes, (state.result && state.result.name) || (state.file && state.file.name) || 'input.bin');
      }
    };
  }

  // ---------- 求解台（查找 flag / 自动解码 / 自动解密 / 运行计算） ----------
  function bindSolver() {
    const pane = $('#pane-solver');
    if (!pane) return;
    const inputEl = $('#solver-input'), sourceNote = $('#solver-source-note'), genericEl = $('#solver-generic-flag');
    const statusEl = $('#solver-status'), flagsEl = $('#solver-flags');
    const useCurrentBtn = $('#solver-use-current'), pickBtn = $('#solver-pick'), fileEl = $('#solver-file'), clearBtn = $('#solver-clear');
    const runAllBtn = $('#solver-run-all'), runDecodeBtn = $('#solver-run-decode'), runDecryptBtn = $('#solver-run-decrypt');
    const subBtns = { decode: $('#solver-sub-decode'), decrypt: $('#solver-sub-decrypt'), run: $('#solver-sub-run') };
    const subViews = { decode: $('#solver-view-decode'), decrypt: $('#solver-view-decrypt'), run: $('#solver-view-run') };
    const subNote = $('#solver-sub-note');
    const decodeNote = $('#solver-decode-note'), decodeResults = $('#solver-decode-results');
    const dictEl = $('#solver-dict'), decryptNote = $('#solver-decrypt-note'), decryptResults = $('#solver-decrypt-results');
    const runMode = $('#solver-run-mode'), runHint = $('#solver-run-hint');
    const codePane = $('#solver-run-code-pane'), codeEl = $('#solver-code'), codeRun = $('#solver-code-run'), codeNote = $('#solver-code-note');
    const filePane = $('#solver-run-file-pane'), runFilePick = $('#solver-runfile-pick'), runFileEl = $('#solver-runfile');
    const runFileCurrent = $('#solver-runfile-current'), runFileRun = $('#solver-runfile-run'), runFileNote = $('#solver-runfile-note');
    const calcPane = $('#solver-run-calc-pane'), calcExpr = $('#solver-calc-expr'), calcRun = $('#solver-calc-run');
    const calcNote = $('#solver-calc-note'), calcResults = $('#solver-calc-results');
    const hashInput = $('#solver-hash-input'), hashRun = $('#solver-hash-run'), hashCurrent = $('#solver-hash-current-file');
    const hashNote = $('#solver-hash-note'), hashResults = $('#solver-hash-results');
    const outputEl = $('#solver-output'), outputNote = $('#solver-output-note'), outputActions = $('#solver-output-actions');
    const outputToInput = $('#solver-output-to-input'), outputCopy = $('#solver-output-copy'), outputRedo = $('#solver-output-redo');
    const artsEl = $('#solver-output-arts');

    let solverBytes = null, solverName = '', solverFileText = '';
    let busy = false;
    let flagMap = new Map();
    let lastDecode = [], lastDecrypt = [], lastPatterns = [], lastRunArtifacts = [], lastRunOutput = '';
    let copyStore = [];
    let runFileSel = null;
    let runGen = 0;
    function syncBusyControls() {
      runAllBtn.disabled = busy;
      runDecodeBtn.disabled = busy;
      runDecryptBtn.disabled = busy;
      codeRun.disabled = busy;
      runFilePick.disabled = busy;
      runFileCurrent.disabled = busy;
      runFileRun.disabled = busy || !runFileSel;
    }

    function note(el, text, bad) { if (!el) return; el.textContent = text || ''; el.style.color = bad ? 'var(--danger)' : ''; }
    function setStatus(text, bad) { note(statusEl, text, bad); }
    function hx(n) { return n == null ? '—' : '0x' + Number(n).toString(16); }

    const CODEC_LABELS = new Map();
    for (const g of (M.CODEC_OPS || [])) for (const it of (g.items || [])) CODEC_LABELS.set(it.id, it.label || it.id);
    const EXTRA_CODEC_LABELS = {
      hex: 'Hex', base64: 'Base64', base32: 'Base32', ascii85: 'Base85', base91: 'Base91', base100: 'Base100',
      uuencode: 'UUencode', url: 'URL 编码', html: 'HTML 实体', rot13: 'ROT13', rot47: 'ROT47', atbash: 'Atbash',
      morse: '摩斯', bacon: '培根', 'base36': 'Base36', 'base45': 'Base45', 'base58': 'Base58', 'base62': 'Base62', 'base92': 'Base92'
    };
    function codecLabel(id) {
      const s = String(id || '');
      return CODEC_LABELS.get(s) || CODEC_LABELS.get(s + '-decode') || EXTRA_CODEC_LABELS[s] || s.replace(/-decode$/, '');
    }
    function flagBadges(flags) {
      return (flags || []).map(f => `<span class="solver-flag-badge">${esc(f)}</span>`).join('');
    }

    // ---- 输入模型：文件字节 或 文本框（编辑文本框后按文本 UTF-8 处理） ----
    function getInput() {
      const text = String(inputEl.value || '');
      if (solverBytes && solverBytes.length && (text === '' || (solverFileText && text === solverFileText))) {
        return { text: solverFileText || '', bytes: solverBytes, name: solverName || 'input.bin', mode: 'file' };
      }
      return { text, bytes: text ? new TextEncoder().encode(text) : new Uint8Array(0), name: 'input.txt', mode: 'text' };
    }
    function hasInput(inp) { return !!(inp && ((inp.text && inp.text.trim()) || (inp.bytes && inp.bytes.length))); }
    function updateSourceNote() {
      const inp = getInput();
      if (inp.mode === 'file') {
        sourceNote.textContent = solverName + ' · ' + fmtSize(inp.bytes.length) + (solverFileText ? ' · 文本' : ' · 二进制（直接处理字节）');
      } else if (inp.text) {
        sourceNote.textContent = '文本输入 · ' + inp.text.length + ' 字符';
      } else {
        sourceNote.textContent = '还没有输入：粘贴文本，或从上方载入文件';
      }
    }

    // ---- flag 汇总 ----
    function renderFlags() {
      const items = Array.from(flagMap.values()).sort((a, b) => (a.generic ? 1 : 0) - (b.generic ? 1 : 0));
      flagsEl.innerHTML = items.map(f => {
        const srcs = f.sources.length > 4 ? f.sources.slice(0, 4).join(' · ') + ' …+' + (f.sources.length - 4) : f.sources.join(' · ');
        return `<div class="solver-flag${f.generic ? ' generic' : ''}"><code>${esc(f.flag)}</code>` +
          `<span class="src">${esc(srcs)}${f.generic ? ' · 疑似（非侧栏模板）' : ''}</span><span class="spacer"></span>` +
          `<button class="mini" type="button" data-flag-copy="${esc(f.flag)}">复制</button></div>`;
      }).join('');
    }
    function addFlag(flag, source, generic) {
      if (!flag) return;
      const src = String(source || '').slice(0, 200);
      let e = flagMap.get(flag);
      if (!e) { e = { flag, generic: !!generic, sources: [] }; flagMap.set(flag, e); }
      if (src && e.sources.indexOf(src) < 0) e.sources.push(src);
      renderFlags();
    }
    function dropFlagsFrom(source) {
      let changed = false;
      for (const [k, v] of Array.from(flagMap.entries())) {
        const i = v.sources.indexOf(source);
        if (i < 0) continue;
        v.sources.splice(i, 1);
        if (!v.sources.length) flagMap.delete(k);
        changed = true;
      }
      if (changed) renderFlags();
    }
    function scanFlagsFrom(text, source) {
      if (!text) return;
      for (const h of M.solverFlagFind(text, { generic: genericEl.checked })) addFlag(h.flag, source, h.generic);
    }
    function scanVariantFlags(input) {
      const variants = M.solverTextVariants({ text: input.mode === 'file' ? '' : input.text, bytes: input.bytes });
      for (const v of variants) scanFlagsFrom(v.text, v.label);
      if (input.mode === 'file' && state.result && state.bytes === input.bytes) {
        for (const f of M.flags(state.result)) addFlag(f, '分析台', false);
      }
    }

    function clearResults() {
      flagMap = new Map();
      lastDecode = []; lastDecrypt = []; lastPatterns = []; lastRunArtifacts = []; lastRunOutput = '';
      copyStore = [];
      renderFlags();
      decodeResults.innerHTML = ''; decryptResults.innerHTML = ''; calcResults.innerHTML = ''; hashResults.innerHTML = '';
      note(decodeNote, ''); note(decryptNote, ''); note(calcNote, ''); note(hashNote, '');
      note(codeNote, ''); note(runFileNote, '');
      outputEl.hidden = true; outputEl.textContent = '';
      outputActions.hidden = true; note(outputNote, ''); artsEl.innerHTML = '';
    }

    function loadBytes(bytes, name) {
      let b;
      try { b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes); } catch (e) { setStatus('无效的文件数据', true); return; }
      if (!b.length) { setStatus('文件为空', true); return; }
      solverBytes = b; solverName = name || 'input.bin';
      let text = '';
      const u = M.utf8(b);
      if (u != null && M.printableRatio(b) >= 0.85 && b.length <= 131072) text = u;
      solverFileText = text;
      inputEl.value = text;
      inputEl.placeholder = text ? '粘贴要查找 flag / 解码 / 解密的内容……'
        : (M.printableRatio(b) < 0.85 ? '二进制文件已载入：直接处理原始字节（也可在这里粘贴文本）' : '文件较大（>128KB）：直接处理原始字节（也可在这里粘贴文本）');
      runGen++;
      clearResults();
      updateSourceNote();
      setStatus('已载入 ' + solverName + '，点「一键求解」或单独运行');
    }
    function useCandidate(text, label) {
      solverBytes = null; solverName = ''; solverFileText = '';
      inputEl.value = String(text == null ? '' : text);
      runGen++;
      clearResults();
      updateSourceNote();
      setStatus('已把' + label + '载入输入，可继续求解');
    }

    // ---- 异步工具：按当前 flag 模板跑并还原 ----
    function withFlagFormat(fn) {
      const fmt = M.getFlagFormat();
      return () => {
        const prev = M.getFlagFormat();
        M.setFlagFormat(fmt);
        try { return fn(); } finally { M.setFlagFormat(prev); }
      };
    }

    function renderDecode() {
      const parts = [];
      for (const p of lastPatterns) {
        parts.push(`<div class="re-card"><div class="codecbar"><b>校验循环自动求解</b>` +
          `<span class="cp-note">表 ${esc(hx(p.tableVa))} · ${p.count} 项${p.usedCount > p.count ? '（用表里第 ' + p.usedCount + ' 项补齐）' : ''} · 变换 ${esc(p.transform)}${p.key ? ' · 密钥 "' + esc(p.key) + '"' : ''}</span>` +
          `<span class="spacer"></span><button class="mini" type="button" data-flag-copy="${esc(p.flag)}">复制 flag</button></div>` +
          `<div class="flagbox">${esc(p.flag)}</div>` +
          (p.notes && p.notes.length ? `<div class="cp-note">${esc(p.notes.join('；'))}</div>` : '') + `</div>`);
      }
      for (let i = 0; i < lastDecode.length; i++) {
        const c = lastDecode[i];
        parts.push(`<div class="codec-hit" data-solver-dec="${i}"><span class="kind">${esc(c.path && c.path.length ? c.path.map(codecLabel).join(' → ') : codecLabel(c.kind))}</span>` +
          `<span class="score">${Number(c.score || 0).toFixed(1)}</span>${flagBadges(c.flags)}<pre>${esc(String(c.text || '').slice(0, 400))}</pre></div>`);
      }
      decodeResults.innerHTML = parts.join('');
    }
    function renderDecrypt() {
      decryptResults.innerHTML = lastDecrypt.map((c, i) =>
        `<div class="codec-hit" data-solver-decrypt-hit="${i}"><span class="kind">${esc(c.label || c.kind || '')}</span>${flagBadges(c.flags)}` +
        `<pre>${esc(String(c.text || '').slice(0, 400))}</pre></div>`).join('');
    }

    // ---- 口令候选：分析线索 + 用户字典 + 内置弱口令 ----
    function collectClues() {
      const out = [];
      const res = state.result;
      if (!res) return out;
      const add = v => {
        if (typeof v !== 'string') return;
        const s = v.trim();
        if (s && s.length <= 64 && /^[ -~]+$/.test(s)) out.push(s);
      };
      for (const f of res.findings || []) {
        const ty = f.type || '';
        if (ty === 'xp_tag' || ty === 'filename') add(f.actual);
        else if (ty === 'zip_comment') String(f.preview || '').split(/\r?\n/).forEach(add);
        else if (ty === 'strings') String(f.preview || '').split(/\r?\n/).slice(0, 40).forEach(add);
        for (const m of String((f.title || '') + ' ' + (f.detail || '')).matchAll(/[“"']([^“”"'\r\n]{1,48})[”"']/g)) add(m[1]);
        for (const m of String(f.actual || '').matchAll(/[A-Za-z0-9_!@#$%^&*.\-]{2,48}/g)) add(m[0]);
      }
      return out.slice(0, 120);
    }
    function buildPasswords() {
      const words = [];
      const seen = new Set();
      const add = w => { if (w && w.length <= 256 && !seen.has(w)) { seen.add(w); words.push(w); } };
      for (const w of collectClues()) add(w);
      const parsed = M.parseWordlist(dictEl.value || '', { maxLines: 100000 });
      for (const w of parsed.words) add(w);
      for (const w of M.BUILTIN_WEAK_PASSWORDS || []) add(w);
      return { words: words.slice(0, 1000), total: words.length, truncated: parsed.truncated };
    }

    // ---- 三个阶段 ----
    async function stageCheck(input, gen) {
      lastPatterns = [];
      if (!input.bytes || !input.bytes.length || input.bytes.length > 16 * 1024 * 1024) return;
      try {
        const generic = genericEl.checked;
        const r = await submitWorker(ensureWorker(), { kind: 'solver-check', bytes: input.bytes, flagFormat: M.getFlagFormat(), generic },
          withFlagFormat(() => M.solverCheckLoop(input.bytes, { generic })), 30000);
        if (gen !== runGen) return;
        if (r && r.ok && r.patterns && r.patterns.length) {
          lastPatterns = r.patterns;
          for (const p of r.patterns) scanFlagsFrom(p.text, '校验循环');
        }
      } catch (e) { if (gen === runGen) lastPatterns = []; }
    }
    async function stageDecode(input, gen) {
      lastDecode = [];
      let bytes = null;
      if (input.mode === 'file' && input.bytes && input.bytes.length) {
        bytes = input.bytes.length > 8 * 1024 * 1024 ? input.bytes.subarray(0, 8 * 1024 * 1024) : input.bytes;
      }
      const payload = { text: input.text || '', bytes };
      const generic = genericEl.checked;
      let r = null;
      try {
        r = await submitWorker(ensureWorker(), { kind: 'solver-decode', input: payload, flagFormat: M.getFlagFormat(), generic },
          withFlagFormat(() => M.solverAutoDecode(payload, { limit: 40, generic })), 30000);
      } catch (e) { r = { ok: false, candidates: [], note: String(e && e.message || e) }; }
      if (gen !== runGen) return;
      const list = (r && r.candidates) || [];
      lastDecode = list;
      for (const c of list) scanFlagsFrom(c.text, '解码 · ' + codecLabel(c.kind));
      let msg;
      if (list.length) {
        msg = '得到 ' + list.length + ' 条候选' + (r.truncated ? '（长文本：前 4KB + 片段扫描）' : '') + (r.fromBytes ? '（从字节里提取的可读串）' : '');
      } else msg = (r && r.note) || '没有解出可读候选';
      note(decodeNote, msg, !list.length);
      renderDecode();
    }
    async function stageDecrypt(input, gen) {
      lastDecrypt = [];
      const payload = {
        text: input.text || '',
        bytes: input.mode === 'file' && input.bytes && input.bytes.length
          ? (input.bytes.length > 1024 * 1024 ? input.bytes.subarray(0, 1024 * 1024) : input.bytes)
          : null
      };
      const generic = genericEl.checked;
      let sync = { candidates: [] };
      try {
        sync = await submitWorker(ensureWorker(), { kind: 'solver-decrypt', input: payload, flagFormat: M.getFlagFormat(), generic },
          withFlagFormat(() => M.solverDecryptSync(payload, { generic })), 30000);
      } catch (e) { sync = { candidates: [] }; }
      if (gen !== runGen) return;
      const pw = buildPasswords();
      let aesInfo = { salted: false, candidates: [], tried: 0, total: pw.words.length, note: '', error: '' };
      try {
        aesInfo = await M.solverAesDecrypt({
          text: input.text || '',
          bytes: input.mode === 'file' && input.bytes && input.bytes.length ? input.bytes : null
        }, pw.words, {
          maxPasswords: 1000, generic, maxBytes: 4 * 1024 * 1024,
          isCancelled: () => gen !== runGen,
          onProgress: (done, total, phase) => { if (gen === runGen) note(decryptNote, 'OpenSSL enc · ' + (phase || '口令') + ' ' + done + '/' + total + '…'); }
        });
      } catch (e) { aesInfo = { salted: false, candidates: [], tried: 0, total: pw.words.length, error: String(e && e.message || e) }; }
      if (gen !== runGen) return;
      const list = (sync.candidates || []).slice();
      for (const c of (aesInfo.candidates || [])) list.push(c);
      lastDecrypt = list;
      for (const c of list) scanFlagsFrom(c.text, '解密 · ' + (c.label || c.kind || ''));
      const counts = { xor: 0, classical: 0, aes: 0 };
      for (const c of list) {
        if (String(c.kind || '').indexOf('xor') === 0) counts.xor++;
        else if (c.kind === 'aes-openssl') counts.aes++;
        else counts.classical++;
      }
      let msg = list.length
        ? '得到 ' + list.length + ' 条候选（XOR ' + counts.xor + ' · 古典 ' + counts.classical + ' · OpenSSL enc ' + counts.aes + '）'
        : '没有解出可读候选';
      if (!aesInfo.salted) msg += ' · 未发现 Salted__ 头（原始 AES 请到「加密 / 解密」页手动填密钥）';
      else {
        if (aesInfo.tried) msg += ' · OpenSSL enc 试了 ' + aesInfo.tried + '/' + aesInfo.total + ' 个口令';
        if (aesInfo.note) msg += ' · ' + aesInfo.note;
        if (aesInfo.error) msg += '（' + aesInfo.error + '）';
      }
      if (pw.total > pw.words.length) msg += ' · 口令候选共 ' + pw.total + ' 个，只试前 ' + pw.words.length + ' 个';
      note(decryptNote, msg, !list.length);
      renderDecrypt();
    }

    async function runWork(mode) {
      if (busy) { setStatus('正在运行其他任务，请稍候…', true); return; }
      const input = getInput();
      if (!hasInput(input)) { setStatus('还没有可求解的内容：粘贴文本或载入文件', true); return; }
      busy = true;
      syncBusyControls();
      const gen = ++runGen;
      clearResults();
      const t0 = Date.now();
      try {
        setStatus(mode === 'all' ? '查找 flag / 自动解码 / 自动解密…' : (mode === 'decode' ? '自动解码…' : '自动解密…'));
        scanVariantFlags(input);
        if (mode !== 'decrypt') {
          await stageCheck(input, gen);
          if (gen !== runGen) return;
          setStatus('自动解码中…');
          await stageDecode(input, gen);
          if (gen !== runGen) return;
        }
        if (mode !== 'decode') {
          setStatus('自动解密中…');
          await stageDecrypt(input, gen);
          if (gen !== runGen) return;
        }
        const nf = flagMap.size, nd = lastDecode.length, nv = lastDecrypt.length, np = lastPatterns.length;
        const ms = Date.now() - t0;
        let msg = '完成：' + (nf ? '找到 ' + nf + ' 个 flag' : '没找到 flag') + ' · 解码 ' + nd + ' 条 · 解密 ' + nv + ' 条';
        if (np) msg += ' · 校验循环 ' + np + ' 个';
        msg += ' · ' + ms + ' ms';
        setStatus(msg, !nf && !nd && !nv && !np);
      } catch (e) {
        if (gen === runGen) setStatus('求解失败：' + (e && e.message || e), true);
      } finally {
        busy = false;
        syncBusyControls();
      }
    }

    // ---- 运行计算：JS Worker / Python / 题目文件 / 算式·哈希 ----
    const USER_JS_WORKER = `
self.onmessage = async function (e) {
  var d = e.data || {};
  if (!d || d.mdzRun !== 1) return;
  var logs = [], total = 0, cut = false;
  function fmt(v) {
    if (typeof v === "string") return v;
    if (typeof v === "bigint") return v.toString() + "n";
    if (typeof v === "undefined") return "undefined";
    if (typeof v === "function") return "[function]";
    try { var s = JSON.stringify(v, function (k, x) { return typeof x === "bigint" ? x.toString() + "n" : x; }); return s === undefined ? String(v) : s; } catch (_) { return String(v); }
  }
  function push(s) { if (cut) return; s = String(s); if (logs.length >= 4000 || total + s.length > 200000) { cut = true; return; } logs.push(s); total += s.length + 1; }
  function joinArgs(args) { return Array.prototype.map.call(args, fmt).join(" "); }
  var con = { log: function () { push(joinArgs(arguments)); }, info: function () { push(joinArgs(arguments)); }, warn: function () { push(joinArgs(arguments)); }, error: function () { push(joinArgs(arguments)); } };
  var print = function () { push(joinArgs(arguments)); };
  var t0 = Date.now();
  try {
    var src = String(d.code || "");
    if (src.length > 200000) throw new Error("代码太长（>200KB）");
    var input = String(d.input == null ? "" : d.input);
    var bytes = d.bytes && d.bytes.length ? d.bytes : new Uint8Array(0);
    var name = String(d.name || "input");
    var value;
    // 含顶层 await / return 的片段走 async 包装（此时取不到完成值，用 print/log 输出）；
    // 其余走同步 eval：运行期抛 SyntaxError 不会再重跑一遍（避免副作用执行两次）
    var useAsync = /\\b(?:await|return)\\b/.test(src);
    if (useAsync) {
      var AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
      var afn = new AsyncFunction("console", "print", "input", "bytes", "name", "return await (async () => {\\n" + src + "\\n})();");
      value = await afn(con, print, input, bytes, name);
    } else {
      var fn = new Function("console", "print", "input", "bytes", "name", "code", "return eval(code);");
      value = fn(con, print, input, bytes, name, src);
    }
    var rv = (typeof value === "undefined") ? "" : fmt(value);
    self.postMessage({ mdzOut: 1, ok: true, logs: logs, result: rv, truncated: cut, ms: Date.now() - t0 });
  } catch (err) {
    self.postMessage({ mdzOut: 1, ok: false, logs: logs, result: "", error: String(err && (err.stack || err.message) || err), truncated: cut, ms: Date.now() - t0 });
  }
};`;

    function runUserJs(code, inputText, bytes, name, timeoutMs) {
      return new Promise((resolve) => {
        let w;
        try {
          const url = URL.createObjectURL(new Blob([USER_JS_WORKER], { type: 'text/javascript' }));
          w = new Worker(url);
        } catch (e) {
          resolve({ ok: false, logs: [], result: '', error: '无法启动 JS Worker：' + (e && e.message || e) });
          return;
        }
        let settled = false;
        const finish = (r) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          try { w.terminate(); } catch (_) { /* ignore */ }
          resolve(r);
        };
        const timer = setTimeout(() => finish({ ok: false, logs: [], result: '', error: '运行超时（>' + Math.round(timeoutMs / 1000) + ' 秒），已终止', timedOut: true }), timeoutMs);
        w.onmessage = (ev) => { const d = ev.data || {}; if (d.mdzOut !== 1) return; finish(d); };
        w.onerror = (ev) => finish({ ok: false, logs: [], result: '', error: 'JS Worker 错误：' + ((ev && ev.message) || '未知') });
        const payload = { mdzRun: 1, code: String(code || ''), input: String(inputText == null ? '' : inputText), name: String(name || 'input') };
        if (bytes && bytes.length && bytes.length <= 4 * 1024 * 1024) payload.bytes = bytes;
        try { w.postMessage(payload); } catch (e) { finish({ ok: false, logs: [], result: '', error: '发送代码失败：' + (e && e.message || e) }); }
      });
    }

    function friendlyRunError(e) {
      let msg = String(e && e.message || e);
      if (/未知动作|未知工具/.test(msg)) msg += ' · companion 可能是旧版，重启 companion.py 到 0.10.0';
      else if (/连不上 companion|请求超时/.test(msg)) msg += ' · 先启动 companion 并在 Web 扫描页 / 分析台连接';
      return msg;
    }
    async function companionExec(action, name, dataBytes, stdinBytes, fields, noteEl) {
      const c = state.companion;
      if (!c.token) throw new Error('需要 companion：先启动 companion 并在 Web 扫描页 / 分析台连接（URL + token）');
      let stdin_b64 = '';
      if (stdinBytes && stdinBytes.length && stdinBytes.length <= 4 * 1024 * 1024) stdin_b64 = M.b64encode(stdinBytes);
      const data_b64 = dataBytes && dataBytes.length
        ? await M.b64encodeAsync(dataBytes, p => note(noteEl, '编码 ' + Math.round(p * 100) + '%…'))
        : '';
      if (data_b64 == null) throw new Error('已取消');
      return M.companionRun(c.url, c.token, Object.assign({ tool: 'builtin', action, name: name || 'input.bin', data_b64, stdin_b64 }, fields ? { fields } : {}));
    }
    function clearRunOutput() {
      lastRunOutput = ''; lastRunArtifacts = [];
      dropFlagsFrom('运行输出');
      outputEl.hidden = true; outputEl.textContent = '';
      outputActions.hidden = true; note(outputNote, ''); artsEl.innerHTML = '';
    }
    function showRunOutput(text, meta, artifacts) {
      dropFlagsFrom('运行输出');
      lastRunOutput = String(text == null ? '' : text);
      outputEl.textContent = lastRunOutput || '(无输出)';
      outputEl.hidden = false;
      outputActions.hidden = !lastRunOutput;
      note(outputNote, meta || '');
      lastRunArtifacts = [];
      for (const a of (artifacts || [])) {
        let bytes = null;
        try { bytes = a.bytes instanceof Uint8Array ? a.bytes : M.b64decode(a.b64 || ''); } catch (e) { bytes = null; }
        lastRunArtifacts.push({ name: a.name || 'artifact.bin', size: a.size != null ? a.size : (bytes ? bytes.length : 0), bytes });
      }
      artsEl.innerHTML = lastRunArtifacts.map((a, i) =>
        `<div class="webrow"><span class="code c2">ART</span><span class="path">${esc(a.name)} · ${fmtSize(a.size || 0)}</span>` +
        `<span class="meta"><button class="mini" type="button" data-solver-art-dl="${i}">下载</button> <button class="mini" type="button" data-solver-art-an="${i}">直接分析</button></span></div>`).join('');
      if (lastRunOutput) scanFlagsFrom(lastRunOutput, '运行输出');
    }

    const RUN_HINTS = {
      js: '离线 Worker 中运行；可用 console.log / print，变量 input（当前输入文本）、bytes（当前输入字节）、name',
      python: '经 companion 在本机 python 执行；print() 输出；cwd 里有输入文件，sys.stdin.read() / sys.stdin.buffer.read() 也是它（输入 ≤4MB 时才经 stdin 传）',
      file: '把文件交给 companion 在本机执行（.py .js .sh .bat .cmd .exe .ps1）；只用于本地赛题；stdin = 当前求解输入（≤4MB；与运行文件相同则不传）',
      calc: 'BigInt 精确运算：+ - * / % ** << >> & | ^ ~ ( )；函数 pow / gcd / mod / abs / min / max；^ 是按位异或'
    };
    function syncRunMode() {
      const mode = runMode.value;
      codePane.hidden = !(mode === 'js' || mode === 'python');
      filePane.hidden = mode !== 'file';
      calcPane.hidden = mode !== 'calc';
      runHint.textContent = RUN_HINTS[mode] || '';
      codeEl.placeholder = mode === 'python'
        ? "print('flag{...}')\nimport sys; print(sys.stdin.read())"
        : "console.log('flag{...}')\n// input = 当前输入文本，bytes = 当前输入字节";
    }

    function copyRow(k, v) {
      const text = String(v == null ? '' : v);
      const shown = text.length > 8192 ? text.slice(0, 8192) + '…（共 ' + text.length + ' 字符）' : text;
      const idx = copyStore.push(text) - 1;
      return `<div class="rsa-row"><span class="rsa-key">${esc(k)}</span><code>${esc(shown)}</code>` +
        `<button class="mini" type="button" data-solver-copy="${idx}">${text.length > 8192 ? '复制完整' : '复制'}</button></div>`;
    }

    // ---- 事件绑定 ----
    useCurrentBtn.addEventListener('click', () => {
      if (!state.bytes) { setStatus('分析台还没有文件', true); return; }
      loadBytes(state.bytes, (state.result && state.result.name) || (state.file && state.file.name) || 'current.bin');
    });
    pickBtn.addEventListener('click', () => fileEl.click());
    fileEl.addEventListener('change', () => {
      const f = fileEl.files[0];
      fileEl.value = '';
      if (!f) return;
      if (f.size > 64 * 1024 * 1024) { setStatus('文件太大（>64MB）', true); return; }
      f.arrayBuffer().then(buf => loadBytes(new Uint8Array(buf), f.name)).catch(e => setStatus('读取失败：' + (e && e.message || e), true));
    });
    clearBtn.addEventListener('click', () => {
      runGen++;
      solverBytes = null; solverName = ''; solverFileText = '';
      inputEl.value = '';
      inputEl.placeholder = '粘贴要查找 flag / 解码 / 解密的内容……（二进制文件用上方「使用当前文件 / 选择文件」直接处理字节）';
      clearResults();
      updateSourceNote();
      setStatus('已清空，等待输入');
    });
    inputEl.addEventListener('input', () => {
      runGen++;
      clearResults();
      updateSourceNote();
      setStatus('输入已更新：点「一键求解」');
    });
    inputEl.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); runAllBtn.click(); } });
    genericEl.addEventListener('change', () => setStatus('flag 匹配选项已更新，重新求解生效'));

    runAllBtn.addEventListener('click', () => runWork('all'));
    runDecodeBtn.addEventListener('click', () => { showSub('decode'); runWork('decode'); });
    runDecryptBtn.addEventListener('click', () => { showSub('decrypt'); runWork('decrypt'); });

    function showSub(k) {
      for (const key of Object.keys(subViews)) {
        subViews[key].hidden = key !== k;
        subBtns[key].setAttribute('aria-pressed', String(key === k));
      }
    }
    subBtns.decode.addEventListener('click', () => showSub('decode'));
    subBtns.decrypt.addEventListener('click', () => showSub('decrypt'));
    subBtns.run.addEventListener('click', () => showSub('run'));
    runMode.addEventListener('change', syncRunMode);

    // 运行 JS / Python 片段
    codeRun.addEventListener('click', async () => {
      if (busy) { note(codeNote, '正在运行其他任务，请稍候…', true); return; }
      const mode = runMode.value;
      if (mode !== 'js' && mode !== 'python') { note(codeNote, '当前方式不是代码运行', true); return; }
      const code = codeEl.value;
      if (!code.trim()) { note(codeNote, '请先填写要运行的代码', true); return; }
      const input = getInput();
      const gen = runGen;
      busy = true; syncBusyControls();
      try {
        note(codeNote, '运行中…');
        if (mode === 'js') {
          const r = await runUserJs(code, input.text || '', input.bytes, input.name, 5000);
          if (gen !== runGen) { clearRunOutput(); note(codeNote, '输入已变化，已丢弃旧运行的输出', true); return; }
          let out = (r.logs || []).join('\n');
          if (r.result) out += (out ? '\n' : '') + '=> ' + r.result;
          if (r.error) out += (out ? '\n' : '') + '错误: ' + r.error;
          if (r.truncated) out += '\n[输出过多，已截断]';
          showRunOutput(out, 'JS Worker · ' + (r.ms != null ? r.ms : 0) + ' ms' + (r.ok ? '' : ' · 失败'), []);
          note(codeNote, r.ok ? '运行完成（' + (r.ms != null ? r.ms : 0) + ' ms）' : (r.timedOut ? '运行超时，已终止' : '运行失败'), !r.ok);
        } else {
          const inputName = input.mode === 'file' ? input.name : 'input.txt';
          const res = await companionExec('run.python', inputName, input.bytes, input.bytes, { code }, codeNote);
          if (gen !== runGen) { clearRunOutput(); note(codeNote, '输入已变化，已丢弃旧运行的输出', true); return; }
          let out = String(res.stdout || '');
          if (res.stderr) out += (out ? '\n' : '') + '[stderr]\n' + res.stderr;
          if (res.truncated && (res.truncated.stdout || res.truncated.stderr)) out += '\n[输出已截断]';
          const exitCode = res.exit == null ? '?' : res.exit;
          const meta = 'Python · exit ' + exitCode + (res.duration_ms != null ? ' · ' + res.duration_ms + ' ms' : '') + (res.command ? ' · ' + res.command : '');
          showRunOutput(out, meta, res.artifacts || []);
          note(codeNote, (res.exit === 0 ? '运行完成（exit 0' + (res.duration_ms != null ? ' · ' + res.duration_ms + ' ms' : '') + '）' : '退出码 ' + exitCode) +
            (input.bytes && input.bytes.length > 4 * 1024 * 1024 ? ' · 输入 >4MB，stdin 未传（请用 cwd 里的输入文件）' : ''), res.exit !== 0);
        }
      } catch (e) {
        if (gen !== runGen) { clearRunOutput(); note(codeNote, '输入已变化，已丢弃旧运行', true); return; }
        note(codeNote, '运行失败：' + friendlyRunError(e), true);
        clearRunOutput();
      } finally {
        busy = false; syncBusyControls();
      }
    });

    // 运行题目文件
    runFilePick.addEventListener('click', () => runFileEl.click());
    runFileEl.addEventListener('change', () => {
      const f = runFileEl.files[0];
      runFileEl.value = '';
      if (!f) return;
      if (f.size > M.MAX_COMPANION_UPLOAD) { note(runFileNote, '文件太大（>32MB），companion 上传上限 32MB', true); return; }
      f.arrayBuffer().then(buf => {
        runFileSel = { name: f.name, bytes: new Uint8Array(buf) };
        syncBusyControls();
        note(runFileNote, '已选择：' + f.name + ' · ' + fmtSize(f.size));
      }).catch(e => note(runFileNote, '读取失败：' + (e && e.message || e), true));
    });
    runFileCurrent.addEventListener('click', () => {
      if (!state.bytes) { note(runFileNote, '分析台还没有文件', true); return; }
      runFileSel = { name: (state.result && state.result.name) || (state.file && state.file.name) || 'current.bin', bytes: state.bytes };
      syncBusyControls();
      note(runFileNote, '当前分析文件：' + runFileSel.name + ' · ' + fmtSize(runFileSel.bytes.length));
    });
    runFileRun.addEventListener('click', async () => {
      if (busy) { note(runFileNote, '正在运行其他任务，请稍候…', true); return; }
      const sel = runFileSel;
      if (!sel || !sel.bytes || !sel.bytes.length) { note(runFileNote, '先选择要运行的文件', true); return; }
      const input = getInput();
      const gen = runGen;
      let stdinBytes = input.bytes;
      if (stdinBytes && stdinBytes.length && stdinBytes.length === sel.bytes.length &&
          (stdinBytes === sel.bytes || M.fnv1a(stdinBytes) === M.fnv1a(sel.bytes))) {
        stdinBytes = null; // 求解输入就是正在运行的同一个文件时不重复灌到 stdin
      }
      busy = true; syncBusyControls();
      try {
        note(runFileNote, '运行中（本机执行）…');
        const res = await companionExec('run.file', sel.name, sel.bytes, stdinBytes, null, runFileNote);
        if (gen !== runGen) { clearRunOutput(); note(runFileNote, '求解输入已变化，已丢弃旧运行的输出', true); return; }
        let out = String(res.stdout || '');
        if (res.stderr) out += (out ? '\n' : '') + '[stderr]\n' + res.stderr;
        if (res.truncated && (res.truncated.stdout || res.truncated.stderr)) out += '\n[输出已截断]';
        const exitCode = res.exit == null ? '?' : res.exit;
        const meta = (res.label || '运行题目文件') + ' · exit ' + exitCode + (res.duration_ms != null ? ' · ' + res.duration_ms + ' ms' : '') + (res.command ? ' · ' + res.command : '');
        showRunOutput(out, meta, res.artifacts || []);
        note(runFileNote, res.exit === 0 ? '运行完成（exit 0）' : '退出码 ' + exitCode, res.exit !== 0);
      } catch (e) {
        if (gen !== runGen) { clearRunOutput(); note(runFileNote, '求解输入已变化，已丢弃旧运行', true); return; }
        note(runFileNote, '运行失败：' + friendlyRunError(e), true);
        clearRunOutput();
      } finally {
        busy = false; syncBusyControls();
      }
    });

    // 算式 / 哈希
    let calcBusy = false;
    calcRun.addEventListener('click', async () => {
      if (calcBusy) return;
      const expr = calcExpr.value;
      if (!expr.trim()) { note(calcNote, '请输入表达式', true); return; }
      calcBusy = true; calcRun.disabled = true;
      note(calcNote, '计算中…');
      try {
        const r = await submitWorker(ensureWorker(), { kind: 'solver-calc', expr }, () => M.solverCalc(expr));
        const rows = [['十进制', r.dec], ['十六进制', r.hex], ['二进制', r.bin], ['八进制', r.oct]];
        if (r.ascii) rows.push(['ASCII / UTF-8', r.ascii]);
        calcResults.innerHTML = rows.map(([k, v]) => copyRow(k, v)).join('') +
          (r.flags && r.flags.length ? `<div class="rsa-found"><b>命中 flag</b><code>${esc(r.flags.join(' / '))}</code></div>` : '');
        const genericSet = new Set(r.genericFlags || []);
        for (const f of (r.flags || [])) addFlag(f, '算式', genericSet.has(f));
        note(calcNote, 'bits ' + r.bits + (r.ascii ? ' · 可读 ASCII' : ''));
      } catch (e) {
        note(calcNote, e.message || String(e), true);
        calcResults.innerHTML = '';
      } finally {
        calcBusy = false; calcRun.disabled = false;
      }
    });
    function renderHashes(h, label) {
      const rows = [['MD5', h.md5], ['SHA-1', h.sha1], ['SHA-256', h.sha256], ['SHA-512', h.sha512]].filter(x => x[1]);
      hashResults.innerHTML = rows.map(([k, v]) => copyRow(k, v)).join('');
      note(hashNote, '已计算 · ' + label);
    }
    hashRun.addEventListener('click', async () => {
      const typed = hashInput.value;
      let bytes, label;
      if (typed) { bytes = new TextEncoder().encode(typed); label = '文本 ' + typed.length + ' 字符'; }
      else {
        const input = getInput();
        bytes = input.bytes;
        label = input.mode === 'file' ? input.name + ' · ' + fmtSize(bytes.length) : '求解输入文本 · ' + fmtSize(bytes.length);
      }
      if (!bytes || !bytes.length) { note(hashNote, '没有可哈希的内容：填哈希输入框，或先载入文件', true); return; }
      try { renderHashes(await M.solverHashes(bytes), label); }
      catch (e) { note(hashNote, e.message || String(e), true); }
    });
    hashCurrent.addEventListener('click', async () => {
      if (!state.bytes || !state.bytes.length) { note(hashNote, '分析台还没有文件', true); return; }
      try {
        renderHashes(await M.solverHashes(state.bytes),
          ((state.result && state.result.name) || (state.file && state.file.name) || 'current.bin') + ' · ' + fmtSize(state.bytes.length));
      } catch (e) { note(hashNote, e.message || String(e), true); }
    });

    // 运行输出 → 输入 / 复制 / 重跑
    outputToInput.addEventListener('click', () => {
      if (!lastRunOutput) { note(outputNote, '没有可用的运行输出', true); return; }
      const txt = lastRunOutput;
      runGen++;
      solverBytes = null; solverName = ''; solverFileText = '';
      inputEl.value = txt;
      clearResults();
      updateSourceNote();
      setStatus('已把运行输出作为新输入，可继续「一键求解」');
    });
    outputRedo.addEventListener('click', () => {
      if (!lastRunOutput) { note(outputNote, '没有可用的运行输出', true); return; }
      const txt = lastRunOutput;
      solverBytes = null; solverName = ''; solverFileText = '';
      inputEl.value = txt;
      updateSourceNote();
      runWork('all');
    });
    outputCopy.addEventListener('click', async () => {
      const ok = await copyText(lastRunOutput || '');
      note(outputNote, ok ? '已复制输出' : '复制失败：浏览器不给剪贴板权限', !ok);
    });

    // 候选 / 产物 / 复制（事件委托）
    pane.addEventListener('click', async (e) => {
      const copyBtn = e.target.closest('[data-solver-copy]');
      if (copyBtn) {
        const v = copyStore[Number(copyBtn.dataset.solverCopy)];
        const ok = v != null && await copyText(v);
        note(subNote, ok ? '已复制' : '复制失败：浏览器不给剪贴板权限', !ok);
        return;
      }
      const flagBtn = e.target.closest('[data-flag-copy]');
      if (flagBtn) {
        const ok = await copyText(flagBtn.dataset.flagCopy || '');
        note(subNote, ok ? '已复制 flag' : '复制失败：浏览器不给剪贴板权限', !ok);
        return;
      }
      const artDl = e.target.closest('[data-solver-art-dl]');
      if (artDl) {
        const a = lastRunArtifacts[Number(artDl.dataset.solverArtDl)];
        if (a && a.bytes) dl(a.name, a.bytes);
        else note(subNote, '产物没有可下载的数据', true);
        return;
      }
      const artAn = e.target.closest('[data-solver-art-an]');
      if (artAn) {
        const a = lastRunArtifacts[Number(artAn.dataset.solverArtAn)];
        if (a && a.bytes) { analyzeBytes(a.bytes, a.name); $('#viewtabs [data-view="analysis"]').click(); }
        return;
      }
      const decHit = e.target.closest('[data-solver-dec]');
      if (decHit) { const c = lastDecode[Number(decHit.dataset.solverDec)]; if (c) useCandidate(c.text, '解码候选'); return; }
      const decHit2 = e.target.closest('[data-solver-decrypt-hit]');
      if (decHit2) { const c = lastDecrypt[Number(decHit2.dataset.solverDecryptHit)]; if (c) useCandidate(c.text, '解密候选'); return; }
    });

    syncRunMode();
    showSub('decode');
    syncBusyControls();
    updateSourceNote();
    solverApi = {
      load: (bytes, name) => loadBytes(bytes, name),
      setText: (text) => useCandidate(text, '文本')
    };
    solverOnShow = () => {
      if (!solverBytes && !String(inputEl.value || '').trim() && state.bytes) {
        loadBytes(state.bytes, (state.result && state.result.name) || (state.file && state.file.name) || 'current.bin');
      } else updateSourceNote();
    };
  }

  // ---------- 版本说明 ----------
  function renderAbout() {
    const box = $('#pane-about');
    if (!box) return;
    const caps = M.CAPABILITIES || [];
    const log = M.CHANGELOG || [];
    const capHTML = caps.map(c => `<section class="capbox"><h3>${esc(c.group)}</h3><ul>${(c.items || []).map(x => `<li>${esc(x)}</li>`).join('')}</ul></section>`).join('');
    const logHTML = log.map(v => {
      const cur = v.version === M.VERSION;
      const fixed = (v.fixed || []).length
        ? `<div class="vcol fix"><h4>修复</h4><ul>${v.fixed.map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>` : '';
      return `<div class="vercard${cur ? ' cur' : ''}">
        <div class="vhead"><b>v${esc(v.version)}</b><span>${esc(v.date)}</span><em>${esc(v.title || '')}${cur ? '（当前版本）' : ''}</em></div>
        <div class="vbody${fixed ? '' : ' one'}">
          <div class="vcol"><h4>新增 / 包含</h4><ul>${(v.added || []).map(x => `<li>${esc(x)}</li>`).join('')}</ul></div>
          ${fixed}
        </div>
      </div>`;
    }).join('');
    box.innerHTML = `<div class="about">
      <h1>misc大手子 v${esc(M.VERSION)}</h1>
      <div class="sub">本地单文件 CTF Misc 分析工具 · 所有分析都在本地完成，不上传任何数据 · 双击 misc-dashouzi.html 即可使用</div>
      <h2>当前包含的能力</h2>
      <div class="capgrid">${capHTML}</div>
      <h2>更新记录</h2>
      ${logHTML}
    </div>`;
  }

  // ---------- 启动 ----------
  window.addEventListener('error', (e) => {
    try { setStatus('<span style="color:var(--danger)">JS 错误：' + esc(e.message) + '</span>'); } catch (_) { /* ignore */ }
  });
  window.addEventListener('unhandledrejection', (e) => {
    try { setStatus('<span style="color:var(--danger)">异步错误：' + esc(String(e.reason && e.reason.message || e.reason)) + '</span>'); } catch (_) { /* ignore */ }
  });
  document.addEventListener('DOMContentLoaded', () => {
    $('#ver').textContent = 'v' + (M.VERSION || '0.1.0');
    // 无壁纸构建（发布版）旁边如果放了 atri-bg.jpg，就自动启用本地壁纸。
    // 图片字节不进 HTML：公开仓库里永远不会出现版权素材；没有这张图时保持纯色。
    if (document.body.classList.contains('no-bg')) {
      const probe = new Image();
      probe.onload = () => {
        document.body.classList.remove('no-bg');
        document.documentElement.style.setProperty('--bg-image', 'url("atri-bg.jpg")');
      };
      probe.src = 'atri-bg.jpg';
    }
    bindDrop();
    // 改了「深度扫描 / 像素上限」要重跑，否则界面还是上一轮的结论
    const rerun = () => {
      if (state.busy) stopAnalysisJobs();
      else if (!state.result && !state.items.some(item => item.result)) return;
      runCurrentAnalysis();
    };
    if ($('#deep')) $('#deep').addEventListener('change', rerun);
    if ($('#maxpx')) $('#maxpx').addEventListener('change', rerun);
    // 文件拖到页面别处时别让浏览器直接导航走（会把当前会话整个清掉）
    document.addEventListener('dragover', e => { e.preventDefault(); });
    document.addEventListener('drop', e => { e.preventDefault(); });
    bindFilters();
    bindViews();
    bindCodec();
    bindCipher();
    bindCrypto();
    bindWeb();
    bindCrack();
    bindRe();
    bindSolver();
    bindNodeEditor();
    $('#analyze').addEventListener('click', () => {
      if (!state.busy) runCurrentAnalysis();
    });
    if ($('#cancel')) $('#cancel').addEventListener('click', cancelAnalysis);
    // flag 格式：恢复上次选择，改动即生效
    try {
      const saved = localStorage.getItem(FLAGFMT_KEY);
      if (saved && $('#flagfmt')) $('#flagfmt').value = saved;
    } catch (e) { /* ignore */ }
    M.setFlagFormat($('#flagfmt') ? $('#flagfmt').value : '');
    refreshFlagHint();
    if ($('#flagfmt')) {
      $('#flagfmt').addEventListener('input', refreshFlagHint);
      $('#flagfmt').addEventListener('change', () => {
        applyFlagFormat();
        // 改了 flag 模板，已有结果要按新模板重算，否则屏幕还停在旧结论
        if (state.result && !state.busy) { try { render(state.result); } catch (e) { /* ignore */ } }
      });
    }
    $('#report').addEventListener('click', () => {
      // 修复副本是派生项，只用来查看/导出单份，不进原批量报告
      const done = state.items.filter(x => x.result && !x.derived);
      const tpl = ($('#report-tpl') || {}).value || 'full';
      if (!state.activeBranch && state.items.length > 1 && done.length) {
        // 批量也要认「报告模板」：选速报就出速报，不能永远吐完整报告
        const md = tpl === 'full'
          ? M.buildBatchReport(done.map(x => x.result))
          : ['# misc大手子 批量报告（' + (tpl === 'brief' ? '速报' : 'WP 框架') + '）', '']
              .concat(done.map(x => M.buildReport(x.result, { template: tpl })))
              .join('\n\n---\n\n');
        dl('batch-misc-report.md', new TextEncoder().encode(md), 'text/markdown');
        return;
      }
      const r = state.result || (done[0] && done[0].result);
      if (!r) return;
      const md = M.buildReport(r, { template: tpl });
      dl((r.name || 'report') + '.misc-report.md', new TextEncoder().encode(md), 'text/markdown');
    });
    if (/[?&]selftest=1/.test(location.search)) runSelftest();
    const dm = location.search.match(/[?&]demo(?:=(\d+))?/);
    if (dm && globalThis.SELFTEST && SELFTEST.fixtures && SELFTEST.fixtures.length) {
      const idx = Math.max(0, Math.min(SELFTEST.fixtures.length - 1, (dm[1] ? parseInt(dm[1], 10) : 1) - 1));
      const fx = SELFTEST.fixtures[idx];
      state.bytes = M.b64decode(fx.b64);
      state.file = { name: fx.name };
      const info = $('#fileinfo');
      info.classList.add('show');
      info.innerHTML = `<b>${esc(fx.name)}</b><br>${fmtSize(state.bytes.length)} <span style="color:var(--muted)">（内置演示）</span>`;
      $('#analyze').disabled = false;
      runAnalysis();
    }
  });
})();
