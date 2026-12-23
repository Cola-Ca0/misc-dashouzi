# misc大手子 v1.5.0 — 网页端 ZIP 压缩包破解（ARCHPR 核心功能）

## Context

- 工程：`Z:\laragon\ctf\tools\Misc\misc_dashouzi\`（main `d02438f`，v1.4.0 已发布）。单文件 HTML（`src/` 拼装），纯 PHP-free、原生 JS、零依赖、离线可用。
- 现状：ZIP 加密包只做识别并提示「用 bkcrack / john / hashcat（爆破）」，没有任何口令爆破能力（`README.zh-CN.md` 也列「口令爆破不支持」）。用户希望把 ARCHPR 的压缩包口令恢复功能搬到网页端。
- 已与用户确认：
  - 首版范围 = **核心 ZipCrypto**：ZIP 传统加密的 字典 / 暴力 / 掩码 三种攻击，纯浏览器（纯 JS + 多 Worker，离线、不依赖 companion），顺带伪加密检测修复 + 分析台联动。
  - 字典来源四项全要：上传/粘贴 `.txt/.dic`、本机 ARCHPR 字典（companion 运行时读取）、内置小型弱口令表、分析线索自动入典。
  - 本轮不做：WinZip AES、RAR/7z 爆破（KDF 在 JS 里慢几个数量级）、bkcrack 明文攻击自动化。识别到这些类型时明确提示外部工具（hashcat `-m 13600` / ARCHPR GUI / bkcrack 手动命令）。

### ARCHPR 功能映射

| ARCHPR | v1.5.0 网页端 |
|---|---|
| 暴力（字符集 + 长度范围） | Worker 池；数字 / 小写 / 大写 / 符号 / 空格 / 自定义字符集；最小–最大长度 |
| 掩码 | `?d ?l ?u ?s ?a` + 自定义 `?1`–`?4` + `??` 转义 + 字面文本（非 ASCII 按 UTF-8） |
| 字典 | 粘贴 / 上传文件；内置弱口令；companion 读本机 ARCHPR `dict`；分析线索收集 |
| 加密密钥加载 | 命中后「用此口令解密并提取」→ 条目可下载 / 直接分析 / 下载并分析 |
| 明文（已知明文） | 不做，面板提示已有 bkcrack 手动模板 |
| RAR / 7z / WinZip AES | 不做，识别后提示用外部 ARCHPR / hashcat |

## 核心技术设计

### A. 核心模块 `src/56-zipcrack.js`（新，纯函数、Node 可测，无 DOM）

1. **ZipCrypto 校验与确认**
   - keys 初值 `0x12345678 / 0x23456789 / 0x34567890`；`updateKeys` 复用 CRC 表（在 `10-inflate.js` 导出增量助手如 `crc32Update(crc, byte)`，保持一份实现）。
   - 取条目密文前 12 字节解密头：最后 1 字节为校验字节。期望值规则：
     - 未置数据描述符（flags bit 3）：`(crc >>> 24) & 0xFF`
     - 置了 bit 3：本地文件头 `offset+10` 的 2 字节 DOS 时间高字节 `(modTime >>> 8) & 0xFF`
   - 校验字节通过只是 1/256 命中，**必须确认**：解密该条目全部 `csize` 字节（去掉 12 字节头）→ 复用 `unzipEntry`（`src/50-formats.js`）的 method 0 / 8 / 14 解压与 CRC32 校验；CRC 不符则继续枚举。
   - 只爆破 method 0/8/14 且 `csize ≥ 12` 的 ZipCrypto 条目；识别 WinZip AES（method 99 / 0x9901 extra）、strong encryption（flag bit 6）并明确报「不支持」；多加密条目取第一个可爆破条目，命中口令用于解全部条目。
2. **候选空间（可序列化，主线程 / Worker / Node 共用）**
   - `zipCrackCompileSpace(spec)`：`dict`（词表）| `mask`（解析成 positions，每位置一组候选字符）| `brute`（按长度展开为多个 mask 变体）；给出 `count`、解析错误（非法 `?x`、空字符集、总数超过 `2^53` 拒绝并提示缩小范围）。
   - `zipCrackRange(prepared, space, start, count)`：纯函数、可分批调用；按索引区间枚举候选 → 校验 → 确认命中 → 返回 `{found, checked}`。暴力/掩码用**前缀密钥状态复用**（每层缓存 3 个 key，进位时只重算受影响后缀），不要每个候选从头算。
   - `zipCrackPrepare(bytes, entryIndex)` → `{ header12, checkByte, entryData, method, crc, usize, ... }`；`zipCrackInspect(bytes)` → 条目加密类型列表 + 可爆破目标。
   - `unlockZIP(bytes, password)` / `zipCrackDecryptEntry(bytes, entry, password)`：用命中口令解密所有加密条目并返回解出的条目数据。
   - `parseWordlist(text)`：按行解析、去 CR / 空行、去重（小表用 Set）、行数上限；UTF-8。
   - `BUILTIN_WEAK_PASSWORDS`：自写 ~200 条常见弱口令（不抄 ARCHPR 字典，避免许可证问题）；纯数字组合交给暴力/掩码。
3. **伪加密**
   - 判定：本地头 flags bit0 与中央目录 flags bit0 不一致；或 flags 声称加密、但忽略标志位后能正常解压且 CRC 通过。
   - `repairPseudoZIP(bytes)`：清除本地头与中央目录的 bit0，产出修复副本。
4. **不改动既有行为**：复用 `parseZIP` / `unzipEntry`；仅在 `auditZIP`（`src/50-formats.js`）里给加密条目 discovery 加提示与 UI 联动标记；伪加密新增 finding + `repair`（沿用现有「修复并分析」按钮机制）。

### B. 多 Worker 爆破引擎（`src/80-ui.js`）

- 独立的爆破 Worker 池（不复用分析台单 Worker）：`coreSource() + '\n;\n' + crackBoot` 建 Blob URL，按需 `new Worker` N 个（v0.17 已验证 file:// 下 Blob Worker 可用）。
- 线程数输入：默认 `min(navigator.hardwareConcurrency || 4, 8)`，范围 1–16。
- 任务切分：
  - 字典：主线程解析词表后按切片分给各 Worker（每个词只发一份）。
  - 暴力 / 掩码：各 Worker 拿同一份 spec 自行 `zipCrackCompileSpace`，主线程按下标均分区间。
  - Worker 拿 `header12 + checkByte + entryData`（确认用）；`csize > 16MB` 降为单 Worker，避免 N 份大拷贝。
- 进度：Worker 约每 100–150ms post 累计已尝试数；主线程汇总显示 已尝试 / 总数 / 速度 / ETA / 进度条。命中后 Worker 已完成全量确认，主线程再复核一次才展示口令。
- 停止 / 清理：停止 = `terminate()` 全部 Worker；`pagehide` 清理；运行中禁用开始按钮；不与分析任务冲突。
- **主线程回退**：Worker 建不起来时，用同一个 `zipCrackRange` 以 `setTimeout` 时间片分批跑，UI 走同一进度/停止逻辑；`MDZ_DIAG.crack` 暴露状态给冒烟测试。
- 不加硬超时（用户可控停止）；候选数巨大时用预计耗时告警，不静默截断。

### C. 界面（`src/index.html` / `src/style.css` / `src/80-ui.js`）

- 顶栏新增第 6 个页签 **「压缩包破解」**（`data-view="crack"`，`#pane-crack`），切换同 Web 扫描（隐藏右栏 `#pv`）；确认窄屏不溢出。
- 面板结构：
  1. **文件条**：使用当前文件 / 选择 ZIP / 归档摘要（条目数、目标条目下拉、加密类型）+ 伪加密提示与「清除伪加密并提取」。
  2. **攻击模式子页**：字典 / 暴力 / 掩码（`aria-pressed` 按钮，同 Web 子页）。
     - 字典：textarea + 「读入 .txt/.dic」+「内置弱口令」+「本机 ARCHPR 字典」+「从分析结果收集线索」；显示已载入行数与截断提示。本机字典复用 `state.companion`（与 Web 扫描/分析台双向同步），列出 6 个文件与大小，最多行数默认 500000（上限 1e6）；未连接时给状态与「去 Web 扫描页连接」跳转。线索收集扫 `state.result.findings` 的短 `actual`/`preview`/引号内字符串（如 `xp_tag` 的 “this_is_password”、`zip_comment`、EXIF 值），去重追加。
     - 暴力：字符集勾选（数字 / 小写 / 大写 / 符号 / 空格）+ 自定义字符集 + 最小/最大长度；实时显示候选总数与预计时间。
     - 掩码：输入框 + 语法说明 + 自定义 `?1`–`?4`；实时解析回显（位置数、总数）与错误提示。
  3. **运行条**：线程数、开始 / 停止、进度条、状态（已尝试/总数/速率/ETA）。
  4. **结果区**：命中 → 口令（可复制）+「用此口令解密并提取」→ 条目列表（下载 / 直接分析 / 下载并分析，复用现有产物动作逻辑）；未命中 → 统计汇总。
- **分析台联动**：`auditZIP` 的加密条目 finding 增加「去爆破」按钮 → 切到「压缩包破解」页并预载当前文件与条目；伪加密 finding 用现有 `repair` 机制出「修复并分析」。
- 样式复用现有 `codecbar` / `cp-note` / `codec-results` / `progress`，不引入新设计语言。

### D. Companion 本机 ARCHPR 字典（`companion.py` + `src/75-companion.js`）

- `companion.py` 版本 0.7.0 → 0.8.0。
- 字典目录发现：环境变量 `MDZ_ARCHPR_DIR`（测试注入）优先，否则 `Path(__file__).resolve().parent.parent / "ARCHPR"`（本机 `Z:\laragon\ctf\tools\Misc\ARCHPR`；沿用 dirsearch 字典「运行时读取、不复制进仓库」做法）。
- 白名单文件（不接受任意路径）：`dict/pinyin_all.txt`、`dict/keyboard_all.txt`、`dict/digit_and_letter_top1000.txt`、`dict/StrongPassword.txt`、`english.dic`、`dict.txt`。
- 新增只读端点（都走现有 `X-MDZ-Token` 鉴权与 CORS）：
  - `GET /api/wordlists` → `{ok, available, files:[{id, name, bytes}]}`
  - `GET /api/wordlist?name=<id>&limit=<n>` → 逐行流式读取（不把 140MB 的 dict.txt 整个读进内存），默认 `limit=500000`、上限 `1e6`，返回 `{ok, name, lines, truncated}`；未知 name → 404。
- `75-companion.js` 增加 `companionWordlists` / `companionWordlist`（复用现有 `request()`）。
- 词表均 UTF-8，去 CR（`english.dic` 是 CRLF）。

### E. 版本与文档

- `src/00-util.js` `VERSION` → `1.5.0`（构建时自动注入顶栏）。
- `src/76-changelog.js`：新增 CHANGELOG 条目；CAPABILITIES 增补压缩包破解 / 伪加密 / 字典来源（含边界说明）。
- `README.md` / `README.zh-CN.md`：新页签用法、掩码语法、字典来源、能力边界（AES / RAR / 7z 不做）；`VERIFICATION.md` 增记录。
- 开工时把本计划落一份到工程 `docs/superpowers/plans/`（沿用该工程惯例）。

## 改动文件清单

- 新增：`src/56-zipcrack.js`
- 修改：`src/index.html`、`src/style.css`、`src/80-ui.js`、`src/50-formats.js`、`src/10-inflate.js`、`src/75-companion.js`、`src/76-changelog.js`、`src/00-util.js`、`companion.py`、`build.py`（`CORE_MODULES` + fixtures）、`tests/run.js`、`tests/test_companion.py`、`tests/cdp-smoke.js`、`README.md`、`README.zh-CN.md`、`VERIFICATION.md`

## 实施步骤（每步测试绿再下一步）

1. **核心 + Node 回归**：`build.py` 加 Python ZipCrypto 写入器（确定性头），生成 fixtures：`zipcrypto_stored.zip`（口令 `1234`）、`zipcrypto_deflate.zip`（口令如 `ctf2026`）、`zipcrypto_desc.zip`（bit3 置位，校验走 DOS 时间高字节）、`zip_pseudo.zip`（标志位声称加密、数据明文）。写 `src/56-zipcrack.js` 并在 `CORE_MODULES` 注册；`tests/run.js` 覆盖 ZipCrypto 校验/全量解密/CRC 确认/错口令、bit3 规则、mask 解析（`?d ?l ?u ?s ?a ?1-?4 ??`、错误输入）、暴力长度展开与计数、区间切分等价、伪加密检测与修复、AES/strong 拒绝、词表解析。
2. **伪加密 + 分析台联动数据**：`auditZIP` 加密条目给出「去爆破」标记与文案；伪加密 finding + `repair` bytes；fixture 端到端用例。
3. **Companion 字典**：`companion.py` 新端点 + 白名单 + 流式读取；`75-companion.js` 客户端函数；`tests/test_companion.py` 覆盖 token 鉴权、列表、读取、limit/truncated、非法 name 拒绝、`MDZ_ARCHPR_DIR` 注入。
4. **UI + Worker 池**：`index.html` / `style.css` 加页签与面板；`80-ui.js` 加 `bindCrack()`、Worker 池、主线程回退、字典四来源、结果解密提取、分析台跳转；自检加断言；`tests/cdp-smoke.js` 加：上传加密 fixture → 发现里有「去爆破」→ 切页 → 跑 `?d?d?d?d` 掩码 → 显示口令 → 解密并分析出 flag；停止按钮；Worker 回退。
5. **文档 + 全量验证**：版本/CHANGELOG/README/VERIFICATION；跑验证命令；真实样本手测（4 位数字 ZipCrypto 走掩码/暴力；companion 读 `pinyin_all.txt` 做一次字典命中），记录实测速度。

## Verification

- `python build.py` → 产物含 v1.5.0。
- `node tests/run.js` 全绿（现有 622 项 + 新增）。
- `python -m unittest tests.test_companion` 全绿。
- `node tests/cdp-smoke.js` PASS（含新页签流程）。
- `python build.py --no-bg --out .scratch/release/misc-dashouzi.html`，`PAGE_FILE=... node tests/cdp-smoke.js` 同样 PASS。
- 手测：不上 companion 时纯离线跑通 ZipCrypto 字典（上传/粘贴/内置/线索）/ 暴力 / 掩码、解密提取与继续分析；启动 companion 后「本机 ARCHPR 字典」可列出并载入。

## 验收标准

- Node 回归、companion 单测、浏览器自检、CDP 冒烟全绿；无壁纸发布构建同样 PASS。
- 加密 ZIP 发现一键跳到破解页；伪加密可一键修复并解出条目；命中口令可解密全部条目并继续分析。
- 无新第三方依赖 / 构建链；不碰其他工程；不自动 commit / tag / 发布（完成后由用户决定）。

## 边界与风险

- **性能未知直到实测**：以基准测试为准，UI 用实测速率算 ETA，不预先承诺数字；`dict.txt`（140MB / 1434 万行）只读前 N 行，绝不整文件加载。
- **口令编码**：非 ASCII 字符按 UTF-8；传统 ZIP 老工具本地编码（GBK 等）可能扫不到，属已知边界。
- **AES / RAR / 7z**：不爆破，识别后提示外部工具；WinZip AES 不走 ZipCrypto 校验路径，避免误报。
- **多 Worker 内存**：`entryData` 每 Worker 一份拷贝，>16MB 降级单 Worker。
- 无头环境 `hardwareConcurrency` 与真实速度差异大，测试只用小空间掩码，不写死耗时断言。
