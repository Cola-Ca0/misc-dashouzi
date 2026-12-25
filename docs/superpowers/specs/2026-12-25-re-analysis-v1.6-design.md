# misc大手子 v1.6.0 — 逆向分析页 + UPX 脱壳 设计

日期：2026-12-25
状态：已确认（结构解析 / 反汇编查看器 / 脱壳后联动；UPX 去壳走 companion 调 upx.exe，前端先行）

## 目标

给 misc大手子加「逆向分析」顶层页：对 PE / ELF / Mach-O 做静态结构解析、x86/x64 反汇编、字符串/导入引用定位；
识别 UPX 壳并经 companion 调本机 `upx.exe -d` 一键去壳，产物自动载入逆向页并送分析台。只做静态分析，不运行样本。

## 范围

- **结构解析**：PE / ELF / Mach-O —— 头、节表/段表、入口点（VA/RVA/文件偏移）、导入/导出表、每节熵、overlay、
  字符串（带偏移/VA）、编译器与壳指纹（UPX / ASPack / MPRESS / VMProtect / Themida / Enigma / PECompact 等）、.NET(CLR) 提示。
- **反汇编查看器**：x86(32) / x86-64 常用指令子集线性反汇编；从入口点或指定 VA 起；分支/调用目标可点击跳转；
  字符串 / 导入(IAT) / 导出符号标注；未知字节降级 `db`。
- **引用查找**：对字符串或导入槽做一次可执行节线性扫描，列出引用指令地址（可点击跳到反汇编）。
- **UPX 脱壳**：前端识别 UPX（`UPX!` 魔数、UPX0/UPX1 节名、版本、魔改提示）；companion 0.9.0 增 `upx` 工具与
  `upx.unpack` 动作（`upx -d -o upx-unpacked.bin <file>`，白名单，回环+token）；失败时原样回显 UPX 的 stderr
  （`NotPackedException` / `CantUnpackException` 给中文提示）；无 companion 时给出手动命令。
- **联动**：分析台 PE / ELF / Mach-O 发现新增「逆向分析」按钮；脱壳产物自动 `reLoad` + `analyzeBytes`（送分析台），
  并在逆向页标出新入口点（OEP）。
- **不做**：伪代码反编译、完整 x86 指令集、ARM/ARM64 反汇编、.NET/APK/DEX 反编译（提示外部工具）。

## 核心模块 `src/57-re.js`（纯函数）

- `reInspect(bytes)` → 统一 info（format/bits/arch/entry/sections/segments/imports/exports/strings/overlay/packer/summary）。
- `reDisasm(bytes, startOffset, startAddr, opts)` → `{insns:[{offset,addr,size,bytes,text,mnemonic,target,memAddr}], nextOffset, nextAddr, done}`。
- `reFindXrefs(bytes, info, targetVa, opts)` → `{hits:[{addr,offset,text}], scanned, truncated}`。
- `reAddrToOffset(info, addr)` / `reOffsetToAddr(info, offset)`（PE 允许传 RVA 作为兜底）。

## UI

- 顶栏新增「逆向分析」页签（`#pane-re`）：文件条（使用当前文件 / 选择可执行文件）+ UPX 卡片 + 三个子页
  「概览 / 字符串 / 反汇编」；只做静态分析。
- 概览：摘要字段、节/段表（含熵）、导入（按库分组，IAT 槽可「找引用」）、导出、其它壳提示。
- 字符串：过滤框、偏移/VA/文本/「找引用」；引用结果列表可点击跳到反汇编。
- 反汇编：起始地址、条数、入口点、继续；指令行 地址/字节/指令/注释（符号、IAT API、字符串）；目标可点击跳转。
- UPX 卡片：检测结果 + 「UPX 脱壳」按钮；成功后载入解壳产物并送分析台，标出 OEP；失败显示原因。

## Companion `0.9.0`

- `TOOL_NAMES` 加 `upx`；`ACTIONS["upx.unpack"]`（`mode: files`）；`build_command` 返回 `["-d", "-o", "upx-unpacked.bin", file]`。
- `resolve_tool("upx")`：`MDZ_UPX` 环境变量 → PATH → companion 同目录 → 兄弟目录 `..`、`..\upx` → 本机 `tools/RE/upx-*/upx.exe`。
- fake 工具：`--fake-tool upx` 识别 `-o` 写假产物（测试用）。

## Fixtures（build.py 生成，纯 Python 合成）

- `re_pe.exe`：PE32+ x64，`.text`/`.rdata` 两节、入口 0x140001000、导入 KERNEL32!ExitProcess、导出 re_export、
  字符串 `flag{re_pe_ok}`、尾部 overlay。
- `re_pe_upx.exe`：同上 + 节名 UPX0/UPX1 + `.rdata` 里 `5.00\0UPX!`（标准 UPX 特征）。
- `re_pe_suspect.exe`：只有 UPX0/UPX1 节名、无 `UPX!` 魔数（疑似魔改）。
- `re_elf.elf`：ELF64 LE x86-64，.text/.rodata/.dynstr/.dynsym/.shstrtab，入口 0x401000，导入 puts，导出 main，overlay。
- `re_macho.bin`：Mach-O 64 LE，__TEXT/__text + LC_MAIN 入口，字符串 `flag{re_macho_ok}`。

## 边界

- 反汇编是常用指令子集（非全指令集），未知字节显示 `db`；不保证反汇编器完整。
- 引用查找用线性反汇编粗略扫描（有指令/数据混排误判可能），设指令数与时间上限并提示截断。
- UPX 只识别标准特征；魔改 UPX 给出提示但标准 `upx -d` 会失败（需手工修头），错误原样展示。
