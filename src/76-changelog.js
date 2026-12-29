/* misc大手子 — 76 版本说明数据
 * 给「版本说明」页提供结构化更新日志：每个版本新增了什么、修复了什么；再给一份当前能力总表。
 */
(function (root) {
  'use strict';
  const MDZ = root.MDZ = root.MDZ || {};

  const CAPABILITIES = [
    {
      group: '图像',
      items: [
        'PNG / JPEG / GIF / BMP / ICO 像素解码，LSB 按位、通道、顺序、打包方式穷举',
        'LSB 手选组合：R/G/B/A 独立勾位、通道顺序、行列读取、MSB/LSB 打包，支持预览、导出和继续分析',
        'PNG chunk 与 CRC、双 zlib、多余扫描行、tEXt/zTXt/iTXt、PLTE、APNG；BMP 文件头/调色板/夹缝；GIF 逐帧；JPEG 段/EXIF/缩略图',
        '声明尺寸 ≠ 实际数据：PNG/BMP/JPEG/GIF 尺寸反推 + 一键修复',
        '画字检测、频域峰值、调色板隐写、双图对比、位平面查看器、透明像素 RGB 预览',
        'TGA（真彩/调色板/灰度 + RLE）、PSD（图层/隐藏层预览/合成图）、PCX（RLE/16/256 色）',
        'TIFF 像素解码：无压缩/PackBits/LZW/Deflate、16 位、predictor 2，解出的图继续走 LSB 扫描',
        'Java class 常量池字符串与 flag；SQLite 行扫描；Git 松散对象与 packfile',
        '二维码识别（1–40 版、L/M/Q/H、数字/字母/字节/汉字）',
        '一维条码：EAN-13 / EAN-8 / Code128 / Code39（灰度扫描线 + 游程解码，正拍或竖拍都认）',
        'Blender 式节点编辑器：通道/位平面/灰度/反色/阈值/量化/重排/裁剪/缩放/XOR/差值/频域/调色板',
        '右栏「当前图像」：分析结果、节点输出、改宽高时实时重画'
      ]
    },
    {
      group: '压缩与容器',
      items: [
        'zlib / gzip / LZMA / XZ 解压，扫到就自动解压并递归分析',
        'XZ：LZMA2 块（含未压缩块/状态与字典重置）、多块流、连接流与 stream padding、Delta 过滤（含距离 1）、x86 BCJ、过滤器链逆序解码、CRC32/CRC64/SHA-256 校验、尾部附加数据；ARM 等其它 BCJ 明确报暂不支持',
        'ZIP 条目遍历（stored / deflate）、注释、尾挂',
        '字体 sfnt 表、SQLite 页结构、ELF/PE 节表与 overlay',
        'SQLite 行级扫描：B 树叶页按记录格式解文本列，UTF-8/UTF-16 都读，溢出页也跟，结果导出 sqlite-rows.txt',
        'Git：松散对象（zlib + "<type> <size>\\0"）与 packfile（OFS_DELTA 按偏移、REF_DELTA 按 SHA-1 索引回填，基底排在后面也能还原），提交/blob 里的 flag 直接点名',
        'Mach-O：32/64 位（大小端）与 fat/fat_arch_64 切片、段/节表、入口点、代码签名、尾部 overlay；零填充节不算文件尾',
        'ISO9660：卷描述符、目录树、文件提取、卷空间后附加；Joliet UTF-16 文件名',
        'MP4/MOV：box 树、ftyp/mvhd、ilst 元数据、free/skip 非零填充、mdat 与尾部附加',
        'PDF LZWDecode（复用 TIFF LZW）与 Flate/ASCII85 过滤器链',
        '文件头被削 / 开头多出字节的猜测与一键修复'
      ]
    },
    {
      group: '音频与流量',
      items: [
        'WAV：PCM 8/16/24/32bit、逐采样与逐字节 LSB、波形、FFT 频谱、Morse、双声道 XY 示波器',
        'MP3：ID3v2.2/2.3/2.4 文本帧、APIC、ID3v1、数据区字符串',
        'FLAC：STREAMINFO/Vorbis 注释/PICTURE/APPLICATION/非零 PADDING，内嵌图片直接出产物',
        'PCAP / PCAPNG：TCP 乱序重组、DNS、HTTP、TTL 异常、流产物',
        'HTTP 对象提取：Content-Length / chunked / multipart 三种 body 都切成独立产物'
      ]
    },
    {
      group: 'Crypto 求解',
      items: [
        'RSA 工具箱：自动尝试已知 p/q、dp/dq 泄露、小 e 开方、Wiener、小素数试除 / 完全平方 / Fermat / Pollard rho / Pollard p−1、素数 n',
        'RSA 支持 PEM（SPKI / PKCS#1 / PKCS#8）与十进制 / 0x 输入；多组攻击覆盖共享素因子、共模、广播',
        '古典求解：维吉尼亚自动求钥长、单表替换爬山（固定种子可复现）、凯撒 / 仿射 / 栅栏穷举；四字母组表保留词边界',
        'XOR 破解：单字节自动、重复密钥自动（Hamming 排钥长）、crib-drag 已知明文',
        '古典密码新增 Beaufort、自动密钥（Autokey）、希尔 3×3'
      ]
    },
    {
      group: 'Web 扫描',
      items: [
        '目录扫描（dirsearch 式）：目标 URL + 字典（常用 / 全部 / 自定义）+ 附加后缀，线程 / 超时，软 404 基准过滤；结果列 状态码 / 长度 / 耗时 / Location，带进度条与停止',
        '端口扫描：主机 + 预设（常用端口 / 1–1024 / 1–65535 / 自定义范围），TCP connect，开放端口给服务名与 banner',
        '字典三档：常用 = 内置常见路径；全部 = 运行时读取本机 dirsearch 的 db/dicc.txt；自定义 = 粘贴或上传 .txt',
        '扫描经本机 companion 的 /api/scan/start|status|stop 执行，网页本体保持零网络'
      ]
    },
    {
      group: '压缩包破解',
      items: [
        'ZIP 传统加密（ZipCrypto）口令恢复：字典 / 暴力 / 掩码三种攻击，纯浏览器多 Worker 并行，带进度、速率、预计剩余与随时停止；Worker 不可用时退回主线程',
        '掩码：? 是占位符，输入 ???? 会为每个 ? 生成类型下拉（数字 / 小写 / 大写 / 符号 / 可打印 ASCII / ?h / ?H / 自定义 ?1–?4 / 字面 ?），并有「全部设为」；单独的 ?d 等显式写法仍可用，字面 ? 写成 \\?；掩码区预览首尾候选；暴力按字符集勾选 + 长度范围穷举',
        '字典来源：粘贴 / 上传 .txt/.dic、内置弱口令、从分析结果收集线索、本机 ARCHPR 字典（companion 运行时读取 pinyin_all / keyboard_all / digit_and_letter_top1000 / StrongPassword / english.dic / dict.txt，按行截取）',
        '命中后「用此口令解密并提取」：解出的条目可下载 / 直接分析 / 下载并分析；分析台的加密 ZIP 发现带「去爆破」入口',
        '伪加密检测与一键修复：本地头 / 中央目录加密标志不一致或数据实际未加密时，清除标志位直接解压并继续分析',
        '边界：只爆破 ZIP 传统加密（method 0 / 8 / 14）；WinZip AES、强加密、RAR、7z 明确提示外部工具（hashcat -m 13600 / ARCHPR / bkcrack）'
      ]
    },
    {
      group: '逆向分析',
      items: [
        'PE / ELF / Mach-O 结构解析：节表/段表、入口点（VA / RVA / 文件偏移）、导入/导出表、每节熵、overlay、字符串（偏移/VA）、.NET(CLR) 提示',
        '壳与编译器指纹：UPX（UPX! 魔数 / UPX 节名 / 版本 / 疑似魔改）、ASPack / MPRESS / VMProtect / Themida / Enigma / PECompact 等节名特征；MSVC / GCC / Clang / Go / Rust',
        'x86 / x86-64 常用指令子集线性反汇编：入口点或任意地址起、分支/调用目标点击跳转、字符串 / 导入(IAT) / 导出符号注释、未知字节降级 db；字符串与导入槽「找引用」',
        'UPX 脱壳：检测 + 一键脱壳（companion 0.9.0 调本机 upx.exe -d），产物自动载入逆向页并送分析台、标出原入口点 OEP；失败原样显示 UPX 报错（NotPacked / CantUnpack 魔改提示）；无 companion 时给手动命令',
        '脱壳导出：逆向页「导出当前文件」把当前载入的字节原样下载；脱壳成功后按钮变为高亮的「导出脱壳文件（给 IDA）」，直接保存解壳产物（没有扩展名的 PE 自动补 .exe），拖进 IDA / Ghidra 即可分析',
        '魔改 UPX 检测与自动修复：改名魔数（如 5.00\0HZN!）与同名改节名（HZN0–HZN2）→ 一键改回 UPX! / UPX0–UPX2 再调 upx -d 脱壳',
        '静态校验循环自动求解：识别逐字节查表校验并反推 flag，结果卡片显示表地址 / 变换 / 密钥，可一键复制或送求解台',
        '分析台 PE / ELF / Mach-O 发现带「逆向分析」入口；只做静态分析、不运行样本；不做反编译 / ARM / .NET / APK'
      ]
    },
    {
      group: '求解台',
      items: [
        '一键求解：查找 flag（侧栏模板 + 可选任意 前缀{...}；文本 / 原始字节 / UTF-16LE / 逆序 / 解码与解密候选 / 校验循环 / 运行输出汇总）+ 自动解码 + 自动解密；命中的 flag 带来源、一键复制',
        '自动解码：复用编码爆破（常见 Base/Hex/URL/HTML/Unicode/ROT/Atbash/摩斯/培根 + 常见换表 + 多层链），按可读性 + flag 命中排序；点候选可载入输入继续求解',
        '自动解密：XOR 单字节 / 重复密钥、古典密码（凯撒 / 仿射 / 栅栏 / 维吉尼亚 / 单表替换）、OpenSSL enc Salted__（旧版 MD5/1 与新版 PBKDF2-SHA256/10000，AES-256-CBC；旧版另试 AES-128-CBC；口令 = 分析线索 → 字典 → 内置弱口令）',
        '运行计算：JS 片段（离线 Worker，5s 超时，console.log/print/input/bytes）、Python 片段与题目文件（companion 0.10.0 本机执行；.py/.js/.sh/.bat/.cmd/.exe/.ps1）、算式/哈希（BigInt、pow/gcd/mod/abs/min/max、模逆、10/16/2/8 进制与可读 ASCII、MD5/SHA-1/SHA-256/SHA-512）；输出自动搜 flag 并可作新输入',
        '静态校验循环自动求解：识别「输入字节 → 加减/异或常量或再异或循环密钥 → 与静态表比较」并反推 flag；循环上限不足时用表里下一项补齐完整 flag（逆向页 + 求解台）',
        '边界：JS 片段在 Worker 内执行（无 DOM），不是网络沙箱；Python / 题目文件运行会真实执行本机代码（仅可信本地赛题）；解码/解密为启发式候选；原始 AES 仍需到「加密 / 解密」页手动填密钥'
      ]
    },
    {
      group: '通用',
      items: [
        '魔数识别 + 扩展名对账（真身与扩展名不符时点名）',
        'strings / UTF-16 扫描、编码自动链（hex/base64/base32/base85/base91/uu/URL/HTML）；解出来是文件就切产物',
        '编码工具页（纯本机、不需要 companion）：Base16/32/36/45/58/58Check/62/64/64URL/85/85(IPv6)/Z85/91/92/100、URL、HTML、QP、Unicode、UU、ROT13/47、Atbash、摩斯、培根、A1Z26、二/八/十进制字节，全部可编可解',
        '密码工具：凯撒、维吉尼亚、仿射、栅栏、列置换、Playfair、希尔（2×2 / 3×3）、Beaufort、自动密钥（Autokey）、字母频率与重合指数、字节 XOR、AES-GCM/CBC/CTR、OpenSSL enc PBKDF2',
        '自定义 Base 表：任意字母表编码/解码（换表 Base64、Base32 直接填表），长度 2/4/8/16/32/64 走位流，其余走大整数',
        '编码爆破：常见解码器 + ROT1-25 + Atbash + 三层自动链全跑，按可读性与 flag 命中排序，点一条直接载入',
        '不可见字符隐写：零宽字符、Unicode Tag（U+E0000 区）、变体选择符（VS1–VS240）三种都还原成文本/产物',
        'flag 模板可改、自动汇总；报告导出（完整/速报/WP）',
        '批量最多 50 个文件、递归 3 层（可在设置里调，最多 64 个文件）、深度扫描',
        '产物可直接分析或下载并分析，节点编辑器内可沿分支切回原文件或查看其它子节点',
        'Hex 查看器：从发现跳到偏移、ASCII/Hex 搜索、下载选区或继续分析',
        '分析在 Web Worker 里跑：大文件不卡界面，随时可取消；Worker 建不起来会自动退回主线程'
      ]
    }
  ];

  const CHANGELOG = [
    {
      version: '1.7.1', date: '2026-12-29', title: 'ZIP 掩码增强：十六进制符号、候选预览与更快的密钥递推',
      added: [
        '掩码里的 ? 现在是占位符：输入 ???? 会在下方为 4 个位置各生成一个类型下拉（数字 / 小写 / 大写 / 符号 / 可打印 ASCII / ?h / ?H / 自定义 ?1–?4 / 字面 ?），并可用「全部设为」一次设置',
        '保留单独的显式写法 ?d ?l ?u ?s ?a ?h ?H ?1–?4 和自定义字符集；连续多个 ? 全部按占位符解析；字面 ? 改用 \\? 转义，反斜杠可转义下一个字符（\\\\ 为字面反斜杠）',
        '掩码新增 ?h（0-9 a-f）与 ?H（0-9 A-F）十六进制类型；自定义字符集按 UTF-8 字节去重',
        '掩码区显示候选首尾预览（如 0000 → 9999）、自定义字符集字符数与去重提示，错误信息精确到字符位置'
      ],
      fixed: [
        'ZipCrypto 密钥递推改为直接查 CRC 表，并为纯 ASCII 掩码 / 暴力加单字节快路径；单线程 Node 基准约 10 → 13 M/s，破解语义不变',
        '暴力字符集只编译一次；zipCryptCheck 不再对末尾校验字节做无用的密钥更新'
      ]
    },
    {
      version: '1.7.0', date: '2026-12-25', title: '求解台：查找 flag / 自动解码 / 自动解密 / 运行计算 + 静态自动化',
      added: [
        '新顶层「求解台」页：输入当前文件 / 选择文件 / 粘贴文本 → 一键求解（flag 查找 + 自动解码 + 自动解密）；flag 汇总带来源并可复制',
        '自动解码：复用编码爆破（常见 Base/Hex/URL/HTML/Unicode/ROT/Atbash/摩斯/培根 + 常见换表 + 多层链），候选按可读性 + flag 命中排序，点候选载入输入继续求解',
        '自动解密：XOR 单字节 / 重复密钥（文本 / Hex / Base64 / 原始字节）、古典密码（凯撒 / 仿射 / 栅栏 / 维吉尼亚 / 单表替换）、OpenSSL enc Salted__（旧版 MD5/1 + 新版 PBKDF2-SHA256/10000 · AES-256-CBC；口令 = 分析线索 → 用户字典 → 内置弱口令）',
        '运行计算：JS 片段（离线 Worker，5s 超时，console.log/print/input/bytes/name）、Python 片段与题目文件（companion 0.10.0 本机执行）、算式 / 哈希（BigInt 运算、pow/gcd/mod/abs/min/max、pow(a,-1,m)、10/16/2/8 进制与可读 ASCII、MD5/SHA-1/SHA-256/SHA-512）',
        '静态校验循环自动求解（src/58-solver.js solverCheckLoop）：逐字节查表校验反推输入并校验 flag；循环上限少于表长时自动用下一项补齐（如缺 }）；逆向页卡片 + 求解台结果',
        '魔改 UPX 检测与自动修复（repairUpx）：识别改名魔数 / 节名（HZN! / HZN0–HZN2 等），改回 UPX! / UPX0–UPX2 后再调本机 upx -d；成功自动载入解壳产物并送分析台',
        '脱壳导出（给 IDA）：逆向页工具栏新增「导出当前文件」，脱壳成功后变为高亮的「导出脱壳文件（给 IDA）」，把解壳产物原样下载（没有扩展名的 PE 自动补 .exe），可直接拖进 IDA / Ghidra',
        'companion.py 0.10.0：internal 动作 run.python（fields.code + 上传输入文件 + stdin_b64）与 run.file（.py/.js/.sh/.bat/.cmd/.exe/.ps1 本机执行）；新增合成 fixtures re_pe_hzn.exe / solver_check.exe / solver_aes.bin'
      ],
      fixed: [
        'UPX 指纹支持改名魔数（5.00\0HZN!）与改名节名（同前缀 + 0/1/2）检测，摘要标记「可修复」',
        '通用 flag 前缀收紧为字母数字/下划线/连字符正文（≥4 字节）并加词边界；XOR 候选过滤要求高可打印率，避免在二进制上刷出大量疑似 flag',
        'companion 运行 Python 片段时输入文件若叫 snippet.py 会自动改名，避免覆盖脚本'
      ]
    },
    {
      version: '1.6.0', date: '2026-12-25', title: '逆向分析：结构解析 / 反汇编 / UPX 脱壳',
      added: [
        '新顶层「逆向分析」页：PE / ELF / Mach-O 静态结构解析（节表/段表、入口点、导入/导出表、每节熵、overlay、字符串及其 VA）+ 壳 / 编译器指纹',
        '反汇编查看器：x86 / x86-64 常用指令子集线性反汇编，入口点或任意地址起，分支/调用目标与地址可点击跳转，字符串 / 导入(IAT) / 导出符号注释，未知字节 db；「找引用」线性扫描可执行节',
        'UPX 脱壳：前端识别 UPX（UPX! 魔数 / UPX 节名 / 版本 / 疑似魔改）；companion 0.9.0 新增 upx 工具与 upx.unpack 动作（upx -d -o upx-unpacked.bin），失败原样回显 UPX 报错并中文提示魔改',
        '脱壳联动：产物自动载入逆向页并标出原入口点 OEP，同时送往分析台继续递归分析；分析台 PE / ELF / Mach-O 的发现新增「逆向分析」按钮',
        '核心 src/57-re.js：reInspect / reDisasm / reFindXrefs / reAddrToOffset / reOffsetToAddr；新增合成 fixtures（re_pe / re_pe_upx / re_pe_suspect / re_elf / re_macho）'
      ],
      fixed: [
        'companion.py 0.9.0：TOOL_NAMES 增加 upx，resolve_tool 支持 MDZ_UPX / PATH / companion 同目录 / ../upx / 本机 tools/RE/upx-*/upx.exe',
        'finding() 新增 re 字段，auditPE / auditELF / auditMachO 主发现带「逆向分析」入口'
      ]
    },
    {
      version: '1.5.0', date: '2026-12-23', title: 'ZIP 压缩包破解：字典 / 暴力 / 掩码',
      added: [
        '新顶层「压缩包破解」页：ZIP 传统加密（ZipCrypto）口令恢复，字典 / 暴力 / 掩码三种攻击，纯浏览器多 Worker 并行，带进度、速率、ETA 与停止；Worker 不可用时回退主线程',
        '掩码：?d ?l ?u ?s ?a、?1–?4 自定义字符集、?? 转义；暴力：数字 / 小写 / 大写 / 符号 / 空格 / 自定义字符集 + 最小–最大长度',
        '字典四来源：粘贴 / 上传 .txt/.dic、内置弱口令、「从分析结果收集线索」、本机 ARCHPR 字典（companion 新增 /api/wordlists 与 /api/wordlist，运行时读取 pinyin_all 等 6 个文件，按行截取）',
        '命中后「用此口令解密并提取」，解出的条目可下载 / 直接分析 / 下载并分析；分析台的加密 ZIP 发现新增「去爆破」按钮',
        '伪加密检测与一键修复（本地头 / 中央目录标志不一致，或数据实际未加密）：清除 bit0 即可直接解压',
        'companion 0.8.0：/api/status 增加 archive_wordlists；/api/wordlists、/api/wordlist?name=&limit= 列出 / 读取本机 ARCHPR 字典（白名单 + 流式按行读取，不整文件载入）'
      ],
      fixed: [
        '10-inflate 导出单字节 CRC 步进 crc32Byte，ZipCrypto 密钥表与 CRC 表共用同一实现',
        'ZIP 条目发现新增伪加密识别与「去爆破」入口；通用 finding 增加 crack 字段'
      ]
    },
    {
      version: '1.4.0', date: '2026-12-23', title: 'Web 扫描：目录扫描 + 端口扫描',
      added: [
        '新顶层「Web 扫描」页：目录扫描（dirsearch 式）与端口扫描两个子页；任务跑在本机 companion 里，网页轮询进度、随时可停',
        '目录扫描：字典三档（常用内置 / 全部 = 本机 dirsearch 的 db/dicc.txt / 自定义粘贴或上传 .txt）、附加后缀、线程 / 超时、软 404 基准过滤；结果列状态码、长度、耗时、Location',
        '端口扫描：常用端口 / 1–1024 / 1–65535 / 自定义范围；TCP connect + 服务名 + banner',
        'companion 新增 /api/scan/start|status|stop 与 /api/status 的 scan 信息（常用端口、字典可用性）'
      ],
      fixed: [
        '目录扫描不再走系统/环境代理（代理关闭时外部目标会全部「连不上」）；目标 URL 带 ? / # / 用户名密码直接报错',
        '「全部字典」按 dirsearch 语义处理 %EXT% 占位；附加后缀只追加到路径段（不污染查询串）；自定义字典去重并限制体积',
        '扫描轮询改为串行定时器并固化启动时的 companion 凭据：慢响应不再覆盖终态、扫描中改 token 不影响在跑任务、进度查询失败先重试并保留停止入口',
        'Web 扫描与分析台共用同一套 companion 连接状态（任意一边连接/断开两边同步）；停止中的提示不再被轮询覆盖；端口超时最小 0.1s 与规格一致'
      ]
    },
    {
      version: '1.3.0', date: '2026-12-23', title: 'Crypto 工具箱：RSA + 古典 + XOR',
      added: [
        '新增「Crypto 求解」模式：RSA 工具箱、古典求解、XOR 破解三个子页',
        'RSA 工具箱：自动尝试已知 p/q、dp/dq 泄露、小 e 开方、Wiener、小素数试除 / 完全平方 / Fermat / Pollard rho / Pollard p−1、素数 n；支持 PEM（SPKI / PKCS#1 / PKCS#8）与 0x 输入',
        'RSA 多组攻击：共享素因子、共模攻击、广播攻击（CRT + 开方）',
        '古典求解：维吉尼亚自动求钥长、单表替换爬山（固定种子可复现）、凯撒 / 仿射 / 栅栏穷举',
        'XOR 破解：单字节自动、重复密钥自动（Hamming 排钥长）、crib-drag 已知明文（UTF-8 / Hex / Base64 / 文件）',
        '「加密 / 解密」新增 Beaufort、自动密钥（Autokey）与希尔 3×3；希尔密钥可填 4 个或 9 个数'
      ],
      fixed: []
    },
    {
      version: '1.2.1', date: '2026-11-29', title: 'v1.2 补充：密码互操作与 Hex 查看',
      added: [
        'AES-GCM 支持分开填写、查看与复制 Tag；AES-CBC/CTR 支持 OpenSSL enc PBKDF2 口令、Salted__ 封装和独立盐',
        '古典密码增加列置换、Playfair、希尔（2×2）和可复制的字母频率/重合指数',
        'Hex 查看器支持点偏移跳转、ASCII/Hex 搜索、下载选区和分析选区'
      ],
      fixed: [
        '编码爆破、音频波形和频谱计算在 Worker 中执行；切换音频选项时丢弃过期频谱',
        '同一图像的 LSB 预览、导出和分析复用 Worker 中的像素缓冲',
        'Worker 不可用时，手选 LSB、密码工具、Hex 搜索、字母统计、频谱、分支和图片导出回退主线程',
        'Hex「查找下一个」在唯一匹配处不再反复命中；古典密码标注哪些算法会丢弃非字母'
      ]
    },
    {
      version: '1.2.0', date: '2026-11-29', title: '手选 LSB、产物分支与密码工具',
      added: [
        '位平面查看器新增「选择组合」，支持按通道勾位、按行列读取、文本和 Hex 预览、导出与继续分析',
        '产物可直接分析或下载并分析，节点编辑器内可点选原文件和各级产物',
        '工具箱增加凯撒、维吉尼亚、仿射、栅栏、字节 XOR 和 AES-GCM/CBC/CTR 加解密',
        '位平面查看器增加透明像素 RGB 预览，双声道 WAV 增加可导出的 XY 示波器'
      ],
      fixed: [
        '只有像素预览的图片产物可以导出 PNG，并保留 16 位通道和透明像素的 RGB 值',
        '继续分析产物时保留父文件的分析结果，可随时返回'
      ]
    },
    {
      version: '1.1.0', date: '2026-11-19', title: '编码工具箱与格式大扩展',
      added: [
        '「编码工具」独立页：Base16/32/36/45/58/58Check/62/64/64URL/85/85(IPv6)/Z85/91/92/100、二/八/十进制、URL/HTML/QP/Unicode/UU、ROT13/47、Atbash、摩斯、培根、A1Z26，双向转换；自定义 Base 字母表；编码爆破（全部解码器 + ROT + 常见换表 + 多层链，按可读性/flag 排序）',
        '分析时发现常见编码会同时显示原文与自动解码结果，可直接转到编码页继续',
        '新格式：PSD（图层/隐藏层预览/合成图）、SQLite 行扫描、Git 松散对象与 packfile（OFS/REF delta）、FLAC 元数据、ISO9660、MP4/MOV、Java class、PCX、TIFF（PackBits/LZW/Deflate/predictor）、bzip2/TGA/LNK/OLE/DTMF',
        '7Z 成员解压：LZMA/LZMA2、压缩头、Delta/x86 BCJ 过滤器，成员直接作为产物继续递归；BCJ2 等多输入链与头部加密会明确点名',
        'Git REF_DELTA 按 SHA-1 索引回填，基底排在 delta 后面也能还原',
        'XZ/LZMA2 解压：多块、连接流、Delta、x86 BCJ、CRC32/CRC64/SHA-256 校验与尾部附加数据',
        'Mach-O：大小端 32/64 位、fat 与 fat_arch_64、段/节、入口、代码签名与 overlay',
        'Unicode Tag / 变体选择符 / 零宽字符隐写检测',
        'PDF LZWDecode（复用 TIFF LZW）'
      ],
      fixed: [
        'XZ Delta 距离 1 被当成无过滤；过滤器链按反序应用（x86+Delta）',
        'XZ CRC64/SHA-256 只认不验；缺失 index/footer 的截断流不再静默成功；空流不再报失败',
        '内嵌 XZ 遇到不支持的过滤器会明确报告，不再静默丢弃',
        'Mach-O 大端 64 位字段按低字在前读错；零填充节（__bss）不再压掉尾部 overlay 检测',
        '扫描预算提示里的「实际尝试」计数不再把内嵌容器算漏'
      ]
    },
    {
      version: '1.0.0', date: '2026-11-10', title: '首个正式版',
      added: [
        '功能冻结：图像（PNG/JPEG/GIF/BMP/ICO/SVG）、音频（WAV/MP3）、流量（PCAP/PCAPNG）、容器（ZIP/TAR/RAR/7Z/PDF）、编码与条码，覆盖到这里为止',
        '发布版为无壁纸构建：单文件 900KB，不内联任何第三方图片素材',
        '回归：Node 296 项、浏览器自检 96 项、Edge CDP 冒烟（含 Worker 断言）'
      ],
      fixed: []
    },
    {
      version: '0.17.0', date: '2026-11-10', title: '分析搬进 Worker + 批量/导出体验',
      added: [
        '分析改在 Web Worker 里执行：20MB 文件也不再冻住标签页，状态栏旁边有「取消」随时终止',
        'Worker 建不起来（老浏览器、被 CSP 拦住）会自动退回主线程，功能不受影响',
        '核心源码在单文件里只存一份：主线程和 Worker 共用同一段文本，体积不翻倍',
        '批量分析同样走 Worker，逐个文件推进，界面全程可交互',
        '批量导出认「报告模板」：选速报/WP 就按对应模板逐份输出，不再永远吐完整报告',
        '批量失败的文件在列表下方直接列出原因，不用再靠鼠标悬停',
        '复制失败、下载失败会明说，不再无条件显示「已复制」'
      ],
      fixed: [
        'PDF 增量更新按对象号去重时保留的是第一份（旧对象），和提示里说的「取最后一份」相反'
      ]
    },
    {
      version: '0.16.0', date: '2026-11-10', title: '审查修复：两个死循环 / 大文件漏检 / 内存爆炸',
      added: [
        '大文件压缩流不再被「命中数预算」饿死：改成按解出的字节数计预算，内嵌 zip/png/jpeg 完全不占预算；1.2MB 载体里 1.1MB 处的 zlib 流以前会被跳过',
        '已知格式解析失败会退到通用兜底：BMP/PNG 头被改坏时仍会跑 strings / 编码链 / 零宽，明文 flag 不会再被吞掉',
        '音频 LSB 去重改成「先打分、再按首尾+长度去重」，长静默前缀不会再把后面真正的载荷顶掉',
        '图像帧去重同样改成首尾各 8K + 长度，同尺寸且上半张相同的帧不再被当成重复',
        '模块加载顺序与版本号各自收敛到单一真理源：build.py 的 CORE_MODULES + 00-util.js 的 VERSION，构建时注入顶栏'
      ],
      fixed: [
        '7Z 的 kName 长度不夹到文件尾 → 64 字节的构造文件就能让分析死循环',
        'ID3v2 加密帧分支不推进位置 → MP3 改一个字节就让分析死循环',
        'PDF 的 ASCII85 流里只要出现 `<`（字母表本身就有），整段数据会被当成前缀删掉',
        'PNG 声明尺寸炸弹：260KB 文件能撑到 1GB 内存，现在按像素数与像素字节数提前拒绝',
        'GIF 逐帧全解码没有上限：100 帧要 13 秒 / 314MB，现在限制 64 帧 / 3200 万像素并提示跳过了多少',
        'WAV 先把整个 data 块复制一遍再裁到 500 万帧，100MB 音频白拷贝 80MB',
        'ASCII / strings / utf16strings 逐字符拼串：50MB 文本 2.3 秒 + 1.6GB 堆，换成 TextDecoder 后 11 毫秒',
        '版本说明页写「递归 64 层」，实际默认 3 层（64 是文件数上限）',
        '假签名刷屏：gzip 头按 RFC 1952 校验、PNG 要求 8 字节全签名、JPEG 的 SOI 后要有自洽段链、切出来的容器先验结构——随机数据不再产生成串的假产物',
        '压缩流改成 64KB 探针 + 全局限时/字节预算：大文件既能扫到尾部，又不会把时间花在几千个假 zlib 头上'
      ]
    },
    {
      version: '0.15.0', date: '2026-11-10', title: '一维条码 / HTTP 对象 / 编码载荷落盘',
      added: [
        '一维条码：EAN-13 / EAN-8 / Code128 / Code39。灰度扫描线 → Otsu 二值化 → 游程量化 → 符号表查表，横向与竖向都试',
        '条码解码带强校验：EAN 校验位、Code128 mod-103、Code39 起止星号，误报基本不可能',
        '编码侦探解出二进制时不再丢弃：base64/hex 解出 PNG/ZIP/PDF 之类，自动切成产物并继续递归分析',
        'PCAP 的 HTTP 对象：按 Content-Length / Transfer-Encoding: chunked / multipart 边界切出真正的 body，文件名取 Content-Disposition'
      ],
      fixed: [
        '编码侦探只看 4096 字符以内的串，超长 base64 载荷整段漏掉（放宽到 64K）'
      ]
    },
    {
      version: '0.14.0', date: '2026-11-10', title: '雕刻 / USB / ICMP / PDF predictor / MP3 频谱',
      added: [
        '内嵌容器雕刻：文件中间或尾部拼接的 zip/png/jpeg 直接切出来，作为产物继续递归分析',
        'USB HID 键盘流量：linktype 189/220/249 自动试多个报文偏移，还原键入内容',
        'ICMP / ICMPv6 载荷：不再整包丢弃，可疑载荷进产物与 flag 汇总',
        'PDF 的 PNG 系 predictor（10–15）图片能正常还原成 PNG',
        'MP3 波形 / 频谱：用浏览器原生解码 PCM，复用 WAV 那一套（含频谱 PNG 下载）',
        'JPEG 熵数据尾部：MCU 解完之后、EOI 之前剩下的字节作为发现 + 产物'
      ],
      fixed: [
        'LSB 打分只看前 4KB → 放宽到 64KB，靠后的载荷不再漏',
        '改 flag 模板 / 深度扫描 / 像素上限后结果不重算，界面停在旧结论',
        '文件拖到页面别处会让浏览器导航走、把当前会话清空',
        '短魔数（ICO/TIFF/RAR）被零填充误判成「单字节改错」'
      ]
    },
    {
      version: '0.13.0', date: '2026-11-10', title: 'TAR / PDF / RAR / 7Z / MP3',
      added: [
        'TAR：成员遍历 + 全部成员直接取出（TAR 本身不压），GNU 长文件名 / PAX 扩展都认，内嵌容器自动递归',
        'PDF：对象扫描、增量更新（多个 %%EOF）、内嵌文件提取、图片（DCT 原样 / Flate 拼回 PNG）、/JS 片段',
        'RAR：RAR4/RAR5 头解析、文件表、加密检测；stored（不压缩）成员直接取出',
        '7Z：签名头 + 未压缩文件表解析（文件名/数量）；压缩头明确提示用 7z l',
        'MP3：帧表（码率/采样率/帧数/时长）、Xing/Info/LAME、帧头 private/copyright/original/padding 位信道还原'
      ],
      fixed: []
    },
    {
      version: '0.12.1', date: '2026-11-10', title: '九路审计后的第一批修复',
      added: [
        '默认扫描补上 MSB（bit7）组合，不再只有勾「深度扫描」才看得到',
        'ZIP 注释（EOCD comment）与空 ZIP 识别，注释直接进产物、参与 flag 汇总',
        'ZIP 改为优先读中央目录：数据描述符（bit 3）条目能正常列出与解压，method 14（LZMA）也能解',
        '零宽字符隐写识别：U+200B/200C/200D 等按常见映射还原成字节',
        '中文/emoji 文本不再被当成未知格式（按 UTF-8 严格解码判文本）'
      ],
      fixed: [
        'gzip/zlib 校验失败（CRC 被改、截断）时不再丢弃已解出的明文',
        'LZMA 启发式在 PE / 字体等二进制上刷屏：实测 notepad.exe 假发现 151→0、arial.ttf 67→0，真 LZMA 流仍照常解压',
        '顶层 gzip 解出二进制/容器时不再被可打印率过滤吞掉',
        'LSB 产物是 gzip / xz / bzip2 / tar 时也会继续递归拆'
      ]
    },
    {
      version: '0.12.0', date: '2026-11-10', title: '文件头修复 + 版本说明页',
      added: [
        '文件头被削检测：魔数首字节（或前几个字节、整个 PNG 签名）被删掉也能认出原格式，给出「修复并分析」一键补回',
        '开头多出字节也能识别：跳过杂质后判断真实格式，一键裁掉多余前缀',
        '独立的「版本说明」页：能力总表 + 逐版本新增/修复记录'
      ],
      fixed: [
        '发现卡片支持通用 repair 动作，后续任何「能修的东西」都能一键修复并重新分析'
      ]
    },
    {
      version: '0.11.0', date: '2026-11-09', title: '内置 LZMA / 二维码 + 当前图像预览',
      added: [
        '纯 JS 的 LZMA 单独格式解压：扫描到自动解压、可读就进递归队列',
        '二维码识别：Otsu 二值化 → 寻像图形 → 仿射采样 → 去掩码 → 拆交织 → 读段，旋转图也能读',
        '右栏「当前图像」常驻预览，改宽高/节点参数实时重画',
        '手动命令面板标注哪些能力已内置，只剩 steghide / bkcrack 需要 companion'
      ],
      fixed: [
        'LZMA 原长未知时靠结束标记收尾，不再多解出几个字节',
        '二维码竖直校验的单元数错误（会把真寻像图形筛掉）'
      ]
    },
    {
      version: '0.10.0', date: '2026-11-09', title: '尺寸反推与一键修复',
      added: [
        'BMP 按像素区实际长度反推宽高：只改高度 / 只改宽度 / 都改，三组候选',
        'JPEG 按 DRI 重启间隔的 MCU 总数分解宽高',
        'GIF 检出 LZW 超出声明高度的「多余行」，按完整帧修复',
        'PNG/BMP/JPEG/GIF 修复后自动下载并直接重新分析'
      ],
      fixed: [
        'Node 的 Buffer.slice() 是共享视图，会改到输入字节；统一改成 new Uint8Array',
        'JPEG 候选宽度落在末个 MCU 内时要保留声明值（900 不是 904）',
        'GIF 的 LZW 原先按 w*h 截断，多余行永远看不到'
      ]
    },
    {
      version: '0.9.0', date: '2026-11-09', title: '节点编辑器 / CRC / BMP / GIF 逐帧',
      added: [
        'Blender 式图像节点编辑器，拖拽连线、输出 PNG/BMP',
        '合并 CRC_CHECK：PNG 逐 chunk CRC 表与重算、JPEG 熵数据 MCU 自检、自定义宽高',
        'CRC32 计算与短串反查（字符集/长度/前后缀/超时熔断）',
        'BMP 面板：文件头/DIB/调色板色块/像素区/夹缝，导出 24-bit',
        'GIF 逐帧表 + 单帧查看/PNG/BMP/LSB；频谱图导出 PNG'
      ],
      fixed: [
        '节点 source 没有输出口导致默认连线查不到端点',
        'UI 误用核心模块的 hex()，浏览器报 hex is not defined'
      ]
    },
    {
      version: '0.8.0', date: '2026-11-01', title: '画字 / 频域 / 编码链 / 新载体',
      added: [
        '位平面画字自动定位并裁成可下载的图',
        '2D FFT 幅度谱与峰值定位',
        'hex/base64/base32/base85/base91/uu/URL/HTML 自动解码链（最多 3 层）',
        '字体、SQLite、ELF、PE 结构与尾部夹带审计'
      ],
      fixed: [
        '字体表目录偏移多加 12 导致「表越界」',
        'flag 正则贪婪导致两个 flag 连成一条'
      ]
    },
    {
      version: '0.7.0', date: '2026-10-29', title: 'One PieNG 反哺',
      added: [
        '坏 CRC 字段按 ASCII 拼读',
        '非标准 chunk 类型点名（tXEt 这类一字之差的伪块）',
        '元数据 hex / base58 / base64 二次解码',
        'A 开头的四位通道序、多位组合（bit1+bit2）、行/列 × MSB/LSB'
      ],
      fixed: [
        '默认 flag 格式只认 flag{...}，自定义模板下加「正文得像词」的判据防噪声'
      ]
    },
    {
      version: '0.6.0', date: '2026-10-28', title: 'LZMA 识别与 companion 部署',
      added: [
        '无魔数 LZMA 单独格式识别（属性字节 + 字典大小判据）',
        'companion 内置 lzma.decompress',
        'start-companion.bat 一键无窗口启动、token 片段注入、页面关闭即退出'
      ],
      fixed: [
        'bat 必须 CRLF + 纯 ASCII；start 对 #fragment 要 file:/// URL'
      ]
    },
    {
      version: '0.5.1', date: '2026-10-27', title: 'ATRI · 海边的旧校舍 UI',
      added: ['浅色纸面 + ATRI 红 + 海玻璃青主题，侧栏头图与壁纸'],
      fixed: []
    },
    {
      version: '0.5.0', date: '2026-10-27', title: '相邻载体：音频与流量',
      added: [
        'WAV 波形/频谱/LSB/Morse，WAVE_FORMAT_EXTENSIBLE',
        'MP3 ID3 各版本与 APIC',
        'PCAP/PCAPNG 解析与 TCP 重组'
      ],
      fixed: [
        'pcapng SHB BOM 判反导致真实 LE 文件 0 包',
        '10 万包上限触发后剩余字节被当成尾挂'
      ]
    },
    {
      version: '0.4.0', date: '2026-10-27', title: '外部工具编排',
      added: [
        '可选 companion 本地工具桥（zsteg/binwalk/exiftool/steghide/bkcrack/zbarimg）',
        '手动命令面板与一键复制'
      ],
      fixed: ['超时要杀进程树，否则清理异常会覆盖 504 并泄露路径']
    },
    {
      version: '0.3.0', date: '2026-10-27', title: '批量 / 对比 / 报告',
      added: [
        '批量 50 个文件、递归树、双图对比（XOR/绝对差/差值）、报告模板'
      ],
      fixed: [
        '零宽 BMP 让 ImageData 抛异常并卡死整批',
        '旧世代按钮在换文件后仍可点，会套用错尺寸'
      ]
    },
    {
      version: '0.2.0', date: '2026-10-27', title: '容器与像素深挖',
      added: [
        'GIF LZW 逐帧、Adam7 隔行 PNG、PLTE 未使用色、BMP 1/4bit、APNG、TIFF/WebP 元数据'
      ],
      fixed: ['1/2/4-bit PNG 忽略逐行字节对齐，第二行起全错']
    },
    {
      version: '0.1.0', date: '2026-10-26', title: '六层审计骨架',
      added: ['L0 身份 / L1 结构 / L2 压缩流 / L3 元数据 / L4 像素 / L5 视觉 的自动审计流水线'],
      fixed: []
    }
  ];

  Object.assign(MDZ, { CHANGELOG, CAPABILITIES });
})(typeof globalThis !== 'undefined' ? globalThis : this);
