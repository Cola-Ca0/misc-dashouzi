# misc大手子 v1.7.1

[English](README.md) · **中文**

本地、单文件、默认零网络的 CTF Misc 分析工具（可选启动本机工具桥）。已把 `CRC_CHECK/image-crc.html` 的校验/修复与 `crc_crack.py` 的短串反查合并进来。

打开方式：双击 `misc-dashouzi.html`，把文件拖进去。

- 自检：`misc-dashouzi.html?selftest=1`
- 内置演示：`misc-dashouzi.html?demo=1`（`demo=N` 选第 N 个内置样本）

> 仓库里这份是**无壁纸构建**（不内联任何第三方图片）；想在本机用带壁纸的版本，见文末「开发」。

## 它解决什么问题

从我们做过的 misc 题里归纳出的六层藏点，逐层做自动审计：

| 层 | 藏点 | 工具动作 |
|---|---|---|
| L0 身份 | 扩展名骗人、容器套娃 | 魔数识别、真身/扩展名比对 |
| L1 容器结构 | IEND/EOI 后附加、声明量撒谎、chunk/段重复、BMP 调色板夹缝 | 逐块/逐段解析，`declared vs actual` 对账 |
| L2 压缩流 | 双 zlib、`unused_data`、垫层、多 IDAT | 全文件扫流签名 + 精确 `consumed` 解压 |
| L3 元数据 | EXIF XP 字段、APP13 第二块 EXIF、缩略图、tEXt/iTXt/XMP、COM | 全段解析，不只读第一块 |
| L4 像素 | RGB/通道/位/顺序/打包/白底子集 LSB | 自动扫描与打分，手选通道位平面、预览与导出 |
| L5 视觉 | 图里文字、透明像素中的颜色、双声道音频图形 | 位平面、RGB 预览与 WAV XY 示波器 |
| 工具箱 | 古典密码、字节 XOR、AES、OpenSSL enc PBKDF2 | 本机加解密、字母统计，支持 Hex、Base64 和文件 |
| 分支 | 原图、内嵌文件、解压产物 | 下载并分析，点击分支节点切换完整结果 |
| 字节 | 文件结构、未知区间、内嵌格式 | Hex 查看、偏移跳转、ASCII/Hex 搜索、手动切片 |

贯穿全部层的硬判据：**声明的量 ≠ 实际的量**。

## 当前图像预览（右栏）

分析台和节点编辑器右侧常驻一块「当前图像」，随修改实时重画：

- 分析完成 → 显示当前文件的图；
- 改 PNG/JPEG/BMP 的「自定义宽高」→ 输入时就把改过文件头的字节丢给浏览器解码，直接看画面（不用先下载再拖回来）；
- 节点编辑器里改参数/连线 → 显示输出节点的结果；
- 点面板上的 `⇥` 收起。窄窗口（<980px）自动隐藏。

## 版本说明页

顶栏最后一个标签「版本说明」是独立页面：上面是当前能力总表（图像 / 压缩与容器 / 音频与流量 / Crypto 求解 / Web 扫描 / 压缩包破解 / 逆向分析 / 求解台 / 通用），
下面是逐版本更新记录，每版分「新增」与「修复」两栏，当前版本会高亮。内容来自 `src/76-changelog.js`。

## 文件头被削 / 开头多字节修复

出题人常把魔数第一个字节删掉（`89 50 4E 47…` → `50 4E 47…`），文件就认不出来了。现在：

- 未知格式会先试「补回前 1~3 字节」和「删掉前 1~3 字节」，用 `detectType` 复核，再做结构自检
  （PNG 看 IHDR、ZIP 看压缩方法与文件名长度、BMP 看 DIB 尺寸与 bfSize、JPEG 看 SOF、SQLite 看页大小…），
  避免两三个字节的巧合误报
- 支持 PNG 整个 8 字节签名被删（文件直接以 IHDR 的长度开头）
- 魔数里**只有一个字节被改错**（改文件头那一类题）也能识别：指出第几个字节、应该是多少
- 发现卡片上直接给「修复并分析」：补好的字节会下载一份，同时立刻放回分析台重新分析

## 内置替代了哪些外部工具

`companion.py` 是可选的本地工具桥，**不启动也能用**。对外部工具的取舍：

| 外部工具 | 现在 |
|---|---|
| zsteg | 位平面 / LSB 穷举扫描已内置 |
| binwalk | 流签名扫描 + 递归拆产物已内置 |
| exiftool | 元数据面板、EXIF 缩略图产物已内置 |
| zbarimg | **二维码解码已内置**（Otsu → 寻像图形 → 仿射采样 → 去掩码 → 拆交织 → 读段；不做 RS 纠错）；**一维条码也已内置** |
| xz / lzma | **LZMA 单独格式解压已内置**，扫描到就自动解压并递归分析 |
| steghide | 仍需外部程序（算法本身没法用 LSB 穷举代替） |
| bkcrack | 仍需外部程序（ZIP 条目列表已内置；已知明文攻击见手动命令模板） |
| ARCHPR（字典 / 暴力 / 掩码） | **「压缩包破解」页已内置**：ZIP 传统加密（ZipCrypto）的字典 / 暴力 / 掩码纯浏览器爆破；WinZip AES / RAR / 7z 仍需外部 ARCHPR 或 hashcat |
| upx | **「逆向分析」页内置** UPX 识别 + 魔改自动修复 + 一键脱壳（companion 0.10.0 调本机 `upx.exe -d`）；未装时给手动命令 |
| dirsearch | 「Web 扫描 → 目录扫描」在 companion 里实现（线程 + 软 404 基准）；「全部字典」直接读本机 dirsearch 的 `db/dicc.txt` |
| nmap（端口扫描部分） | 「Web 扫描 → 端口扫描」：TCP connect + 服务名 + banner（不做 SYN 扫描 / 指纹） |

## 能力清单

**PNG（深挖）**
- chunk 遍历、CRC 校验、结构错误定位
- IHDR 尺寸恢复：IHDR CRC 反推 + IDAT 解压长度约束
- 双 zlib / 多 IDAT / `unused_data` / 垫层偏移
- IDAT 多余扫描行（高度被改小、底下压着第二张图）
- tEXt / zTXt / iTXt 解码，值里的 hex / base58 / base64 二次编码自动解开
- 非标准 chunk 类型点名（`tXEt` 这类一字之差的伪块），连同块内明文一起报
- 坏 CRC 的 4 字节按 ASCII 拼读（`H1de_h3xd47a_1n_chunk_CRC` 型夹带）
- IEND 后附加数据提取
- PLTE 调色板：未使用颜色、重复颜色、PLTE 字节内明文
- Adam7 隔行 PNG：7 个 pass 逐段反滤波后重组，像素照常参与 LSB
- APNG：acTL/fcTL/fdAT 逐帧解码，每帧独立进扫描队列
- 修复副本：重算 CRC、按候选宽高重建 IHDR（不改原文件）

**JPEG（基础）**
- 段遍历、EOI 后附加、COM 注释、APPn 可疑字符串
- EXIF 全段：XP* UTF-16 标签、UserComment、GPS、IFD1 缩略图
- APP1/APP13/APPn 中的多块 EXIF 识别
- 明确提示：有损容器不要直接扫 LSB
- 尺寸自检（熵数据 MCU 计数）与自定义宽高

**BMP / GIF / ICO / SVG / ZIP（基础）**
- BMP：`bfSize` 对比、调色板→`bfOffBits` 夹缝、像素后附加；1/4/8-bit 调色板逐像素解码
- GIF：LZW 全解码、逐帧 LSB、隔行帧、注释/应用扩展、0x3B 后附加
- ICO：多帧拆分，PNG 帧递归分析并做 LSB
- SVG：内嵌 base64 图提取并递归分析、注释/文本节点
- ZIP：条目列表、加密标记、stored + deflate 条目提取，中央目录优先（数据描述符、method 14 LZMA）

**TIFF / WebP / 其它格式（基础）**
- TIFF：IFD/ExifIFD/GPS/IFD1 标签、内嵌 JPEG 提取、像素解码（无压缩/PackBits/LZW/Deflate、predictor 2）
- WebP：RIFF chunk 遍历、VP8X 画布、EXIF/XMP、ANIM/ANMF、RIFF 后附加
- TGA / PSD / PCX：TGA 真彩/RLE/footer；PCX RLE 与 16/256 色调色板；PSD 图层记录、隐藏图层预览与 BMP 导出、PackBits/ZIP 图层、合成图 R/G/B、尾部附加
- TAR / RAR / 7Z / bzip2 / ISO9660 / MP4 / OLE2 / PDF：成员遍历与提取、RAR4/RAR5 文件表、7Z LZMA/LZMA2 成员解压（Delta / x86 BCJ、压缩头）、OLE 流提取、PDF 对象/增量更新/内嵌文件/图片/JS（Flate/ASCII85/LZW）
- 字体（sfnt 表）、SQLite（B 树叶页逐行扫描，UTF-8/UTF-16、溢出页）、Git（松散对象 + packfile/OFS_DELTA + REF_DELTA 按 SHA-1 回填）、ELF/PE/Mach-O（节表与 overlay）、Windows 快捷方式（LNK）

**流水线**
- 不可见字符：零宽字符、Unicode Tag（U+E0000 区）、变体选择符（VS1–VS240）都还原成文本/产物
- 递归分析（深度 ≤3，按 SHA-256 去重，产物上限可调）；LSB 提取出来的 ZIP/PNG 等容器也会自动接上拆包（位平面 → zip → 文本一条链走完）
- 内嵌容器雕刻：文件中间/尾部拼接的 zip/png/jpeg 切出来继续递归
- 每个发现附偏移、声明/实际、证据、复现步骤、可下载载荷
- 报告导出 Markdown（完整 / 速报 / WP 框架），批量也认模板

**分析与交互**
- 批量：多选/多拖，最多 50 个文件逐个分析；表格显示格式、发现数、flag、耗时，点行查看单项
- 递归树：按真实父子链展示容器嵌套（被 SHA 去重跳过的分支会单独成根）
- 双图对比：任意两张同尺寸图 XOR / 绝对差 / 差值，显示变化像素与最大差，可下载 PNG；批量时能跨文件选图
- 位平面查看器：缩放（按钮 / Ctrl+滚轮）、拖拽平移、适应 / 1:1、像素坐标与通道值读数
- LSB 提取参数面：通道序含 AGBR/ARGB/ABGR 等 A 打头的四位序，支持 bit1+bit2 多位组合，行序/列序 × MSB/LSB 打包
- 位平面查看器的「选择组合」可为 R/G/B/A 分别选位。同一通道按 bit 7 到 bit 0 读取选中的位，预览只显示前 2 KiB。可导出文本、二进制，或把提取结果送入分析分支。勾选「RGB（忽略透明度）」可查看透明像素的颜色。
- 产物卡可「直接分析」或「下载并分析」。在节点编辑器展开「分析分支」，点击任意节点即可打开对应结果。分支保存在当前页面会话，单个分支输入上限 32 MiB，最多 16 个派生节点、8 层。
- 从分析摘要打开 Hex 查看器，或点当前文件发现里的偏移直接跳转。偏移支持十进制和 `0x`，选区终点不含在内。可以搜索 ASCII/Hex、下载选区或把选区送入分析分支。全文搜索上限 64 MiB，更大的文件可先切出一段再搜。
- **分析跑在 Web Worker 里**：大文件不冻界面，随时可取消；Worker 建不起来会自动退回主线程。手选 LSB、密码工具、Hex 搜索、字母统计、频谱、分支和图片导出也走同一套回退。

**编码工具 / 编码侦探 / 条码 / 画字 / 频域**
- 编码工具页（纯本机，不需要 companion）：Base16/32/36/45/58/58Check/62/64/64URL/85/85(IPv6)/Z85/91/92/100、二/八/十进制字节、URL、HTML、Quoted-Printable、Unicode 转义、UUencode、ROT13/47、Atbash、摩斯、培根、A1Z26，全部可编可解；Base 系列按编号排序，默认选中 Base64 解码
- 「加密 / 解密」支持凯撒、维吉尼亚、仿射、折返栅栏、字节 XOR 和 AES-GCM/CBC/CTR。字节算法可读取 UTF-8、Hex、Base64 和本机文件，加密与解密均可下载完整结果。AES 使用浏览器内置 Web Crypto，密钥、IV、计数器和 AAD 用 Hex。GCM 的认证标签在密文末尾，CBC 使用 PKCS#7 填充。
- GCM 解密可另填独立 Tag。加密后可复制 Tag，并选择下载分离后的密文。CBC/CTR 的「OpenSSL enc 口令」支持 PBKDF2、可配置摘要与迭代次数，以及 `Salted__` 封装或手填独立盐。
- 古典密码另含列置换、Playfair（I/J 合并）、希尔（2×2 / 3×3）、Beaufort、自动密钥（Autokey）。字母统计可复制英文字母计数、频率和重合指数。
- 自定义 Base 表：任意 2–94 字符字母表；2/4/8/16/32/64 字符走位流，其它长度走大整数
- 编码爆破：全部解码器 + ROT1–25/Atbash + 6 张常见换表 + 两层组合 + 三层自动链，按可读性与 flag 命中排序。Worker 执行，每次最多 16 Ki 字符。
- 自动解码链：最多 3 层；`rot13` / `rot47` / `atbash` 作为显式变换不进自动链
- **解出来不是文本而是文件时**（base64 的 PNG、hex 的 ZIP…）切成产物并继续递归
- 一维条码：EAN-13 / EAN-8 / Code128 / Code39，横向与竖向扫描线，靠校验位 / mod-103 / 起止星号压误报
- 二维码：1–40 版、L/M/Q/H、数字/字母/字节/汉字，旋转图也能读
- 画字检测：位平面里的"少数派"像素聚类后裁成黑白图（直接读，不做 OCR）
- 频域：2D FFT 幅度谱 + 前 6 个峰值（网格水印 / 周期噪声）

**Crypto 求解**
- RSA 工具箱：填 `n / e / c`（十进制或 `0x`），可展开 `p、q、d、dp、dq`，或粘贴 PEM（SPKI / PKCS#1 / PKCS#8，公钥私钥都认）。自动按序尝试：已知 p/q → dp/dq 泄露 → 小 e 开方 → Wiener → 小素数试除 / 完全平方 / Fermat / Pollard rho / Pollard p−1 → n 为素数；有因子就求 d 并解密（PKCS#1 v1.5 顺手剥壳）。每条尝试都写明成功或失败原因
- RSA 多组攻击（每行 `n e c`，e 可省）：共享素因子（两两 gcd）、共模攻击、广播攻击（CRT + e 次开方）
- 古典求解：维吉尼亚自动（1–20 每个钥长都解，每列卡方选位移，英文评分排序）、单表替换（模拟退火爬山 + 全对贪心收尾，固定种子可复现）、凯撒 / 仿射 / 栅栏穷举；四字母组频率表保留词边界（`src/17-quadgrams.js`，`tools/gen-quadgrams.py` 生成）
- XOR 破解：单字节自动（0–255，flag 命中加权）、重复密钥自动（归一化 Hamming 排钥长 → 每列单字节）、crib-drag 已知明文（滑窗得密钥片段 → 最小周期 → 整段解密）；输入支持 UTF-8 / Hex / Base64 / 本机文件

**节点编辑器 / 校验工坊**
- Blender 式节点图（15 种节点、拖拽连线、输出 PNG/BMP），来源含 GIF/APNG 帧与频域图
- PNG 逐 chunk CRC 表/重算/自定义宽高；JPEG 熵数据 MCU 自检 + 自定义宽高
- CRC32 文本计算与短串反查（默认 ≤4 位、15 秒上限）
- BMP 文件头/调色板/夹缝对账、自定义宽高、导出 24-bit BMP
- GIF 逐帧表 + 缩略图 + 单帧查看/下载/快扫；频谱图一键下载 PNG

**相邻载体**
- WAV：PCM 8/16/24/32-bit、逐采样/逐字节 LSB、波形、频谱（FFT 512/1024/2048）、Morse、LIST INFO/尾挂/多 data
- 双声道 WAV 的 XY 示波器以左声道为 X、右声道为 Y，可选择起点、时间窗、增益并导出 PNG。
- MP3：ID3v2.2/2.3/2.4 文本帧、APIC、ID3v1、帧表/Xing/LAME、帧头比特信道；波形与频谱由浏览器解码 PCM 后生成
- PCAP/PCAPNG：四种 magic、SHB/IDB/EPB/SPB、Ethernet/raw-IP/SLL/NULL、IPv4/IPv6、TCP 乱序重组、UDP、DNS、HTTP、**HTTP 对象提取**（Content-Length / chunked / multipart）、USB HID 键盘流量、ICMP/ICMPv6、TTL 异常、尾挂

**压缩包破解（「压缩包破解」页）**
- ZIP 传统加密（ZipCrypto）口令恢复：**字典 / 暴力 / 掩码**三种攻击，纯浏览器多 Worker 并行（默认线程数 = CPU 核数，最多 16，可调；条目 >16MB 自动降为单线程）
- 掩码：`?` 是占位符——输入 `????` 就是 4 个占位符，下方会为每位各生成一个类型下拉（数字 / 小写 / 大写 / 符号 / 可打印 ASCII / `?h` / `?H` / 自定义 `?1–?4` / 字面 `?`），并用「全部设为」一次设置所有位；单独的 `?d` `?l` `?u` `?s` `?a` `?h` `?H` `?1–?4` 显式写法仍可用，连续多个 `?` 始终按占位符解析。字面 `?` 写成 `\?`，字面 `\` 写成 `\\`，反斜杠也可转义下一个字符；其余字符按字面量（非 ASCII 按 UTF-8）。掩码区显示候选总数、首尾候选范围、自定义字符集字符数与去重提示，错误信息精确到字符位置
- 暴力：数字 / 小写 / 大写 / 符号 / 空格 / 自定义字符集 + 最小–最大长度（1–32）
- 字典四来源：粘贴 / 上传 `.txt/.dic`（≤64MB、上限 1,000,000 行）、内置弱口令（约 190 条）、「从分析结果收集线索」（EXIF XP 标签、ZIP 注释、文件名、EXIF 键值、短字符串、标题引号里的话）、本机 ARCHPR 字典（companion 运行时读取，见下）
- 字典命中后「用此口令解密并提取」：解出的条目可下载 / 直接分析 / 下载并分析（分析台按普通文件继续递归）；分析台的加密 ZIP 条目发现里带「去爆破」按钮，一键带入当前文件与目标条目
- 进度条 + 已尝试 / 总数 / 速率 / 预计剩余，随时停止；Worker 建不起来时自动退回主线程（时间片分批）；命中候选再做一次全量解密 + CRC 确认，防 1/256 校验字节假阳性
- 伪加密检测与一键修复：本地头 / 中央目录的加密标志 bit0 不一致，或数据实际未加密（明文解压 + CRC 通过）时，给出修复副本并可直接分析
- 本机 ARCHPR 字典（需 companion 0.8.0+）：`/api/wordlists` 列出 `Z:\laragon\ctf\tools\Misc\ARCHPR` 下 6 个字典，`/api/wordlist?name=&limit=` 按行截取（默认 600000 行、上限 1,000,000 行；目录可用环境变量 `MDZ_ARCHPR_DIR` 覆盖）；字典文件运行时读取，不复制进仓库
- 边界：只爆破 ZIP 传统加密（method 0 / 8 / 14，含数据描述符 bit3 条目）；WinZip AES（method 99）、strong encryption、加密中央目录、RAR、7z 会识别并提示外部工具（hashcat `-m 13600` / 外部 ARCHPR / bkcrack），不硬解；非 ASCII 口令按 UTF-8 编码（老工具本地编码如 GBK 扫不到）

**逆向分析（「逆向分析」页）**
- 结构解析：PE（PE32 / PE32+，含 COFF 符号表长节名）、ELF（32/64、LE/BE；无节表时用 PT_LOAD 合成映射）、Mach-O（thin / fat，LC_MAIN / LC_UNIXTHREAD 入口；LC_SYMTAB 符号）—— 节表/段表、入口点（VA / RVA / 文件偏移）、导入/导出表、每节熵、overlay、字符串（偏移 + VA，含 UTF-16LE）
- 壳与编译器指纹：UPX（`UPX!` 魔数 / `UPX0`/`UPX1` 节名 / 版本串；有节名无魔数判「疑似魔改」；改名型魔改也能识别：版本串后的改名魔数如 `5.00\0HZN!` + 同前缀改名节名 `HZN0–HZN2` → 标记「可自动修复」）；ASPack / MPRESS / VMProtect / Themida / Enigma / PECompact 等节名特征；MSVC（Rich header）/ GCC / MinGW / Clang / Go / Rust / .NET(CLR 提示)
- 反汇编查看器：x86 / x86-64 常用指令子集（mov/lea/ALU/移位/乘除/分支/call/ret/push/pop/movzx/movsx/cmovcc/setcc/SSE 常见 mov·xor·pxor、lock cmpxchg / xadd、endbr64 等）；入口点或任意地址（PE 可填 RVA）起线性反汇编；地址与分支/调用目标可点击跳转；字符串 / 导入(IAT) / 导出符号注释；未知字节显示 `db`
- 「找引用」：对字符串 VA 或导入 IAT 槽线性扫描可执行节，列出引用指令地址（点击跳转反汇编）；设 20 万条指令 / 1.5s 上限并提示截断
- UPX 脱壳：识别到 UPX 后显示卡片 + 「UPX 脱壳」按钮 → companion 0.10.0 调本机 `upx.exe -d -o upx-unpacked.bin <file>`（白名单动作 `upx.unpack`）；魔改且可修复时按钮变为「修复 UPX 头并脱壳」：先把检测到的改名魔数 / 节名改回 `UPX!` / `UPX0–UPX2`（修复副本验证为可识别标准 UPX 后才发送），再调 `upx -d`；产物自动载入逆向页并标出原入口点 OEP，同时送往分析台继续分析；失败原样显示 UPX stderr（`NotPackedException` / `CantUnpackException` 魔改中文提示）；未连 companion 时给出手动命令
- 脱壳导出（给 IDA）：工具栏「导出当前文件」可把当前载入的字节原样下载；脱壳成功后按钮变为高亮的「导出脱壳文件（给 IDA）」，点击把解壳产物保存到本机（文件名如 `unpacked-原文件名.exe`，没有扩展名的 PE 自动补 `.exe`），可直接拖进 IDA / Ghidra 分析
- 静态校验循环自动求解：自动识别「逐字节读输入 → 加减/异或常量或再异或循环密钥 → 与静态表第 i 项比较」的校验循环，反推输入并用 flag 模板校验；结果卡片显示表地址 / 循环项数 / 变换 / 密钥，循环上限少于表长时自动用表里下一项补齐完整 flag（如缺 `}`）；可复制 flag 或一键「去求解台」继续
- 联动：分析台的 PE / ELF / Mach-O 发现带「逆向分析」按钮；只做静态分析，不运行样本（求解台的「运行计算」才会执行，见下）
- 边界：不做伪代码反编译、ARM/ARM64 反汇编、.NET/APK/DEX 反编译；反汇编是常用指令子集（非全指令集）；引用查找为线性扫描，可能有数据/指令混排误判；自动校验循环只覆盖经典逐字节查表模式；改名型魔改 UPX 可自动修复，其它魔改只识别提示

**求解台（「求解台」页）**
- 输入：使用当前分析文件 / 选择文件（≤64MB）/ 直接粘贴文本；二进制文件直接按字节处理；`Ctrl+Enter` 一键求解
- 一键求解：查找 flag（侧栏 flag 模板 + 可选「额外匹配任意 前缀{...}」）→ 自动解码 → 自动解密；flag 汇总带来源（文本 / 原始字节 / UTF-16LE / 逆序 / 分析台 / 解码 / 解密 / 校验循环 / 运行输出 / 算式），一键复制
- 自动解码：复用编码爆破（Base16/32/36/45/58/62/64/85/91/92/100、Hex、URL、HTML、Unicode、QP、UU、ROT13/47、Atbash、摩斯、培根、A1Z26、常见换表 Base + 多层链），候选按可读性 + flag 命中排序；点候选可把它载入输入继续求解；二进制输入先从可读串提取（前 8MB，解码文本上限 64KB）
- 自动解密：XOR 单字节 / 重复密钥（文本、Hex、Base64、原始字节自动当作候选输入）、古典密码（凯撒 / 仿射 / 栅栏 / 维吉尼亚 / 单表替换）、OpenSSL enc `Salted__`（旧版 MD5/1 与新版 PBKDF2-SHA256/10000 · AES-256-CBC；旧版另试 AES-128-CBC；口令候选按 分析线索 → 自定义字典 → 内置弱口令 顺序去重，最多 1000 个，命中 flag 即停）
- 静态校验循环自动求解：同逆向页；识别到的校验循环在「解码结果」里以卡片展示并进入 flag 汇总
- 运行计算：
  - **JS 片段**：离线 Worker 内执行，5 秒超时自动终止；可用 `console.log / print`，变量 `input`（当前输入文本）、`bytes`（当前输入字节，≤4MB）、`name`；`eval` 取最后表达式值，含 `await` / `return` 的片段走 async 回退
  - **Python 片段**：经 companion 0.10.0 在本机 `python -I -u snippet.py` 执行；`print()` 输出；cwd 里有输入文件（当前输入），`sys.stdin.read()` 也是输入文本
  - **运行题目文件**：经 companion 0.10.0 在本机执行 `.py / .js / .sh / .bat / .cmd / .exe / .ps1`（按扩展名选解释器；产物可下载 / 直接分析）——**会真实运行，只用于可信的本地赛题**
  - **算式 / 哈希**：BigInt 精确运算 `+ - * / % ** << >> & | ^ ~ ( )`，函数 `pow(a,b[,m])`、`gcd`、`mod`、`abs`、`min`、`max`，`pow(a,-1,m)` 模逆；输出 10/16/2/8 进制与可读 ASCII（可直接把 hex 算成 flag）；哈希 MD5 / SHA-1 / SHA-256 / SHA-512
- 运行输出自动搜 flag，可「输出作为新输入」或「对输出重新一键求解」；companion 产物可下载 / 直接分析
- 边界：JS 片段在 Worker 内执行（不能访问 DOM），不是网络沙箱；Python / 题目文件运行会真实执行本机代码（companion 仍只回环 + token）；解码 / 解密是启发式尝试，可能给出多个候选；原始 AES-GCM/CBC/CTR 仍需到「加密 / 解密」页手动填密钥；自动校验循环只覆盖经典逐字节查表模式

**Web 扫描（走本机 companion）**
- 新顶层「Web 扫描」页，两个子页：目录扫描（dirsearch 式）与端口扫描；任务跑在 companion 里，页面轮询进度、随时可停
- 目录扫描：目标 URL、字典三档（常用 = 内置 377 条 / 全部 = 运行时读本机 dirsearch 的 `db/dicc.txt` / 自定义 = 粘贴或上传 `.txt`）、附加后缀（给无后缀路径追加；字典里的 `%EXT%` 占位按 dirsearch 语义替换）、线程（默认 20）、超时（默认 5s）、软 404 基准过滤；结果列状态码 / 长度 / 耗时 / Location；404 与等于基准的软 404 不计
- 端口扫描：主机（先解析，优先 IPv4）、端口预设（常用 80 个 / 1–1024 / 1–65535 / 自定义 `80,443,8000-8100`）、线程（默认 200）、超时（默认 1s）；TCP connect，开放端口给服务名与 banner（读 256 字节）
- companion 新增 `/api/scan/start|status|stop`；`/api/status` 增加 `scan` 信息（常用端口、字典可用性）

## 使用注意

- **flag 格式**：默认只认 `flag{...}` / `ctf{...}` 这类「前缀{正文}」写法；换赛场时在侧栏改模板，`{}` 代表正文（ctfshow 的 PNG 隐写赛就填 `#{}#`）。设置存 localStorage，刷新后保留；自定义格式因为噪声大，只在我们自己解出来的上下文里认。
- **只读**：分析过程不修改输入文件；修复是生成新副本。
- **不上传**：分析全部在浏览器本地完成。
- **Web 扫描要联网**：只有「Web 扫描」页会主动发包，而且必须启动 companion；网页本体仍是零网络。只对已授权的目标（CTF / 本地靶场）使用。
- **不支持**：JPEG DCT 隐写（steghide/outguess/F5）、ZIP 传统加密以外的口令爆破（WinZip AES / RAR / 7z；ZIP ZipCrypto 的字典 / 暴力 / 掩码已内置）、WebP 像素解码（TIFF 基线像素已支持）、GIF 帧按处置/透明规则合成（逐帧解码已支持）、超大文件（默认像素上限 6M，可调到 20M）。
- **压缩包破解**：密码校验只支持 ZipCrypto（method 0/8/14）；伪加密、AES、RAR、7z 见「压缩包破解」章节。ZipCrypto 速度以实测为准（界面按实时速率显示 ETA）；字典大文件由 companion 按行截取，不会整文件读入 140MB 的 `dict.txt`。
- **逆向分析**：只做静态结构解析 + x86/x64 常用指令子集反汇编 + 引用查找；不反编译伪代码、不做 ARM/ARM64、.NET/APK；反汇编遇到未支持指令显示 `db 0x..`。UPX 一键脱壳需 companion 0.10.0+ 与本机 `upx.exe`（自动找 PATH / `MDZ_UPX` / companion 同目录 / 同级 `upx` / 本机 `tools/RE/upx-*/upx.exe`）；改名型魔改 UPX（如 `HZN!` / `HZN0–HZN2`）可自动修复后脱壳，其它魔改只识别提示，标准 `upx -d` 会失败。
- **求解台**：flag 查找默认走侧栏模板，勾选「额外匹配任意 前缀{...}」会额外标出疑似（虚线框）；通用匹配要求正文为字母数字/下划线/连字符（≥4 字节）并带词边界。JS 片段不是网络/安全沙箱；Python 与题目文件运行会真实执行——只运行可信的本地赛题。OpenSSL enc 自动解密覆盖旧版 MD5/1 与新版 PBKDF2-SHA256/10000 AES-256-CBC（旧版另试 128），其它参数请到「加密 / 解密」页手动填。
- 双图对比要求两张图尺寸完全一致；不一致只给提示，不自动裁剪。对比按 8-bit 通道计算，16-bit 图只看低字节。
- 宽或高为 0 的图会被拒绝解码/跳过渲染，不会拖垮整批分析。
- companion 是可选组件：不启动时 HTML 不会发起任何网络请求；启动后页面只会连接本机回环地址，token 必填。
- 单次上传上限 32MB（浏览器侧）；companion 单次工具超时 60 秒、单次输出/产物有上限。
- 批量最多 50 个文件，所有结果都留在内存里；一次拖入很多大图会明显吃内存。
- 音频解码最多 500 万帧、LSB 扫描前 400 万采样（超过会在发现里提示）；频谱图按 1024 帧上限抽样。
- pcap 默认最多 10 万包、单流 8MB、产物 128 个/32MB；IPv6 分片暂不重组，ID3 加密帧不解码（压缩帧会尝试 inflate）。
- LSB 扫描有误报，结果按分数排序；低分候选请结合位平面人工确认。
- 16-bit PNG 的高字节平面会以 `Rhi/Ghi/Bhi` 参与扫描与查看；低字节仍是 `R/G/B`。
- 递归默认深度 3；因深度被丢弃的产物会计数并在发现里提示，不静默截断。
- PNG 修复副本会保留 IEND 之后的原始载荷（不会把尾挂数据修没）。
- 一维条码只处理正拍/扫描件（水平或竖直 90°），倾斜、透视、严重模糊的读不出。

## 外部工具桥（可选）

需要 Python 3.10+（本机 3.14 验证）。

**一键启动（推荐）**：双击 `start-companion.bat`（**全程无控制台窗口**，它会用 `launch-hidden.vbs` 把自己重新拉起来并隐藏；输出写进 `companion.log`）。它会

1. 首次运行时生成 `companion-token.txt`（之后每次复用同一个 token）
2. 把 token 复制到剪贴板（备用）
3. 把 `..\` 和 `..\steghide\` 加到 PATH（bkcrack / steghide 就放在工具目录旁边）
4. 用 `#t=<token>` 片段打开 `misc-dashouzi.html` —— 页面自动填入并自动连接（必须用 `file:///` URL，裸路径带 `#` 会被 `start` 当成文件名）
5. 启动 companion 监听 `127.0.0.1:8765`

**不用手动粘贴**：token 走 URL 片段，不经过网络、不进任何日志，页面读到后立刻用 `history.replaceState` 从地址栏抹掉；同时写入 localStorage，下次直接刷新也能自动带上。页面若抢在 companion 启动之前，会自动重试最多 6 次（约 3 秒）。

**服务跟着页面走**：页面每 20 秒发一次心跳（后台标签页被浏览器节流到约 1 次/分也够用），关闭页面时发 `POST /api/bye` 让 companion **立刻退出**；万一 bye 没发出去，`--exit-when-idle 120` 的空闲看门狗会在 120 秒后收摊，不会留下孤儿进程。

```bash
# 手动启动（等价）
python companion.py                     # 每次随机 token
python companion.py --token-file companion-token.txt   # token 存文件，跨次稳定
python companion.py --port 8765 --token "<随机长串>"
python companion.py --fake-tools        # 没装外部工具时用假实现验证 UI
```

页面里打开「外部工具」，填 URL（默认 `http://127.0.0.1:8765`）和 token，点「连接」即可。工具缺失会标红并禁用对应动作；没有 companion 时可以直接复制手动命令。

**所有外部动作都是手动按钮触发**——分析一个文件本身不会发起任何 companion 请求，只有点具体动作按钮才会调用。

**Web 扫描**也用同一个 companion：在「Web 扫描」页填 URL / token 连接后即可扫描（与「外部工具」共用同一份 localStorage 连接参数）。扫描端点 `/api/scan/*` 走独立的任务线程，不占外部工具的 `run_lock`；最多同时跑 4 个扫描，最近 12 个任务留档。

**压缩包破解**的本机 ARCHPR 字典也用同一个 companion（0.8.0）：`/api/wordlists` 列出 `ARCHPR/` 下白名单里的字典文件，`/api/wordlist?name=<id>&limit=<n>` 流式按行读取（默认 600000 行、上限 1,000,000）。字典目录默认找 `companion.py` 同级的 `../ARCHPR`，可用环境变量 `MDZ_ARCHPR_DIR` 指定；字典内容运行时读取、不落盘、不复制进仓库。未连 companion 时仍可粘贴 / 上传字典文件。

**逆向分析的 UPX 脱壳**（companion 0.9.0+，当前 0.10.0）：工具 `upx` 与动作 `upx.unpack`（`upx -d -o upx-unpacked.bin <file>`，产物经临时目录回传）。`upx.exe` 查找顺序：`MDZ_UPX` 环境变量 → PATH → companion 同目录 / 同级 `upx/` / 上一级 → 本机 `tools/RE/upx-*/upx.exe`（含 `UPX脱壳工具` 子目录）。网页端「逆向分析」页的 UPX 卡片一键调用（魔改可修复时先自动改回 `UPX!` / `UPX0–2`）；外部工具面板里也能手动运行该动作。

**求解台的运行计算**（companion 0.10.0）：新增两个 internal 动作（不在「外部工具」面板列出，只由求解台按钮调用）——`run.python`（`fields.code` 为代码，上传的 data 作为 cwd 输入文件，`stdin_b64` 进 stdin，`sys.executable -I -u snippet.py`）与 `run.file`（按扩展名用 python / node / sh / cmd / PowerShell 运行上传文件本身）。输出上限 4MB、stderr 1MB，单次超时按 companion 设置（默认 60s，超时杀进程树并清理临时目录），运行中新建的文件作为产物回传。**这两个动作会真实执行本机代码 / 文件**——companion 仍只监听回环并校验 token，请只对可信的本地赛题使用。

安全边界：

- 只允许监听回环地址；传 `0.0.0.0` 会拒绝启动。
- 每次请求校验 `X-MDZ-Token`；token 至少 8 字符，默认随机生成。不要复用公开示例 token。
- CORS 只回显 `file://`（Origin `null`）或本机 `localhost/127.0.0.1` 页面；其他网站无法在浏览器里驱动工具。
- 只执行预定义动作，文件名先净化，参数用列表传递，不走 shell（`run.file` 的 `.bat/.cmd` 走 `cmd.exe /c`）。`run.python` / `run.file` 是有意提供的本机代码执行入口，只由求解台调用。
- 文件写入临时目录，工具结束即清理；单次上传 32MB、工具超时 60s、输出/产物有上限。
- 口令不会回显在命令展示里（显示为 `<PASSWORD>`）。

支持的编排动作：

| 工具 | 动作 |
|---|---|
| zsteg | 全扫、按表达式提取（RGB/BGR/RGBA、LSB/MSB、bit1/bit2） |
| binwalk | 签名扫描、自动提取（产物可递归分析） |
| exiftool | 全部元数据、缩略图/预览图 |
| steghide | 查看信息、带口令提取 |
| bkcrack | 列出 ZIP 条目（已知明文攻击用面板里的手动命令模板） |
| zbarimg | 二维码/条码（工具内已内置，仅作备用） |
| upx | 脱壳（`upx.unpack`，逆向页一键；魔改可修复时自动修复头） |

## 开发

```bash
# 构建单文件（会同时生成 tests/fixtures）
python build.py

# 发布版：不内联壁纸（仓库里的成品就是这个）
python build.py --no-bg

# 回归测试（单元向量 + 148 个 fixture + 真实样本 + fuzz + 修复 + 音频/pcap/条码 + 对比/报告/递归树 + ZIP 口令破解 + 逆向分析 + 求解台）
node tests/run.js

# 浏览器自检（file://）
msedge --headless=new --dump-dom "file:///.../misc-dashouzi.html?selftest=1"

# 浏览器冒烟（需要 Edge；验证自检、上传、位平面缩放、批量、双图对比、零尺寸、50 文件上限、Worker）
node tests/cdp-smoke.js

# 外部工具桥 + Web 扫描 + 本机 ARCHPR 字典 + 运行 Python/文件：单元 / HTTP / 真实 exiftool 测试
python -m unittest tests.test_companion -v
```

想在本机用带壁纸的版本：把参考图放到 `.scratch/atri-bg.jpg`，跑不带 `--no-bg` 的 `python build.py`。
**壁纸是本地素材，不要连同成品一起上传或对外分发。**

源码按加载顺序拆分，`build.py` 负责内联（模块清单的唯一真理源是 `build.py` 的 `CORE_MODULES`，构建时导出 `tests/modules.json`）：

```
src/00-util.js      哈希、魔数、Finding/Artifact 数据结构
src/10-inflate.js   CRC32/Adler32/自带 DEFLATE（精确 consumed）
src/12-encode.js    编码侦探与解码链
src/13-lzma.js      LZMA 单独格式解压（纯 JS）
src/14-qr.js        二维码解码
src/15-bar.js       EAN-13 / EAN-8 / Code128 / Code39
src/16-rsa.js       RSA 工具箱：BigInt 数学、攻击、PEM/DER
src/17-quadgrams.js 四字母组频率表（生成产物，tools/gen-quadgrams.py）
src/18-classic.js   英文适应度与古典自动求解
src/19-xor.js       XOR 自动破解
src/20-png.js       PNG chunk/解码/尺寸恢复/修复/审计
src/30-jpeg.js      JPEG 段/EXIF/缩略图/审计
src/40-bmp.js       BMP 头/夹缝/像素解码
src/50-formats.js   GIF/ICO/SVG/ZIP/TIFF/WebP/TGA/PSD/PCX
src/52-carrier.js   字体 / SQLite 行 / Git / Java class / ELF / PE / LNK / OLE 审计
src/53-pdf.js       PDF 结构审计
src/55-archives.js  TAR / RAR / 7Z / bzip2 / ISO / MP4
src/56-zipcrack.js  ZipCrypto 口令破解：候选空间（字典/暴力/掩码）、校验与确认、伪加密修复
src/57-re.js       逆向分析：PE/ELF/Mach-O 解析、UPX 识别（含魔改检测/修复）、x86/x64 反汇编与引用查找
src/58-solver.js   求解台：flag 搜索、自动解码/解密（XOR·古典·OpenSSL enc）、算式/哈希、校验循环反推
src/60-scan.js      位平面/LSB 扫描与打分、渲染
src/62-audio.js     WAV/MP3/FLAC 审计、音频 LSB、Morse、DTMF、FFT 频谱
src/64-pcap.js      pcap/pcapng、TCP 重组、DNS/HTTP/USB/ICMP
src/65-diff.js      双图 XOR/绝对差/差值
src/66-spectrum.js  频域审计
src/70-analyze.js   递归流水线、报告模板、批量报告
src/75-companion.js 本机工具桥客户端、手动命令
src/76-changelog.js 版本说明数据
src/78-nodes.js     节点图求值
src/80-ui.js        拖拽、结果渲染、查看器、工具面板、自检
companion.py        可选的本地工具桥（stdlib，仅回环；外部工具 + Web 扫描）
```

## 与开源工具的关系

- 位平面穷举的思路参考 [zsteg](https://github.com/zed-0xff/zsteg)，但本工具把结构审计与像素扫描放在同一条流水线里。
- PNG 修复思路与 [PCRT](https://github.com/sherlly/PCRT) 同源；本工具额外做双 zlib / `unused_data` / 多余扫描行。
- 浏览器内位平面查看参考 [StegOnline](https://github.com/Ge0rg3/StegOnline)，但本工具不依赖 Angular，单文件零依赖。
- 一站式对照可看 [AperiSolve](https://www.aperisolve.com/)，它是服务端聚合；本工具坚持本地与可定制判据。

## 已知边界

- JPEG DCT 隐写、steghide 口令爆破、ZIP 传统加密以外的口令爆破（WinZip AES / RAR / 7z）、WebP 像素解码、GIF 帧合成规则仍不做（TIFF 基线像素已支持）；GIF/APNG 只到逐帧解码。
- 压缩包破解仅覆盖 ZIP ZipCrypto；非 ASCII 口令按 UTF-8 编码；压缩方法限 0 / 8 / 14。
- 逆向分析：反汇编为 x86 / x86-64 常用指令子集（非全指令集），未知字节显示 `db`；不做反编译 / ARM / .NET / APK 反编译；引用查找为线性扫描可能误判；UPX 脱壳需 companion 0.10.0 + 本机 upx.exe；改名型魔改 UPX 可自动修复，其它魔改仅识别提示；自动校验循环只覆盖经典逐字节查表模式。
- 求解台：自动解码 / 解密是启发式候选（不是穷尽证明）；XOR 单字节需要可打印或 flag 命中才保留，重复密钥输入上限 64KB；OpenSSL enc 仅覆盖旧版 MD5/1 与新版 PBKDF2-SHA256/10000（AES-256-CBC；旧版另试 128）；原始 AES-GCM/CBC/CTR 仍需手动。JS 片段 5 秒超时、输出上限 200KB，Worker 内无 DOM；Python / 题目文件运行需 companion 0.10.0 且会真实执行，输出 4MB / 超时 60s。
- 双图对比要求同尺寸；不同尺寸只提示，不自动裁剪。
- 批量最多 50 个文件，全部结果驻留内存。
- 16-bit PNG 的 LSB 扫描按低字节/高字节拆成两个通道，报告里会显示 `R` / `Rhi`。
- 递归上限默认 64 个文件；超出会在发现里明确提示，不静默截断。
- 分数阈值是经验值，误报/漏报都可能在；报告保留原始偏移与证据，便于复核。
- 画在图里的明文（含位平面里画的字）不做 OCR：这类要看位平面查看器/图像预览自己读。
- 一维条码只处理正拍/扫描件（水平或竖直 90°），倾斜、透视、严重模糊的读不出；EAN-13/EAN-8/Code128/Code39 四种，其余码制（ITF、Codabar、PDF417 等）不做。
- Crypto：RSA 不做 Coppersmith/LLL、加密 PEM、DSA/ECC；PRNG 恢复（LCG/MT19937）与哈希长度扩展未做。分解类攻击受迭代上限约束（rho ≤ 200000 步、p−1 B = 10000、Fermat ≤ 100000 步），超出会在尝试里明确标失败。

## 版本

v1.7.1（2026-12-29）— ZIP 掩码增强：`?` 现在是占位符，输入 `????` 会在下方为每位各生成一个类型下拉（数字 / 小写 / 大写 / 符号 / 可打印 ASCII / `?h` / `?H` / 自定义 `?1–?4` / 字面 `?`），并提供「全部设为」；单独的 `?d` 等显式写法与反斜杠转义（`\?`、`\\`）仍可用；掩码区新增首尾候选预览、自定义字符集去重提示，错误信息精确到字符位置；ZipCrypto 密钥递推改为直接查 CRC 表并加入 ASCII 单字节快路径（Node 单线程基准约 10 → 13 M/s），破解语义不变。Node 回归 787 项通过，浏览器自检新增 `???? + ?h 类型 → 1234` 用例（共 190 项）。

v1.7.0（2026-12-25）— 求解台 + 静态自动化：新顶层「求解台」页（一键求解：flag 查找（模板 + 任意 前缀{...}、字节/UTF-16LE/逆序）+ 自动解码 + 自动解密（XOR 单字节/重复密钥、凯撒/仿射/栅栏/维吉尼亚/单表替换、OpenSSL enc Salted__ 旧版 MD5 与 PBKDF2-SHA256/10000））；运行计算（JS Worker 片段、companion 0.10.0 本机 Python 片段与题目文件运行、BigInt 算式/模幂/模逆与 MD5/SHA 哈希）；静态校验循环自动求解 + 逆向页魔改 UPX（HZN 等改名魔数/节名）自动修复并脱壳；脱壳产物一键导出给 IDA；companion 0.10.0 新增 internal 动作 run.python / run.file。Node 回归 767 项（148 fixture），companion 单测 42 项，浏览器自检 189 项，Edge CDP 冒烟（含求解台全流程 / 魔改 UPX 修复 / 真校验循环 / 脱壳导出）通过；真链路 E2E（真 companion + 本机 upx 5.0.0 + 学校静态作业，含真浏览器下载校验）通过。

v1.6.0（2026-12-25）— 逆向分析：新顶层「逆向分析」页（PE / ELF / Mach-O 结构解析 + 导入导出 + 熵/overlay/字符串 + 壳与编译器指纹；x86/x86-64 常用指令子集反汇编 + 字符串/导入引用查找）；UPX 识别 + 一键脱壳（companion 0.9.0 调本机 upx.exe -d，产物自动回载与送分析台、标出 OEP；失败显示 UPX 报错与魔改提示）；分析台 PE/ELF/Mach-O 发现带「逆向分析」入口。Node 回归 705 项（145 fixture），companion 单测 38 项，浏览器自检 181 项，Edge CDP 冒烟（含「在分析台进入逆向分析」全流程与桩 UPX 脱壳）通过；真链路 E2E（真 companion + 本机 upx 5.0.0）通过。

v1.5.0（2026-12-23）— 压缩包破解：新顶层「压缩包破解」页，纯浏览器 ZipCrypto 字典 / 暴力 / 掩码（多 Worker、进度与 ETA、停止、主线程回退）；字典四来源（上传/粘贴、内置弱口令、分析线索、本机 ARCHPR 字典经 companion 0.8.0 按行读取）；命中后解密提取并可继续分析；伪加密检测与一键修复；分析台加密 ZIP 发现带「去爆破」入口。Node 回归 661 项（140 fixture），companion 单测 36 项，浏览器自检 173 项，Edge CDP 冒烟（含真 Worker 与主线程回退）通过。

v1.4.0（2026-12-23）— Web 扫描：新顶层「Web 扫描」页（目录扫描 + 端口扫描，走本机 companion 的 /api/scan/start|status|stop，带进度与停止）；字典三档（常用内置 / 全部读本机 dirsearch 字典 / 自定义粘贴或上传）；软 404 基准过滤、附加后缀、服务名与 banner。companion 单测 34 项，Node 回归 622 项，浏览器自检 167 项，Edge CDP 冒烟通过。

v1.3.0（2026-12-23）— Crypto 工具箱：新增「Crypto 求解」模式（RSA 工具箱自动攻击 + 多组共模 / 广播 / 共享素因子 + PEM 解析；古典求解：维吉尼亚自动、单表替换爬山、凯撒 / 仿射 / 栅栏穷举；XOR 破解：单字节 / 重复密钥 / crib-drag）；「加密 / 解密」新增 Beaufort、自动密钥（Autokey）、希尔 3×3。Node 回归 618 项，浏览器自检 167 项，Edge CDP 冒烟通过。

v1.2.1（2026-11-29）— v1.2 补充。增加 GCM 独立 Tag、OpenSSL enc PBKDF2 口令模式、列置换、Playfair、希尔和字母统计；可跳偏移、搜索和切片的 Hex 查看器接入分析分支；频谱和编码爆破迁入 Worker，LSB 复用像素缓冲；Worker 不可用时新工具回退主线程，Hex 续搜不再重复命中唯一匹配，古典密码标注非字母处理方式。Node 回归 553 项，浏览器自检 157 项，Edge CDP 冒烟通过。

v1.2.0（2026-11-29）— 位平面查看器增加 R/G/B/A 手选组合、预览和导出，产物可下载并直接分析，节点编辑器可在原文件与各分析分支间切换。工具箱增加古典密码、字节 XOR 与 AES-GCM/CBC/CTR，补齐透明像素 RGB 预览与双声道 WAV XY 示波器。Node 回归 541 项，浏览器自检 155 项，Edge CDP 冒烟通过。

v1.1.0（2026-11-19）— 编码工具箱独立页（CyberChef 式双向编解码、冷门 Base 16/36/45/58Check/85(IPv6)/Z85/92/100、自定义 Base 字母表、编码爆破与多层自动链）；新格式 PSD/SQLite 行/Git 对象与 packfile（OFS+REF delta）/FLAC/ISO9660/MP4/Java class/PCX/TIFF 像素/PDF LZW；7Z LZMA/LZMA2 成员解压（Delta/x86 BCJ、压缩头）；XZ·LZMA2（多块、连接流、Delta、x86 BCJ、CRC32/CRC64/SHA-256、尾部附加）；Mach-O（大小端、fat_arch_64、段/节、overlay）；Unicode Tag/变体选择符隐写。Node 回归 522 项（132 fixture）、浏览器自检 150 项、CDP 冒烟全绿。
v1.0.0（2026-11-10）— 首个正式版，功能冻结。相比 v0.17.0 没有功能变化：去掉 ATRI 壁纸（发布版不内联第三方图片）、补 LICENSE、整理文档。Node 回归 296 项、浏览器自检 96 项、CDP 冒烟全绿。
v0.17.0（2026-11-10）— 分析搬进 Web Worker（大文件不再冻住界面，可随时取消，建不起来自动退回主线程）；批量分析同样走 Worker；批量导出认报告模板；批量失败原因直接列出来；复制/下载失败会提示；PDF 增量更新改为取最后一份对象。Node 回归 296 项、浏览器自检 96 项、CDP 冒烟（含 Worker 断言）全绿。
v0.16.0（2026-11-10）— 四维审查（4 镜头初审 + 交叉对抗复核，47 条 → 确认 29）后的修复：两个死循环（7Z kName 长度、ID3 加密帧位置）、大文件后半段的压缩流不再被命中数预算饿死、已知格式解析失败退到通用兜底、PDF ASCII85 的 `<` 被当前缀删掉、音频/图像去重只看前缀、PNG 尺寸炸弹、GIF 帧数上限、WAV 整块复制、ascii/strings 逐字符拼串（50MB 文本 2.3 秒 + 1.6GB → 11 毫秒）。模块清单与版本号收敛到单一真理源并在构建时注入。Node 回归 294 项、浏览器自检 96 项、CDP 冒烟全绿。
v0.15.0（2026-11-10）— 一维条码（EAN-13/EAN-8/Code128/Code39，扫描线游程解码，横向竖向都试，靠校验位/mod-103/起止星号压误报）、PCAP 的 HTTP 对象提取（Content-Length / chunked / multipart 都切成独立产物）、编码链解出二进制时切成产物并继续递归。Node 回归 281 项、浏览器自检 96 项、CDP 冒烟全绿。
v0.14.0（2026-11-10）— 内嵌容器雕刻（zip/png/jpeg 切出来递归）、USB HID 键盘流量、ICMP 载荷、PDF predictor 图片、MP3 浏览器解码 PCM 后的波形/频谱；修 LSB 只打分前 4KB、设置改了不重算、拖放丢会话。Node 回归 263 项、浏览器自检 93 项、CDP 冒烟（含 MP3 频谱 253×512）全绿。
v0.13.0（2026-11-10）— 新格式：TAR（成员遍历+提取+递归）、PDF（对象/增量更新/内嵌文件/图片/JS）、RAR（RAR4/RAR5 文件表+stored 提取+加密检测）、7Z（未压缩文件表）、MP3（帧表/Xing/LAME/帧头比特信道）。Node 回归 256 项、浏览器自检 90 项、CDP 冒烟全绿。
v0.12.1（2026-11-10）— 九路审计后的第一批修复：默认扫描补 MSB（bit7）；ZIP 注释/空 ZIP/中央目录（数据描述符、method 14 LZMA）；零宽字符隐写；中文文本不再误判；gzip/zlib 校验失败保留明文；LZMA 启发式在 PE/字体上不再刷屏（notepad.exe 151→0、arial.ttf 67→0）。Node 回归 239 项、浏览器自检 85 项、CDP 冒烟全绿。
v0.12.0（2026-11-10）— 文件头修复 + 版本说明页：魔数首字节被删（或前几字节、整个 PNG 签名被删）也能认出原格式并一键补齐；开头多出字节也能识别并裁掉；发现卡片新增通用的「修复并分析」动作；顶栏加「版本说明」独立页面。Node 回归 235 项、浏览器自检 81 项、CDP 冒烟全绿。
v0.11.0（2026-11-09）— 不依赖 companion 的内置能力 + 当前图像预览：纯 JS 的 LZMA 单独格式解压与二维码识别；右栏常驻「当前图像」，改宽高/改节点参数时实时重画。手动命令面板标注了哪些能力已内置。Node 回归 221 项、浏览器自检 77 项、CDP 冒烟全绿。
v0.10.0（2026-11-09）— 尺寸反推与一键修复：BMP 按像素区长度反推宽高；JPEG 按 DRI 重启间隔的 MCU 总数分解宽高；GIF 检出 LZW 超出声明高度的「多余行」并按完整帧修复；PNG/BMP/JPEG/GIF 修复后自动下载并直接重新分析。CTFshow misc24–35 十二题回放全部通过。Node 回归 212 项、浏览器自检 75 项、CDP 冒烟全绿。
v0.9.0（2026-11-09）— 节点编辑器 + 校验工坊：Blender 式图像节点图（15 种节点、拖拽连线、输出 PNG/BMP）；合并 CRC_CHECK 的 PNG CRC 表/修复/自定义宽高与 JPEG 熵数据 MCU 自检；CRC32 计算与短串反查；BMP 文件头/调色板/自定义宽高/24-bit 导出；GIF 逐帧表；频谱图下载。
v0.8.0（2026-11-01）— 画字检测 / 频域 / 编码链 / 新载体：位平面画字自动定位并裁剪成图、2D FFT 幅度谱与峰值、hex·b64·b32·a85·b91·uu·url·html 自动解码链、字体/SQLite/ELF/PE 审计。
v0.7.0（2026-10-29）— PNG 隐写实战补齐：flag 格式可配；CRC 字段 ASCII 拼读、伪 chunk（`tXEt`）点名、元数据 hex/base58/base64 二次解码、LSB 通道序补 A 打头四位序与多位组合。验收用 ctfshow《One PieNG》18 flag 真题回放，见 VERIFICATION.md。
v0.6.0（2026-10-28）— LZMA 与部署：识别无魔数的 LZMA 单独格式（与 binwalk 同判据）；companion 新增内置 `lzma.decompress`；`start-companion.bat` 一键无窗口启动、token 走 URL 片段、服务随页面退出。
v0.5.1（2026-10-27）— UI：ATRI · 海边的旧校舍。浅色纸面 + ATRI 红 + 海玻璃青；功能不变。
v0.5.0（2026-10-27）— 相邻载体：WAV PCM/LSB/波形/频谱/Morse、MP3 ID3v2/ID3v1/APIC、PCAP/PCAPNG/TCP 重组/DNS/HTTP/TTL。
v0.4.0（2026-10-27）— 外部工具编排：可选本地 companion（zsteg/binwalk/exiftool/steghide/bkcrack），token + 回环地址 + 动作白名单。
v0.3.0（2026-10-27）— 分析与交互：批量分析、递归树、双图对比、位平面缩放平移与像素读数、报告模板。

## 贡献者

- [Cola-Ca0](https://github.com/Cola-Ca0) — 作者与维护者
- [YMs0ra](https://github.com/YMs0ra) — PR #1：ZIP 掩码占位符类型选择器、`?h` / `?H` 十六进制字符集与更快的 ZipCrypto 密钥递推（v1.7.1）

## 许可证

MIT
