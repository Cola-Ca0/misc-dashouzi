# misc大手子 v1.4.0 — Web 扫描（目录扫描 + 端口扫描）设计

日期：2026-12-23
状态：已确认（「本机 dirsearch 字典」选定）

## 目标

给 misc大手子 加一个「Web 扫描」顶层页：目录扫描（dirsearch 式）+ 端口扫描。
网页本体保持零网络；扫描全部由本机 companion.py 执行（回环 + token），页面轮询进度、可随时停止。

## 形态

- 新顶层标签：`分析台 | 编码工具 | 节点编辑器 | Web 扫描 | 版本说明`。
- 两个子页：**目录扫描** / **端口扫描**。
- companion 新增 3 个端点：`POST /api/scan/start`、`GET /api/scan/status?id=`、`POST /api/scan/stop`；
  独立任务线程，不占外部工具的 `run_lock`；最多同时 4 个扫描，留档最近 12 个。
- `/api/status` 增加 `scan`：常用端口表、常用字典条数、全部字典（本机 dirsearch 的 db/dicc.txt）是否找到与条数。

## 目录扫描（dirsearch 式）

- 输入：目标 URL（无 scheme 自动补 http://）、字典（三档）、附加后缀（可选）、线程（默认 20，≤ 64）、
  超时（默认 5s）、过滤软 404（开关）。
- 字典三档：
  - 常用 = 内置 `COMMON_PATHS`（~377 条常见路径，自写）；
  - 全部 = 运行时读本机 dirsearch 的 `db/dicc.txt`（约 9680 条；不把 GPL 字典复制进 MIT 仓库）；
    找不到时报错并提示改用自定义字典；
  - 自定义 = 文本框粘贴或上传 .txt（按行，跳过空行 / # 注释），经 start 请求的 `customDict` 传入。
- 附加后缀：只给「末段没有点、不以 / 结尾」的单词追加 `.ext`（与字典条目去重）。
- 软 404：先请求随机不存在路径当基准（status/length 记进 `extra.baseline`）；
  结果里跳过 404，以及「与基准同 status 同 length」的条目（过滤开启时）。
- 结果：`{path, code, size, ms, location}`，结束时按 (code, path) 排序；UI 显示进度 (done/total) 与命中数。
- 实现：`urllib` opener（禁止自动跳转、HTTPS 不校验证书），线程队列 worker，`Connection: close`。

## 端口扫描

- 输入：主机（`getaddrinfo` 解析，优先 IPv4）、端口预设（`common` = 80 个常用端口 / `1-1024` / `1-65535` /
  `custom` 如 `80,443,8000-8100`）、线程（默认 200，≤ 500）、超时（默认 1s，0.1–10）。
- 实现：`socket.connect_ex`；开放端口再 `recv(256)` 抓 banner（超时 ≤ 0.8s）；服务名来自内置表 + `getservbyport`。
- 结果：`{port, service, banner}`，按端口排序；`extra.address` 为解析出的地址。

## 字典可用性

- 查找顺序：`~/dirsearch/db/dicc.txt`、`%LOCALAPPDATA%/Programs/Python/Python*/Lib/site-packages/dirsearch/db/dicc.txt`、
  `/usr/{lib,local/lib,share}/...`、`/opt/...`、`sys.path` 各条目下的 `dirsearch/db/dicc.txt`。
- 读取按 mtime 缓存条数。

## 安全边界

- 仅回环监听 + token 鉴权（沿用）；扫描端点同样校验 `X-MDZ-Token`。
- 参数校验前置（start 时立刻 400）：kind、host、端口格式（1–65535）、URL scheme、字典非空。
- 页面提示「只扫描你拥有授权的目标（CTF / 本地靶场）」。
- 限制：同时 4 个扫描；字典展开后 ≤ 200000 条；单次扫描可随时 stop（取消标志，worker 在任务间检查）。

## 测试

- `tests/test_companion.py`：`parse_port_spec` / `resolve_scan_ports` / 常用字典 / 自定义+后缀 /
  HTTP 目录扫描（本地测试站点：200/403/302、软 404 过滤开关）、端口扫描（本地监听端口）、停止、坏请求（400/401/404）。
- `tests/cdp-smoke.js`：Web 标签存在、子页切换、字典自定义区显示、未连 companion 时点开始有提示。
- 手写 E2E（`.scratch/web-e2e.js`，不入库）：本地静态站 + 真 companion + Edge CDP 走通目录扫描与端口扫描。

## 不做（v1.4）

- 不做 SYN 扫描 / 服务指纹 / 插件脚本；不做 POST 目录扫描 / 自定义 Header（只留 Cookie 字段在服务端，默认空）；
- 不做递归目录爬取 / 结果导出（目前结果表 + 进度 + 停止）。
