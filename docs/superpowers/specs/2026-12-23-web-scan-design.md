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

## 实现后对抗审查的修正（2026-12-23）

v1.4 落地后跑了 4 路只读审查 + 2 路对抗复核（42 条，39 确认 / 3 部分确认），已修：

- 目录扫描显式 `ProxyHandler({})`：不再走环境变量/注册表代理（本机 `HTTP_PROXY` 指向死端口时外部目标会全部「连不上」，路径也会泄给代理）。
- 目标 URL 校验：拒绝 `?query` / `#fragment` / `user:pass@` / 非法端口；路径段按 UTF-8 百分号编码（原先拼在 query 里或非 ASCII 报 UnicodeEncodeError）。
- 字典：`%EXT%` 占位按 dirsearch 语义展开（无扩展名时跳过该行）；附加后缀只追加到路径段（不污染 `?` / `#` 之后）；自定义/全部字典按去前导斜杠去重；自定义文本 ≤ 8MB、输入行与展开结果 ≤ 200000 条、后缀 ≤ 50 个且每个 ≤ 20 字符（预算在展开循环内检查）；解析只做一次，结果挂到 `ScanJob.prepared`，完成即释放；`job.params` 只留白名单字段。
- 响应体：有 `Content-Length` 直接用且不读 body；404 不为基准时不读 body；无长度头时最多读 `cap + 1` 字节判截断（`exact`），截断的长度不再参与软 404 等长过滤，结果带 `truncated: true`。
- 扫描任务：结果列表保留前 5000 条（`hits` 记总数、`truncated` 标记）；`socket()` 放进 try 并把完整 sockaddr（含 IPv6 scopeid）传给 `connect_ex`；worker 异常计入 `extra.errors`，`done < total` 且未取消视为 error；部分线程启动失败会取消并 join 已启动线程；4 并发检查提前到解析前并在线程启动失败时回滚槽位；`timeout: 0` 夹到下限而不是回落默认值。
- 端口/分数字符串解析：`8000 - 8100`、制表符/换行分隔可解析；只认 ASCII 数字（拒绝 `_`、`+`、全角数字）。
- UI：轮询改串行 `setTimeout` 链并固化启动时凭据（慢响应不再覆盖终态、扫描中改 token 不影响在跑任务）；查询失败有限重试并保留停止入口；停止中提示不被轮询覆盖；Web 扫描与分析台共用连接状态双向同步（连接/断开/切页都刷新两套 DOM）；连接进行中提交不再误报；自定义字典可重选同一文件、读取中禁止提交；`.cp-dot` 改为 `inline-block`；端口超时输入 `min=0.1 step=0.1`；目录扫描运行中显示命中数；补无障碍标签（自定义端口输入框、两个 progress）。
- 测试：companion 增到 34 项（302 不跟随 + Location + Cookie、%EXT%/查询/去重、full 字典行为与 mtime 缓存、chunked 截断、环境代理绕过、4 并发 429 + 12 条留档、确定性停止、目录停止、auth/坏请求）；cdp-smoke 加桩 companion 的 连接→目录扫描→转义→重试→端口停止 流程与连接同步断言；Node 回归补扫描客户端请求路径/编码/拒绝用例。
