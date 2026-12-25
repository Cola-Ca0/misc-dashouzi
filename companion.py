#!/usr/bin/env python3
"""misc大手子 本地工具桥（可选）

只监听回环地址，token 鉴权；只执行白名单动作。
浏览器把当前文件 POST 到这里，工具在临时目录里跑，产物以 base64 返回。

用法：
    python companion.py
    python companion.py --port 8765 --token <固定token>
    python companion.py --fake-tools          # 测试用：不调用真实工具

不启动本脚本时，HTML 里的手写命令仍然可用。
"""
from __future__ import annotations

import argparse
import base64
import hmac
import io
import ipaddress
import json
import lzma
import os
import platform
import secrets
import queue
import re
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

VERSION = "0.10.0"
MAX_BODY = 64 * 1024 * 1024
MAX_RAW = 48 * 1024 * 1024
MAX_OUTPUT = 4 * 1024 * 1024
MAX_ERR = 1024 * 1024
MAX_ARTIFACT_TOTAL = 32 * 1024 * 1024
MAX_ARTIFACT_FILES = 64
MAX_PASSWORD = 256
MAX_STDIN = 4 * 1024 * 1024
MAX_CODE = 256 * 1024
DEFAULT_TIMEOUT = 60

TOOL_NAMES = ("zsteg", "binwalk", "exiftool", "steghide", "bkcrack", "zbarimg", "upx")
ZSTEG_EXPRS = (
    "b1,rgb,lsb,xy",
    "b1,bgr,lsb,xy",
    "b1,rgba,lsb,xy",
    "b1,rgb,msb,xy",
    "b2,rgb,lsb,xy",
)
EXIF_TAGS = ("ThumbnailImage", "PreviewImage")

ACTIONS = {
    "zsteg.scan": {"tool": "zsteg", "mode": "text", "label": "zsteg 全扫"},
    "zsteg.extract": {"tool": "zsteg", "mode": "binary", "label": "zsteg 按表达式提取"},
    "binwalk.scan": {"tool": "binwalk", "mode": "text", "label": "binwalk 签名扫描"},
    "binwalk.extract": {"tool": "binwalk", "mode": "files", "label": "binwalk 自动提取"},
    "exiftool.meta": {"tool": "exiftool", "mode": "text", "label": "exiftool 全部元数据"},
    "exiftool.thumb": {"tool": "exiftool", "mode": "binary", "label": "exiftool 缩略图"},
    "steghide.info": {"tool": "steghide", "mode": "text", "label": "steghide 查看信息"},
    "steghide.extract": {"tool": "steghide", "mode": "files", "label": "steghide 提取"},
    "bkcrack.list": {"tool": "bkcrack", "mode": "text", "label": "bkcrack 列出 ZIP 条目"},
    "qr.decode": {"tool": "zbarimg", "mode": "text", "label": "zbarimg 二维码/条码"},
    "upx.unpack": {"tool": "upx", "mode": "files", "label": "UPX 脱壳"},
    # 内置动作：不依赖任何外部程序，纯 Python 完成
    "lzma.decompress": {"tool": "builtin", "mode": "text", "label": "LZMA 解压（内置）"},
    # 求解台的「运行计算」：只由 /api/run 调，不在外部工具面板里列出
    "run.python": {"tool": "builtin", "mode": "text", "label": "运行 Python 片段", "internal": True},
    "run.file": {"tool": "builtin", "mode": "text", "label": "运行题目文件", "internal": True},
}

PASSWORD_FIELD = {
    "name": "password",
    "label": "口令",
    "type": "password",
    "default": "",
    "max": MAX_PASSWORD,
}


def action_specs() -> list[dict]:
    specs = []
    for action_id, meta in ACTIONS.items():
        if meta.get("internal"):
            continue
        fields = []
        if action_id == "zsteg.extract":
            fields = [{
                "name": "expr", "label": "表达式", "type": "select",
                "options": list(ZSTEG_EXPRS), "default": ZSTEG_EXPRS[0],
            }]
        elif action_id.startswith("steghide."):
            fields = [dict(PASSWORD_FIELD)]
        elif action_id == "exiftool.thumb":
            fields = [{
                "name": "tag", "label": "标签", "type": "select",
                "options": list(EXIF_TAGS), "default": EXIF_TAGS[0],
            }]
        elif action_id == "lzma.decompress":
            fields = [{
                "name": "offset", "label": "偏移", "type": "text",
                "default": "", "max": 24,
            }]
        specs.append({
            "id": action_id, "tool": meta["tool"], "label": meta["label"],
            "mode": meta["mode"], "fields": fields,
        })
    return specs


class CompanionError(Exception):
    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code


def sanitize_name(name: str | None) -> str:
    base = os.path.basename(str(name or "upload.bin"))
    # 只留字母/数字/下划线/点/短横/空格/Unicode 字母；避免 .bat 工具被 cmd 解释 & ; % 等
    base = "".join(ch for ch in base if ch.isalnum() or ch in "._- " or ord(ch) >= 128)
    base = base.strip(" .")
    if base.startswith("-"):
        base = "_" + base
    if base.split(".", 1)[0].upper() in {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    }:
        base = "_" + base
    if not base or base in (".", ".."):
        base = "upload.bin"
    if len(base) > 120:
        stem, ext = os.path.splitext(base)
        if ext and len(ext) <= 40 and stem:
            base = stem[:max(1, 120 - len(ext))] + ext
        else:
            base = base[:120]
    return base


def _is_loopback(host: str) -> bool:
    h = (host or "").strip().lower()
    return h in ("127.0.0.1", "localhost", "::1", "[::1]")


def _origin_allowed(origin: str | None) -> bool:
    """只允许无 Origin（curl/Node）、file://（null）和本机页面。"""
    if not origin:
        return True
    if origin == "null" or origin.startswith("file://"):
        return True
    try:
        u = urlparse(origin)
        if u.scheme not in ("http", "https"):
            return False
        h = (u.hostname or "").lower()
        return h in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def _kill_tree(proc: subprocess.Popen) -> None:
    """超时后连子进程一起杀；Windows 用 taskkill /T，POSIX 用新会话进程组。"""
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                creationflags=0x08000000,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _cleanup_temp(td: str) -> None:
    """清理临时目录；Windows 上句柄刚释放时可能短暂占用，重试但不覆盖工具结果。"""
    for _ in range(10):
        try:
            shutil.rmtree(td)
            return
        except FileNotFoundError:
            return
        except OSError:
            time.sleep(0.1)
    # Windows 上只读文件/目录会让 rmtree 一直失败：先尽量改可写再删
    try:
        os.chmod(td, 0o777)
    except OSError:
        pass
    for root, dirs, files in os.walk(td):
        for nm in files:
            try:
                os.chmod(os.path.join(root, nm), 0o666)
            except OSError:
                pass
        for nm in dirs:
            try:
                os.chmod(os.path.join(root, nm), 0o777)
            except OSError:
                pass
    shutil.rmtree(td, ignore_errors=True)


def _upx_dirs() -> list[Path]:
    """upx.exe 常见位置：companion 同目录 / 上一级 / 上级的 upx 子目录 / 本机 tools/RE/upx-*。"""
    here = Path(__file__).resolve().parent
    out = [
        here / "upx.exe",
        here / "upx" / "upx.exe",
        here.parent / "upx.exe",
        here.parent / "upx" / "upx.exe",
    ]
    re_dir = here.parent.parent / "RE"
    try:
        if re_dir.is_dir():
            out.extend(sorted(re_dir.glob("upx-*/upx.exe")))
            out.extend(sorted(re_dir.glob("upx*/upx.exe")))
            tool_dir = re_dir / "UPX脱壳工具"
            if tool_dir.is_dir():
                out.extend(sorted(tool_dir.glob("**/upx.exe")))
    except OSError:
        pass
    return out


def resolve_tool(name: str, fake: bool = False) -> list[str] | None:
    if fake:
        return [sys.executable, os.path.abspath(__file__), "--fake-tool", name]
    if name == "upx":
        env = os.environ.get("MDZ_UPX")
        if env:
            p = Path(env)
            try:
                if p.is_file():
                    return [str(p)]
            except OSError:
                pass
        for exe in ("upx", "upx.exe"):
            path = shutil.which(exe)
            if path:
                return [path]
        for p in _upx_dirs():
            try:
                if p.is_file():
                    return [str(p)]
            except OSError:
                continue
        return None
    path = shutil.which(name)
    return [path] if path else None


def tool_status(fake: bool = False, tool_dir: str | None = None) -> dict:
    path_prefix = None
    if tool_dir:
        path_prefix = os.environ.get("PATH", "")
        os.environ["PATH"] = tool_dir + os.pathsep + path_prefix
    try:
        out = {}
        for name in TOOL_NAMES:
            cmd = resolve_tool(name, fake)
            out[name] = {"ok": bool(cmd), "path": os.path.basename(cmd[0]) if cmd else None}
        return out
    finally:
        if tool_dir and path_prefix is not None:
            os.environ["PATH"] = path_prefix


def _field(fields: dict, name: str, default: str = "") -> str:
    val = fields.get(name, default)
    if val is None:
        val = default
    if not isinstance(val, str):
        raise CompanionError(f"字段 {name} 必须是字符串")
    if len(val) > MAX_PASSWORD:
        raise CompanionError(f"字段 {name} 太长")
    if "\x00" in val:
        raise CompanionError(f"字段 {name} 含 NUL")
    return val


def build_command(action: str, file_path: str, fields: dict) -> tuple[list[str], str, str]:
    """返回 (argv[不含工具], mode, 展示用动作)。字段全部在服务端白名单校验。"""
    meta = ACTIONS.get(action)
    if not meta:
        raise CompanionError("未知动作：" + str(action))
    mode = meta["mode"]
    if not isinstance(fields, dict):
        raise CompanionError("fields 必须是对象")
    if action == "zsteg.scan":
        return ["-a", file_path], mode, action
    if action == "zsteg.extract":
        expr = _field(fields, "expr", ZSTEG_EXPRS[0])
        if expr not in ZSTEG_EXPRS:
            raise CompanionError("不允许的 zsteg 表达式")
        return ["-E", expr, file_path], mode, action
    if action == "binwalk.scan":
        return [file_path], mode, action
    if action == "binwalk.extract":
        return ["-e", file_path], mode, action
    if action == "exiftool.meta":
        return ["-a", "-G1", "-s", file_path], mode, action
    if action == "exiftool.thumb":
        tag = _field(fields, "tag", EXIF_TAGS[0])
        if tag not in EXIF_TAGS:
            raise CompanionError("不允许的 EXIF 标签")
        return ["-b", "-" + tag, file_path], mode, action
    if action == "steghide.info":
        return ["info", "-p", _field(fields, "password"), file_path], mode, action
    if action == "steghide.extract":
        return ["extract", "-sf", file_path, "-p", _field(fields, "password"), "-f"], mode, action
    if action == "bkcrack.list":
        return ["-L", file_path], mode, action
    if action == "qr.decode":
        return ["-q", "--raw", file_path], mode, action
    if action == "upx.unpack":
        return ["-d", "-o", "upx-unpacked.bin", file_path], mode, action
    raise CompanionError("未知动作：" + str(action))


def _run_limited(argv: list[str], cwd: str, timeout: int,
                 stdin_data: bytes | None = None) -> tuple[int, bytes, bytes, bool, bool]:
    """运行并限制捕获量；超出部分继续排空但不保存。"""
    kwargs = {
        "cwd": cwd,
        "stdin": subprocess.DEVNULL if stdin_data is None else subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, **kwargs)
    except OSError as e:
        raise CompanionError(f"无法启动程序：{e}", 400)
    pgid = None
    if os.name != "nt":
        try:
            pgid = os.getpgid(proc.pid)
        except Exception:
            pgid = None
    if stdin_data is not None:
        # 在独立线程里写 stdin，避免子进程不读 stdin 又狂写 stdout 时互等堵死
        def feed():
            try:
                proc.stdin.write(stdin_data)
            except Exception:
                pass
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
        threading.Thread(target=feed, daemon=True).start()
    out = bytearray()
    err = bytearray()
    truncated = [False, False]

    def drain(pipe, buf, cap, idx):
        try:
            while True:
                try:
                    chunk = pipe.read(65536)
                except Exception:
                    break
                if not chunk:
                    break
                if len(buf) < cap:
                    buf.extend(chunk[:cap - len(buf)])
                else:
                    truncated[idx] = True
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    threads = [
        threading.Thread(target=drain, args=(proc.stdout, out, MAX_OUTPUT, 0), daemon=True),
        threading.Thread(target=drain, args=(proc.stderr, err, MAX_ERR, 1), daemon=True),
    ]
    for t in threads:
        t.start()
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        for t in threads:
            t.join(timeout=1)
        raise CompanionError(f"工具超时（>{timeout}s）", 504)
    for t in threads:
        t.join(timeout=1)
    if any(t.is_alive() for t in threads):
        # 直接子进程已退出但孙进程还占着管道 / cwd：POSIX 用启动前记下的进程组杀掉整组；
        # Windows 无法在父进程退出后 taskkill 子树，且关闭被孙进程握着的管道会阻塞，所以只标记截断并返回。
        if pgid is not None:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except Exception:
                pass
        for t in threads:
            t.join(timeout=1)
        truncated[0] = True
    return code, bytes(out), bytes(err), truncated[0], truncated[1]


def _collect_artifacts(workdir: str, input_name) -> tuple[list[dict], list[str]]:
    artifacts = []
    skipped = []
    total = 0
    skip = set(input_name) if isinstance(input_name, (set, frozenset, list, tuple)) else {input_name}
    for root, dirs, files in os.walk(workdir):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        for fn in files:
            full = os.path.join(root, fn)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, workdir).replace(os.sep, "/")
            if rel in skip:
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if len(artifacts) >= MAX_ARTIFACT_FILES:
                skipped.append(rel + "（超过文件数上限）")
                continue
            if total + size > MAX_ARTIFACT_TOTAL:
                skipped.append(rel + "（超过总大小上限）")
                continue
            try:
                with open(full, "rb") as fh:
                    data = fh.read()
            except OSError as e:
                skipped.append(rel + "（读取失败：" + str(e) + "）")
                continue
            total += len(data)
            artifacts.append({
                "name": rel,
                "size": len(data),
                "b64": base64.b64encode(data).decode("ascii"),
            })
    return artifacts, skipped


def _lzma_dict_ok(v: int) -> bool:
    """LZMA 字典大小合法值：2^n 或 2^n + 2^(n-1)。"""
    for n in range(12, 31):
        if v == (1 << n) or v == (1 << n) + (1 << (n - 1)):
            return True
    return False


def find_lzma_offsets(data: bytes, limit: int = 32) -> list[int]:
    """按 binwalk 同款判据找 LZMA 单独格式：props≤224 + 字典大小 + 原长字段。

    该格式没有魔数，只能这样认。
    """
    out: list[int] = []
    for i in range(0, max(0, len(data) - 14)):
        if data[i] > 224:
            continue
        if not _lzma_dict_ok(int.from_bytes(data[i + 1:i + 5], "little")):
            continue
        lo = int.from_bytes(data[i + 5:i + 9], "little")
        hi = int.from_bytes(data[i + 9:i + 13], "little")
        if not ((hi == 0xFFFFFFFF and lo == 0xFFFFFFFF) or (hi == 0 and lo <= 0x10000000)):
            continue
        out.append(i)
        if len(out) >= limit:
            break
    return out


def run_lzma_action(data: bytes, offset: str | None = None) -> dict:
    """内置 LZMA 解压：不起子进程，直接调 Python 的 lzma。"""
    t0 = time.time()
    want = (offset or "").strip()
    if want:
        try:
            candidates = [int(want, 0)]
        except ValueError:
            raise CompanionError("偏移要写成 0x28 或 40 这种形式")
    else:
        candidates = find_lzma_offsets(data)

    last_err = ""
    for off in candidates:
        if off < 0 or off >= len(data):
            continue
        blob = data[off:]
        for fmt, tag in ((lzma.FORMAT_ALONE, "alone"), (lzma.FORMAT_AUTO, "auto")):
            try:
                plain = lzma.decompress(blob, format=fmt)
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                continue
            arts = []
            if plain and len(plain) <= MAX_OUTPUT:
                arts.append({
                    "name": f"lzma-0x{off:x}.bin",
                    "size": len(plain),
                    "b64": base64.b64encode(plain).decode("ascii"),
                })
            return {
                "ok": True,
                "version": VERSION,
                "tool": "builtin",
                "action": "lzma.decompress",
                "label": ACTIONS["lzma.decompress"]["label"],
                "mode": "text",
                "command": f"lzma.decompress 偏移 0x{off:x}（{tag} 格式）",
                "exit": 0,
                "duration_ms": round((time.time() - t0) * 1000),
                "stdout": plain.decode("utf-8", "replace"),
                "stderr": "",
                "truncated": {"stdout": False, "stderr": False},
                "artifacts": arts,
                "skipped": [],
            }
    if want:
        raise CompanionError("这个偏移解不开：" + (last_err or "不是有效的 LZMA 流"))
    raise CompanionError("文件里没找到可解的 LZMA 流" + ("：" + last_err if last_err else ""))


def run_script_action(action: str, data: bytes, name: str, fields: dict,
                      timeout: int = DEFAULT_TIMEOUT, stdin_data: bytes | None = None) -> dict:
    """求解台内置的「运行 Python 片段 / 运行题目文件」：在本机临时目录执行，捕获输出与产物。

    只由本机 loopback+token 鉴权的 /api/run 调用；会真实执行用户提供的代码/文件。
    """
    if action not in ("run.python", "run.file"):
        raise CompanionError("未知动作：" + str(action))
    fields = fields or {}
    if not isinstance(fields, dict):
        raise CompanionError("fields 必须是对象")
    safe_name = sanitize_name(name)
    td = tempfile.mkdtemp(prefix="mdz-run-")
    try:
        if action == "run.python":
            code = fields.get("code")
            if not isinstance(code, str) or not code.strip():
                raise CompanionError("缺少要运行的 Python 代码（fields.code）")
            if len(code.encode("utf-8")) > MAX_CODE:
                raise CompanionError("代码太长（>256KB）")
            skip = {"snippet.py"}
            ctx_name = safe_name
            if ctx_name.lower() == "snippet.py":
                ctx_name = "input.bin"
            if data:
                with open(os.path.join(td, ctx_name), "wb") as fh:
                    fh.write(data)
                skip.add(ctx_name)
            script = os.path.join(td, "snippet.py")
            with open(script, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(code)
            py = sys.executable or shutil.which("python") or "python"
            argv = [py, "-I", "-u", script]
            display = "python snippet.py" + (" [input: " + ctx_name + "]" if data else "")
            label = ACTIONS["run.python"]["label"]
        else:
            # 运行题目文件：data 就是文件本体
            path = os.path.join(td, safe_name)
            with open(path, "wb") as fh:
                fh.write(data)
            ext = os.path.splitext(safe_name)[1].lower()
            if ext == ".py":
                py = sys.executable or shutil.which("python") or "python"
                argv = [py, "-I", "-u", path]
                display = "python " + safe_name
            elif ext == ".exe":
                if os.name != "nt":
                    raise CompanionError("Windows 可执行文件（.exe）只能在 Windows 本机运行")
                argv = [path]
                display = safe_name
            elif ext in (".bat", ".cmd"):
                if os.name != "nt":
                    raise CompanionError(".bat / .cmd 只能在 Windows 上运行")
                argv = ["cmd.exe", "/c", path]
                display = "cmd /c " + safe_name
            elif ext == ".sh":
                sh = shutil.which("sh") or shutil.which("bash")
                if not sh:
                    raise CompanionError("找不到 sh / bash，无法运行 .sh 文件")
                argv = [sh, path]
                display = "sh " + safe_name
            elif ext in (".js", ".mjs", ".cjs"):
                node = shutil.which("node")
                if not node:
                    raise CompanionError("找不到 node，无法运行 .js 文件")
                argv = [node, path]
                display = "node " + safe_name
            elif ext == ".ps1":
                ps = shutil.which("powershell") or shutil.which("pwsh")
                if not ps:
                    raise CompanionError("找不到 PowerShell，无法运行 .ps1 文件")
                argv = [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path]
                display = "powershell -File " + safe_name
            else:
                raise CompanionError("不支持的扩展名：" + (ext or "(无)") + "（支持 .py .exe .bat .cmd .sh .js .ps1）")
            skip = {safe_name}
            label = ACTIONS["run.file"]["label"]
        t0 = time.time()
        code, out, err, out_cut, err_cut = _run_limited(argv, td, timeout, stdin_data)
        artifacts, skipped = _collect_artifacts(td, skip)
        return {
            "ok": True,
            "version": VERSION,
            "tool": "builtin",
            "action": action,
            "label": label,
            "mode": "text",
            "command": display,
            "exit": code,
            "duration_ms": round((time.time() - t0) * 1000),
            "stdout": out.decode("utf-8", "replace"),
            "stderr": err.decode("utf-8", "replace"),
            "truncated": {"stdout": out_cut, "stderr": err_cut},
            "artifacts": artifacts,
            "skipped": skipped,
        }
    finally:
        _cleanup_temp(td)


def run_action(tool: str, action: str, data: bytes, name: str,
               fields: dict | None = None, fake: bool = False,
               timeout: int = DEFAULT_TIMEOUT, stdin_data: bytes | None = None) -> dict:
    fields = fields or {}
    # 内置动作：不需要外部程序，也不写临时文件
    if action == "lzma.decompress":
        if tool != "builtin":
            raise CompanionError("工具/动作不匹配")
        if len(data) > MAX_RAW:
            raise CompanionError("文件太大（>48MB）", 413)
        return run_lzma_action(data, fields.get("offset") if isinstance(fields, dict) else None)
    if action in ("run.python", "run.file"):
        if tool != "builtin":
            raise CompanionError("工具/动作不匹配")
        if len(data) > MAX_RAW:
            raise CompanionError("文件太大（>48MB）", 413)
        return run_script_action(action, data, name, fields, timeout=timeout, stdin_data=stdin_data)
    if tool not in TOOL_NAMES:
        raise CompanionError("未知工具：" + str(tool))
    if action not in ACTIONS or ACTIONS[action]["tool"] != tool:
        raise CompanionError("工具/动作不匹配")
    if len(data) > MAX_RAW:
        raise CompanionError("文件太大（>48MB）", 413)
    resolved = resolve_tool(tool, fake)
    if not resolved:
        raise CompanionError(f"{tool} 未安装或不在 PATH", 400)
    safe_name = sanitize_name(name)
    argv_tail, mode, _ = build_command(action, safe_name, fields)

    td = tempfile.mkdtemp(prefix="mdz-")
    try:
        file_path = os.path.join(td, safe_name)
        with open(file_path, "wb") as fh:
            fh.write(data)
        argv = resolved + argv_tail
        t0 = time.time()
        code, out, err, out_cut, err_cut = _run_limited(argv, td, timeout)
        display_tail = [x.replace(file_path, "<uploaded:" + safe_name + ">") for x in argv_tail]
        for i, arg in enumerate(display_tail):
            if arg == "-p" and i + 1 < len(display_tail):
                display_tail[i + 1] = "<PASSWORD>"
        display = " ".join(shlex.quote(x) for x in [tool] + display_tail)

        # exiftool 没有 ThumbnailImage 时再试 PreviewImage
        if action == "exiftool.thumb" and not out:
            tag = _field(fields, "tag", EXIF_TAGS[0])
            if tag == "ThumbnailImage":
                second = resolved + ["-b", "-PreviewImage", file_path]
                code2, out2, err2, cut2, err2cut = _run_limited(second, td, timeout)
                if out2:
                    out, err, out_cut, err_cut = out2, err2, cut2, err2cut
                    code = code2
                    display += " || " + " ".join(shlex.quote(x) for x in [tool, "-b", "-PreviewImage", "<uploaded:" + safe_name + ">"])

        artifacts = []
        skipped = []
        if mode == "binary" and out:
            artifacts.append({
                "name": tool + "-" + action.split(".")[-1] + ".bin",
                "size": len(out),
                "b64": base64.b64encode(out).decode("ascii"),
            })
        elif mode == "text" and out:
            pass
        # 文本动作也可能产生文件（binwalk extract / steghide extract）
        files, skipped = _collect_artifacts(td, safe_name)
        artifacts.extend(files)

        text_out = ""
        if mode in ("text", "files"):
            text_out = out.decode("utf-8", "replace")
        text_err = err.decode("utf-8", "replace")
        return {
            "ok": True,
            "version": VERSION,
            "tool": tool,
            "action": action,
            "label": ACTIONS[action]["label"],
            "mode": mode,
            "command": display,
            "exit": code,
            "duration_ms": round((time.time() - t0) * 1000),
            "stdout": text_out,
            "stderr": text_err,
            "truncated": {"stdout": out_cut, "stderr": err_cut},
            "artifacts": artifacts,
            "skipped": skipped,
        }
    finally:
        _cleanup_temp(td)


def _fake_tool_main(name: str, argv: list[str]) -> int:
    joined = " ".join(argv)
    if name == "zsteg":
        if "-E" in argv:
            sys.stdout.buffer.write(b"FAKE_ZSTEG_BINARY\n\x00\x01")
            sys.stdout.buffer.flush()
        else:
            print("FAKE zsteg scan")
            print("meta:", joined)
        return 0
    if name == "binwalk":
        print("FAKE binwalk", "extract" if "-e" in argv else "scan")
        if "-e" in argv:
            outdir = Path("_upload.extracted")
            outdir.mkdir(exist_ok=True)
            (outdir / "payload.txt").write_text("FAKE_BINWALK_PAYLOAD\n", encoding="utf-8")
        return 0
    if name == "exiftool":
        if "-b" in argv:
            sys.stdout.buffer.write(b"\xff\xd8FAKE_EXIF_THUMB\xff\xd9")
            return 0
        print("ExifTool Version Number         : FAKE")
        print("File Name                       : upload")
        print("Image Width                     : 64")
        return 0
    if name == "steghide":
        if "extract" in argv:
            Path("steghide-output.txt").write_text("FAKE_STEGHIDE_PAYLOAD\n", encoding="utf-8")
            print("FAKE steghide extract")
        else:
            print("FAKE steghide info")
        return 0
    if name == "bkcrack":
        print("FAKE bkcrack -L")
        print("Index  Encryption  Method  Size  Name")
        return 0
    if name == "upx":
        if "-d" in argv and "-o" in argv:
            out = argv[argv.index("-o") + 1]
            src = argv[-1]
            try:
                data = Path(src).read_bytes()
            except OSError:
                data = b""
            if b"FAKE_UPX_FAIL" in data:
                sys.stderr.write("upx: fake: CantUnpackException: file is possibly modified/hacked/protected; take care!\n")
                return 1
            Path(out).write_bytes(b"FAKE_UPX_UNPACKED\n" + data[:64])
            print("FAKE upx unpack")
            return 0
        sys.stderr.write("upx: fake: missing -d/-o\n")
        return 1
    print("FAKE unknown tool", name, joined)
    return 1


# ---------- Web 扫描：端口扫描 / 目录扫描（纯标准库；线程 + 轮询式任务） ----------

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 137, 139, 143, 161, 389, 443, 445, 465, 514, 515, 548, 554,
    587, 631, 636, 873, 993, 995, 1080, 1099, 1433, 1434, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 3000, 3128,
    3306, 3389, 4444, 5000, 5001, 5432, 5555, 5601, 5672, 5900, 5901, 5984, 6379, 6443, 7001, 7070, 8000, 8001,
    8008, 8080, 8081, 8088, 8090, 8181, 8443, 8888, 9000, 9001, 9042, 9090, 9200, 9300, 9418, 10000, 11211,
    15672, 27017, 50000,
]

PORT_SERVICE = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 88: "kerberos", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 514: "syslog", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1080: "socks", 1433: "ms-sql-s", 1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
    3000: "http-alt", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
    5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes", 7001: "weblogic", 8000: "http-alt",
    8008: "http", 8080: "http-proxy", 8081: "http-alt", 8088: "http-alt", 8181: "http-alt", 8443: "https-alt",
    8888: "http-alt", 9000: "http-alt", 9042: "cassandra", 9090: "http-alt", 9200: "elasticsearch",
    9300: "es-transport", 11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb",
}

# 自写的常见路径（常用字典）
COMMON_PATHS = """
robots.txt
sitemap.xml
sitemap_index.xml
favicon.ico
crossdomain.xml
clientaccesspolicy.xml
.well-known/security.txt
.git/HEAD
.git/config
.git/index
.git/logs/HEAD
.git/refs/heads/master
.git/refs/heads/main
.gitignore
.gitattributes
.env
.env.local
.env.production
.env.bak
.env.example
.env.save
.env~
.svn/entries
.svn/wc.db
.hg/requires
.DS_Store
.htaccess
.htpasswd
.bash_history
.ssh/id_rsa
id_rsa
id_rsa.pub
index.php
index.html
index.htm
index.asp
index.aspx
index.jsp
index.php.bak
index.php~
index.html.bak
index.html~
home.php
main.php
default.php
default.asp
default.aspx
default.html
admin
admin/
admin.php
admin.html
admin.asp
admin.aspx
admin.jsp
admin/index.php
admin/login
admin/login.php
admin/login.html
admin/login.aspx
admin/login.jsp
admin/admin.php
admin/dashboard
adminpanel
admin_panel
admin-console
administrator
administrator/
administrator/index.php
manage
manager
manager/html
management
management/status
console
console/login
console/
dashboard
dashboard/
backend
backend/
backend/login
cpanel
webadmin
sysadmin
wp-admin
wp-admin/
wp-login.php
wp-config.php
wp-config.php.bak
wp-config.php~
wp-config.bak
wp-content
wp-content/
wp-includes
wp-json
xmlrpc.php
login
login.php
login.html
login.asp
login.aspx
login.jsp
login/
signin
sign-in
signin.php
signin.html
signup
signup.php
register
register.php
reg.php
user
users
user/login
user.php
user/
account
account/login
member
members
profile.php
auth
auth/login
oauth
oauth/authorize
sso
sso/login
logout
api
api/
api/v1
api/v2
api/v1/
api/v2/
api/health
api/docs
api/swagger
api-docs
apidoc
docs
doc
swagger
swagger-ui.html
swagger-ui/
swagger.json
swagger.yaml
swagger/v1/swagger.json
openapi.json
openapi.yaml
v2/api-docs
v3/api-docs
graphql
graphiql
redoc
actuator
actuator/health
actuator/info
actuator/env
actuator/beans
actuator/mappings
actuator/metrics
actuator/heapdump
actuator/logfile
actuator/gateway/routes
heapdump
jolokia
jolokia/exec
metrics
health
healthz
readyz
livez
status
info
info.php
phpinfo.php
phpinfo
test.php
test.html
test.txt
server-status
server-info
phpmyadmin
phpMyAdmin
pma
pma/
adminer.php
adminer
mysql
mysql/
db
db.php
database
database.php
db.sql
database.sql
dump.sql
backup.sql
backup
backup/
backups
backups/
backup.zip
backup.rar
backup.tar.gz
backup.tar
backup.7z
backup.sql.gz
backup.php
backup.bak
www.zip
www.rar
www.tar.gz
web.zip
site.zip
website.zip
source.zip
src.zip
src
source
sources
code.zip
html.zip
root.zip
files.zip
download.zip
1.zip
2.zip
bak.zip
old.zip
old
old/
new
new/
testing
test
tests
dev
dev/
staging
staging/
uat
sandbox
demo
demo/
tmp
tmp/
temp
cache
logs
log
log/
logs/
access.log
error.log
debug.log
debug
trace
config.php
config.php.bak
config.php~
config.inc.php
config.bak
configuration.php
settings.php
settings.py
settings.json
web.config
config.json
config.yml
config.yaml
config.xml
config
config/
common.php
functions.php
conn.php
connection.php
connect.php
inc
include
includes
includes/config.php
includes/db.php
wp-config-sample.php
composer.json
composer.lock
package.json
package-lock.json
yarn.lock
requirements.txt
Gemfile
pom.xml
build.gradle
Dockerfile
docker-compose.yml
docker-compose.yaml
.dockerignore
Jenkinsfile
Makefile
node_modules/
vendor/
vendor/composer/installed.json
upload
uploads
uploads/
upload/
upload.php
uploadify.php
uploadfile
uploadfiles
fileupload
filemanager
file_manager
filemanager.php
elfinder
elfinder/elfinder.html
kindeditor
ueditor
fckeditor
ckeditor
tinymce
download
downloads
download/
files
file
file/
media
media/
static
static/
assets
assets/
js
js/
css
css/
images
images/
img
img/
fonts
public
public/
private
private/
data
data/
flag
flag/
flag.txt
flag.php
flag.html
flag1.txt
flag2.txt
FLAG
flag.txt.bak
flag.php.bak
secret
secret.txt
secret.php
key
key.txt
password
password.txt
passwd
passwd.txt
.flag
test.zip
log.zip
a.zip
wwwroot.zip
upload.zip
api.zip
"""


def common_wordlist() -> list[str]:
    seen = set()
    out = []
    for line in COMMON_PATHS.splitlines():
        w = line.strip()
        if w and not w.startswith("#") and w not in seen:
            seen.add(w)
            out.append(w)
    return out


_FULL_WORDLIST_CACHE: dict = {}


def find_full_wordlist() -> Path | None:
    """找本机 dirsearch 的 db/dicc.txt（运行时读，不把 GPL 字典复制进本仓库）。"""
    home = Path.home()
    cands: list[Path] = [home / "dirsearch" / "db" / "dicc.txt"]
    roots = [home / "AppData" / "Local" / "Programs" / "Python",
             Path("/usr/lib"), Path("/usr/local/lib"), Path("/opt"), Path("/usr/share")]
    for root in roots:
        try:
            if not root.is_dir():
                continue
            for pattern in ("Python*/Lib/site-packages/dirsearch/db/dicc.txt",
                            "python*/dist-packages/dirsearch/db/dicc.txt",
                            "python*/site-packages/dirsearch/db/dicc.txt",
                            "dirsearch/db/dicc.txt"):
                cands.extend(sorted(root.glob(pattern)))
        except OSError:
            continue
    for entry in sys.path:
        if entry:
            cands.append(Path(entry) / "dirsearch" / "db" / "dicc.txt")
    for cand in cands:
        try:
            if cand.is_file():
                return cand
        except OSError:
            continue
    return None


def read_wordlist_lines(path: Path, limit: int = 200000) -> list[str]:
    out: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                w = line.strip()
                if not w or w.startswith("#"):
                    continue
                out.append(w)
                if len(out) >= limit:
                    break
    except OSError as e:
        raise CompanionError(f"读取字典失败：{e}")
    return out


def full_wordlist_info() -> dict:
    p = find_full_wordlist()
    if p is None:
        return {"path": None, "count": 0}
    key = str(p)
    try:
        mtime = p.stat().st_mtime
    except OSError:
        mtime = 0.0
    cached = _FULL_WORDLIST_CACHE.get(key)
    if cached and cached[0] == mtime:
        return {"path": key, "count": cached[1]}
    try:
        count = len(read_wordlist_lines(p))
    except CompanionError:
        return {"path": key, "count": 0}
    _FULL_WORDLIST_CACHE[key] = (mtime, count)
    return {"path": key, "count": count}


_PORT_TOKEN = re.compile(r"[0-9]+")
_DIGITS = re.compile(r"[0-9]+")


# ---------- 本机 ARCHPR 字典（运行时读取，不复制进仓库） ----------
ARCHPR_WORDLISTS = (
    ("pinyin_all", "dict/pinyin_all.txt", "拼音全量（pinyin_all）"),
    ("keyboard_all", "dict/keyboard_all.txt", "键盘模式（keyboard_all）"),
    ("digit_letter_top1000", "dict/digit_and_letter_top1000.txt", "数字字母常用 1000"),
    ("strong_passwords", "dict/StrongPassword.txt", "强口令模式（StrongPassword）"),
    ("english_dic", "english.dic", "英文词典（english.dic）"),
    ("dict_txt", "dict.txt", "常用弱口令库（dict.txt，140MB，按行截取）"),
)
WORDLIST_DEFAULT_LIMIT = 500000
WORDLIST_MAX_LIMIT = 1000000
WORDLIST_MAX_LINE = 2000


def archpr_dir() -> Path | None:
    """找本机 ARCHPR 目录：环境变量 MDZ_ARCHPR_DIR 优先，其次 companion.py 的同级目录。"""
    here = Path(__file__).resolve().parent
    cands: list[Path] = []
    env = os.environ.get("MDZ_ARCHPR_DIR")
    if env:
        cands.append(Path(env))
    cands += [here.parent / "ARCHPR", here / "ARCHPR", here.parent.parent / "ARCHPR"]
    for d in cands:
        try:
            if d.is_dir():
                return d
        except OSError:
            continue
    return None


def wordlist_catalog() -> dict:
    d = archpr_dir()
    files: list[dict] = []
    if d is not None:
        for wid, rel, label in ARCHPR_WORDLISTS:
            p = d / rel
            try:
                if p.is_file():
                    files.append({"id": wid, "name": p.name, "label": label, "bytes": p.stat().st_size})
            except OSError:
                continue
    return {"available": bool(files), "dir": str(d) if d else "", "files": files}


def read_wordlist_head(wid: str, limit: int) -> dict:
    """只读字典前 limit 个非空行：dict.txt 有 140MB，绝不整个读进内存。"""
    d = archpr_dir()
    if d is None:
        raise CompanionError("没找到本机 ARCHPR 字典目录（可设 MDZ_ARCHPR_DIR）", 404)
    rel = next((r for i, r, _ in ARCHPR_WORDLISTS if i == wid), None)
    if rel is None:
        raise CompanionError("没有这个字典", 404)
    p = d / rel
    try:
        is_file = p.is_file()
    except OSError:
        is_file = False
    if not is_file:
        raise CompanionError("字典文件不存在", 404)
    limit = max(1, min(WORDLIST_MAX_LIMIT, int(limit)))
    lines: list[str] = []
    truncated = False
    try:
        with p.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            for raw in fh:
                line = raw.rstrip("\r\n")
                if not line or len(line) > WORDLIST_MAX_LINE:
                    continue
                if len(lines) >= limit:
                    truncated = True
                    break
                lines.append(line)
    except OSError as e:
        raise CompanionError(f"读取字典失败：{e}")
    return {"name": p.name, "limit": limit, "lines": lines, "truncated": truncated}


def parse_port_spec(spec: str) -> list[int]:
    out: set[int] = set()
    text = re.sub(r"\s*-\s*", "-", str(spec or ""))
    for raw in re.split(r"[,\s]+", text):
        raw = raw.strip()
        if not raw:
            continue
        bad = CompanionError(f"端口格式不对：{raw}（示例 80,443,8000-8100）")
        if "-" in raw:
            a_s, b_s = raw.split("-", 1)
            if not _PORT_TOKEN.fullmatch(a_s) or not _PORT_TOKEN.fullmatch(b_s):
                raise bad
            a, b = int(a_s), int(b_s)
            if a > b:
                a, b = b, a
            if a < 1 or b > 65535:
                raise bad
            out.update(range(a, b + 1))
        else:
            if not _PORT_TOKEN.fullmatch(raw):
                raise bad
            p = int(raw)
            if p < 1 or p > 65535:
                raise bad
            out.add(p)
    if not out:
        raise CompanionError("请填写要扫描的端口")
    if len(out) > 65535:
        raise CompanionError("端口太多")
    return sorted(out)


def _scan_int(params: dict, key: str, default: int, lo: int, hi: int) -> int:
    v = params.get(key)
    if v is None or v == "":
        return default
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _scan_float(params: dict, key: str, default: float, lo: float, hi: float) -> float:
    v = params.get(key)
    if v is None or v == "":
        return default
    try:
        f = float(v)
    except (TypeError, ValueError):
        return default
    if f != f or f in (float("inf"), float("-inf")):
        return default
    return max(lo, min(hi, f))


def resolve_scan_ports(params: dict) -> list[int]:
    preset = str(params.get("preset") or "").strip()
    if preset == "common":
        return list(COMMON_PORTS)
    if preset in ("1-1024", "1-65535"):
        return parse_port_spec(preset)
    return parse_port_spec(str(params.get("ports") or ""))


def _svc_name(port: int) -> str:
    if port in PORT_SERVICE:
        return PORT_SERVICE[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


SCAN_RESULT_CAP = 5000


class ScanJob:
    def __init__(self, kind: str, params: dict, prepared: dict | None = None):
        self.id = secrets.token_hex(8)
        self.kind = kind
        self.params = params
        self.prepared = prepared or {}
        self.state = "running"     # running | done | stopped | error
        self.error: str | None = None
        self.cancel = threading.Event()
        self.lock = threading.Lock()
        self.results: list[dict] = []
        self.hits = 0
        self.done = 0
        self.total = 0
        self.extra: dict = {}
        self.t0 = time.time()
        self.t1: float | None = None

    def add_result(self, item: dict) -> None:
        with self.lock:
            self.hits += 1
            if len(self.results) < SCAN_RESULT_CAP:
                self.results.append(item)

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "ok": True, "id": self.id, "kind": self.kind, "state": self.state,
                "error": self.error, "done": self.done, "total": self.total,
                "results": list(self.results), "hits": self.hits,
                "truncated": self.hits > len(self.results),
                "extra": dict(self.extra),
                "elapsed_ms": int(((self.t1 or time.time()) - self.t0) * 1000),
            }


def _scan_port(job: ScanJob, family, sockaddr, port: int, timeout: float) -> None:
    dest = (sockaddr[0], port) + tuple(sockaddr[2:])
    s = None
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(timeout)
        rc = s.connect_ex(dest)
        if rc == 0:
            banner = ""
            try:
                s.settimeout(min(0.8, max(0.2, timeout)))
                data = s.recv(256)
                if data:
                    text = data.decode("latin1", "replace")
                    banner = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text).strip()[:200]
            except OSError:
                pass
            job.add_result({"port": port, "service": _svc_name(port), "banner": banner})
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def run_port_job(job: ScanJob) -> None:
    params = job.params
    host = str(params.get("host") or "").strip()
    if not host:
        raise CompanionError("请填写主机")
    ports = resolve_scan_ports(params)
    threads = _scan_int(params, "threads", 200, 1, 500)
    timeout = _scan_float(params, "timeout", 1.0, 0.1, 10.0)
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as e:
        raise CompanionError(f"解析主机失败：{host}（{e}）")
    infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
    family = infos[0][0]
    sockaddr = infos[0][4]
    addr = sockaddr[0]
    with job.lock:
        job.extra["address"] = addr
        job.total = len(ports)
    q: queue.Queue = queue.Queue()
    for p in ports:
        q.put(p)

    def worker() -> None:
        while not job.cancel.is_set():
            try:
                p = q.get_nowait()
            except queue.Empty:
                return
            try:
                _scan_port(job, family, sockaddr, p, timeout)
            except Exception:  # noqa: BLE001
                with job.lock:
                    job.extra["errors"] = job.extra.get("errors", 0) + 1
            finally:
                with job.lock:
                    job.done += 1

    ws = [threading.Thread(target=worker, daemon=True) for _ in range(min(threads, len(ports)))]
    started = []
    try:
        for t in ws:
            t.start()
            started.append(t)
    except Exception as e:  # noqa: BLE001
        job.cancel.set()
        for t in started:
            t.join()
        raise CompanionError(f"启动扫描线程失败：{e}")
    for t in started:
        t.join()
    with job.lock:
        job.results.sort(key=lambda r: r["port"])


_SCAN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) misc-dashouzi-webscan/1.0"
_DIR_READ_CAP = 131072


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _normalize_target(url: str) -> str:
    u = str(url or "").strip()
    if not u:
        raise CompanionError("请填写目标 URL")
    if "://" not in u:
        u = "http://" + u
    try:
        parsed = urlparse(u)
    except ValueError:
        raise CompanionError("目标 URL 格式不对")
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise CompanionError("目标 URL 需要是 http:// 或 https:// 地址")
    if parsed.username is not None or parsed.password is not None:
        raise CompanionError("目标 URL 不要带用户名或密码")
    if parsed.query or parsed.fragment:
        raise CompanionError("目标 URL 不要带 ? 查询串或 # 片段（只填到目录，如 http://host:8080/）")
    try:
        port = parsed.port
    except ValueError:
        raise CompanionError("目标 URL 的端口无效")
    if port is not None and not (1 <= port <= 65535):
        raise CompanionError("目标 URL 的端口无效")
    if not parsed.hostname:
        raise CompanionError("目标 URL 缺少主机名")
    path = quote(parsed.path or "", safe="/%:@!$&'()*+,;=-._~")
    return f"{parsed.scheme}://{parsed.netloc}{path}".rstrip("/")


_CUSTOM_DICT_MAX_CHARS = 8 * 1024 * 1024
_MAX_WORDS = 200000
_MAX_EXTS = 50


def _split_word_tail(w: str) -> tuple[str, str]:
    cut = len(w)
    for ch in ("?", "#"):
        i = w.find(ch)
        if 0 <= i < cut:
            cut = i
    return w[:cut], w[cut:]


def _scan_dir_words(params: dict) -> tuple[list[str], str]:
    which = str(params.get("dict") or "common")
    if which == "custom":
        text = str(params.get("customDict") or "")
        if len(text) > _CUSTOM_DICT_MAX_CHARS:
            raise CompanionError("自定义字典太大（超过 8MB），请精简到 200000 条以内")
        raw_words: list[str] = []
        for line in io.StringIO(text):
            w = line.strip()
            if w and not w.startswith("#"):
                raw_words.append(w)
                if len(raw_words) > _MAX_WORDS:
                    raise CompanionError("字典太大（超过 200000 条），请精简")
        label = "自定义字典"
    elif which == "full":
        path = find_full_wordlist()
        if path is None:
            raise CompanionError("没找到本机 dirsearch 字典（db/dicc.txt）—— 安装 dirsearch，或改用自定义字典")
        raw_words = read_wordlist_lines(path, limit=_MAX_WORDS)
        label = f"dirsearch 字典（{path.name}）"
    else:
        raw_words = common_wordlist()
        label = "常用字典"
    words: list[str] = []
    seen: set[str] = set()
    for w in raw_words:
        key = w.lstrip("/")
        if key and key not in seen:
            seen.add(key)
            words.append(w)
    if not words:
        raise CompanionError("字典为空：每行填一条路径")
    exts: list[str] = []
    for e in re.split(r"[\s,]+", str(params.get("extensions") or "")):
        e = e.strip()
        if not e:
            continue
        if not e.startswith("."):
            e = "." + e
        if len(e) > 20:
            raise CompanionError(f"附加后缀太长：{e[:20]}…")
        if e not in exts:
            exts.append(e)
            if len(exts) > _MAX_EXTS:
                raise CompanionError(f"附加后缀太多（最多 {_MAX_EXTS} 个）")
    if exts:
        out: list[str] = []
        for w in words:
            if "%EXT%" in w:
                # dirsearch 的 %EXT% 占位：扩展名不带点替换；无扩展名时整行跳过（与 dirsearch 一致）
                for e in exts:
                    nw = w.replace("%EXT%", e[1:])
                    if nw not in seen:
                        seen.add(nw)
                        out.append(nw)
                    if len(words) + len(out) > _MAX_WORDS:
                        raise CompanionError("字典太大（展开后超过 200000 条），请精简")
                continue
            path, tail = _split_word_tail(w)
            last = path.rsplit("/", 1)[-1]
            if path.endswith("/") or not last or "." in last:
                continue
            for e in exts:
                if last.lower().endswith(e.lower()):
                    continue
                nw = path + e + tail
                if nw not in seen:
                    seen.add(nw)
                    out.append(nw)
                if len(words) + len(out) > _MAX_WORDS:
                    raise CompanionError("字典太大（展开后超过 200000 条），请精简")
        words = words + out
    else:
        words = [w for w in words if "%EXT%" not in w]
    if not words:
        raise CompanionError("字典为空：每行填一条路径")
    if len(words) > _MAX_WORDS:
        raise CompanionError("字典太大（展开后超过 200000 条），请精简")
    return words, label


def _dir_fetch(opener, url: str, timeout: float, cookie: str, want_size: bool = False) -> tuple[int, int, str, bool]:
    """返回 (status, size, location, exact)。exact=False 表示无 Content-Length 且响应体超过读取上限。"""
    headers = {"User-Agent": _SCAN_UA, "Accept": "*/*", "Connection": "close"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url, headers=headers, method="GET")
    resp = None
    try:
        resp = opener.open(req, timeout=timeout)
        code = resp.status
        hdrs = resp.headers
    except urllib.error.HTTPError as e:
        resp = e
        code = e.code
        hdrs = e.headers
    try:
        location = (hdrs.get("Location") if hdrs else "") or ""
        cl = hdrs.get("Content-Length") if hdrs else None
        cl_s = cl.strip() if cl else ""
        if cl_s and _DIGITS.fullmatch(cl_s):
            size = int(cl_s)
            exact = True
        elif code == 404 and not want_size:
            size = 0
            exact = False
        else:
            cap = _DIR_READ_CAP
            body_len = 0
            while body_len <= cap:
                chunk = resp.read(cap + 1 - body_len)
                if not chunk:
                    break
                body_len += len(chunk)
            if body_len > cap:
                size = cap
                exact = False
            else:
                size = body_len
                exact = True
        return code, size, location, exact
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:  # noqa: BLE001
                pass


def run_dir_job(job: ScanJob) -> None:
    params = job.params
    prepared = job.prepared or {}
    if prepared.get("words") is not None:
        base = prepared["base"]
        words = prepared["words"]
        dict_label = prepared["label"]
    else:
        base = _normalize_target(params.get("url"))
        words, dict_label = _scan_dir_words(params)
    threads = _scan_int(params, "threads", 20, 1, 64)
    timeout = _scan_float(params, "timeout", 5.0, 0.5, 30.0)
    filter_soft = params.get("filterSoft404", True) is not False
    cookie = str(params.get("cookie") or "").strip()
    ctx = ssl._create_unverified_context()
    # 必须显式给 ProxyHandler({})：否则 urllib 会套用环境变量/注册表代理，
    # 代理没开时（本机 HTTP_PROXY 指向 127.0.0.1:7897）外部目标的扫描会全部「连不上」。
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=ctx),
    )

    # 软 404 基准：先探一个不存在的随机路径
    probe = base + "/mdz-" + secrets.token_hex(6) + ".txt"
    try:
        base_code, base_len, _, base_exact = _dir_fetch(opener, probe, timeout, cookie, want_size=True)
    except Exception as e:  # noqa: BLE001
        raise CompanionError(f"目标连不上：{base}（{e}）")
    with job.lock:
        job.extra["baseline"] = {"status": base_code, "length": base_len}
        job.extra["dict"] = {"label": dict_label, "count": len(words)}
        job.extra["errors"] = 0
        job.total = len(words)

    q: queue.Queue = queue.Queue()
    for w in words:
        q.put(w)

    def worker() -> None:
        while not job.cancel.is_set():
            try:
                w = q.get_nowait()
            except queue.Empty:
                return
            try:
                url = base + "/" + quote(w.lstrip("/"), safe="/%?=&~+:@!$'()*;,.-_")
                t0 = time.time()
                try:
                    code, size, loc, exact = _dir_fetch(opener, url, timeout, cookie)
                except Exception:  # noqa: BLE001
                    with job.lock:
                        job.extra["errors"] = job.extra.get("errors", 0) + 1
                    continue
                if code == 404:
                    continue
                if filter_soft and code == base_code and exact and base_exact and size == base_len:
                    continue
                item = {
                    "path": "/" + w.lstrip("/"), "code": code, "size": size,
                    "ms": int((time.time() - t0) * 1000), "location": loc,
                }
                if not exact:
                    item["truncated"] = True
                job.add_result(item)
            except Exception:  # noqa: BLE001
                with job.lock:
                    job.extra["errors"] = job.extra.get("errors", 0) + 1
            finally:
                with job.lock:
                    job.done += 1

    ws = [threading.Thread(target=worker, daemon=True) for _ in range(min(threads, len(words)))]
    started = []
    try:
        for t in ws:
            t.start()
            started.append(t)
    except Exception as e:  # noqa: BLE001
        job.cancel.set()
        for t in started:
            t.join()
        raise CompanionError(f"启动扫描线程失败：{e}")
    for t in started:
        t.join()
    with job.lock:
        job.results.sort(key=lambda r: (r["code"], r["path"]))


def _run_scan_job(job: ScanJob) -> None:
    try:
        if job.kind == "port":
            run_port_job(job)
        elif job.kind == "dir":
            run_dir_job(job)
        else:
            raise CompanionError("未知扫描类型")
        with job.lock:
            done, total = job.done, job.total
        if job.cancel.is_set():
            job.state = "stopped"
        elif done < total:
            job.state = "error"
            job.error = f"扫描未完成（{done}/{total}）"
        else:
            job.state = "done"
    except CompanionError as e:
        job.state = "error"
        job.error = e.message
    except Exception as e:  # noqa: BLE001
        job.state = "error"
        job.error = f"扫描失败：{e}"
    finally:
        job.prepared = {}
        job.t1 = time.time()


class Handler(BaseHTTPRequestHandler):
    server_version = "misc-dashouzi-companion/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _cors(self):
        origin = self.headers.get("Origin")
        if _origin_allowed(origin):
            self.send_header("Access-Control-Allow-Origin", origin or "*")
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Headers", "content-type, x-mdz-token")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Cache-Control", "no-store")

    def _json(self, code: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth(self) -> bool:
        token = self.headers.get("X-MDZ-Token", "")
        try:
            ok = hmac.compare_digest(token, self.server.token)
        except TypeError:
            ok = False
        if not ok:
            self.close_connection = True
            self._json(401, {"ok": False, "error": "token 不正确"})
            return False
        return True

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _scan_status(self, query: str):
        try:
            qs = parse_qs(query)
            job_id = (qs.get("id") or [""])[0]
            if not job_id:
                raise CompanionError("缺少 id")
            with self.server.scan_lock:
                job = self.server.scan_jobs.get(job_id)
            if job is None:
                raise CompanionError("没有这个扫描任务", 404)
            self._json(200, job.snapshot())
        except CompanionError as e:
            self._json(e.code, {"ok": False, "error": e.message})

    def do_GET(self):
        self.server.last_seen = time.time()
        path, _, query = self.path.partition("?")
        if path == "/api/scan/status":
            if not self._auth():
                return
            self._scan_status(query)
            return
        if path == "/api/wordlists":
            if not self._auth():
                return
            out = {"ok": True}
            out.update(wordlist_catalog())
            self._json(200, out)
            return
        if path == "/api/wordlist":
            if not self._auth():
                return
            try:
                qs = parse_qs(query)
                wid = (qs.get("name") or [""])[0]
                lim_raw = (qs.get("limit") or [""])[0]
                try:
                    limit = int(lim_raw) if lim_raw else WORDLIST_DEFAULT_LIMIT
                except ValueError:
                    raise CompanionError("limit 必须是整数")
                out = {"ok": True}
                out.update(read_wordlist_head(wid, limit))
                self._json(200, out)
            except CompanionError as e:
                self._json(e.code, {"ok": False, "error": e.message})
            return
        if path != "/api/status":
            self._json(404, {"ok": False, "error": "not found"})
            return
        if not self._auth():
            return
        self._json(200, {
            "ok": True,
            "version": VERSION,
            "platform": platform.platform(),
            "tools": tool_status(self.server.fake, self.server.tool_dir),
            "actions": action_specs(),
            "scan": {
                "common_ports": COMMON_PORTS,
                "wordlists": {"common": len(common_wordlist()), "full": full_wordlist_info()},
            },
            "archive_wordlists": wordlist_catalog(),
        })

    def _run_tool_payload(self, payload: dict) -> dict:
        data_b64 = payload.get("data_b64") or ""
        if not isinstance(data_b64, str):
            raise CompanionError("data_b64 必须是字符串")
        try:
            data = base64.b64decode(data_b64, validate=True)
        except Exception:
            raise CompanionError("data_b64 不是合法 base64")
        if len(data) > MAX_RAW:
            raise CompanionError("文件太大（>48MB）", 413)
        fields = payload.get("fields") or {}
        if not isinstance(fields, dict):
            raise CompanionError("fields 必须是对象")
        stdin_b64 = payload.get("stdin_b64") or ""
        if not isinstance(stdin_b64, str):
            raise CompanionError("stdin_b64 必须是字符串")
        stdin_data = None
        if stdin_b64:
            try:
                stdin_data = base64.b64decode(stdin_b64, validate=True)
            except Exception:
                raise CompanionError("stdin_b64 不是合法 base64")
            if len(stdin_data) > MAX_STDIN:
                raise CompanionError("stdin 太大（>4MB）", 413)
        with self.server.run_lock:
            return run_action(
                str(payload.get("tool") or ""),
                str(payload.get("action") or ""),
                data,
                str(payload.get("name") or "upload.bin"),
                fields,
                fake=self.server.fake,
                timeout=self.server.timeout,
                stdin_data=stdin_data,
            )

    def _scan_start(self, payload: dict) -> dict:
        kind = str(payload.get("kind") or "")
        if kind not in ("port", "dir"):
            raise CompanionError("kind 必须是 port 或 dir")
        params = payload.get("params") or {}
        if not isinstance(params, dict):
            raise CompanionError("params 必须是对象")
        # 槽位满时先拒，别让解析大字典白跑一遍
        with self.server.scan_lock:
            running = sum(1 for j in self.server.scan_jobs.values() if j.state == "running")
            if running >= 4:
                raise CompanionError("已有 4 个扫描在跑，先等它们结束或停掉", 429)
        prepared: dict | None = None
        if kind == "port":
            if not str(params.get("host") or "").strip():
                raise CompanionError("请填写主机")
            resolve_scan_ports(params)
            keep = ("host", "preset", "ports", "threads", "timeout")
        else:
            base = _normalize_target(params.get("url"))
            words, label = _scan_dir_words(params)
            prepared = {"base": base, "words": words, "label": label}
            keep = ("url", "dict", "extensions", "cookie", "threads", "timeout", "filterSoft404")
        job = ScanJob(kind, {k: params[k] for k in keep if k in params}, prepared=prepared)
        with self.server.scan_lock:
            running = sum(1 for j in self.server.scan_jobs.values() if j.state == "running")
            if running >= 4:
                raise CompanionError("已有 4 个扫描在跑，先等它们结束或停掉", 429)
            self.server.scan_jobs[job.id] = job
            if len(self.server.scan_jobs) > 12:
                old = sorted((j for j in self.server.scan_jobs.values() if j.state != "running"),
                             key=lambda j: j.t0)
                for j in old[: len(self.server.scan_jobs) - 12]:
                    self.server.scan_jobs.pop(j.id, None)
        try:
            threading.Thread(target=_run_scan_job, args=(job,), daemon=True).start()
        except Exception as e:  # noqa: BLE001
            with self.server.scan_lock:
                self.server.scan_jobs.pop(job.id, None)
            raise CompanionError(f"无法启动扫描线程：{e}", 500)
        return {"ok": True, "id": job.id, "kind": kind}

    def _scan_stop(self, payload: dict) -> dict:
        job_id = str(payload.get("id") or "")
        with self.server.scan_lock:
            job = self.server.scan_jobs.get(job_id)
        if job is None:
            raise CompanionError("没有这个扫描任务", 404)
        job.cancel.set()
        return {"ok": True, "id": job_id, "stopping": True}

    def do_POST(self):
        self.server.last_seen = time.time()
        path = self.path.split("?", 1)[0]
        if path == "/api/bye":
            # 页面关闭时发来的告别：立刻退出，跟着浏览器一起关
            if not self._auth():
                return
            self._json(200, {"ok": True, "bye": True})
            if self.server.idle_limit:
                os._exit(0)
            return
        if path not in ("/api/run", "/api/scan/start", "/api/scan/stop"):
            self._json(404, {"ok": False, "error": "not found"})
            return
        if not self._auth():
            return
        length_raw = self.headers.get("Content-Length")
        try:
            length = int(length_raw or "0")
        except ValueError:
            self._json(400, {"ok": False, "error": "Content-Length 无效"})
            return
        if length <= 0 or length > MAX_BODY:
            self.close_connection = True
            self._json(413, {"ok": False, "error": "请求体为空或过大"})
            return
        body = self.rfile.read(length)
        if len(body) != length:
            self._json(400, {"ok": False, "error": "请求体不完整"})
            return
        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception:
            self._json(400, {"ok": False, "error": "JSON 解析失败"})
            return
        if not isinstance(payload, dict):
            self._json(400, {"ok": False, "error": "payload 必须是对象"})
            return
        try:
            if path == "/api/scan/start":
                result = self._scan_start(payload)
            elif path == "/api/scan/stop":
                result = self._scan_stop(payload)
            else:
                result = self._run_tool_payload(payload)
            self._json(200, result)
        except CompanionError as e:
            self._json(e.code, {"ok": False, "error": e.message})
        except Exception:
            self._json(500, {"ok": False, "error": "运行失败（内部错误）"})


def _idle_watchdog(server) -> None:
    """页面不再发心跳就自己退，避免隐藏控制台后留下孤儿进程。"""
    while True:
        time.sleep(1.0)
        if time.time() - getattr(server, "last_seen", 0) > server.idle_limit:
            print("空闲超时，退出", flush=True)
            os._exit(0)


def make_server(host: str, port: int, token: str, fake: bool = False,
                timeout: int = DEFAULT_TIMEOUT, tool_dir: str | None = None,
                idle: int = 0) -> ThreadingHTTPServer:
    if not _is_loopback(host):
        raise SystemExit("拒绝启动：companion 只能监听回环地址（127.0.0.1/localhost）")
    if not token or len(token) < 8:
        raise SystemExit("token 至少 8 个字符")
    if tool_dir:
        os.environ["PATH"] = tool_dir + os.pathsep + os.environ.get("PATH", "")
    try:
        server = ThreadingHTTPServer((host, port), Handler)
    except OSError as e:
        raise SystemExit(f"无法监听 {host}:{port}：{e}") from e
    bound = str(server.server_address[0]).split("%", 1)[0]
    try:
        bound_loopback = ipaddress.ip_address(bound).is_loopback
    except ValueError:
        bound_loopback = False
    if not bound_loopback:
        server.server_close()
        raise SystemExit(f"拒绝启动：实际绑定地址 {bound} 不是回环地址")
    server.token = token
    server.fake = fake
    server.timeout = timeout
    server.tool_dir = tool_dir
    server.idle_limit = max(0, int(idle))
    server.last_seen = time.time()
    server.run_lock = threading.Lock()
    server.scan_jobs = {}
    server.scan_lock = threading.Lock()
    return server


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--fake-tool" in argv:
        idx = argv.index("--fake-tool")
        name = argv[idx + 1] if idx + 1 < len(argv) else ""
        return _fake_tool_main(name, argv[idx + 2:])
    parser = argparse.ArgumentParser(description="misc大手子 本地工具桥")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--token", default=None)
    parser.add_argument("--token-file", default=None,
                        help="从文件读 token；文件不存在就生成并写入（一键启动用，token 保持稳定）")
    parser.add_argument("--fake-tools", action="store_true", help="测试模式：所有工具用内置假实现")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--tool-dir", default=None, help="额外的工具目录（加到 PATH 前）")
    parser.add_argument("--exit-when-idle", type=int, default=0, metavar="SEC",
                        help="空闲超过 SEC 秒就自动退出（0=不退出）。配合网页心跳用，页面关掉后服务自己收摊")
    args = parser.parse_args(argv)

    token = args.token
    if not token and args.token_file:
        tf = Path(args.token_file)
        if tf.exists():
            token = tf.read_text(encoding="utf-8").strip()
        if not token:
            token = secrets.token_urlsafe(24)
            tf.write_text(token, encoding="utf-8")
    token = token or secrets.token_urlsafe(24)
    server = make_server(args.host, args.port, token, args.fake_tools, args.timeout,
                         args.tool_dir, args.exit_when_idle)
    if server.idle_limit:
        threading.Thread(target=_idle_watchdog, args=(server,), daemon=True).start()
    port = server.server_address[1]
    tools = tool_status(args.fake_tools, args.tool_dir)
    print(f"misc大手子 companion v{VERSION}")
    print(f"URL=http://127.0.0.1:{port}")
    print(f"PORT={port}")
    print(f"TOKEN={token}")
    print("tools: " + " ".join(f"{k}={'yes' if v['ok'] else 'no'}" for k, v in tools.items()))
    if args.fake_tools:
        print("mode: fake tools (仅测试)")
    print("只监听本机；Ctrl+C 退出")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n退出")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
