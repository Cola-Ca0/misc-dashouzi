#!/usr/bin/env python3
"""companion.py 回归测试：命令白名单、鉴权、假装工具、真实 exiftool（可选）。"""
import base64
import http.client
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import companion  # noqa: E402

TOKEN = "testtoken123"


class CompanionUnit(unittest.TestCase):
    def test_sanitize_name(self):
        self.assertEqual(companion.sanitize_name("../../etc/passwd"), "passwd")
        self.assertEqual(companion.sanitize_name("a<b>?.png"), "ab.png")
        self.assertEqual(companion.sanitize_name("a&b;c.png"), "abc.png")
        self.assertEqual(companion.sanitize_name("-rf.jpg"), "_-rf.jpg")
        self.assertEqual(companion.sanitize_name("CON.png"), "_CON.png")
        self.assertEqual(companion.sanitize_name(""), "upload.bin")
        self.assertEqual(companion.sanitize_name(".."), "upload.bin")
        long_py = companion.sanitize_name("a" * 200 + ".py")
        self.assertTrue(long_py.endswith(".py") and len(long_py) <= 120, long_py)
        self.assertLessEqual(len(companion.sanitize_name("x" * 200)), 120)

    def test_build_zsteg_extract(self):
        argv, mode, _ = companion.build_command("zsteg.extract", "a.png", {"expr": "b1,rgb,lsb,xy"})
        self.assertEqual(mode, "binary")
        self.assertIn("-E", argv)
        self.assertIn("b1,rgb,lsb,xy", argv)
        with self.assertRaises(companion.CompanionError):
            companion.build_command("zsteg.extract", "a.png", {"expr": "b1,rgb,lsb,xy; rm -rf /"})

    def test_build_steghide_and_action_mismatch(self):
        argv, mode, _ = companion.build_command("steghide.extract", "a.jpg", {"password": "pw"})
        self.assertEqual(mode, "files")
        self.assertIn("-sf", argv)
        self.assertIn("pw", argv)
        with self.assertRaises(companion.CompanionError):
            companion.run_action("zsteg", "steghide.extract", b"x", "a.jpg", {}, fake=True)

    def test_server_rejects_remote_bind(self):
        with self.assertRaises(SystemExit):
            companion.make_server("0.0.0.0", 0, TOKEN, fake=True)
        with self.assertRaises(SystemExit):
            companion.make_server("::1", 0, TOKEN, fake=True)

    def test_timeout_kills_tree_and_cleans(self):
        before = set(Path(tempfile.gettempdir()).glob("mdz-*"))
        sleep_cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
        t0 = time.time()
        with mock.patch.object(companion, "resolve_tool", return_value=sleep_cmd):
            with self.assertRaises(companion.CompanionError) as cm:
                companion.run_action("zsteg", "zsteg.scan", b"x", "a.png", fake=False, timeout=1)
        self.assertEqual(cm.exception.code, 504)
        self.assertLess(time.time() - t0, 6)
        after = set(Path(tempfile.gettempdir()).glob("mdz-*"))
        self.assertEqual(after, before, "超时后临时目录未清理：" + repr(after - before))

    def test_action_specs_unique(self):
        specs = companion.action_specs()
        ids = [x["id"] for x in specs]
        self.assertEqual(len(ids), len(set(ids)))
        public = [a for a, meta in companion.ACTIONS.items() if not meta.get("internal")]
        self.assertEqual(len(specs), len(public))
        self.assertNotIn("run.python", ids)
        self.assertNotIn("run.file", ids)
        self.assertIn("run.python", companion.ACTIONS)
        self.assertIn("run.file", companion.ACTIONS)

    def test_run_python_and_file_builtin(self):
        code = "import sys\nprint(open('ctx.txt').read())\nprint(sys.stdin.read())\nprint(sum(range(10)))"
        r = companion.run_action("builtin", "run.python", b"hello-ctx", "ctx.txt",
                                 {"code": code}, fake=True, stdin_data=b"stdin-ctx")
        self.assertEqual(r["exit"], 0, r["stderr"])
        self.assertIn("hello-ctx", r["stdout"])
        self.assertIn("stdin-ctx", r["stdout"])
        self.assertIn("45", r["stdout"])
        self.assertEqual(r["tool"], "builtin")
        self.assertEqual(r["mode"], "text")
        # 运行 .py 题目文件：data 是文件本体，argv[1:] 为空
        r2 = companion.run_action("builtin", "run.file", b"import sys\nprint('argc', len(sys.argv))\n",
                                  "demo.py", {}, fake=True)
        self.assertEqual(r2["exit"], 0, r2["stderr"])
        self.assertIn("argc 1", r2["stdout"])
        # 产生的文件进产物（不把输入/脚本本身当产物）
        r3 = companion.run_action("builtin", "run.python",
                                  b"ignored?", "ctx.txt",
                                  {"code": "open('out.txt','w').write('artifact-data')\nprint('done')"},
                                  fake=True)
        self.assertEqual(r3["exit"], 0, r3["stderr"])
        self.assertIn("out.txt", [a["name"] for a in r3["artifacts"]])
        self.assertNotIn("snippet.py", [a["name"] for a in r3["artifacts"]])
        self.assertNotIn("ctx.txt", [a["name"] for a in r3["artifacts"]])
        # 不支持的扩展名 / 缺代码 / 工具不匹配
        with self.assertRaises(companion.CompanionError):
            companion.run_action("builtin", "run.file", b"hi", "note.txt", {}, fake=True)
        with self.assertRaises(companion.CompanionError):
            companion.run_action("builtin", "run.python", b"", "x.txt", {}, fake=True)
        with self.assertRaises(companion.CompanionError):
            companion.run_action("upx", "run.python", b"", "x.txt", {"code": "print(1)"}, fake=True)
        # 超时也给出 504 并清理临时目录
        with self.assertRaises(companion.CompanionError) as cm:
            companion.run_action("builtin", "run.python", b"", "x.txt", {"code": "import time; time.sleep(10)"},
                                 timeout=1)
        self.assertEqual(cm.exception.code, 504)

    def test_upx_command_and_resolve(self):
        argv, mode, _ = companion.build_command("upx.unpack", "/tmp/a.exe", {})
        self.assertEqual(argv, ["-d", "-o", "upx-unpacked.bin", "/tmp/a.exe"])
        self.assertEqual(mode, "files")
        self.assertIn("upx", companion.TOOL_NAMES)
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "my-upx.exe"
            fake.write_bytes(b"x")
            with mock.patch.dict(os.environ, {"MDZ_UPX": str(fake)}):
                self.assertEqual(companion.resolve_tool("upx")[0], str(fake))

    def test_popen_oserror_is_companion_error(self):
        with mock.patch.object(companion.subprocess, "Popen", side_effect=OSError("boom")):
            with self.assertRaises(companion.CompanionError) as cm:
                companion.run_action("builtin", "run.python", b"", "x.txt", {"code": "print(1)"})
            self.assertEqual(cm.exception.code, 400)
            self.assertIn("无法启动程序", cm.exception.message)

    def test_cleanup_temp_removes_readonly_files(self):
        td = tempfile.mkdtemp(prefix="mdz-ro-")
        f = Path(td) / "ro.txt"
        f.write_text("x", encoding="utf-8")
        os.chmod(f, 0o444)
        companion._cleanup_temp(td)
        self.assertFalse(Path(td).exists())

    def test_lzma_decompress_builtin(self):
        blob = companion.lzma.compress(b"flag{lzma_builtin}", format=companion.lzma.FORMAT_ALONE)
        payload = b"\x00" * 37 + blob
        # 自动定位
        r = companion.run_action("builtin", "lzma.decompress", payload, "x.bin", {})
        self.assertIn("flag{lzma_builtin}", r["stdout"])
        self.assertEqual(r["tool"], "builtin")
        self.assertTrue(r["artifacts"], "解出的明文应当作为产物返回")
        # 显式偏移（0x25 = 37），十进制写法也要认
        r2 = companion.run_action("builtin", "lzma.decompress", payload, "x.bin", {"offset": "0x25"})
        self.assertIn("flag{lzma_builtin}", r2["stdout"])
        r3 = companion.run_action("builtin", "lzma.decompress", payload, "x.bin", {"offset": "37"})
        self.assertIn("flag{lzma_builtin}", r3["stdout"])
        # 没有 LZMA 时必须明确报错，不能静默成功
        with self.assertRaises(companion.CompanionError):
            companion.run_action("builtin", "lzma.decompress", b"no lzma here " * 8, "x.bin", {})
        # 工具/动作不匹配要拒绝
        with self.assertRaises(companion.CompanionError):
            companion.run_action("zsteg", "lzma.decompress", payload, "x.bin", {})


class CompanionHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = companion.make_server("127.0.0.1", 0, TOKEN, fake=True)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def call(self, path, body=None, token=TOKEN):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=body,
            headers={"X-MDZ-Token": token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as f:
                return f.status, json.loads(f.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            finally:
                e.close()

    def run_payload(self, tool, action, data=b"hello", name="demo.png", fields=None):
        return json.dumps({
            "tool": tool, "action": action, "name": name,
            "data_b64": base64.b64encode(data).decode(), "fields": fields or {},
        }).encode()

    def test_status_and_auth(self):
        code, body = self.call("/api/status")
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(set(body["tools"]), set(companion.TOOL_NAMES))
        self.assertTrue(all(v["ok"] for v in body["tools"].values()))
        code, body = self.call("/api/status", token="wrong-token")
        self.assertEqual(code, 401)
        self.assertFalse(body["ok"])

    def test_upx_unpack_action(self):
        code, body = self.call("/api/run", self.run_payload("upx", "upx.unpack", data=b"PACKED", name="a.exe"))
        self.assertEqual(code, 200)
        self.assertEqual(body["exit"], 0)
        names = [a["name"] for a in body["artifacts"]]
        self.assertIn("upx-unpacked.bin", names)
        art = next(a for a in body["artifacts"] if a["name"] == "upx-unpacked.bin")
        self.assertTrue(base64.b64decode(art["b64"]).startswith(b"FAKE_UPX_UNPACKED\n"))
        code, body = self.call("/api/run", self.run_payload("upx", "upx.unpack", data=b"FAKE_UPX_FAIL", name="b.exe"))
        self.assertEqual(code, 200)
        self.assertNotEqual(body["exit"], 0)
        self.assertIn("CantUnpackException", body["stderr"])
        self.assertEqual(body["artifacts"], [])
        code, body = self.call("/api/run", self.run_payload("zsteg", "upx.unpack", data=b"x", name="c.exe"))
        self.assertEqual(code, 400)

    def test_run_python_http(self):
        payload = {
            "tool": "builtin", "action": "run.python", "name": "ctx.txt",
            "data_b64": base64.b64encode(b"ctx-body").decode(),
            "fields": {"code": "import sys\nprint(open('ctx.txt').read())\nprint(sys.stdin.read())"},
            "stdin_b64": base64.b64encode(b"stdin-body").decode(),
        }
        code, body = self.call("/api/run", json.dumps(payload).encode())
        self.assertEqual(code, 200, body)
        self.assertEqual(body["exit"], 0, body)
        self.assertIn("ctx-body", body["stdout"])
        self.assertIn("stdin-body", body["stdout"])
        # stdin_b64 非法 / 缺少 code / 工具不匹配
        bad = dict(payload, stdin_b64="!!not-base64!!")
        code, body = self.call("/api/run", json.dumps(bad).encode())
        self.assertEqual(code, 400)
        bad2 = dict(payload, fields={})
        code, body = self.call("/api/run", json.dumps(bad2).encode())
        self.assertEqual(code, 400)
        bad3 = dict(payload, tool="upx")
        code, body = self.call("/api/run", json.dumps(bad3).encode())
        self.assertEqual(code, 400)
        # status 里的动作列表不暴露 internal 动作
        code, st = self.call("/api/status")
        self.assertEqual(code, 200)
        self.assertFalse(any(a["id"].startswith("run.") for a in st["actions"]))
        self.assertEqual(st["version"], companion.VERSION)

    def test_non_ascii_token_is_401(self):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/status",
            headers={"X-MDZ-Token": "üü"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(cm.exception.code, 401)
        cm.exception.close()

    def test_cors_origin_allowlist(self):
        def headers_for(origin):
            h = {"X-MDZ-Token": TOKEN}
            if origin is not None:
                h["Origin"] = origin
            req = urllib.request.Request(f"http://127.0.0.1:{self.port}/api/status", headers=h)
            with urllib.request.urlopen(req, timeout=10) as f:
                return f.headers
        self.assertIsNone(headers_for("http://evil.example").get("Access-Control-Allow-Origin"))
        self.assertEqual(headers_for("null").get("Access-Control-Allow-Origin"), "null")
        self.assertEqual(headers_for("http://127.0.0.1:3000").get("Access-Control-Allow-Origin"), "http://127.0.0.1:3000")
        self.assertEqual(headers_for(None).get("Access-Control-Allow-Origin"), "*")

    def test_oversized_body_is_413(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("POST", "/api/run")
            conn.putheader("X-MDZ-Token", TOKEN)
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(companion.MAX_BODY + 1))
            conn.endheaders()
            resp = conn.getresponse()
            self.assertEqual(resp.status, 413)
            resp.read()
        finally:
            conn.close()

    def test_fake_zsteg_scan_and_extract(self):
        code, body = self.call("/api/run", self.run_payload("zsteg", "zsteg.scan"))
        self.assertEqual(code, 200)
        self.assertIn("FAKE zsteg scan", body["stdout"])
        self.assertEqual(body["exit"], 0)
        code, body = self.call("/api/run", self.run_payload("zsteg", "zsteg.extract"))
        self.assertEqual(code, 200)
        names = [a["name"] for a in body["artifacts"]]
        self.assertIn("zsteg-extract.bin", names)
        art = next(a for a in body["artifacts"] if a["name"] == "zsteg-extract.bin")
        self.assertTrue(base64.b64decode(art["b64"]).startswith(b"FAKE_ZSTEG_BINARY"))

    def test_fake_binwalk_and_steghide_artifacts(self):
        code, body = self.call("/api/run", self.run_payload("binwalk", "binwalk.extract"))
        self.assertEqual(code, 200)
        self.assertIn("FAKE binwalk extract", body["stdout"])
        self.assertTrue(any(a["name"].endswith("payload.txt") for a in body["artifacts"]))
        code, body = self.call("/api/run", self.run_payload(
            "steghide", "steghide.extract", name="demo.jpg", fields={"password": "pw"}))
        self.assertEqual(code, 200)
        self.assertTrue(any(a["name"] == "steghide-output.txt" for a in body["artifacts"]))
        self.assertIn("<PASSWORD>", body["command"])
        self.assertNotIn(" pw", body["command"])
        code, body = self.call("/api/run", self.run_payload("bkcrack", "bkcrack.list", name="demo.zip"))
        self.assertEqual(code, 200)
        self.assertIn("FAKE bkcrack", body["stdout"])

    def test_rejects_bad_requests(self):
        code, body = self.call("/api/run", self.run_payload("zsteg", "steghide.extract"))
        self.assertEqual(code, 400)
        self.assertFalse(body["ok"])
        code, body = self.call("/api/run", self.run_payload("zsteg", "nope"))
        self.assertEqual(code, 400)
        bad = json.dumps({"tool": "zsteg", "action": "zsteg.scan", "data_b64": "!!!"}).encode()
        code, body = self.call("/api/run", bad)
        self.assertEqual(code, 400)

    @unittest.skipUnless(shutil.which("exiftool"), "exiftool 未安装")
    def test_real_exiftool_meta(self):
        fixture = ROOT / "tests" / "fixtures" / "exif_xp.jpg"
        if not fixture.exists():
            self.skipTest("缺少 exif fixture")
        res = companion.run_action(
            "exiftool", "exiftool.meta", fixture.read_bytes(), fixture.name,
            {}, fake=False, timeout=30)
        self.assertEqual(res["exit"], 0)
        self.assertIn("ExifTool", res["stdout"])
        self.assertIsInstance(res["artifacts"], list)


class ScanUnit(unittest.TestCase):
    def test_parse_port_spec(self):
        self.assertEqual(companion.parse_port_spec("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])
        self.assertEqual(companion.parse_port_spec("8002-8000"), [8000, 8001, 8002])
        self.assertEqual(companion.parse_port_spec(" 80 , 80 "), [80])
        self.assertEqual(companion.parse_port_spec("8000 - 8002"), [8000, 8001, 8002])
        self.assertEqual(companion.parse_port_spec("80\t443"), [80, 443])
        self.assertEqual(companion.parse_port_spec("80\n443"), [80, 443])
        for bad in ("", " ", "0", "65536", "abc", "80-", "-80", "1-2-3", "8_0", "+80", "８０"):
            with self.assertRaises(companion.CompanionError, msg=bad):
                companion.parse_port_spec(bad)

    def test_resolve_scan_ports(self):
        self.assertEqual(companion.resolve_scan_ports({"preset": "common"}), companion.COMMON_PORTS)
        self.assertEqual(len(companion.resolve_scan_ports({"preset": "1-1024"})), 1024)
        self.assertEqual(companion.resolve_scan_ports({"preset": "custom", "ports": "9,10-11"}), [9, 10, 11])
        with self.assertRaises(companion.CompanionError):
            companion.resolve_scan_ports({"preset": "custom", "ports": ""})

    def test_scan_number_params(self):
        self.assertEqual(companion._scan_float({"timeout": 0}, "timeout", 1.0, 0.1, 10.0), 0.1)
        self.assertEqual(companion._scan_float({"timeout": -5}, "timeout", 1.0, 0.1, 10.0), 0.1)
        self.assertEqual(companion._scan_float({"timeout": 99}, "timeout", 1.0, 0.1, 10.0), 10.0)
        self.assertEqual(companion._scan_float({"timeout": "x"}, "timeout", 1.0, 0.1, 10.0), 1.0)
        self.assertEqual(companion._scan_float({"timeout": float("nan")}, "timeout", 1.0, 0.1, 10.0), 1.0)
        self.assertEqual(companion._scan_int({"threads": 0}, "threads", 20, 1, 64), 1)
        self.assertEqual(companion._scan_int({"threads": 999}, "threads", 20, 1, 64), 64)

    def test_common_wordlist(self):
        words = companion.common_wordlist()
        self.assertGreater(len(words), 300)
        self.assertEqual(len(words), len(set(words)))
        self.assertIn("robots.txt", words)
        self.assertIn("admin/login.php", words)
        self.assertIn(".git/HEAD", words)

    def test_scan_dir_words_custom_and_ext(self):
        words, label = companion._scan_dir_words({"dict": "custom", "customDict": "a\n# c\n\nb\n"})
        self.assertEqual(words, ["a", "b"])
        self.assertEqual(label, "自定义字典")
        words, _ = companion._scan_dir_words({"dict": "custom", "customDict": "admin\nflag.txt\n", "extensions": ".php,.zip"})
        self.assertEqual(words, ["admin", "flag.txt", "admin.php", "admin.zip"])
        with self.assertRaises(companion.CompanionError):
            companion._scan_dir_words({"dict": "custom", "customDict": ""})

    def test_scan_dir_words_dedupe_placeholder_and_query(self):
        words, _ = companion._scan_dir_words({"dict": "custom", "customDict": "admin\n/admin\nadmin/\nadmin\n"})
        self.assertEqual(words, ["admin", "admin/"])
        base = "index.%EXT%\n/api?x=1\na.b\nfoo#frag\n%EXT%\n"
        words, _ = companion._scan_dir_words({"dict": "custom", "customDict": base})
        self.assertEqual(words, ["/api?x=1", "a.b", "foo#frag"])  # 无扩展名时 %EXT% 行跳过（同 dirsearch）
        words, _ = companion._scan_dir_words({"dict": "custom", "customDict": base, "extensions": "php,bak"})
        self.assertEqual(words, [
            "index.%EXT%", "/api?x=1", "a.b", "foo#frag", "%EXT%",
            "index.php", "index.bak", "/api.php?x=1", "/api.bak?x=1",
            "foo.php#frag", "foo.bak#frag", "php", "bak",
        ])
        with self.assertRaises(companion.CompanionError):
            companion._scan_dir_words({"dict": "custom", "customDict": "a\n", "extensions": ",".join("e%d" % i for i in range(51))})
        with self.assertRaises(companion.CompanionError):
            companion._scan_dir_words({"dict": "custom", "customDict": "a\n", "extensions": "x" * 25})

    def test_full_wordlist_behavior(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dicc.txt"
            content = "# c\n\nadmin\nadmin\n/app\nindex.%EXT%\nbackup.%EXT%\nfoo?x=1\n"
            p.write_text(content, encoding="utf-8")
            with mock.patch.object(companion, "find_full_wordlist", return_value=p):
                words, label = companion._scan_dir_words({"dict": "full"})
                self.assertEqual(words, ["admin", "/app", "foo?x=1"])
                self.assertIn("dicc.txt", label)
                words, _ = companion._scan_dir_words({"dict": "full", "extensions": "php"})
                self.assertEqual(words, [
                    "admin", "/app", "index.%EXT%", "backup.%EXT%", "foo?x=1",
                    "admin.php", "/app.php", "index.php", "backup.php", "foo.php?x=1",
                ])
                self.assertEqual(companion.full_wordlist_info()["count"], 6)
                p.write_text(content + "extra\n", encoding="utf-8")
                stamp = time.time() + 10
                os.utime(p, (stamp, stamp))
                self.assertEqual(companion.full_wordlist_info()["count"], 7)
            with mock.patch.object(companion, "find_full_wordlist", return_value=None):
                with self.assertRaises(companion.CompanionError) as cm:
                    companion._scan_dir_words({"dict": "full"})
                self.assertIn("dirsearch", str(cm.exception))


class _ScanSite(BaseHTTPRequestHandler):
    """测试用站点：固定几个 200/403/302，其余 404；wild=True 时未知路径返回 200；chunked_wild 时未知路径返回 >128KB 的 chunked 200。"""
    wild = False
    chunked_wild = False
    requests = []
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send_chunked(self, size: int):
        self.send_response(200)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        block = b"x" * 4096
        sent = 0
        while sent < size:
            part = block[: min(len(block), size - sent)]
            self.wfile.write(("%x\r\n" % len(part)).encode() + part + b"\r\n")
            sent += len(part)
        self.wfile.write(b"0\r\n\r\n")

    def do_GET(self):
        path = self.path
        type(self).requests.append((path, self.headers.get("Cookie", "")))
        known = {"/admin/": 200, "/login.php": 200, "/flag.txt": 200, "/api/v1": 200}
        if path in known:
            body = b"hello " + path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/secret":
            self.send_response(403)
            self.send_header("Content-Length", "3")
            self.end_headers()
            self.wfile.write(b"no!")
        elif path == "/go":
            self.send_response(302)
            self.send_header("Location", "/admin/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path.startswith("/slow"):
            time.sleep(0.3)
            body = b"slow ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif type(self).chunked_wild:
            self._send_chunked(140000 if path == "/bigreal" else 135000)
        elif type(self).wild:
            body = b"wildcard page body"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"not found page x" * 3
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


class _QuietSite(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # 扫描端主动断开（读满上限即关）属正常现象，不刷 traceback


class CompanionScanHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _QuietSite(("127.0.0.1", 0), _ScanSite)
        cls.site_port = cls.site.server_address[1]
        threading.Thread(target=cls.site.serve_forever, daemon=True).start()
        cls.srv = companion.make_server("127.0.0.1", 0, TOKEN, fake=True)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.site.shutdown()
        cls.site.server_close()
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        _ScanSite.requests.clear()
        _ScanSite.wild = False
        _ScanSite.chunked_wild = False

    def call(self, path, body=None, token=TOKEN):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=body,
            headers={"X-MDZ-Token": token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as f:
                return f.status, json.loads(f.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            finally:
                e.close()

    def start_scan(self, kind, params):
        return self.call("/api/scan/start", json.dumps({"kind": kind, "params": params}).encode())

    def wait_job(self, job_id, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            code, st = self.call(f"/api/scan/status?id={job_id}")
            self.assertEqual(code, 200)
            if st["state"] != "running":
                return st
            time.sleep(0.05)
        self.fail("扫描超时未结束")

    def test_status_includes_scan_info(self):
        code, body = self.call("/api/status")
        self.assertEqual(code, 200)
        scan = body["scan"]
        self.assertIn(80, scan["common_ports"])
        self.assertGreaterEqual(scan["wordlists"]["common"], 300)
        self.assertIn("path", scan["wordlists"]["full"])
        self.assertIn("count", scan["wordlists"]["full"])

    def test_dir_scan_custom_dict(self):
        params = {
            "url": f"http://127.0.0.1:{self.site_port}/", "dict": "custom",
            "customDict": "admin/\nlogin.php\nflag.txt\napi/v1\nsecret\nmissing\n",
            "threads": 4, "timeout": 2,
        }
        code, body = self.start_scan("dir", params)
        self.assertEqual(code, 200)
        st = self.wait_job(body["id"])
        self.assertEqual(st["state"], "done")
        self.assertEqual(st["done"], st["total"])
        self.assertEqual(st["extra"]["baseline"]["status"], 404)
        found = {r["path"]: r for r in st["results"]}
        self.assertEqual(set(found), {"/admin/", "/login.php", "/flag.txt", "/api/v1", "/secret"})
        self.assertEqual(found["/secret"]["code"], 403)
        self.assertEqual(found["/admin/"]["code"], 200)
        self.assertEqual(found["/admin/"]["size"], len("hello /admin/"))
        self.assertEqual(st["hits"], 5)
        self.assertFalse(st["truncated"])
        self.assertFalse(found["/admin/"].get("truncated"))

    def test_dir_scan_redirect_and_cookie(self):
        params = {
            "url": f"http://127.0.0.1:{self.site_port}/", "dict": "custom",
            "customDict": "go\n", "cookie": "PHPSESSID=abc123", "threads": 1, "timeout": 2,
        }
        code, body = self.start_scan("dir", params)
        self.assertEqual(code, 200)
        st = self.wait_job(body["id"])
        self.assertEqual(st["state"], "done")
        self.assertEqual(len(st["results"]), 1)
        r = st["results"][0]
        self.assertEqual((r["path"], r["code"], r["location"]), ("/go", 302, "/admin/"))
        paths = [p for p, _ in _ScanSite.requests]
        self.assertIn("/go", paths)
        self.assertNotIn("/admin/", paths)  # 302 不跟随
        self.assertTrue(_ScanSite.requests)
        self.assertTrue(all(c == "PHPSESSID=abc123" for _, c in _ScanSite.requests))

    def test_dir_scan_rejects_bad_urls(self):
        base = f"http://127.0.0.1:{self.site_port}"
        for url in (f"{base}/?a=1", f"{base}/#frag", f"http://u:p@127.0.0.1:{self.site_port}/", "http://127.0.0.1:notaport/"):
            code, body = self.start_scan("dir", {"url": url, "dict": "custom", "customDict": "admin/\n"})
            self.assertEqual(code, 400, url)

    def test_dir_scan_chunked_size_cap(self):
        _ScanSite.chunked_wild = True
        try:
            params = {
                "url": f"http://127.0.0.1:{self.site_port}/", "dict": "custom",
                "customDict": "admin/\nbigreal\n", "threads": 2, "timeout": 3,
            }
            code, body = self.start_scan("dir", params)
            self.assertEqual(code, 200)
            st = self.wait_job(body["id"], timeout=20)
            self.assertEqual(st["state"], "done")
            found = {r["path"]: r for r in st["results"]}
            self.assertIn("/admin/", found)
            self.assertEqual(found["/admin/"]["size"], len("hello /admin/"))
            self.assertFalse(found["/admin/"].get("truncated"))
            self.assertIn("/bigreal", found)
            self.assertTrue(found["/bigreal"].get("truncated"))
            self.assertEqual(found["/bigreal"]["size"], companion._DIR_READ_CAP)
        finally:
            _ScanSite.chunked_wild = False

    def test_dir_scan_ignores_env_proxy(self):
        job = companion.ScanJob("dir", {
            "url": f"http://127.0.0.1:{self.site_port}/", "dict": "custom",
            "customDict": "admin/\n", "threads": 1, "timeout": 2,
        })
        env = {
            "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
            "http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9",
            "NO_PROXY": "", "no_proxy": "",
        }
        with mock.patch.dict(os.environ, env):
            companion.run_dir_job(job)
        self.assertEqual([r["path"] for r in job.results], ["/admin/"])

    def test_dir_scan_stop(self):
        params = {
            "url": f"http://127.0.0.1:{self.site_port}/", "dict": "custom",
            "customDict": "slow1\nslow2\nslow3\nslow4\n", "threads": 1, "timeout": 2,
        }
        code, body = self.start_scan("dir", params)
        self.assertEqual(code, 200)
        deadline = time.time() + 5
        while time.time() < deadline:
            _, st = self.call(f"/api/scan/status?id={body['id']}")
            if st["state"] != "running" or st["total"]:
                break
            time.sleep(0.02)
        code, stop = self.call("/api/scan/stop", json.dumps({"id": body["id"]}).encode())
        self.assertEqual(code, 200)
        st = self.wait_job(body["id"], timeout=10)
        self.assertEqual(st["state"], "stopped")
        self.assertLess(st["done"], st["total"])

    def test_dir_scan_soft404_filter(self):
        _ScanSite.wild = True
        try:
            params = {
                "url": f"http://127.0.0.1:{self.site_port}/", "dict": "custom",
                "customDict": "admin/\nnope1\nnope2\n", "threads": 2, "timeout": 2,
            }
            code, body = self.start_scan("dir", params)
            self.assertEqual(code, 200)
            st = self.wait_job(body["id"])
            self.assertEqual(st["extra"]["baseline"]["status"], 200)
            self.assertEqual([r["path"] for r in st["results"]], ["/admin/"])
            params["filterSoft404"] = False
            code, body = self.start_scan("dir", params)
            st = self.wait_job(body["id"])
            self.assertEqual(len(st["results"]), 3)
        finally:
            _ScanSite.wild = False

    def test_port_scan_finds_open_port(self):
        ls = socket.socket()
        ls.bind(("127.0.0.1", 0))
        ls.listen(5)
        try:
            open_port = ls.getsockname()[1]
            params = {"host": "127.0.0.1", "preset": "custom",
                      "ports": f"1,{open_port}", "threads": 4, "timeout": 0.3}
            code, body = self.start_scan("port", params)
            self.assertEqual(code, 200)
            st = self.wait_job(body["id"])
            self.assertEqual(st["state"], "done")
            ports = [r["port"] for r in st["results"]]
            self.assertIn(open_port, ports)
            self.assertNotIn(1, ports)
            self.assertEqual(st["extra"]["address"], "127.0.0.1")
        finally:
            ls.close()

    def test_scan_stop(self):
        # 用可控的慢 _scan_port 让任务停在「跑到一半」，不依赖平台 connect 延迟
        def slow(job, family, sockaddr, port, timeout):
            job.cancel.wait(5)
        with mock.patch.object(companion, "_scan_port", slow):
            code, body = self.start_scan("port", {"host": "127.0.0.1", "preset": "custom",
                                                  "ports": "1-20", "threads": 2, "timeout": 0.5})
            self.assertEqual(code, 200)
            code, stop = self.call("/api/scan/stop", json.dumps({"id": body["id"]}).encode())
            self.assertEqual(code, 200)
            self.assertTrue(stop["stopping"])
            st = self.wait_job(body["id"], timeout=10)
            self.assertEqual(st["state"], "stopped")
            self.assertLess(st["done"], st["total"])

    def test_scan_limits_and_eviction(self):
        def slow(job, family, sockaddr, port, timeout):
            job.cancel.wait(5)

        def fast(job, family, sockaddr, port, timeout):
            pass

        params = {"host": "127.0.0.1", "preset": "custom", "ports": "9", "threads": 1, "timeout": 0.2}
        with mock.patch.object(companion, "_scan_port", slow):
            ids = []
            for _ in range(4):
                code, body = self.start_scan("port", params)
                self.assertEqual(code, 200)
                ids.append(body["id"])
            code, body = self.start_scan("port", params)
            self.assertEqual(code, 429)
            for jid in ids:
                code, _ = self.call("/api/scan/stop", json.dumps({"id": jid}).encode())
                self.assertEqual(code, 200)
            for jid in ids:
                self.assertEqual(self.wait_job(jid, timeout=10)["state"], "stopped")
        with mock.patch.object(companion, "_scan_port", fast):
            new_ids = []
            for _ in range(13):
                code, body = self.start_scan("port", params)
                self.assertEqual(code, 200)
                new_ids.append(body["id"])
                self.assertEqual(self.wait_job(body["id"], timeout=10)["state"], "done")
            self.assertLessEqual(len(self.srv.scan_jobs), 12)
            self.assertNotIn(new_ids[0], self.srv.scan_jobs)
            code, _ = self.call(f"/api/scan/status?id={new_ids[0]}")
            self.assertEqual(code, 404)

    def test_scan_rejects_bad_requests(self):
        code, body = self.start_scan("nope", {})
        self.assertEqual(code, 400)
        code, body = self.start_scan("port", {"host": "", "preset": "common"})
        self.assertEqual(code, 400)
        code, body = self.start_scan("port", {"host": "127.0.0.1", "preset": "custom", "ports": "0-5"})
        self.assertEqual(code, 400)
        code, body = self.start_scan("dir", {"url": "ftp://x/", "dict": "common"})
        self.assertEqual(code, 400)
        code, body = self.start_scan("dir", {"url": "http://127.0.0.1:1/", "dict": "custom", "customDict": ""})
        self.assertEqual(code, 400)
        code, body = self.call("/api/scan/start", b"{not json")
        self.assertEqual(code, 400)
        code, body = self.call("/api/scan/start", b"[1,2]")
        self.assertEqual(code, 400)
        code, body = self.call("/api/scan/start", json.dumps({"kind": "port", "params": [1]}).encode())
        self.assertEqual(code, 400)
        code, body = self.call("/api/scan/status")
        self.assertEqual(code, 400)
        code, body = self.call("/api/scan/status?id=nope")
        self.assertEqual(code, 404)
        code, body = self.call("/api/scan/start", b"{}", token="wrong-token")
        self.assertEqual(code, 401)
        code, body = self.call("/api/scan/status?id=nope", token="wrong-token")
        self.assertEqual(code, 401)
        code, body = self.call("/api/scan/stop", b'{"id":"nope"}', token="wrong-token")
        self.assertEqual(code, 401)
        code, body = self.call("/api/scan/stop", b'{"id":"nope"}')
        self.assertEqual(code, 404)


class ArchiveWordlistHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "dict").mkdir()
        (root / "dict" / "pinyin_all.txt").write_text("woaini\r\nxiaohe\r\nhuyiming\r\n", encoding="utf-8")
        (root / "dict" / "keyboard_all.txt").write_text("123456\nqwerty\n", encoding="utf-8")
        (root / "dict" / "digit_and_letter_top1000.txt").write_text("a1\n", encoding="utf-8")
        (root / "dict" / "StrongPassword.txt").write_text("!QAZ2wsx\n", encoding="utf-8")
        (root / "english.dic").write_text("hello\r\nworld\r\n", encoding="utf-8")
        (root / "dict.txt").write_text("123456\npassword\n" * 3, encoding="utf-8")
        cls.old_env = os.environ.get("MDZ_ARCHPR_DIR")
        os.environ["MDZ_ARCHPR_DIR"] = str(root)
        cls.srv = companion.make_server("127.0.0.1", 0, TOKEN, fake=True)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        if cls.old_env is None:
            os.environ.pop("MDZ_ARCHPR_DIR", None)
        else:
            os.environ["MDZ_ARCHPR_DIR"] = cls.old_env
        cls.tmp.cleanup()

    def call(self, path, token=TOKEN):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            headers={"X-MDZ-Token": token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as f:
                return f.status, json.loads(f.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            finally:
                e.close()

    def test_catalog_and_auth(self):
        code, body = self.call("/api/wordlists")
        self.assertEqual(code, 200)
        self.assertTrue(body["available"])
        self.assertEqual({f["id"] for f in body["files"]}, {w[0] for w in companion.ARCHPR_WORDLISTS})
        self.assertTrue(all(f["bytes"] > 0 for f in body["files"]))
        self.assertEqual(self.call("/api/wordlists", token="bad")[0], 401)
        code, body = self.call("/api/status")
        self.assertEqual(code, 200)
        self.assertTrue(body["archive_wordlists"]["available"])
        self.assertEqual({f["id"] for f in body["archive_wordlists"]["files"]},
                         {w[0] for w in companion.ARCHPR_WORDLISTS})

    def test_read_limits_and_validation(self):
        code, body = self.call("/api/wordlist?name=pinyin_all&limit=2")
        self.assertEqual(code, 200)
        self.assertEqual(body["lines"], ["woaini", "xiaohe"])
        self.assertTrue(body["truncated"])
        code, body = self.call("/api/wordlist?name=keyboard_all")
        self.assertEqual(body["lines"], ["123456", "qwerty"])
        self.assertFalse(body["truncated"])
        code, body = self.call("/api/wordlist?name=pinyin_all&limit=0")
        self.assertEqual(len(body["lines"]), 1)
        code, body = self.call("/api/wordlist?name=pinyin_all&limit=abc")
        self.assertEqual(code, 400)
        self.assertEqual(self.call("/api/wordlist?name=../../etc/passwd")[0], 404)
        self.assertEqual(self.call("/api/wordlist?name=nope")[0], 404)
        code, body = self.call("/api/wordlist?name=dict_txt&limit=1000001")
        self.assertEqual(body["limit"], companion.WORDLIST_MAX_LIMIT)
        self.assertEqual(len(body["lines"]), 6)
        self.assertEqual(self.call("/api/wordlist?name=pinyin_all", token="bad")[0], 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
