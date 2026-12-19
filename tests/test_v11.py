# -*- coding: utf-8 -*-
"""v1.1.0 測試：S3 SigV4（mock server）、delta、衝突中心、健康分、FTP 探測。
真雲端／真 FTP 伺服器未驗，呢度只證明簽名與流程正確。"""
import hashlib, io, json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import twinport_core as core
import twinport_security as sec

TEST_SECRET = "test-" + "secret-value-1234567890"  # 測試假值，拆開避免誤報

class MockS3:
    def __init__(self):
        self.objects = {}      # key -> bytes
        self.uploads = {}      # upload_id -> {part_number: bytes}
        self.requests = []     # (method, path, headers, body)
        outer = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _handle(self, method):
                parsed = urlparse(self.path)
                query = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.requests.append((method, parsed.path, dict(self.headers), body))
                parts = [unquote(p) for p in parsed.path.split("/") if p]
                key = "/".join(parts[1:]) if len(parts) > 1 else ""
                def send(status, data=b"", headers=None):
                    self.send_response(status)
                    for k, v in (headers or {}).items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    if method != "HEAD":
                        self.wfile.write(data)
                if method == "GET" and not key:   # ListObjectsV2
                    prefix = query.get("prefix", "")
                    items = "".join(
                        f"<Contents><Key>{k}</Key><Size>{len(v)}</Size>"
                        f"<ETag>\"{hashlib.md5(v).hexdigest()}\"</ETag>"
                        f"<LastModified>2026-12-19T00:00:00.000Z</LastModified></Contents>"
                        for k, v in sorted(outer.objects.items()) if k.startswith(prefix))
                    xml = ('<?xml version="1.0" encoding="UTF-8"?>'
                           '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                           f"{items}<IsTruncated>false</IsTruncated></ListBucketResult>")
                    return send(200, xml.encode())
                if method == "POST" and "uploads" in query:
                    outer.uploads["upload-1"] = {}
                    xml = ('<InitiateMultipartUploadResult '
                           'xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                           '<UploadId>upload-1</UploadId></InitiateMultipartUploadResult>')
                    return send(200, xml.encode())
                if method == "PUT" and "partNumber" in query:
                    outer.uploads[query["uploadId"]][int(query["partNumber"])] = body
                    return send(200, b"", {"ETag": f'"{hashlib.md5(body).hexdigest()}"'})
                if method == "POST" and "uploadId" in query:
                    parts_map = outer.uploads.pop(query["uploadId"])
                    outer.objects[key] = b"".join(parts_map[n] for n in sorted(parts_map))
                    return send(200, b"<CompleteMultipartUploadResult/>")
                if method == "DELETE" and "uploadId" in query:
                    outer.uploads.pop(query["uploadId"], None)
                    return send(204)
                if method == "PUT" and self.headers.get("X-Amz-Copy-Source"):
                    src = unquote(self.headers["X-Amz-Copy-Source"]).lstrip("/")
                    src_key = "/".join(src.split("/")[1:])
                    outer.objects[key] = outer.objects[src_key]
                    return send(200, b"<CopyObjectResult/>")
                if method == "PUT":
                    outer.objects[key] = body
                    return send(200, b"", {"ETag": f'"{hashlib.md5(body).hexdigest()}"'})
                if method in ("GET", "HEAD"):
                    if key not in outer.objects:
                        return send(404, b"<Error><Code>NoSuchKey</Code>"
                                         b"<Message>not found</Message></Error>")
                    data = outer.objects[key]
                    return send(200, data, {"ETag": f'"{hashlib.md5(data).hexdigest()}"',
                                            "Content-Length": str(len(data))})
                if method == "DELETE":
                    outer.objects.pop(key, None)
                    return send(204)
                return send(400, b"<Error><Code>BadRequest</Code></Error>")
            def do_GET(self): self._handle("GET")
            def do_PUT(self): self._handle("PUT")
            def do_POST(self): self._handle("POST")
            def do_DELETE(self): self._handle("DELETE")
            def do_HEAD(self): self._handle("HEAD")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
    def endpoint(self, prefix="/backup/"):
        site = core.Site(name="mock-s3", protocol="s3",
                         endpoint=f"http://127.0.0.1:{self.port}",
                         region="us-east-1", bucket="mybucket",
                         access_key="AKIDEXAMPLE", secret_key=TEST_SECRET,
                         remote_path=prefix)
        return core.S3Endpoint(site)
    def stop(self):
        self.server.shutdown()

class TmpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.left = self.root / "left"; self.right = self.root / "right"
        self.left.mkdir(); self.right.mkdir()
        self.state = self.root / "state"
    def tearDown(self):
        self.tmp.cleanup()
    def write(self, base, rel, data, mtime=None):
        p = Path(base) / rel; p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str): data = data.encode()
        p.write_bytes(data)
        if mtime: os.utime(p, (mtime, mtime))
        return p

class TestS3Mock(TmpCase):
    def setUp(self):
        super().setUp(); self.mock = MockS3(); self.ep = self.mock.endpoint()
    def tearDown(self):
        self.mock.stop(); super().tearDown()
    def test_sigv4_header_and_payload_hash(self):
        self.ep.write_stream("a.txt", io.BytesIO(b"hello"), 5)
        method, path, headers, body = self.mock.requests[-2]  # PUT（之後係 HEAD 校驗）
        self.assertEqual(method, "PUT")
        auth = headers.get("Authorization", "")
        self.assertTrue(auth.startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"))
        self.assertIn("/us-east-1/s3/aws4_request", auth)
        self.assertIn("SignedHeaders=host;x-amz-content-sha256;x-amz-date", auth)
        self.assertEqual(headers.get("X-Amz-Content-Sha256"),
                         hashlib.sha256(b"hello").hexdigest())
        self.assertNotIn(TEST_SECRET, auth)
    def test_put_list_get_delete(self):
        self.ep.write_stream("dir/a.txt", io.BytesIO(b"alpha"), 5)
        self.ep.write_stream("b.txt", io.BytesIO(b"beta!"), 5)
        tree = self.ep.list_tree()
        self.assertEqual(sorted(tree), ["b.txt", "dir/a.txt"])
        self.assertEqual(tree["b.txt"].etag, hashlib.md5(b"beta!").hexdigest())
        self.assertEqual(self.ep.read_stream("dir/a.txt").read(), b"alpha")
        self.assertTrue(self.ep.exists("b.txt"))
        self.ep.delete("b.txt")
        self.assertFalse(self.ep.exists("b.txt"))
    def test_multipart_large_file(self):
        data = os.urandom(1200 * 1024)
        self.ep.part_size_bytes = 256 * 1024
        self.ep.site.multipart_threshold_mb = 1
        written = self.ep.write_stream("big.bin", io.BytesIO(data), len(data))
        self.assertEqual(written, len(data))
        self.assertEqual(self.mock.objects["backup/big.bin"], data)
        methods = [r[0] for r in self.mock.requests]
        self.assertIn("POST", methods)   # create + complete
    def test_rename_copy_delete(self):
        self.ep.write_stream("old.txt", io.BytesIO(b"data"), 4)
        self.ep.rename("old.txt", "new.txt")
        self.assertFalse(self.ep.exists("old.txt"))
        self.assertEqual(self.ep.read_stream("new.txt").read(), b"data")
    def test_local_to_s3_mirror_and_back(self):
        self.write(self.left, "x.txt", b"from local")
        self.write(self.left, "sub/y.txt", b"nested")
        job = core.Job(name="s3job", left=str(self.left), right="s3://mybucket/backup/")
        le = core.LocalEndpoint(self.left)
        items, _w = core.build_plan(job, le, self.ep)
        result = core.execute_plan(job, le, self.ep, items, state_dir=self.state)
        self.assertEqual(result["failed"], [])
        self.assertEqual(self.mock.objects["backup/x.txt"], b"from local")
        # 反方向：S3 → 本機更新
        self.mock.objects["backup/z.txt"] = b"from cloud"
        job2 = core.Job(name="s3job2", mode="update")
        items2, _w = core.build_plan(job2, self.ep, core.LocalEndpoint(self.right))
        result2 = core.execute_plan(job2, self.ep, core.LocalEndpoint(self.right),
                                    items2, state_dir=self.state)
        self.assertEqual(result2["failed"], [])
        self.assertEqual((self.right / "z.txt").read_bytes(), b"from cloud")
    def test_secret_never_saved_or_exported(self):
        site = self.ep.site
        saved = json.dumps(site.to_dict())
        self.assertNotIn(TEST_SECRET, saved)
        self.assertNotIn("AKIDEXAMPLE", saved)
        stripped = core.strip_secrets({"secret_key": TEST_SECRET, "access_key": "AK",
                                       "bucket": "b", "nested": {"session_token": "t"}})
        self.assertEqual(stripped, {"bucket": "b", "nested": {}})
        self.assertNotIn(TEST_SECRET, sec.redact(f"secret_key={TEST_SECRET}"))
    def test_http_endpoint_warns_https_default(self):
        self.assertTrue(self.ep.http_warning)
        self.assertTrue(self.ep.site.plain_warning())
        aws = core.Site(protocol="s3", bucket="b", region="ap-east-1",
                        access_key="a", secret_key="s")
        ep = core.S3Endpoint(aws)
        self.assertTrue(ep.base.startswith("https://"))
        self.assertFalse(ep.http_warning)
    def test_missing_credentials_honest_error(self):
        site = core.Site(protocol="s3", bucket="b")
        ep = core.S3Endpoint(site)
        ep.access_key = ""; ep._secret = ""
        with self.assertRaises(core.S3Error):
            ep.list_tree()
    def test_s3_url_credentials_rejected(self):
        with self.assertRaises(ValueError):
            core.endpoint_from_spec("s3://user:pass@bucket/path")

class TestDelta(TmpCase):
    def test_delta_byte_exact_and_saves(self):
        block = 64 * 1024
        old = bytearray(os.urandom(block * 8))
        new = bytearray(old); new[block * 2:block * 2 + 100] = b"X" * 100
        src = self.write(self.left, "big.bin", bytes(new))
        dst = self.write(self.right, "big.bin", bytes(old))
        stats = core.delta_copy_file(src, dst, block_size=block)
        self.assertEqual(dst.read_bytes(), bytes(new))
        self.assertEqual(stats["changed_bytes"], block)
        self.assertEqual(stats["reused_bytes"], block * 7)
        self.assertEqual(stats["sha256"], hashlib.sha256(bytes(new)).hexdigest())
    def test_delta_size_change(self):
        block = 4096
        src = self.write(self.left, "f.bin", os.urandom(block * 3 + 17))
        dst = self.write(self.right, "f.bin", os.urandom(block * 5))
        core.delta_copy_file(src, dst, block_size=block)
        self.assertEqual(dst.read_bytes(), src.read_bytes())
    def test_delta_interrupt_keeps_target(self):
        block = 4096
        old = os.urandom(block * 4)
        src = self.write(self.left, "f.bin", os.urandom(block * 4))
        dst = self.write(self.right, "f.bin", old)
        def boom():
            raise RuntimeError("simulated interrupt")
        with self.assertRaises(RuntimeError):
            core.delta_copy_file(src, dst, block_size=block, fail_hook=boom)
        self.assertEqual(dst.read_bytes(), old)   # 目標原封不動
        self.assertFalse((self.right / "f.bin.twinport-delta-part").exists())
    def test_delta_plan_no_change(self):
        data = os.urandom(10000)
        src = self.write(self.left, "f", data)
        dst = self.write(self.right, "f", data)
        plan = core.delta_plan(src, dst, block_size=4096)
        self.assertEqual(plan["changed_bytes"], 0)
        self.assertEqual(plan["saved_ratio"], 1.0)
    def test_sync_uses_delta_for_large_local(self):
        data = bytearray(os.urandom(2 * 1024 * 1024))
        self.write(self.right, "big.bin", bytes(data), mtime=1000)
        data[1000:1100] = b"Y" * 100
        self.write(self.left, "big.bin", bytes(data), mtime=2000)
        job = core.Job(name="d", left=str(self.left), right=str(self.right))
        le, re_ = core.LocalEndpoint(self.left), core.LocalEndpoint(self.right)
        items, _w = core.build_plan(job, le, re_)
        result = core.execute_plan(job, le, re_, items, state_dir=self.state)
        self.assertEqual((self.right / "big.bin").read_bytes(), bytes(data))
        self.assertEqual(len(result["delta"]), 1)
        self.assertGreater(result["delta"][0]["reused_bytes"], 0)

class TestConflictCenter(TmpCase):
    def _setup_conflict(self):
        self.write(self.left, "a.txt", b"left version", mtime=2000)
        self.write(self.right, "a.txt", b"right version!", mtime=1000)
        job = core.Job(name="c", left=str(self.left), right=str(self.right), mode="two_way")
        le, re_ = core.LocalEndpoint(self.left), core.LocalEndpoint(self.right)
        snapshot = {"a.txt": {"left": {"size": 1, "mtime": 1},
                              "right": {"size": 1, "mtime": 1}}}
        items, _w = core.build_plan(job, le, re_, snapshot=snapshot)
        conflicts = core.collect_conflicts(items, le, re_)
        return job, le, re_, conflicts
    def test_collect_and_preview(self):
        _job, _le, _re, conflicts = self._setup_conflict()
        self.assertEqual(len(conflicts), 1)
        preview = core.conflict_preview(conflicts, default_choice="newer")
        self.assertEqual(preview[0]["effective"], "keep_left")  # 左邊較新
    def test_keep_left_and_undo(self):
        job, le, re_, conflicts = self._setup_conflict()
        result = core.resolve_conflicts(job, le, re_, conflicts,
                                        default_choice="keep_left", state_dir=self.state)
        self.assertEqual(result["failed"], [])
        self.assertEqual((self.right / "a.txt").read_bytes(), b"left version")
        self.assertEqual(len(result["undo_ids"]), 1)
        core.undo_conflict(self.state, result["undo_ids"][0], le, re_)
        self.assertEqual((self.right / "a.txt").read_bytes(), b"right version!")
    def test_keep_both_and_undo(self):
        job, le, re_, conflicts = self._setup_conflict()
        result = core.resolve_conflicts(job, le, re_, conflicts,
                                        default_choice="keep_both", state_dir=self.state)
        self.assertEqual((self.right / "a.txt").read_bytes(), b"left version")
        copies = list(self.right.glob("a.衝突副本-*.txt"))
        self.assertEqual(len(copies), 1)
        self.assertEqual(copies[0].read_bytes(), b"right version!")
        core.undo_conflict(self.state, result["undo_ids"][0], le, re_)
        self.assertEqual((self.right / "a.txt").read_bytes(), b"right version!")
    def test_dry_run_changes_nothing(self):
        job, le, re_, conflicts = self._setup_conflict()
        result = core.resolve_conflicts(job, le, re_, conflicts, dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertEqual((self.right / "a.txt").read_bytes(), b"right version!")

class TestHealth(TmpCase):
    def test_healthy_score_high(self):
        self.write(self.left, "a.txt", b"hello")
        job = core.Job(name="h")
        report = core.preflight(job, core.LocalEndpoint(self.left),
                                core.LocalEndpoint(self.right))
        self.assertGreaterEqual(report["score"], 90)
        self.assertTrue(report["safe_to_run"])
        self.assertIn("安全", report["verdict"])
    def test_mass_delete_deducts(self):
        for i in range(5):
            self.write(self.right, f"f{i}.txt", b"x")
        job = core.Job(name="h", mass_delete_count=2, mass_delete_ratio=0.1)
        report = core.preflight(job, core.LocalEndpoint(self.left),
                                core.LocalEndpoint(self.right))
        names = {c["name"]: c for c in report["checks"]}
        self.assertEqual(names["大量刪除風險"]["status"], "fail")
        self.assertFalse(report["safe_to_run"])
        self.assertLess(report["score"], 90)
    def test_space_shortage_fails(self):
        self.write(self.left, "big.bin", b"x" * 10000)
        class Usage: free = 100; total = 1000; used = 900
        job = core.Job(name="h")
        report = core.preflight(job, core.LocalEndpoint(self.left),
                                core.LocalEndpoint(self.right),
                                disk_usage_fn=lambda p: Usage())
        names = {c["name"]: c for c in report["checks"]}
        self.assertEqual(names["剩餘空間"]["status"], "fail")
    def test_clock_skew_warns(self):
        self.write(self.left, "a.txt", b"x")
        job = core.Job(name="h")
        report = core.preflight(job, core.LocalEndpoint(self.left),
                                core.LocalEndpoint(self.right), clock_skew_sec=3600)
        names = {c["name"]: c for c in report["checks"]}
        self.assertEqual(names["時鐘偏差"]["status"], "warn")
    def test_unreachable_deducts(self):
        class Broken(core.Endpoint):
            def list_tree(self): raise OSError("connection refused")
        job = core.Job(name="h")
        report = core.preflight(job, Broken(), core.LocalEndpoint(self.right), items=[])
        self.assertLessEqual(report["score"], 60)
        self.assertFalse(report["safe_to_run"])

class FakeFTPFeat:
    def __init__(self, feat):
        self.feat = feat
    def sendcmd(self, cmd):
        if cmd == "FEAT":
            if self.feat is None:
                raise Exception("500 unknown command")
            return self.feat
        if cmd == "SYST":
            return "215 UNIX Type: L8"
        return "200 OK"

class TestFtpProbe(unittest.TestCase):
    def test_full_capabilities(self):
        ftp = FakeFTPFeat("211-Features:\n MLST type*;size*;modify*;\n MLSD\n REST STREAM\n"
                          " UTF8\n AUTH TLS\n SIZE\n MDTM\n SITE CHMOD\n211 End")
        report = core.probe_ftp_capabilities(ftp, protocol="ftps")
        caps = report["capabilities"]
        self.assertTrue(caps["mlsd"] and caps["rest_stream"] and caps["utf8"] and caps["tls"])
        self.assertEqual(report["strategy"]["listing"], "MLSD")
        self.assertTrue(report["strategy"]["resume"])
    def test_missing_capabilities_honest_downgrade(self):
        ftp = FakeFTPFeat("211-Features:\n SIZE\n211 End")
        report = core.probe_ftp_capabilities(ftp, protocol="ftp")
        self.assertEqual(report["strategy"]["listing"], "LIST")
        self.assertFalse(report["strategy"]["resume"])
        text = core.ftp_capability_report_text(report)
        self.assertIn("唔支援 REST", text)
        self.assertIn("明文 FTP", text)
    def test_feat_failure_conservative(self):
        report = core.probe_ftp_capabilities(FakeFTPFeat(None), protocol="ftp")
        self.assertTrue(report["feat_error"])
        self.assertEqual(report["strategy"]["listing"], "LIST")

if __name__ == "__main__":
    unittest.main()
