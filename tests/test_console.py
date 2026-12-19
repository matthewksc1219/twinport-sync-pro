# -*- coding: utf-8 -*-
import json, sys, tempfile, unittest, urllib.request, urllib.error
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import twinport_core as core
from twinport_console import ConsoleServer


class TestConsole(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.left, self.right = root / "l", root / "r"
        self.left.mkdir(); self.right.mkdir()
        (self.left / "a.txt").write_text("hello")
        job = core.Job(name="備份工作", left=str(self.left), right=str(self.right), mode="mirror")
        self.server = ConsoleServer([job], root / "state", port=0, lan=False).start()
        self.base = f"http://127.0.0.1:{self.server.port}"
    def tearDown(self):
        self.server.stop(); self.tmp.cleanup()
    def request(self, path, payload=None, cookie=""):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data,
                                     headers={"Content-Type": "application/json",
                                              **({"Cookie": cookie} if cookie else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode(), resp.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), e.headers
    def pair(self):
        code = self.server.state.pairing_code
        status, body, headers = self.request("/api/pair", {"code": code})
        self.assertEqual(status, 200)
        return headers.get("Set-Cookie").split(";")[0]
    def test_default_bind_localhost(self):
        self.assertEqual(self.server.bind_host, "127.0.0.1")
    def test_unpaired_rejected(self):
        status, _b, _h = self.request("/api/jobs")
        self.assertEqual(status, 401)
    def test_wrong_code_rejected(self):
        status, _b, _h = self.request("/api/pair", {"code": "000000-wrong"})
        self.assertEqual(status, 401)
    def test_pair_and_list_jobs_no_secrets(self):
        cookie = self.pair()
        status, body, _h = self.request("/api/jobs", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertIn("備份工作", body)
        self.assertNotIn(str(self.left), body)
    def test_pairing_code_one_time(self):
        code = self.server.state.pairing_code
        self.request("/api/pair", {"code": code})
        status, _b, _h = self.request("/api/pair", {"code": code})
        self.assertEqual(status, 401)
    def test_csrf_required(self):
        cookie = self.pair()
        status, _b, _h = self.request("/api/preview", {"job": "備份工作"}, cookie=cookie)
        self.assertEqual(status, 403)
    def test_preview_and_run(self):
        cookie = self.pair()
        _s, body, _h = self.request("/api/jobs", cookie=cookie)
        csrf = json.loads(body)["csrf"]
        status, body, _h = self.request("/api/preview",
                                        {"job": "備份工作", "csrf": csrf}, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertFalse((self.right / "a.txt").exists())  # 預覽唔改檔案
        status, body, _h = self.request("/api/run",
                                        {"job": "備份工作", "csrf": csrf, "confirmed": True},
                                        cookie=cookie)
        self.assertEqual(status, 200)
        self.assertTrue((self.right / "a.txt").exists())
    def test_run_requires_confirmation(self):
        cookie = self.pair()
        _s, body, _h = self.request("/api/jobs", cookie=cookie)
        csrf = json.loads(body)["csrf"]
        status, _b, _h = self.request("/api/run", {"job": "備份工作", "csrf": csrf}, cookie=cookie)
        self.assertEqual(status, 400)
    def test_unknown_job_rejected(self):
        cookie = self.pair()
        _s, body, _h = self.request("/api/jobs", cookie=cookie)
        csrf = json.loads(body)["csrf"]
        status, _b, _h = self.request("/api/preview",
                                      {"job": "../../etc", "csrf": csrf}, cookie=cookie)
        self.assertEqual(status, 400)
    def test_path_traversal_404(self):
        status, _b, _h = self.request("/../twinport_core.py")
        self.assertEqual(status, 404)
    def test_session_timeout(self):
        cookie = self.pair()
        session_id = cookie.split("=", 1)[1]
        self.server.state.sessions[session_id] = 0  # 已過期
        status, _b, _h = self.request("/api/jobs", cookie=cookie)
        self.assertEqual(status, 401)
    def test_security_headers(self):
        _s, _b, headers = self.request("/")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
    def test_emergency_stop_endpoint(self):
        cookie = self.pair()
        _s, body, _h = self.request("/api/jobs", cookie=cookie)
        csrf = json.loads(body)["csrf"]
        status, _b, _h = self.request("/api/stop", {"csrf": csrf}, cookie=cookie)
        self.assertEqual(status, 200)
        self.assertTrue(self.server.state.emergency.stopped)


if __name__ == "__main__":
    unittest.main(verbosity=2)
