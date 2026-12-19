# -*- coding: utf-8 -*-
"""桌面版內置 iPad 控制台（預設關閉）。

保安設計：
- 預設只綁 127.0.0.1；明確開啟區網模式先綁 0.0.0.0 畀同一 Wi-Fi 嘅 iPad。
- 配對碼／一次性權杖，常數時間比較；session 逾時；CSRF token。
- 只可睇／觸發已儲存工作，唔輸入或顯示 FTP 密碼／AI Key，
  唔提供任意檔案下載／任意路徑瀏覽。
- 區網 HTTP 未加密：明確警告，只應喺信任網絡使用。
- 審計日誌（雜湊鏈）、緊急停止、安全標頭。
"""
import hmac, html, json, secrets, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import twinport_core as core
import twinport_security as sec

LAN_WARNING = ("警告：區網 HTTP 未加密，同一網絡嘅人理論上可截聽。只應喺信任嘅屋企網絡短暫開啟，"
               "用完即關。HTTPS 自簽憑證要用戶自行產生並喺 iPad 信任，瀏覽器會警告，唔係無縫方案。")

class ConsoleState:
    def __init__(self, jobs, state_dir, session_timeout=1800):
        self.jobs = jobs
        self.state_dir = Path(state_dir)
        self.session_timeout = session_timeout
        self.pairing_code = f"{secrets.randbelow(1000000):06d}"
        self.token = secrets.token_urlsafe(32)
        self.csrf = secrets.token_urlsafe(24)
        self.sessions = {}   # session_id -> expiry
        self.emergency = sec.EmergencyStop()
        self.queue_status = []
        self._lock = threading.Lock()
    def pair(self, code):
        if not hmac.compare_digest(str(code), self.pairing_code):
            return None
        session_id = secrets.token_urlsafe(32)
        self.sessions[session_id] = time.time() + self.session_timeout
        # 配對碼一次性：成功後即換新
        self.pairing_code = f"{secrets.randbelow(1000000):06d}"
        self._audit("pair_success")
        return session_id
    def check_session(self, session_id, now=None):
        now = time.time() if now is None else now
        expiry = self.sessions.get(session_id or "")
        if not expiry or expiry < now:
            return False
        return True
    def check_csrf(self, value):
        return hmac.compare_digest(str(value or ""), self.csrf)
    def _audit(self, event, detail=""):
        try:
            sec.audit_append(self.state_dir / "console-audit.jsonl",
                             {"event": event, "detail": sec.redact(detail), "at": core.now_iso()})
        except Exception:
            pass
    def job_by_name(self, name):
        for job in self.jobs:
            if job.name == name:
                return job
        return None
    def preview_job(self, name):
        job = self.job_by_name(name)
        if not job:
            raise KeyError("搵唔到已儲存工作（控制台只可操作已儲存工作）。")
        left = core.endpoint_from_spec(job.left)
        right = core.endpoint_from_spec(job.right)
        snap = core.load_snapshot(self.state_dir, job.name)
        items, warnings = core.build_plan(job, left, right, snapshot=snap or None)
        self._audit("preview", name)
        return {"job": name, "stats": core.plan_stats(items),
                "items": [i.to_dict() for i in items if i.selected][:200],
                "warnings": warnings}
    def run_job(self, name, confirmed=False):
        job = self.job_by_name(name)
        if not job:
            raise KeyError("搵唔到已儲存工作（控制台只可操作已儲存工作）。")
        if not confirmed:
            raise PermissionError("執行前要先預覽並確認。")
        self.emergency.reset()
        left = core.endpoint_from_spec(job.left)
        right = core.endpoint_from_spec(job.right)
        snap = core.load_snapshot(self.state_dir, job.name)
        items, _w = core.build_plan(job, left, right, snapshot=snap or None)
        result = core.execute_plan(job, left, right, items, state_dir=self.state_dir,
                                   emergency_stop=self.emergency)
        self._audit("run", name)
        return sec.redact_obj({"job": name, "done": len(result["done"]),
                                "failed": len(result["failed"]), "bytes": result["bytes"]})

def qr_svg_or_none(text):
    """有 segno/qrcode 先出 QR；冇就誠實回傳 None，用配對碼文字代替。"""
    try:
        import segno
        import io
        buf = io.BytesIO()
        segno.make(text).save(buf, kind="svg", scale=6)
        return buf.getvalue().decode("utf-8")
    except Exception:
        return None

def make_handler(state: ConsoleState, lan_mode=False):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # 唔記錄 URL（可能含權杖）
        def _send(self, code, body, content_type="text/html; charset=utf-8", extra=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
        def _session(self):
            cookie = self.headers.get("Cookie", "")
            for part in cookie.split(";"):
                if part.strip().startswith("twinport_session="):
                    return part.strip().split("=", 1)[1]
            return ""
        def _authed(self):
            return state.check_session(self._session())
        def do_GET(self):
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                if not self._authed():
                    self._send(200, _pair_page(lan_mode))
                    return
                self._send(200, _console_page(state, lan_mode))
                return
            if path == "/api/jobs":
                if not self._authed():
                    self._send(401, json.dumps({"error": "未配對"}), "application/json"); return
                jobs = [{"name": j.name, "mode": j.mode} for j in state.jobs]  # 唔顯示路徑以外敏感資料
                self._send(200, json.dumps({"jobs": jobs, "csrf": state.csrf},
                                           ensure_ascii=False), "application/json")
                return
            if path == "/api/history":
                if not self._authed():
                    self._send(401, json.dumps({"error": "未配對"}), "application/json"); return
                history = core.read_history(state.state_dir, 20)
                summary = [{"started": h.get("started"), "job": h.get("job"),
                            "done": len(h.get("done", [])), "failed": len(h.get("failed", []))}
                           for h in history]
                self._send(200, json.dumps({"history": summary}, ensure_ascii=False),
                           "application/json")
                return
            self._send(404, "Not found")
        def do_POST(self):
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", 0) or 0)
            if length > 65536:
                self._send(413, "Too large"); return
            raw = self.rfile.read(length).decode("utf-8", "replace")
            try:
                payload = json.loads(raw) if raw else {}
            except Exception:
                payload = {k: v[0] for k, v in parse_qs(raw).items()}
            if path == "/api/pair":
                session_id = state.pair(payload.get("code", ""))
                if not session_id:
                    state._audit("pair_failed")
                    self._send(401, json.dumps({"error": "配對碼錯誤"}), "application/json")
                    return
                self._send(200, json.dumps({"ok": True}), "application/json",
                           {"Set-Cookie": f"twinport_session={session_id}; HttpOnly; SameSite=Strict; Path=/"})
                return
            if not self._authed():
                self._send(401, json.dumps({"error": "未配對或 session 已逾時"}), "application/json")
                return
            if not state.check_csrf(payload.get("csrf") or self.headers.get("X-CSRF-Token")):
                self._send(403, json.dumps({"error": "CSRF 檢查失敗"}), "application/json")
                return
            try:
                if path == "/api/preview":
                    result = state.preview_job(payload.get("job", ""))
                    self._send(200, json.dumps(result, ensure_ascii=False), "application/json")
                elif path == "/api/run":
                    result = state.run_job(payload.get("job", ""),
                                           confirmed=bool(payload.get("confirmed")))
                    self._send(200, json.dumps(result, ensure_ascii=False), "application/json")
                elif path == "/api/stop":
                    state.emergency.stop()
                    state._audit("emergency_stop")
                    self._send(200, json.dumps({"ok": True}), "application/json")
                else:
                    self._send(404, "Not found")
            except (KeyError, PermissionError) as e:
                self._send(400, json.dumps({"error": sec.redact(str(e))}, ensure_ascii=False),
                           "application/json")
            except Exception as e:
                self._send(500, json.dumps({"error": sec.redact(str(e))}, ensure_ascii=False),
                           "application/json")
    return Handler

def _pair_page(lan_mode):
    warn = f"<p class='warn'>{html.escape(LAN_WARNING)}</p>" if lan_mode else ""
    return f"""<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>雙向檔站 iPad 控制台配對</title>
<style>body{{font-family:sans-serif;background:#eef4f2;color:#17352e;margin:0;padding:28px;font-size:19px;line-height:1.6}}
.card{{max-width:560px;margin:40px auto;background:#fff;border-radius:20px;padding:30px}}
input{{font-size:28px;padding:14px;width:100%;box-sizing:border-box;border-radius:12px;border:2px solid #cfe0da;text-align:center;letter-spacing:6px}}
button{{font-size:20px;padding:16px 28px;border-radius:14px;border:0;background:#0e4f45;color:#fff;width:100%;margin-top:16px;min-height:56px}}
.warn{{background:#fff4e0;padding:14px;border-radius:12px}}</style></head>
<body><div class="card"><h1>雙向檔站 iPad 控制台</h1>{warn}
<p>請輸入桌面程式顯示嘅 6 位配對碼：</p>
<input id="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6">
<button onclick="pair()">配對</button><p id="msg"></p></div>
<script>
async function pair(){{
  const r = await fetch('/api/pair',{{method:'POST',headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{code:document.getElementById('code').value}})}});
  if(r.ok) location.reload();
  else document.getElementById('msg').textContent='配對碼錯誤，請再試。';
}}
</script></body></html>"""

def _console_page(state, lan_mode):
    warn = f"<p class='warn'>{html.escape(LAN_WARNING)}</p>" if lan_mode else ""
    jobs_html = "".join(
        f"<div class='job'><strong>{html.escape(j.name)}</strong>（{html.escape(j.mode)}）"
        f"<button onclick=\"preview('{html.escape(j.name)}')\">預覽</button>"
        f"<button onclick=\"runJob('{html.escape(j.name)}')\">確認後執行</button></div>"
        for j in state.jobs) or "<p>未有已儲存工作。請先喺桌面版建立。</p>"
    return f"""<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>雙向檔站 iPad 控制台</title>
<style>body{{font-family:sans-serif;background:#eef4f2;color:#17352e;margin:0;padding:24px;font-size:18px;line-height:1.6}}
.job{{background:#fff;border-radius:16px;padding:20px;margin:14px 0;display:flex;gap:12px;align-items:center;flex-wrap:wrap}}
button{{font-size:18px;padding:14px 22px;border-radius:12px;border:2px solid #cfe0da;background:#fff;min-height:52px}}
.stop{{background:#b00020;color:#fff;border:0}}
.warn{{background:#fff4e0;padding:14px;border-radius:12px}}
pre{{background:#fff;border-radius:14px;padding:16px;white-space:pre-wrap;word-break:break-word}}</style></head>
<body><h1>雙向檔站 iPad 控制台</h1>{warn}
<p>只可預覽同執行已儲存工作；唔會顯示密碼或任意檔案。</p>
{jobs_html}
<button class="stop" onclick="stopAll()">🛑 緊急停止</button>
<pre id="out"></pre>
<script>
const CSRF = {json.dumps(state.csrf)};
async function call(path, body){{
  const r = await fetch(path,{{method:'POST',headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{...body, csrf:CSRF}})}});
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}}
function preview(name){{ call('/api/preview', {{job:name}}); }}
function runJob(name){{ if(confirm('先睇過預覽未？確認執行「'+name+'」？')) call('/api/run', {{job:name, confirmed:true}}); }}
function stopAll(){{ call('/api/stop', {{}}); }}
</script></body></html>"""

class ConsoleServer:
    """預設關閉；start() 先開。lan=False 只綁 127.0.0.1。"""
    def __init__(self, jobs, state_dir, port=8765, lan=False, session_timeout=1800):
        self.state = ConsoleState(jobs, state_dir, session_timeout)
        self.port = port; self.lan = lan; self.httpd = None; self.thread = None
    @property
    def bind_host(self):
        return "0.0.0.0" if self.lan else "127.0.0.1"
    def start(self):
        self.httpd = ThreadingHTTPServer((self.bind_host, self.port),
                                         make_handler(self.state, self.lan))
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self
    def stop(self):
        if self.httpd:
            self.httpd.shutdown(); self.httpd.server_close(); self.httpd = None
    def pairing_info(self, lan_ip=""):
        host = lan_ip if self.lan and lan_ip else "127.0.0.1"
        url = f"http://{host}:{self.port}/"
        return {"url": url, "pairing_code": self.state.pairing_code,
                "qr_svg": qr_svg_or_none(url),
                "warning": LAN_WARNING if self.lan else "只綁本機（127.0.0.1），iPad 要用區網模式先連到。"}
