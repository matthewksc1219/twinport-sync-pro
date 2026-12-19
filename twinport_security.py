# -*- coding: utf-8 -*-
"""保安模組：憑證保險庫、redaction、路徑驗證、安全匯入、審計雜湊鏈。

原則：
- 密碼／Key 預設只存工作階段；「記住」只可經 OS 憑證庫（keyring）或
  主密碼加密保險庫（cryptography AEAD＋強 KDF）。兩者都冇就停用，絕不明文存檔。
- 嚴禁自創加密、嚴禁 base64 冒充加密。
- 遠端檔名、匯入檔一律視為不可信輸入。
"""
import base64, hashlib, json, os, re, shlex, threading, time, unicodedata
from pathlib import Path
import xml.etree.ElementTree as ET

# ---------- Redaction ----------
_URL_CRED = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/@\s:]+:)[^/@\s]+(@)")
_KV_SECRET = re.compile(r"(?i)\b(password|passwd|api[_-]?key|access[_-]?key|secret[_-]?key|session[_-]?token|token|secret|authorization)\b\s*[:=]\s*\S+")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]+")

def redact(text, home=None, mask_paths=False):
    """遮蔽憑證；可選遮蔽家目錄路徑。日誌／報告／匯出／錯誤訊息一律經呢度。"""
    s = str(text)
    s = _BEARER.sub("Bearer •••", s)
    s = _URL_CRED.sub(r"\1•••\2", s)
    s = _KV_SECRET.sub(r"\1=•••", s)
    if mask_paths:
        home = home or str(Path.home())
        if home and home != "/":
            s = s.replace(home, "~")
        s = re.sub(r"(/home/|/Users/)[^/\s]+", r"\1•••", s)
        s = re.sub(r"([A-Za-z]:\\Users\\)[^\\\s]+", r"\1•••", s)
    return s

def redact_obj(obj, mask_paths=False):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k.lower() in ("password", "passwd", "api_key", "apikey", "key", "token", "secret", "secret_key", "access_key", "session_token") or k.lower().endswith("secret_key"):
                continue
            out[k] = redact_obj(v, mask_paths)
        return out
    if isinstance(obj, list):
        return [redact_obj(v, mask_paths) for v in obj]
    if isinstance(obj, str):
        return redact(obj, mask_paths=mask_paths)
    return obj

# ---------- 安全檔案權限 ----------
def ensure_private_dir(path):
    p = Path(path); p.mkdir(parents=True, exist_ok=True)
    try: os.chmod(p, 0o700)
    except OSError: pass
    return p

def write_private(path, data_bytes):
    p = Path(path); ensure_private_dir(p.parent)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data_bytes)
    finally:
        os.close(fd)
    os.replace(tmp, p)
    try: os.chmod(p, 0o600)
    except OSError: pass

# ---------- 憑證儲存 ----------
class CredentialStoreUnavailable(Exception):
    pass

def keyring_available():
    try:
        import keyring
        backend = keyring.get_keyring()
        # fail / null / 明文檔案 backend 唔算安全可用，寧願停用記住功能
        ident = (type(backend).__module__ + "." + type(backend).__name__).lower()
        return not any(x in ident for x in ("fail", "null", "plaintext", "file"))
    except Exception:
        return False

def cryptography_available():
    try:
        import cryptography  # noqa
        return True
    except ImportError:
        return False

def remember_capability():
    """回傳 (可用方式, 說明)。兩者都冇就停用記住功能，絕不明文退回。"""
    if keyring_available():
        return "keyring", "經作業系統憑證庫儲存。"
    if cryptography_available():
        return "vault", "經主密碼加密保險庫儲存（AES-GCM＋Scrypt）。"
    return None, ("此裝置未有 OS 憑證庫或 cryptography 套件，「記住密碼」已停用，"
                  "密碼只會存喺今次工作階段。安裝：pip install keyring 或 pip install cryptography。")

class KeyringStore:
    SERVICE = "TwinPortSyncPro"
    def set(self, account, secret):
        import keyring
        keyring.set_password(self.SERVICE, account, secret)
    def get(self, account):
        import keyring
        return keyring.get_password(self.SERVICE, account) or ""
    def delete(self, account):
        import keyring
        try: keyring.delete_password(self.SERVICE, account)
        except Exception: pass

class EncryptedVault:
    """主密碼保險庫：Scrypt KDF ＋ AES-GCM（cryptography）。嚴禁自創加密。"""
    def __init__(self, path):
        self.path = Path(path); self._key = None; self._data = {}
    def _derive(self, master_password, salt):
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        kdf = Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1)
        return kdf.derive(master_password.encode("utf-8"))
    def create(self, master_password):
        if not cryptography_available():
            raise CredentialStoreUnavailable("需要 cryptography 套件先可建立加密保險庫。")
        if len(master_password) < 10:
            raise ValueError("主密碼至少 10 個字元。")
        salt = os.urandom(16)
        self._key = self._derive(master_password, salt)
        self._salt = salt; self._data = {}
        self._save()
    def unlock(self, master_password):
        if not cryptography_available():
            raise CredentialStoreUnavailable("需要 cryptography 套件先可開啟加密保險庫。")
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        salt = base64.b64decode(raw["salt"])
        key = self._derive(master_password, salt)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        try:
            plain = AESGCM(key).decrypt(base64.b64decode(raw["nonce"]),
                                         base64.b64decode(raw["ciphertext"]), b"TwinPortSyncPro")
        except Exception:
            raise ValueError("主密碼錯誤或保險庫已損壞。")
        self._key, self._salt = key, salt
        self._data = json.loads(plain.decode("utf-8"))
        return True
    def _save(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = os.urandom(12)
        plain = json.dumps(self._data, ensure_ascii=False).encode("utf-8")
        ct = AESGCM(self._key).encrypt(nonce, plain, b"TwinPortSyncPro")
        payload = {"version": 1, "kdf": "scrypt-n32768-r8-p1", "cipher": "AES-256-GCM",
                   "salt": base64.b64encode(self._salt).decode(),
                   "nonce": base64.b64encode(nonce).decode(),
                   "ciphertext": base64.b64encode(ct).decode()}
        write_private(self.path, json.dumps(payload, indent=2).encode("utf-8"))
    def set(self, account, secret):
        if self._key is None: raise CredentialStoreUnavailable("保險庫未解鎖。")
        self._data[account] = secret; self._save()
    def get(self, account):
        if self._key is None: raise CredentialStoreUnavailable("保險庫未解鎖。")
        return self._data.get(account, "")
    def delete(self, account):
        if self._key is None: raise CredentialStoreUnavailable("保險庫未解鎖。")
        self._data.pop(account, None); self._save()
    def lock(self):
        self._key = None; self._data = {}

class SessionSecrets:
    """預設：只存工作階段，關閉即清。"""
    def __init__(self):
        self._d = {}
    def set(self, account, secret): self._d[account] = secret
    def get(self, account): return self._d.get(account, "")
    def clear(self): self._d.clear()

class IdleLock:
    """閒置自動上鎖敏感設定。"""
    def __init__(self, timeout_sec=300, on_lock=None):
        self.timeout = timeout_sec; self.on_lock = on_lock
        self.last_activity = time.monotonic(); self.locked = False
    def touch(self, now=None):
        self.last_activity = time.monotonic() if now is None else now
        self.locked = False
    def check(self, now=None):
        now = time.monotonic() if now is None else now
        if not self.locked and now - self.last_activity >= self.timeout:
            self.locked = True
            if self.on_lock: self.on_lock()
            return True
        return self.locked

CLIPBOARD_WARNING = "警告：複製密碼／Key 去剪貼簿，其他程式可能讀到。建議貼上後即刻清除，程式會嘗試自動清除。"

# ---------- 路徑安全 ----------
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}

def validate_rel_path(rel, max_len=240):
    """遠端檔名不可信：檢查穿越、絕對路徑、Windows 保留名、ADS、尾隨點／空格、超長。"""
    problems = []
    s = str(rel)
    if not s:
        return ["空路徑"]
    if s.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", s):
        problems.append("絕對路徑")
    if "\x00" in s:
        problems.append("含 NUL 字元")
    if len(s) > max_len:
        problems.append(f"路徑過長（>{max_len}）")
    for part in re.split(r"[/\\]", s):
        if part == "..":
            problems.append("路徑穿越（..）")
        if ":" in part:
            problems.append(f"含冒號／ADS：{part}")
        if part != part.rstrip(". "):
            problems.append(f"尾隨點或空格：{part!r}")
        stem = part.split(".")[0].upper()
        if stem in WINDOWS_RESERVED:
            problems.append(f"Windows 保留名：{part}")
        if len(part) > 255:
            problems.append("單一檔名過長")
    return problems

def assert_safe_rel(rel):
    problems = validate_rel_path(rel)
    # 冒號喺非 Windows 本機係合法，但遠端檔名一律保守處理
    hard = [p for p in problems if "穿越" in p or "絕對" in p or "NUL" in p]
    if hard:
        raise ValueError(f"唔安全嘅路徑 {rel!r}：{'；'.join(hard)}")
    return problems

# ---------- 安全匯入 ----------
MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_XML_NODES = 20000

def safe_parse_xml(path):
    """防 XXE／實體擴張：拒絕 DOCTYPE/ENTITY，限制大小同節點數。"""
    data = Path(path).read_bytes()
    if len(data) > MAX_IMPORT_BYTES:
        raise ValueError(f"匯入檔過大（>{MAX_IMPORT_BYTES // 1024 // 1024} MB），已拒絕。")
    text = data.decode("utf-8", "replace")
    if re.search(r"<!DOCTYPE|<!ENTITY|SYSTEM\s+[\"']", text, re.I):
        raise ValueError("匯入檔含 DOCTYPE／外部實體（XXE 風險），已拒絕。")
    root = ET.fromstring(data)
    count = sum(1 for _ in root.iter())
    if count > MAX_XML_NODES:
        raise ValueError(f"匯入檔節點過多（>{MAX_XML_NODES}），已拒絕。")
    return root

JOB_SCHEMA = {
    "name": str, "left": str, "right": str, "mode": str, "compare": str,
    "time_tolerance": (int, float), "versioning": bool,
    "version_keep_days": int, "version_keep_count": int,
    "mass_delete_count": int, "mass_delete_ratio": (int, float),
    "verify": bool, "retries": int,
    "schedule_interval_min": int, "schedule_daily": str,
}
VALID_MODES = {"mirror", "update", "two_way", "custom"}
VALID_COMPARES = {"time_size", "hash", "size"}

def validate_job_dict(d):
    """JSON 工作匯入 schema 驗證；匯入內容不可觸發命令。"""
    if not isinstance(d, dict):
        raise ValueError("工作必須係物件。")
    for key, value in d.items():
        if key in ("filters", "custom"):
            if not isinstance(value, dict):
                raise ValueError(f"{key} 必須係物件。")
            continue
        if key not in JOB_SCHEMA:
            continue  # 未知欄位忽略，唔執行
        if not isinstance(value, JOB_SCHEMA[key]) or isinstance(value, bool) and JOB_SCHEMA[key] is int:
            raise ValueError(f"欄位 {key} 類型唔正確。")
    if d.get("mode", "mirror") not in VALID_MODES:
        raise ValueError("未知同步模式。")
    if d.get("compare", "time_size") not in VALID_COMPARES:
        raise ValueError("未知比較方式。")
    for field_name in ("left", "right", "name"):
        v = str(d.get(field_name, ""))
        if any(c in v for c in "\n\r\x00"):
            raise ValueError(f"欄位 {field_name} 含控制字元。")
    return True

def safe_load_json(path):
    data = Path(path).read_bytes()
    if len(data) > MAX_IMPORT_BYTES:
        raise ValueError("匯入檔過大，已拒絕。")
    return json.loads(data.decode("utf-8"))

# ---------- 命令引用（防注入）----------
def quote_posix(value):
    return shlex.quote(str(value))

def quote_windows(value):
    s = str(value).replace('"', '""')
    return f'"{s}"'

def quote_for(platform, value):
    return quote_windows(value) if platform == "windows" else quote_posix(value)

# ---------- 審計雜湊鏈 ----------
GENESIS = "0" * 64

def audit_hash(prev_hash, entry):
    payload = prev_hash + json.dumps(entry, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def audit_append(path, entry):
    p = Path(path); ensure_private_dir(p.parent)
    prev = GENESIS
    if p.exists():
        lines = p.read_text(encoding="utf-8").strip().splitlines()
        if lines:
            try: prev = json.loads(lines[-1]).get("hash", GENESIS)
            except Exception: prev = GENESIS
    clean = redact_obj(entry)
    record = {"prev": prev, "entry": clean}
    record["hash"] = audit_hash(prev, clean)
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    try: os.chmod(p, 0o600)
    except OSError: pass
    return record["hash"]

def audit_verify(path):
    p = Path(path)
    if not p.exists():
        return {"ok": True, "count": 0, "broken_at": None}
    prev = GENESIS; count = 0
    for idx, line in enumerate(p.read_text(encoding="utf-8").strip().splitlines()):
        if not line.strip(): continue
        record = json.loads(line)
        if record.get("prev") != prev:
            return {"ok": False, "count": count, "broken_at": idx}
        if audit_hash(prev, record.get("entry", {})) != record.get("hash"):
            return {"ok": False, "count": count, "broken_at": idx}
        prev = record["hash"]; count += 1
    return {"ok": True, "count": count, "broken_at": None}

# ---------- 緊急停止 ----------
class EmergencyStop:
    def __init__(self):
        self._event = threading.Event()
    def stop(self): self._event.set()
    def reset(self): self._event.clear()
    @property
    def stopped(self): return self._event.is_set()
    def check(self):
        if self._event.is_set():
            raise InterruptedError("用戶緊急停止，已中止傳輸／同步。")

# ---------- 健康檢查（防來源變空／被加密後鏡像刪除備份）----------
def source_health_check(current_count, snapshot_count, min_ratio=0.5):
    """來源檔案數驟降或變空時警告。回傳 (ok, 訊息)。"""
    if snapshot_count and current_count == 0:
        return False, "來源突然變空（可能磁碟未掛載或被加密），已停止，避免鏡像刪除備份。"
    if snapshot_count and current_count < snapshot_count * min_ratio:
        return False, (f"來源檔案數驟降：上次 {snapshot_count} 個，而家 {current_count} 個。"
                       "請確認磁碟已掛載、路徑正確，先至繼續。")
    return True, ""

def cert_fingerprint(der_bytes):
    return "SHA256:" + base64.b64encode(hashlib.sha256(der_bytes).digest()).decode().rstrip("=")

SSD_DELETE_NOTE = ("注意：喺 SSD 上面，覆寫／刪除唔保證資料即刻物理消失（wear levelling／TRIM 行為唔同），"
                   "本程式唔會假裝提供安全擦除保證。敏感檔案請用全碟加密。")
