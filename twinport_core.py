# -*- coding: utf-8 -*-
"""雙向檔站 TwinPort Sync Pro 核心引擎（零第三方依賴；SFTP 為可選 paramiko）。

設計原則：預覽先行、版本保留、大量刪除保護、衝突副本、原子複製、
密碼／Key 只存用戶裝置、匯出永遠剔除秘密。只借鑑同類產品模式，不抄程式碼。
"""
import base64, fnmatch, ftplib, hashlib, html, io, json, os, posixpath, re, shutil
import socket, ssl, sys, threading, time, unicodedata, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
import twinport_security as sec

VERSION = "1.0.1"
APP_NAME = "雙向檔站 TwinPort Sync Pro"
VERSION_DIR = ".twinport-versions"
STATE_DIR_NAME = ".twinport"
IGNORE_PRESETS = [".git/*", "node_modules/*", "__pycache__/*", "*.tmp", "*.part",
                  ".DS_Store", "Thumbs.db", "desktop.ini", ".twinport/*", ".twinport-versions/*"]
SECRET_KEYS = {"password", "passwd", "pass", "api_key", "apikey", "key", "token", "secret", "private_key"}

# ---------- 工具 ----------
def now_iso():
    return datetime.now().isoformat(timespec="seconds")

def sha256_file(path, chunk=1024 * 256):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()

def sha256_stream(stream, chunk=1024 * 256):
    h = hashlib.sha256()
    for b in iter(lambda: stream.read(chunk), b""):
        h.update(b)
    return h.hexdigest()

def safe_join(root, rel):
    """路徑穿越防護：rel 不可寫出 root 之外。"""
    root = Path(root).resolve()
    rel = str(rel).replace("\\", "/").lstrip("/")
    if rel in ("", "."):
        return root
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"路徑穿越被攔截：{rel}")
    target = (root / "/".join(parts)).resolve() if False else Path(os.path.normpath(root / "/".join(parts)))
    # 不 resolve 符號連結目標，只檢查字面路徑在 root 內
    if os.path.commonpath([str(root), str(target)]) != str(root):
        raise ValueError(f"路徑穿越被攔截：{rel}")
    return target

def safe_remote_rel(rel):
    sec.assert_safe_rel(rel)
    rel = str(rel).replace("\\", "/").lstrip("/")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"遠端路徑穿越被攔截：{rel}")
    return "/".join(parts)

def normalize_key(rel):
    return unicodedata.normalize("NFC", rel).casefold()

def find_name_collisions(rels):
    """大小寫／Unicode 正規化衝突偵測。"""
    seen, collisions = {}, []
    for r in rels:
        k = normalize_key(r)
        if k in seen and seen[k] != r:
            collisions.append((seen[k], r))
        seen[k] = r
    return collisions

def strip_secrets(obj):
    if isinstance(obj, dict):
        return {k: strip_secrets(v) for k, v in obj.items() if k.lower() not in SECRET_KEYS}
    if isinstance(obj, list):
        return [strip_secrets(v) for v in obj]
    return obj

def write_json_0600(path, data):
    path = Path(path); sec.ensure_private_dir(path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    try: os.chmod(tmp, 0o600)
    except OSError: pass
    os.replace(tmp, path)
    try: os.chmod(path, 0o600)
    except OSError: pass

def human_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024

def eta_seconds(done, total, elapsed):
    if done <= 0 or elapsed <= 0 or total <= done:
        return 0
    return (total - done) / (done / elapsed)

# ---------- 資料模型 ----------
@dataclass
class FileEntry:
    rel: str; size: int = 0; mtime: float = 0.0; is_dir: bool = False; hash: str = ""
    def sig(self):
        return {"size": self.size, "mtime": round(self.mtime, 3), "hash": self.hash}

@dataclass
class PlanItem:
    action: str            # copy_lr copy_rl delete_l delete_r rename_r rename_l conflict same skip
    rel: str; size: int = 0; reason: str = ""; selected: bool = True; rename_from: str = ""
    category: str = ""     # new update delete conflict same skip rename
    def to_dict(self): return asdict(self)

@dataclass
class Filters:
    include: list = field(default_factory=list)
    exclude: list = field(default_factory=list)
    extensions: list = field(default_factory=list)
    min_size: int = 0; max_size: int = 0
    modified_after: float = 0; modified_before: float = 0
    include_hidden: bool = True; include_system: bool = False
    use_ignore_presets: bool = True
    def match(self, entry: FileEntry):
        rel = entry.rel
        name = rel.rsplit("/", 1)[-1]
        if self.use_ignore_presets and any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) for p in IGNORE_PRESETS):
            return False
        if not self.include_hidden and (name.startswith(".") or "/." in rel):
            return False
        if self.include and not any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) for p in self.include):
            return False
        if any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) for p in self.exclude):
            return False
        if self.extensions:
            ext = os.path.splitext(name)[1].lower().lstrip(".")
            if ext not in [e.lower().lstrip(".") for e in self.extensions]:
                return False
        if not entry.is_dir:
            if self.min_size and entry.size < self.min_size: return False
            if self.max_size and entry.size > self.max_size: return False
            if self.modified_after and entry.mtime < self.modified_after: return False
            if self.modified_before and entry.mtime > self.modified_before: return False
        return True

@dataclass
class Job:
    name: str = "工作 1"; left: str = ""; right: str = ""
    mode: str = "mirror"           # mirror update two_way custom
    compare: str = "time_size"     # time_size hash size
    time_tolerance: float = 2.0
    filters: dict = field(default_factory=dict)
    versioning: bool = True; version_keep_days: int = 30; version_keep_count: int = 0
    mass_delete_count: int = 100; mass_delete_ratio: float = 0.5
    verify: bool = True; retries: int = 2
    custom: dict = field(default_factory=dict)   # direction/delete_extras/overwrite/newer_only
    schedule_interval_min: int = 0; schedule_daily: str = ""
    mass_overwrite_count: int = 100; mass_overwrite_ratio: float = 0.5
    source_readonly: bool = False; health_check: bool = True
    def to_dict(self, strip=True):
        d = asdict(self)
        return strip_secrets(d) if strip else d
    @classmethod
    def from_dict(cls, d):
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in (d or {}).items() if k in known})

class MassDeleteBlocked(Exception): pass
class SyncLocked(Exception): pass

class JobLock:
    def __init__(self, lock_path):
        self.path = Path(lock_path); self.acquired = False
    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            raise SyncLocked(f"同一工作正在執行（鎖定檔：{self.path}）")
        os.write(fd, str(os.getpid()).encode()); os.close(fd); self.acquired = True
        return self
    def __exit__(self, *exc):
        if self.acquired:
            try: self.path.unlink()
            except OSError: pass

# ---------- 端點 ----------
class Endpoint:
    label = "endpoint"; is_local = False
    def list_tree(self): raise NotImplementedError
    def read_stream(self, rel): raise NotImplementedError
    def write_stream(self, rel, stream, size, mtime=0, resume_offset=0): raise NotImplementedError
    def delete(self, rel): raise NotImplementedError
    def rename(self, src, dst): raise NotImplementedError
    def mkdirs(self, rel): raise NotImplementedError
    def exists(self, rel): raise NotImplementedError
    def hash_of(self, rel):
        with self.read_stream(rel) as s:
            return sha256_stream(s)
    def close(self): pass

class LocalEndpoint(Endpoint):
    is_local = True
    def __init__(self, root, symlink_policy="skip"):
        self.root = Path(root); self.label = str(root); self.symlink_policy = symlink_policy
        self.warnings = []
    def _p(self, rel): return safe_join(self.root, rel)
    def list_tree(self):
        out = {}
        if not self.root.exists():
            return out
        visited = set()
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=(self.symlink_policy == "follow")):
            real = os.path.realpath(dirpath)
            if real in visited:      # 符號連結迴圈防護
                dirnames[:] = []; continue
            visited.add(real)
            rel_dir = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
            if rel_dir == ".": rel_dir = ""
            keep = []
            for d in dirnames:
                full = Path(dirpath) / d
                if full.is_symlink() and self.symlink_policy != "follow":
                    if self.symlink_policy == "error":
                        raise ValueError(f"符號連結被拒絕：{full}")
                    self.warnings.append(f"略過符號連結資料夾：{full}")
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in filenames:
                full = Path(dirpath) / fn
                rel = f"{rel_dir}/{fn}" if rel_dir else fn
                if full.is_symlink() and self.symlink_policy != "follow":
                    if self.symlink_policy == "error":
                        raise ValueError(f"符號連結被拒絕：{full}")
                    self.warnings.append(f"略過符號連結：{rel}")
                    continue
                try:
                    st = full.stat()
                except OSError:
                    continue
                out[rel] = FileEntry(rel, st.st_size, st.st_mtime)
        return out
    def read_stream(self, rel):
        return open(self._p(rel), "rb")
    def write_stream(self, rel, stream, size, mtime=0, resume_offset=0):
        target = self._p(rel); target.parent.mkdir(parents=True, exist_ok=True)
        part = target.with_name(target.name + ".twinport-part")
        mode = "ab" if resume_offset and part.exists() else "wb"
        written = resume_offset if mode == "ab" else 0
        with open(part, mode) as f:
            for chunk in iter(lambda: stream.read(1024 * 256), b""):
                f.write(chunk); written += len(chunk)
        os.replace(part, target)     # 原子複製
        if mtime:
            try: os.utime(target, (mtime, mtime))
            except OSError: pass
        return written
    def delete(self, rel):
        p = self._p(rel)
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        elif p.exists() or p.is_symlink():
            p.unlink()
    def rename(self, src, dst):
        s, d = self._p(src), self._p(dst)
        d.parent.mkdir(parents=True, exist_ok=True)
        os.replace(s, d)
    def mkdirs(self, rel):
        if rel: self._p(rel).mkdir(parents=True, exist_ok=True)
    def exists(self, rel):
        return self._p(rel).exists()
    def hash_of(self, rel):
        return sha256_file(self._p(rel))

# ----- FTP / FTPS -----
@dataclass
class Site:
    name: str = ""; protocol: str = "ftp"   # ftp ftps ftps_implicit sftp webdav webdavs
    host: str = ""; port: int = 0; username: str = ""; password: str = ""
    remote_path: str = "/"; group: str = ""; passive: bool = True
    remember_password: bool = False; key_file: str = ""; verify_cert: bool = True
    cert_fingerprint: str = ""  # 自簽憑證逐站點釘選（用戶核對指紋後先填）
    def default_port(self):
        return self.port or {"ftp":21,"ftps":21,"ftps_implicit":990,"sftp":22,"webdav":80,"webdavs":443}.get(self.protocol, 21)
    def to_dict(self, strip=True):
        # 保安：密碼永不寫入設定檔；記住密碼只可經 OS 憑證庫／加密保險庫
        d = asdict(self)
        d.pop("password", None)
        return d
    @classmethod
    def from_dict(cls, d):
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in (d or {}).items() if k in known})
    def plain_warning(self):
        return self.protocol in ("ftp", "webdav")

def parse_mlsd_line(line):
    # type=file;size=123;modify=20260101000000; name
    if "; " not in line:
        return None
    facts, name = line.split("; ", 1)
    d = {}
    for part in facts.split(";"):
        if "=" in part:
            k, v = part.split("=", 1); d[k.lower()] = v
    if name in (".", ".."):
        return None
    mtime = 0.0
    if d.get("modify"):
        try:
            mtime = datetime.strptime(d["modify"][:14], "%Y%m%d%H%M%S").timestamp()
        except ValueError:
            pass
    return FileEntry(name, int(d.get("size", 0) or 0), mtime, d.get("type") in ("dir", "cdir", "pdir"))

_MONTHS = {m:i+1 for i,m in enumerate(["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"])}
def parse_list_line(line):
    line = line.rstrip("\r\n")
    if not line or line.startswith("total "):
        return None
    m = re.match(r"^([d\-l])[rwx\-]{9}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\w{3})\s+(\d+)\s+(\d{4}|\d{1,2}:\d{2})\s+(.+)$", line)
    if m:
        is_dir, size, mon, day, year_or_time, name = m.groups()
        if " -> " in name: name = name.split(" -> ")[0]
        if name in (".", ".."): return None
        try:
            if ":" in year_or_time:
                year = datetime.now().year; hh, mm = map(int, year_or_time.split(":"))
                mtime = datetime(year, _MONTHS[mon], int(day), hh, mm).timestamp()
            else:
                mtime = datetime(int(year_or_time), _MONTHS[mon], int(day)).timestamp()
        except (ValueError, KeyError):
            mtime = 0.0
        return FileEntry(name, int(size), mtime, is_dir == "d")
    m = re.match(r"^(\d{2}-\d{2}-\d{2,4})\s+(\d{1,2}:\d{2}[AP]M)\s+(<DIR>|\d+)\s+(.+)$", line)  # Windows IIS
    if m:
        date_s, time_s, size_s, name = m.groups()
        if name in (".", ".."): return None
        try:
            mtime = datetime.strptime(f"{date_s} {time_s}", "%m-%d-%y %I:%M%p").timestamp()
        except ValueError:
            mtime = 0.0
        return FileEntry(name, 0 if size_s == "<DIR>" else int(size_s), mtime, size_s == "<DIR>")
    return None

def ftp_resume_offset(local_partial_size, remote_size):
    """續傳邏輯：本機部分檔比遠端細先續傳，否則由頭開始。"""
    if 0 < local_partial_size < remote_size:
        return local_partial_size
    return 0

class FTPEndpoint(Endpoint):
    def __init__(self, site: Site, ftp_factory=None, timeout=30):
        self.site = site; self.label = f"{site.protocol}://{site.host}{site.remote_path}"
        self._factory = ftp_factory; self.timeout = timeout; self.ftp = None; self.log = []
    def connect(self):
        if self.ftp: return self.ftp
        s = self.site
        if self._factory:
            self.ftp = self._factory()
        elif s.protocol in ("ftps", "ftps_implicit"):
            # 保安：預設驗證憑證鏈與主機名；自簽只可逐站點釘選指紋，唔可全域關閉驗證
            if s.cert_fingerprint:
                ctx = ssl._create_unverified_context()  # 之後逐站點核對指紋
            elif s.verify_cert:
                ctx = ssl.create_default_context()
            else:
                raise RuntimeError("FTPS 憑證驗證不可全域關閉；自簽憑證請逐站點核對並釘選指紋。")
            ftp = ftplib.FTP_TLS(context=ctx, timeout=self.timeout)
            if s.protocol == "ftps_implicit":
                ftp.connect(s.host, s.default_port(), timeout=self.timeout)
                ftp.sock = ctx.wrap_socket(ftp.sock, server_hostname=s.host)
                ftp.file = ftp.sock.makefile("r", encoding=ftp.encoding)
                ftp.welcome = ftp.getresp()
            else:
                ftp.connect(s.host, s.default_port(), timeout=self.timeout)
                ftp.auth()
            if s.cert_fingerprint:
                der = ftp.sock.getpeercert(binary_form=True)
                actual = sec.cert_fingerprint(der)
                if actual != s.cert_fingerprint:
                    raise RuntimeError(f"FTPS 憑證指紋唔吻合（實際 {actual}），已停止連線，唔會降級明文。")
            ftp.login(s.username or "anonymous", s.password or "")
            ftp.prot_p()  # 要求加密資料通道；失敗即報錯，唔降級明文
            self.ftp = ftp
        else:
            ftp = ftplib.FTP(timeout=self.timeout)
            ftp.connect(s.host, s.default_port(), timeout=self.timeout)
            ftp.login(s.username or "anonymous", s.password or "")
            self.ftp = ftp
        try: self.ftp.set_pasv(self.site.passive)
        except Exception: pass
        if self.site.remote_path and self.site.remote_path != "/":
            self.ftp.cwd(self.site.remote_path)
        return self.ftp
    def _list_dir(self, rel):
        ftp = self.connect(); entries = []
        try:
            lines = []
            ftp.retrlines(f"MLSD {rel}" if rel else "MLSD", lines.append)
            entries = [e for e in (parse_mlsd_line(l) for l in lines) if e]
            if entries: return entries
        except Exception:
            pass
        lines = []
        ftp.retrlines(f"LIST {rel}" if rel else "LIST", lines.append)
        return [e for e in (parse_list_line(l) for l in lines) if e]
    def list_tree(self):
        out = {}
        def walk(rel):
            for e in self._list_dir(rel):
                child = f"{rel}/{e.rel}" if rel else e.rel
                if e.is_dir:
                    walk(child)
                else:
                    out[child] = FileEntry(child, e.size, e.mtime)
        walk("")
        return out
    def list_dir(self, rel=""):
        return self._list_dir(safe_remote_rel(rel))
    def read_stream(self, rel, offset=0):
        ftp = self.connect(); buf = io.BytesIO()
        cmd = f"RETR {safe_remote_rel(rel)}"
        if offset:
            ftp.sendcmd(f"REST {offset}")
        ftp.retrbinary(cmd, buf.write)
        buf.seek(0); return buf
    def download_to(self, rel, local_path, resume=True, progress=None, speed_limit_kbps=0):
        """下載到本機，支援 REST 續傳同速度限制。"""
        ftp = self.connect(); rel = safe_remote_rel(rel)
        remote_size = 0
        try: remote_size = ftp.size(rel) or 0
        except Exception: pass
        part = Path(str(local_path) + ".twinport-part")
        offset = ftp_resume_offset(part.stat().st_size if part.exists() else 0, remote_size) if resume else 0
        limiter = SpeedLimiter(speed_limit_kbps)
        with open(part, "ab" if offset else "wb") as f:
            def cb(chunk):
                limiter.throttle(len(chunk)); f.write(chunk)
                if progress: progress(f.tell(), remote_size)
            if offset:
                ftp.retrbinary(f"RETR {rel}", cb, rest=offset)
            else:
                ftp.retrbinary(f"RETR {rel}", cb)
        os.replace(part, local_path)
        return Path(local_path).stat().st_size
    def write_stream(self, rel, stream, size, mtime=0, resume_offset=0):
        ftp = self.connect(); rel = safe_remote_rel(rel)
        parent = posixpath.dirname(rel)
        if parent: self.mkdirs(parent)
        part = rel + ".twinport-part"
        offset = 0
        if resume_offset:
            try:
                existing = ftp.size(part) or 0
                offset = ftp_resume_offset(existing, size)
                if offset: stream.seek(offset)
            except Exception:
                offset = 0
        ftp.storbinary(f"STOR {part}", stream, rest=offset if offset else None) if offset else ftp.storbinary(f"STOR {part}", stream)
        try:
            ftp.rename(part, rel)
        except Exception:
            try: ftp.delete(rel)
            except Exception: pass
            ftp.rename(part, rel)
        return size
    def delete(self, rel):
        self.connect().delete(safe_remote_rel(rel))
    def rename(self, src, dst):
        dst = safe_remote_rel(dst)
        parent = posixpath.dirname(dst)
        if parent: self.mkdirs(parent)
        self.connect().rename(safe_remote_rel(src), dst)
    def mkdirs(self, rel):
        ftp = self.connect(); cur = ""
        for part in safe_remote_rel(rel).split("/"):
            if not part: continue
            cur = f"{cur}/{part}" if cur else part
            try: ftp.mkd(cur)
            except Exception: pass
    def exists(self, rel):
        try:
            return self.connect().size(safe_remote_rel(rel)) is not None
        except Exception:
            return False
    def chmod(self, rel, mode_octal):
        return self.connect().sendcmd(f"SITE CHMOD {mode_octal} {safe_remote_rel(rel)}")
    def close(self):
        if self.ftp:
            try: self.ftp.quit()
            except Exception: pass
            self.ftp = None

class SpeedLimiter:
    def __init__(self, kbps=0):
        self.rate = kbps * 1024; self.start = time.monotonic(); self.sent = 0
    def throttle(self, nbytes):
        if not self.rate: return
        self.sent += nbytes
        expected = self.sent / self.rate
        wait = expected - (time.monotonic() - self.start)
        if wait > 0:
            time.sleep(min(wait, 5))

# ----- WebDAV -----
class WebDAVEndpoint(Endpoint):
    def __init__(self, site: Site, opener=None):
        self.site = site
        scheme = "https" if site.protocol == "webdavs" else "http"
        port = site.default_port()
        self.base = f"{scheme}://{site.host}:{port}" + (site.remote_path if site.remote_path.startswith("/") else "/" + site.remote_path)
        if not self.base.endswith("/"): self.base += "/"
        self.label = self.base; self._opener = opener
    def _open(self, method, rel, data=None, headers=None):
        url = self.base + urllib.parse.quote(safe_remote_rel(rel))
        req = urllib.request.Request(url, data=data, method=method)
        if self.site.username:
            token = base64.b64encode(f"{self.site.username}:{self.site.password}".encode()).decode()
            req.add_header("Authorization", f"Basic {token}")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        opener = self._opener or urllib.request.build_opener()
        return opener.open(req, timeout=30)
    def list_tree(self):
        out = {}
        def walk(rel):
            body = b'<?xml version="1.0"?><propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/><getlastmodified/></prop></propfind>'
            with self._open("PROPFIND", rel, data=body, headers={"Depth": "1", "Content-Type": "application/xml"}) as r:
                root = ET.fromstring(r.read())
            ns = {"d": "DAV:"}
            base_path = urllib.parse.urlparse(self.base).path
            for resp in root.findall("d:response", ns):
                href = urllib.parse.unquote(resp.findtext("d:href", "", ns))
                name = href.rstrip("/").rsplit("/", 1)[-1]
                if not name or (rel == "" and href.rstrip("/") == base_path.rstrip("/")):
                    continue
                if rel and href.rstrip("/").endswith("/" + rel):
                    continue
                is_dir = resp.find(".//d:collection", ns) is not None
                size = int(resp.findtext(".//d:getcontentlength", "0", ns) or 0)
                lm = resp.findtext(".//d:getlastmodified", "", ns)
                mtime = 0.0
                for fmt in ("%a, %d %b %Y %H:%M:%S %Z", "%Y-%m-%dT%H:%M:%SZ"):
                    try:
                        mtime = datetime.strptime(lm, fmt).timestamp(); break
                    except ValueError:
                        pass
                child = f"{rel}/{name}" if rel else name
                if is_dir:
                    walk(child)
                else:
                    out[child] = FileEntry(child, size, mtime)
        walk("")
        return out
    def read_stream(self, rel):
        return io.BytesIO(self._open("GET", rel).read())
    def write_stream(self, rel, stream, size, mtime=0, resume_offset=0):
        rel = safe_remote_rel(rel)
        parent = posixpath.dirname(rel)
        if parent: self.mkdirs(parent)
        data = stream.read()
        part = rel + ".twinport-part"
        self._open("PUT", part, data=data).read()
        try:
            self._open("MOVE", part, headers={"Destination": self.base + urllib.parse.quote(rel), "Overwrite": "T"}).read()
        except Exception:
            self._open("PUT", rel, data=data).read()
            try: self.delete(part)
            except Exception: pass
        return len(data)
    def delete(self, rel):
        self._open("DELETE", rel).read()
    def rename(self, src, dst):
        dst = safe_remote_rel(dst)
        parent = posixpath.dirname(dst)
        if parent: self.mkdirs(parent)
        self._open("MOVE", src, headers={"Destination": self.base + urllib.parse.quote(dst), "Overwrite": "T"}).read()
    def mkdirs(self, rel):
        cur = ""
        for part in safe_remote_rel(rel).split("/"):
            if not part: continue
            cur = f"{cur}/{part}" if cur else part
            try: self._open("MKCOL", cur).read()
            except Exception: pass
    def exists(self, rel):
        try:
            self._open("HEAD", rel).read(); return True
        except Exception:
            return False

# ----- SFTP（可選 paramiko）-----
def sftp_available():
    try:
        import paramiko  # noqa
        return True
    except ImportError:
        return False

def host_fingerprint(key_bytes):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")

class FingerprintStore:
    def __init__(self, path):
        self.path = Path(path)
    def _load(self):
        try: return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception: return {}
    def check(self, host, fingerprint):
        """回傳 new / ok / changed。"""
        data = self._load()
        if host not in data: return "new"
        return "ok" if data[host] == fingerprint else "changed"
    def save(self, host, fingerprint):
        data = self._load(); data[host] = fingerprint
        write_json_0600(self.path, data)

class SFTPEndpoint(Endpoint):
    def __init__(self, site: Site, fingerprint_store=None, accept_new_host=False):
        self.site = site; self.label = f"sftp://{site.host}{site.remote_path}"
        self.store = fingerprint_store; self.accept_new = accept_new_host
        self.sftp = None; self.transport = None; self.fingerprint = ""
    def connect(self):
        if self.sftp: return self.sftp
        try:
            import paramiko
        except ImportError:
            raise RuntimeError("SFTP 需要可選套件 paramiko：pip install paramiko（核心功能唔受影響）")
        s = self.site
        sock = socket.create_connection((s.host, s.default_port()), timeout=30)
        self.transport = paramiko.Transport(sock)
        self.transport.start_client(timeout=30)
        key = self.transport.get_remote_server_key()
        self.fingerprint = host_fingerprint(key.asbytes())
        if self.store:
            status = self.store.check(s.host, self.fingerprint)
            if status == "changed":
                raise RuntimeError(f"SFTP 主機指紋已變更（{self.fingerprint}），已停止連線，請先核實伺服器。")
            if status == "new" and not self.accept_new:
                raise RuntimeError(f"首次連線 SFTP 主機指紋 {self.fingerprint}，請核實後接受。")
            if status == "new":
                self.store.save(s.host, self.fingerprint)
        if s.key_file:
            pkey = paramiko.RSAKey.from_private_key_file(os.path.expanduser(s.key_file)) \
                if s.key_file.endswith(".pem") else paramiko.Ed25519Key.from_private_key_file(os.path.expanduser(s.key_file))
            self.transport.auth_publickey(s.username, pkey)
        else:
            self.transport.auth_password(s.username, s.password)
        self.sftp = paramiko.SFTPClient.from_transport(self.transport)
        if s.remote_path and s.remote_path != "/":
            self.sftp.chdir(s.remote_path)
        return self.sftp
    def list_tree(self):
        sftp = self.connect(); out = {}
        def walk(rel):
            for attr in sftp.listdir_attr(rel or "."):
                child = f"{rel}/{attr.filename}" if rel else attr.filename
                import stat as _stat
                if _stat.S_ISDIR(attr.st_mode or 0):
                    walk(child)
                else:
                    out[child] = FileEntry(child, attr.st_size or 0, attr.st_mtime or 0)
        walk("")
        return out
    def read_stream(self, rel):
        with self.connect().open(safe_remote_rel(rel), "rb") as f:
            return io.BytesIO(f.read())
    def write_stream(self, rel, stream, size, mtime=0, resume_offset=0):
        sftp = self.connect(); rel = safe_remote_rel(rel)
        parent = posixpath.dirname(rel)
        if parent: self.mkdirs(parent)
        part = rel + ".twinport-part"
        with sftp.open(part, "wb") as f:
            shutil.copyfileobj(stream, f)
        try: sftp.posix_rename(part, rel)
        except Exception:
            try: sftp.remove(rel)
            except Exception: pass
            sftp.rename(part, rel)
        if mtime:
            try: sftp.utime(rel, (mtime, mtime))
            except Exception: pass
        return size
    def delete(self, rel): self.connect().remove(safe_remote_rel(rel))
    def rename(self, src, dst):
        dst = safe_remote_rel(dst)
        parent = posixpath.dirname(dst)
        if parent: self.mkdirs(parent)
        self.connect().rename(safe_remote_rel(src), dst)
    def mkdirs(self, rel):
        sftp = self.connect(); cur = ""
        for part in safe_remote_rel(rel).split("/"):
            if not part: continue
            cur = f"{cur}/{part}" if cur else part
            try: sftp.mkdir(cur)
            except Exception: pass
    def exists(self, rel):
        try:
            self.connect().stat(safe_remote_rel(rel)); return True
        except Exception:
            return False
    def chmod(self, rel, mode_octal):
        self.connect().chmod(safe_remote_rel(rel), int(str(mode_octal), 8))
    def close(self):
        if self.sftp: self.sftp.close()
        if self.transport: self.transport.close()
        self.sftp = None

def endpoint_from_spec(spec, sites=None):
    """spec: 本機路徑，或 site:<名稱>，或 ftp://user@host/path 等 URL。"""
    spec = str(spec)
    if spec.startswith("site:"):
        name = spec[5:]
        for s in (sites or []):
            if s.name == name:
                return endpoint_from_site(s)
        raise ValueError(f"搵唔到站點：{name}")
    if "://" in spec:
        u = urllib.parse.urlparse(spec)
        proto = u.scheme.lower()
        if proto in ("ftp", "ftps", "sftp", "webdav", "webdavs", "http", "https"):
            if proto == "http": proto = "webdav"
            if proto == "https": proto = "webdavs"
            site = Site(name=spec, protocol=proto, host=u.hostname or "", port=u.port or 0,
                        username=urllib.parse.unquote(u.username or ""),
                        password=urllib.parse.unquote(u.password or ""),
                        remote_path=urllib.parse.unquote(u.path or "/"))
            return endpoint_from_site(site)
    return LocalEndpoint(spec)

def endpoint_from_site(site, **kw):
    if site.protocol in ("ftp", "ftps", "ftps_implicit"):
        return FTPEndpoint(site)
    if site.protocol in ("webdav", "webdavs"):
        return WebDAVEndpoint(site)
    if site.protocol == "sftp":
        return SFTPEndpoint(site, **kw)
    raise ValueError(f"未知協定：{site.protocol}")

# ---------- 同步計劃 ----------
def entries_equal(a, b, job, left_ep=None, right_ep=None):
    if a is None or b is None:
        return False
    if job.compare == "size":
        return a.size == b.size
    if job.compare == "hash":
        ha = a.hash or (left_ep.hash_of(a.rel) if left_ep else "")
        hb = b.hash or (right_ep.hash_of(b.rel) if right_ep else "")
        a.hash, b.hash = ha, hb
        return bool(ha) and ha == hb
    return a.size == b.size and abs(a.mtime - b.mtime) <= job.time_tolerance

def _changed_vs_snapshot(entry, snap):
    if snap is None:
        return entry is not None
    if entry is None:
        return True
    return entry.size != snap.get("size") or abs(entry.mtime - snap.get("mtime", 0)) > 2.0

def build_plan(job: Job, left_ep, right_ep, snapshot=None):
    """回傳 (items, warnings)。snapshot: {rel:{left:sig,right:sig}} 供雙向衝突判斷。"""
    flt = Filters(**{k: v for k, v in (job.filters or {}).items() if k in Filters.__dataclass_fields__})
    left_all, right_all = left_ep.list_tree(), right_ep.list_tree()
    warnings = list(getattr(left_ep, "warnings", [])) + list(getattr(right_ep, "warnings", []))
    for a, b in find_name_collisions(list(left_all) + list(right_all)):
        warnings.append(f"檔名大小寫／Unicode 衝突警告：{a} ↔ {b}")
    left = {r: e for r, e in left_all.items() if flt.match(e)}
    right = {r: e for r, e in right_all.items() if flt.match(e)}
    skipped = (set(left_all) - set(left)) | (set(right_all) - set(right))
    items = []
    mode = job.mode
    custom = job.custom or {}
    if mode == "custom":
        direction = custom.get("direction", "lr")
        mode_eff = "mirror" if custom.get("delete_extras") else "update"
        if direction == "rl":
            left, right = right, left
            left_ep, right_ep = right_ep, left_ep
            mode = mode_eff
        elif direction == "both":
            mode = "two_way"
        else:
            mode = mode_eff
    # 移動／改名偵測（鏡像／更新：右邊多出嘅檔同左邊新檔同大小同雜湊）
    renamed_from = {}
    if mode in ("mirror", "update"):
        right_extras = [r for r in right if r not in left]
        left_news = [r for r in left if r not in right]
        if right_extras and left_news:
            by_sig = {}
            for r in right_extras:
                try:
                    h = right[r].hash or right_ep.hash_of(r)
                except Exception:
                    h = ""
                by_sig.setdefault((right[r].size, h), []).append(r)
            for r in left_news:
                try:
                    h = left[r].hash or left_ep.hash_of(r)
                except Exception:
                    h = ""
                cands = by_sig.get((left[r].size, h)) if h else None
                if cands:
                    renamed_from[r] = cands.pop(0)
    consumed_right = set(renamed_from.values())
    all_rels = sorted(set(left) | set(right))
    for rel in all_rels:
        l, r = left.get(rel), right.get(rel)
        if rel in renamed_from:
            items.append(PlanItem("rename_r", rel, l.size, "移動／改名偵測，唔使重傳",
                                  rename_from=renamed_from[rel], category="rename"))
            continue
        if rel in consumed_right:
            continue
        if mode in ("mirror", "update"):
            if l and not r:
                items.append(PlanItem("copy_lr", rel, l.size, "右邊冇呢個檔案", category="new"))
            elif l and r:
                if entries_equal(l, r, job, left_ep, right_ep):
                    items.append(PlanItem("same", rel, l.size, "相同", selected=False, category="same"))
                elif mode == "update" and custom.get("newer_only") and l.mtime <= r.mtime + job.time_tolerance:
                    items.append(PlanItem("skip", rel, l.size, "右邊較新（自訂規則略過）", selected=False, category="skip"))
                elif custom.get("overwrite") is False and job.mode == "custom":
                    items.append(PlanItem("skip", rel, l.size, "自訂規則唔覆蓋", selected=False, category="skip"))
                else:
                    items.append(PlanItem("copy_lr", rel, l.size, "內容唔同", category="update"))
            elif r and not l:
                if mode == "mirror":
                    items.append(PlanItem("delete_r", rel, r.size, "左邊已冇（鏡像刪除）", category="delete"))
                else:
                    items.append(PlanItem("skip", rel, r.size, "更新模式唔刪檔", selected=False, category="skip"))
        elif mode == "two_way":
            snap = (snapshot or {}).get(rel, {})
            l_changed = _changed_vs_snapshot(l, snap.get("left")) if snapshot else None
            r_changed = _changed_vs_snapshot(r, snap.get("right")) if snapshot else None
            if l and r and entries_equal(l, r, job, left_ep, right_ep):
                items.append(PlanItem("same", rel, l.size, "相同", selected=False, category="same"))
            elif snapshot and l_changed and r_changed:
                items.append(PlanItem("conflict", rel, max(l.size if l else 0, r.size if r else 0),
                                      "兩邊都改過／刪過", category="conflict"))
            elif snapshot and l_changed and not r_changed:
                if l: items.append(PlanItem("copy_lr", rel, l.size, "左邊改咗", category="update" if r else "new"))
                else: items.append(PlanItem("delete_r", rel, r.size, "左邊刪咗", category="delete"))
            elif snapshot and r_changed and not l_changed:
                if r: items.append(PlanItem("copy_rl", rel, r.size, "右邊改咗", category="update" if l else "new"))
                else: items.append(PlanItem("delete_l", rel, l.size, "右邊刪咗", category="delete"))
            elif l and not r:
                items.append(PlanItem("copy_lr", rel, l.size, "右邊冇呢個檔案", category="new"))
            elif r and not l:
                items.append(PlanItem("copy_rl", rel, r.size, "左邊冇呢個檔案", category="new"))
            else:  # 無快照、兩邊唔同：較新者勝（預覽會列明）
                if l.mtime >= r.mtime:
                    items.append(PlanItem("copy_lr", rel, l.size, "左邊較新（無同步紀錄）", category="update"))
                else:
                    items.append(PlanItem("copy_rl", rel, r.size, "右邊較新（無同步紀錄）", category="update"))
    for rel in sorted(skipped):
        if rel not in {i.rel for i in items}:
            items.append(PlanItem("skip", rel, 0, "被過濾器排除", selected=False, category="skip"))
    return items, warnings

def plan_stats(items):
    stats = {}
    for i in items:
        s = stats.setdefault(i.category or i.action, {"count": 0, "bytes": 0})
        s["count"] += 1; s["bytes"] += i.size
    return stats

def check_mass_delete(job, items, total_existing, confirmed=False):
    deletes = [i for i in items if i.action in ("delete_l", "delete_r") and i.selected]
    ratio = len(deletes) / total_existing if total_existing else 0
    if deletes and (len(deletes) > job.mass_delete_count or ratio > job.mass_delete_ratio):
        if not confirmed:
            raise MassDeleteBlocked(
                f"大量刪除保護：今次會刪 {len(deletes)} 個檔案（佔 {ratio:.0%}），"
                f"超過門檻（>{job.mass_delete_count} 個或 >{job.mass_delete_ratio:.0%}）。確認後先可執行。")
    return len(deletes)

# ---------- 版本保留 ----------
def version_stamp():
    return datetime.now().strftime("%Y%m%d-%H%M%S")

def move_to_versions(ep, rel, stamp=None):
    stamp = stamp or version_stamp()
    dst = f"{VERSION_DIR}/{stamp}/{rel}"
    # 同一秒多次版本保留唔可互相覆蓋
    counter = 1
    while ep.exists(dst):
        stem, ext = os.path.splitext(rel)
        dst = f"{VERSION_DIR}/{stamp}/{stem}-{counter}{ext}"
        counter += 1
    ep.rename(rel, dst)
    return dst

def list_versions(local_root):
    base = Path(local_root) / VERSION_DIR
    out = []
    if not base.exists():
        return out
    for stamp_dir in sorted(base.iterdir()):
        if not stamp_dir.is_dir(): continue
        for dirpath, _dirs, files in os.walk(stamp_dir):
            for fn in files:
                full = Path(dirpath) / fn
                rel = full.relative_to(stamp_dir).as_posix()
                out.append({"stamp": stamp_dir.name, "rel": rel, "size": full.stat().st_size,
                            "path": str(full)})
    return out

def restore_version(local_root, stamp, rel):
    src = safe_join(Path(local_root) / VERSION_DIR / stamp, rel)
    if not src.exists():
        raise FileNotFoundError(f"版本檔唔存在：{stamp}/{rel}")
    dst = safe_join(local_root, rel)
    dst.parent.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    if dst.exists():   # 還原前先保留現版
        move_to_versions(LocalEndpoint(local_root), rel)
    dst.write_bytes(data)
    return str(dst)

def version_cleanup_preview(local_root, keep_days=30, keep_count=0):
    base = Path(local_root) / VERSION_DIR
    if not base.exists():
        return []
    stamps = sorted([d for d in base.iterdir() if d.is_dir()], key=lambda d: d.name)
    cutoff = time.time() - keep_days * 86400 if keep_days else 0
    doomed = []
    for i, d in enumerate(stamps):
        too_old = keep_days and d.stat().st_mtime < cutoff
        too_many = keep_count and (len(stamps) - i) > keep_count
        if too_old or too_many:
            size = sum(f.stat().st_size for f in d.rglob("*") if f.is_file())
            doomed.append({"stamp": d.name, "path": str(d), "bytes": size})
    return doomed

def version_cleanup_apply(local_root, keep_days=30, keep_count=0):
    doomed = version_cleanup_preview(local_root, keep_days, keep_count)
    for d in doomed:
        shutil.rmtree(d["path"], ignore_errors=True)
    return doomed

# ---------- 執行同步 ----------
def _copy_with_retry(src_ep, dst_ep, rel, job, verify=True):
    last_err = None
    for attempt in range(job.retries + 1):
        try:
            src_tree_entry = None
            with src_ep.read_stream(rel) as stream:
                data = stream.read()
            dst_ep.write_stream(rel, io.BytesIO(data), len(data),
                                mtime=0)
            # 保留時間戳（本機目的地）
            if dst_ep.is_local and src_ep.is_local:
                st = safe_join(src_ep.root, rel).stat()
                os.utime(safe_join(dst_ep.root, rel), (st.st_atime, st.st_mtime))
            if verify and job.verify:
                if dst_ep.is_local:
                    got = safe_join(dst_ep.root, rel).stat().st_size
                    if got != len(data):
                        raise IOError(f"校驗失敗（大小）：{rel} 預期 {len(data)} 實際 {got}")
                    if dst_ep.hash_of(rel) != hashlib.sha256(data).hexdigest():
                        raise IOError(f"校驗失敗（SHA-256）：{rel}")
                else:
                    # 遠端能力不足時誠實標示：只驗大小（如伺服器支援）
                    try:
                        tree = dst_ep.list_tree()
                        if rel in tree and tree[rel].size != len(data):
                            raise IOError(f"校驗失敗（遠端大小）：{rel}")
                    except IOError:
                        raise
                    except Exception:
                        pass
            return len(data)
        except Exception as e:
            last_err = e
            if attempt < job.retries:
                time.sleep(min(0.5 * (2 ** attempt), 4))
    raise last_err

class MassOverwriteBlocked(Exception): pass
class SourceHealthBlocked(Exception): pass

def check_mass_overwrite(job, items, total_existing, confirmed=False):
    overwrites = [i for i in items if i.category == "update" and i.selected]
    ratio = len(overwrites) / total_existing if total_existing else 0
    if overwrites and (len(overwrites) > job.mass_overwrite_count or ratio > job.mass_overwrite_ratio):
        if not confirmed:
            raise MassOverwriteBlocked(
                f"大量覆蓋保護：今次會覆蓋 {len(overwrites)} 個檔案（佔 {ratio:.0%}），超過門檻。確認後先可執行。")
    return len(overwrites)

def execute_plan(job, left_ep, right_ep, items, confirmed_mass_delete=False,
                 progress=None, state_dir=None, emergency_stop=None,
                 confirmed_mass_overwrite=False, confirmed_health=False):
    total_existing = 0
    try:
        total_existing = len(right_ep.list_tree()) + len(left_ep.list_tree())
    except Exception:
        pass
    check_mass_delete(job, items, max(total_existing, 1), confirmed=confirmed_mass_delete)
    check_mass_overwrite(job, items, max(total_existing, 1), confirmed=confirmed_mass_overwrite)
    if job.health_check and state_dir and not confirmed_health:
        snap = load_snapshot(state_dir, job.name)
        if snap:
            try:
                current_left = len(left_ep.list_tree())
            except Exception:
                current_left = len(snap)
            ok, msg = sec.source_health_check(current_left, len(snap))
            if not ok:
                raise SourceHealthBlocked(msg)
    if job.source_readonly:
        bad = [i for i in items if i.selected and i.action in ("copy_rl", "delete_l", "rename_l")]
        if bad:
            raise PermissionError("來源唯讀模式：唔容許寫入／刪除來源檔案。")
    stamp = version_stamp()
    result = {"job": job.name, "started": now_iso(), "done": [], "failed": [],
              "bytes": 0, "conflicts": [], "versions": []}
    started = time.monotonic()
    for item in items:
        if emergency_stop is not None:
            emergency_stop.check()
        if not item.selected or item.action in ("same", "skip"):
            continue
        try:
            if item.action == "copy_lr":
                if job.versioning and right_ep.exists(item.rel):
                    result["versions"].append(move_to_versions(right_ep, item.rel, stamp))
                result["bytes"] += _copy_with_retry(left_ep, right_ep, item.rel, job)
            elif item.action == "copy_rl":
                if job.versioning and left_ep.exists(item.rel):
                    result["versions"].append(move_to_versions(left_ep, item.rel, stamp))
                result["bytes"] += _copy_with_retry(right_ep, left_ep, item.rel, job)
            elif item.action == "delete_r":
                if job.versioning:
                    result["versions"].append(move_to_versions(right_ep, item.rel, stamp))
                else:
                    right_ep.delete(item.rel)
            elif item.action == "delete_l":
                if job.versioning:
                    result["versions"].append(move_to_versions(left_ep, item.rel, stamp))
                else:
                    left_ep.delete(item.rel)
            elif item.action == "rename_r":
                right_ep.rename(item.rename_from, item.rel)
            elif item.action == "rename_l":
                left_ep.rename(item.rename_from, item.rel)
            elif item.action == "conflict":
                # 保留兩邊：右邊版本改名做衝突副本，左邊版本複製過去
                conflict_rel = _conflict_name(item.rel)
                if right_ep.exists(item.rel):
                    right_ep.rename(item.rel, conflict_rel)
                if left_ep.exists(item.rel):
                    result["bytes"] += _copy_with_retry(left_ep, right_ep, item.rel, job)
                result["conflicts"].append({"rel": item.rel, "conflict_copy": conflict_rel})
            result["done"].append(item.to_dict())
        except Exception as e:
            result["failed"].append({"rel": item.rel, "action": item.action, "error": str(e)})
        if progress:
            progress(item, result)
    result["finished"] = now_iso()
    result["elapsed_sec"] = round(time.monotonic() - started, 3)
    result["speed_bps"] = int(result["bytes"] / result["elapsed_sec"]) if result["elapsed_sec"] else 0
    if state_dir:
        save_snapshot(job, left_ep, right_ep, state_dir)
        append_history(state_dir, result)
    return result

def _conflict_name(rel, when=None):
    when = when or datetime.now().strftime("%Y%m%d-%H%M%S")
    stem, ext = os.path.splitext(rel)
    return f"{stem}.衝突副本-{when}{ext}"

# ---------- 快照／歷史／報告 ----------
def snapshot_path(state_dir, job_name):
    safe = re.sub(r"[^\w\-]+", "_", job_name)
    return Path(state_dir) / f"snapshot-{safe}.json"

def load_snapshot(state_dir, job_name):
    p = snapshot_path(state_dir, job_name)
    try:
        return json.loads(p.read_text(encoding="utf-8")).get("entries", {})
    except Exception:
        return {}

def save_snapshot(job, left_ep, right_ep, state_dir):
    left, right = left_ep.list_tree(), right_ep.list_tree()
    entries = {}
    for rel in sorted(set(left) | set(right)):
        entries[rel] = {
            "left": left[rel].sig() if rel in left else None,
            "right": right[rel].sig() if rel in right else None}
    write_json_0600(snapshot_path(state_dir, job.name),
                    {"job": job.name, "saved": now_iso(), "entries": entries})
    return entries

def append_history(state_dir, result):
    # 審計日誌加雜湊鏈防篡改；內容先 redaction
    sec.ensure_private_dir(state_dir)
    clean = sec.redact_obj(result)
    sec.audit_append(Path(state_dir) / "history.jsonl", clean)
    return clean

def read_history(state_dir, limit=100):
    p = Path(state_dir) / "history.jsonl"
    if not p.exists():
        return []
    lines = p.read_text(encoding="utf-8").strip().splitlines()
    out = []
    for line in lines[-limit:]:
        try:
            record = json.loads(line)
            out.append(record.get("entry", record))  # 雜湊鏈格式
        except Exception: pass
    return out

def report_markdown(result):
    lines = [f"# 同步報告：{result.get('job','')}", "",
             f"- 開始：{result.get('started','')}　完成：{result.get('finished','')}",
             f"- 成功：{len(result.get('done',[]))} 項　失敗：{len(result.get('failed',[]))} 項",
             f"- 傳輸：{human_size(result.get('bytes',0))}　速度：{human_size(result.get('speed_bps',0))}/s", ""]
    if result.get("conflicts"):
        lines.append("## 衝突（已保留副本）")
        lines += [f"- {c['rel']} → {c['conflict_copy']}" for c in result["conflicts"]] + [""]
    if result.get("failed"):
        lines.append("## 失敗")
        lines += [f"- {f['rel']}：{f['error']}" for f in result["failed"]] + [""]
    lines.append("## 已完成")
    lines += [f"- [{d['category']}] {d['rel']}（{human_size(d['size'])}）" for d in result.get("done", [])]
    return "\n".join(lines) + "\n"

def report_html(result):
    md = sec.redact(report_markdown(result), mask_paths=True)
    body = html.escape(md).replace("\n", "<br>\n")
    return ("<!DOCTYPE html><html lang=\"zh-Hant\"><head><meta charset=\"utf-8\">"
            f"<title>同步報告</title><style>body{{font-family:sans-serif;max-width:860px;margin:2em auto;line-height:1.7;padding:0 1em}}</style>"
            f"</head><body>{body}</body></html>\n")

def export_report(result, path, fmt="md"):
    path = Path(path)
    if fmt == "json":
        path.write_text(json.dumps(sec.redact_obj(result, mask_paths=True), ensure_ascii=False, indent=2), encoding="utf-8")
    elif fmt == "html":
        path.write_text(report_html(result), encoding="utf-8")
    else:
        path.write_text(report_markdown(result), encoding="utf-8")
    return str(path)

def diagnose_failure(error_text):
    e = str(error_text).lower()
    tips = []
    if "permission" in e or "denied" in e or "550" in e:
        tips.append("權限不足：檢查帳號權限、資料夾唯讀狀態同遠端目錄寫入權。")
    if "timed out" in e or "timeout" in e or "connection" in e:
        tips.append("連線問題：檢查網絡、主機／埠、被動模式同防火牆；可減少平行傳輸數再重試。")
    if "certificate" in e or "ssl" in e or "tls" in e:
        tips.append("TLS 憑證問題：核實伺服器憑證同主機名，唔好隨便關閉憑證驗證。")
    if "no space" in e or "disk full" in e:
        tips.append("空間不足：先清理目的地或版本保留資料夾。")
    if "530" in e or "login" in e or "auth" in e:
        tips.append("登入失敗：核對用戶名／密碼同協定（FTP／FTPS／SFTP 唔可混用）。")
    if not tips:
        tips.append("先用預覽模式重跑確認計劃，再逐項排除失敗檔案；查看傳輸日誌嘅伺服器回覆碼。")
    return tips

def duplicate_report(local_root):
    by_hash = {}
    total = 0
    for rel, entry in LocalEndpoint(local_root).list_tree().items():
        total += entry.size
        by_hash.setdefault((entry.size, sha256_file(safe_join(local_root, rel))), []).append(rel)
    groups = [{"size": size, "files": files, "wasted": size * (len(files) - 1)}
              for (size, _h), files in by_hash.items() if len(files) > 1]
    return {"total_bytes": total, "duplicate_groups": sorted(groups, key=lambda g: -g["wasted"]),
            "wasted_bytes": sum(g["wasted"] for g in groups)}

def manifest_export(local_root, path):
    lines = []
    for rel in sorted(LocalEndpoint(local_root).list_tree()):
        lines.append(f"{sha256_file(safe_join(local_root, rel))}  {rel}")
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)

def manifest_verify(local_root, path):
    ok, bad, missing = 0, [], []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip(): continue
        expected, rel = line.split("  ", 1)
        target = safe_join(local_root, rel)
        if not target.exists():
            missing.append(rel)
        elif sha256_file(target) != expected:
            bad.append(rel)
        else:
            ok += 1
    return {"ok": ok, "mismatch": bad, "missing": missing}

# ---------- 站點管理／匯入匯出 ----------
class SiteManager:
    def __init__(self, path):
        self.path = Path(path); self.sites = []
        if self.path.exists():
            try:
                self.sites = [Site.from_dict(d) for d in json.loads(self.path.read_text(encoding="utf-8"))]
            except Exception:
                self.sites = []
    def save(self):
        sec.ensure_private_dir(self.path.parent); write_json_0600(self.path, [s.to_dict() for s in self.sites])
    def add(self, site):
        if any(s.name == site.name for s in self.sites):
            raise ValueError(f"站點名重複：{site.name}")
        self.sites.append(site); self.save(); return site
    def update(self, name, site):
        for i, s in enumerate(self.sites):
            if s.name == name:
                self.sites[i] = site; self.save(); return site
        raise KeyError(name)
    def duplicate(self, name, new_name=None):
        for s in self.sites:
            if s.name == name:
                import copy
                dup = copy.deepcopy(s); dup.name = new_name or (name + " 副本"); dup.password = ""
                return self.add(dup)
        raise KeyError(name)
    def delete(self, name):
        self.sites = [s for s in self.sites if s.name != name]; self.save()
    def search(self, query="", group=""):
        q = query.lower()
        return [s for s in self.sites
                if (not q or q in s.name.lower() or q in s.host.lower())
                and (not group or s.group == group)]
    def export_json(self, path):
        Path(path).write_text(json.dumps([s.to_dict(strip=True) for s in self.sites],
                                         ensure_ascii=False, indent=2), encoding="utf-8")
    def import_json(self, path):
        added = 0
        for d in sec.safe_load_json(path):
            site = Site.from_dict(strip_secrets(d))
            if not any(s.name == site.name for s in self.sites):
                self.sites.append(site); added += 1
        self.save(); return added

def import_filezilla_sites(xml_path):
    """只匯入主機／埠／協定／用戶名／路徑；永不匯入或解碼密碼。"""
    root = sec.safe_parse_xml(xml_path)
    proto_map = {"0": "ftp", "1": "sftp", "3": "ftps", "4": "ftps_implicit"}
    sites, notes = [], []
    for server in root.iter("Server"):
        def txt(tag):
            el = server.find(tag)
            return (el.text or "").strip() if el is not None and el.text else ""
        name = txt("Name") or txt("Host")
        site = Site(name=name, host=txt("Host"), port=int(txt("Port") or 0),
                    protocol=proto_map.get(txt("Protocol"), "ftp"),
                    username=txt("User"), password="",
                    remote_path=txt("RemoteDir") or "/",
                    passive=txt("PasvMode") != "MODE_ACTIVE")
        sites.append(site)
    if sites:
        notes.append("已匯入站點資料（不含密碼）；請重新輸入每個站點嘅密碼。")
    return sites, notes

def import_freefilesync(xml_path):
    """匯入 .ffs_gui/.ffs_batch 基本資料夾對與模式；解析不到誠實報告。"""
    root = sec.safe_parse_xml(xml_path)
    jobs, notes = [], []
    variant_map = {"TwoWay": "two_way", "Mirror": "mirror", "Update": "update", "Custom": "custom"}
    for folder_pair in root.iter("FolderPair"):
        left = folder_pair.findtext("Left", "").strip()
        right = folder_pair.findtext("Right", "").strip()
        if left and right:
            jobs.append(Job(name=f"匯入工作 {len(jobs)+1}", left=left, right=right))
    variant = ""
    for el in root.iter("Variant"):
        variant = (el.text or "").strip(); break
    mode = variant_map.get(variant, "mirror")
    for j in jobs:
        j.mode = mode
    if not jobs:
        notes.append("檔案入面搵唔到 FolderPair，未能匯入任何工作。")
    if variant and variant not in variant_map:
        notes.append(f"未知同步模式「{variant}」，已用鏡像模式代替，請自行核對。")
    notes.append("過濾器、版本保留等進階設定未完全對應，請匯入後逐項檢查。")
    return jobs, notes

def export_jobs(jobs, path):
    Path(path).write_text(json.dumps([j.to_dict(strip=True) for j in jobs],
                                     ensure_ascii=False, indent=2), encoding="utf-8")

def import_jobs(path):
    # schema 驗證＋大小上限；匯入嘅工作永不自動執行、不可觸發命令
    data = sec.safe_load_json(path)
    if not isinstance(data, list):
        raise ValueError("工作檔必須係清單。")
    jobs = []
    for d in data:
        sec.validate_job_dict(d)
        jobs.append(Job.from_dict(strip_secrets(d)))
    return jobs

# ---------- 傳輸佇列 ----------
@dataclass
class TransferItem:
    id: int; direction: str; local_path: str; remote_rel: str
    size: int = 0; done_bytes: int = 0; status: str = "queued"  # queued running paused done failed cancelled
    priority: int = 0; error: str = ""; retries: int = 0
    def to_dict(self): return asdict(self)

class TransferQueue:
    def __init__(self, parallel=2, speed_limit_kbps=0):
        self.items = []; self.parallel = max(1, parallel)
        self.speed_limit_kbps = speed_limit_kbps
        self._next_id = 1; self._lock = threading.Lock(); self.log = []
    def add(self, direction, local_path, remote_rel, size=0, priority=0):
        item = TransferItem(self._next_id, direction, str(local_path), remote_rel, size, priority=priority)
        self._next_id += 1; self.items.append(item); return item
    def _find(self, item_id):
        for i in self.items:
            if i.id == item_id: return i
        raise KeyError(item_id)
    def pause(self, item_id): self._find(item_id).status = "paused"
    def resume(self, item_id):
        item = self._find(item_id)
        if item.status in ("paused", "failed"):
            item.status = "queued"; item.error = ""
    def cancel(self, item_id): self._find(item_id).status = "cancelled"
    def retry(self, item_id):
        item = self._find(item_id); item.retries += 1; item.status = "queued"; item.error = ""
    def set_priority(self, item_id, priority): self._find(item_id).priority = priority
    def pending_sorted(self):
        return sorted([i for i in self.items if i.status == "queued"],
                      key=lambda i: (-i.priority, i.id))
    def run(self, endpoint_factory):
        """endpoint_factory() 回傳已連線 endpoint（每條執行緒一個）。"""
        from concurrent.futures import ThreadPoolExecutor
        def work(item):
            item.status = "running"
            try:
                ep = endpoint_factory()
                if item.direction == "upload":
                    data_path = Path(item.local_path)
                    with open(data_path, "rb") as f:
                        ep.write_stream(item.remote_rel, f, data_path.stat().st_size,
                                        resume_offset=1)
                    item.done_bytes = data_path.stat().st_size
                else:
                    if hasattr(ep, "download_to"):
                        item.done_bytes = ep.download_to(item.remote_rel, item.local_path,
                                                         speed_limit_kbps=self.speed_limit_kbps)
                    else:
                        with ep.read_stream(item.remote_rel) as s:
                            data = s.read()
                        Path(item.local_path).parent.mkdir(parents=True, exist_ok=True)
                        Path(item.local_path).write_bytes(data)
                        item.done_bytes = len(data)
                item.status = "done"
                self.log.append(f"完成 {item.direction} {item.remote_rel}")
            except Exception as e:
                item.status = "failed"; item.error = str(e)
                self.log.append(f"失敗 {item.direction} {item.remote_rel}：{e}")
            return item
        pending = self.pending_sorted()
        with ThreadPoolExecutor(max_workers=self.parallel) as pool:
            list(pool.map(work, pending))
        return self.items

def compare_directories(left_ep, right_ep):
    left, right = left_ep.list_tree(), right_ep.list_tree()
    return {"only_left": sorted(set(left) - set(right)),
            "only_right": sorted(set(right) - set(left)),
            "both": sorted(set(left) & set(right)),
            "different": sorted(r for r in set(left) & set(right)
                                if left[r].size != right[r].size)}

class SyncBrowser:
    """同步瀏覽：本機入子資料夾，遠端跟住入（相對路徑一致）。"""
    def __init__(self, local_root, remote_base="/"):
        self.local_root = str(local_root); self.remote_base = remote_base.rstrip("/") or "/"
        self.rel = ""
    def enter(self, name):
        name = safe_remote_rel(name)
        self.rel = f"{self.rel}/{name}" if self.rel else name
        return self.current()
    def up(self):
        self.rel = self.rel.rsplit("/", 1)[0] if "/" in self.rel else ""
        return self.current()
    def current(self):
        local = str(Path(self.local_root) / self.rel) if self.rel else self.local_root
        remote = (self.remote_base.rstrip("/") + "/" + self.rel) if self.rel else self.remote_base
        return {"local": local, "remote": remote, "rel": self.rel}

# ---------- 排程／監察 ----------
def next_daily_run(hhmm, now=None):
    now = now or datetime.now()
    hh, mm = map(int, hhmm.split(":"))
    target = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if target <= now:
        target += timedelta(days=1)
    return target

def export_schedule(job, platform, python_exe="python3", script="twinport.py", job_file="job.json"):
    q = lambda v: sec.quote_for(platform, v)
    cmd = f"{q(python_exe)} {q(script)} job run --file {q(job_file)} --name {q(job.name)}"
    if platform == "windows":
        if job.schedule_daily:
            return f'schtasks /Create /TN "TwinPort-{job.name}" /TR "{cmd}" /SC DAILY /ST {job.schedule_daily}'
        mins = job.schedule_interval_min or 60
        return f'schtasks /Create /TN "TwinPort-{job.name}" /TR "{cmd}" /SC MINUTE /MO {mins}'
    if platform == "cron":
        if job.schedule_daily:
            hh, mm = job.schedule_daily.split(":")
            return f"{int(mm)} {int(hh)} * * * {cmd}"
        mins = job.schedule_interval_min or 60
        return f"*/{mins} * * * * {cmd}" if mins < 60 else f"0 */{max(1, mins//60)} * * * {cmd}"
    if platform == "launchd":
        interval = (job.schedule_interval_min or 60) * 60
        return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<plist version=\"1.0\"><dict>\n"
                f"<key>Label</key><string>com.twinport.{re.sub(r'[^A-Za-z0-9]+','-',job.name)}</string>\n"
                f"<key>ProgramArguments</key><array><string>{python_exe}</string><string>{script}</string>"
                f"<string>job</string><string>run</string><string>--file</string><string>{job_file}</string></array>\n"
                f"<key>StartInterval</key><integer>{interval}</integer>\n</dict></plist>\n")
    raise ValueError(f"未知平台：{platform}")

class FolderWatcher:
    """Polling 監察＋debounce：變化停定先觸發一次。"""
    def __init__(self, root, debounce_sec=2.0, poll_sec=1.0):
        self.root = root; self.debounce = debounce_sec; self.poll = poll_sec
        self._snapshot = None; self._pending_since = None; self._stop = threading.Event()
    def _scan(self):
        return {r: (e.size, round(e.mtime, 3)) for r, e in LocalEndpoint(self.root).list_tree().items()}
    def check_once(self, now=None):
        """回傳 True 表示應該觸發同步。now 可注入方便測試。"""
        now = time.monotonic() if now is None else now
        current = self._scan()
        if self._snapshot is None:
            self._snapshot = current; return False
        if current != self._snapshot:
            self._snapshot = current
            self._pending_since = now
            return False
        if self._pending_since is not None and now - self._pending_since >= self.debounce:
            self._pending_since = None
            return True
        return False
    def watch(self, callback, max_cycles=None):
        cycles = 0
        while not self._stop.is_set():
            if self.check_once():
                callback()
            cycles += 1
            if max_cycles and cycles >= max_cycles:
                break
            self._stop.wait(self.poll)
    def stop(self):
        self._stop.set()

class IntervalScheduler:
    def __init__(self, job, callback):
        self.job = job; self.callback = callback; self._stop = threading.Event()
    def run_once_if_due(self, now=None):
        now = now or datetime.now()
        if self.job.schedule_daily:
            hh, mm = map(int, self.job.schedule_daily.split(":"))
            if now.hour == hh and now.minute == mm:
                self.callback(); return True
        return False
    def stop(self): self._stop.set()

# ---------- rclone 可選整合 ----------
def rclone_detect(which=shutil.which):
    path = which("rclone")
    return {"available": bool(path), "path": path or ""}

def rclone_command_preview(src, dst, mode="sync"):
    import shlex
    verb = {"sync": "sync", "copy": "copy", "check": "check"}.get(mode, "sync")
    return f"rclone {verb} {sec.quote_posix(src)} {sec.quote_posix(dst)} --dry-run --progress"

# ---------- AI 助手（可選、最多 5 槽）----------
AI_PROVIDERS = [
 {"id":"ollama","name":"Ollama（本地）","tier":"local","base_url":"http://localhost:11434/v1",
  "note":"完全本機唔上傳；要先安裝 Ollama 並下載模型（幾 GB）。","free":True},
 {"id":"lmstudio","name":"LM Studio（本地）","tier":"local","base_url":"http://localhost:1234/v1",
  "note":"完全本機唔上傳；圖形介面揀模型。","free":True},
 {"id":"jan","name":"Jan（本地）","tier":"local","base_url":"http://localhost:1337/v1",
  "note":"完全本機唔上傳；開源桌面 App。","free":True},
 {"id":"gpt4all","name":"GPT4All（本地）","tier":"local","base_url":"http://localhost:4891/v1",
  "note":"完全本機唔上傳；適合舊電腦。","free":True},
 {"id":"llamacpp","name":"llama.cpp（本地）","tier":"local","base_url":"http://localhost:8080/v1",
  "note":"完全本機唔上傳；進階用戶。","free":True},
 {"id":"groq","name":"Groq（雲端免費額度）","tier":"free_cloud","base_url":"https://api.groq.com/openai/v1",
  "note":"免費額度、唔使綁卡（以官網為準）；只傳中繼資料。","free":True},
 {"id":"openrouter","name":"OpenRouter（雲端免費模型）","tier":"free_cloud","base_url":"https://openrouter.ai/api/v1",
  "note":"有免費模型、唔使綁卡（以官網為準）。","free":True},
 {"id":"custom","name":"自訂 Endpoint（付費可選）","tier":"paid","base_url":"",
  "note":"付費服務費用自付；申請前先睇收費頁。","free":False},
]

def ai_recommendations(privacy_first=True):
    order = {"local": 0, "free_cloud": 1, "paid": 2} if privacy_first else {"free_cloud": 0, "local": 1, "paid": 2}
    return sorted(AI_PROVIDERS, key=lambda p: order[p["tier"]])

def guess_provider(api_key):
    k = (api_key or "").strip()
    if k.startswith("gsk_"): return "groq"
    if k.startswith("sk-or-"): return "openrouter"
    if k.startswith("sk-"): return "custom"
    return ""

@dataclass
class AISlot:
    provider: str = ""; base_url: str = ""; model: str = ""; api_key: str = ""
    def to_dict(self, strip=True):
        # 保安：AI Key 永不寫入設定檔；記住只可經 OS 憑證庫／加密保險庫
        d = asdict(self)
        d.pop("api_key", None)
        return d

class AIManager:
    MAX_SLOTS = 5
    def __init__(self, path):
        self.path = Path(path); self.slots = []
        if self.path.exists():
            try:
                self.slots = [AISlot(**{k: v for k, v in d.items() if k in AISlot.__dataclass_fields__})
                              for d in json.loads(self.path.read_text(encoding="utf-8"))]
            except Exception:
                self.slots = []
    def save(self):
        sec.ensure_private_dir(self.path.parent); write_json_0600(self.path, [s.to_dict() for s in self.slots])
    def add_slot(self, slot):
        if len(self.slots) >= self.MAX_SLOTS:
            raise ValueError("AI Agent 最多 5 個槽。")
        if not slot.base_url:
            for p in AI_PROVIDERS:
                if p["id"] == slot.provider:
                    slot.base_url = p["base_url"]
        self.slots.append(slot); self.save(); return slot
    def export(self):
        return [s.to_dict(strip=True) for s in self.slots]

def ai_metadata_payload(items, error_text=""):
    """只傳中繼資料／日誌摘要，永不傳檔案內容與密碼。"""
    return sec.redact_obj({"summary": plan_stats(items),
            "actions": [{"action": i.action, "category": i.category, "size": i.size} for i in items[:50]],
            "error_summary": diagnose_failure(error_text) if error_text else []}, mask_paths=True)

def ai_local_advice(items, error_text=""):
    """無 Key／額度用完時嘅本機規則建議（唔彈付費升級）。"""
    stats = plan_stats(items)
    advice = []
    if stats.get("delete", {}).get("count"):
        advice.append(f"今次會刪 {stats['delete']['count']} 個檔案，已有版本保留可還原；執行前請睇清預覽。")
    if stats.get("conflict", {}).get("count"):
        advice.append("有衝突檔案：兩邊都改過，會保留衝突副本，請事後人手揀邊個版本。")
    if stats.get("rename", {}).get("count"):
        advice.append("偵測到移動／改名，唔使重傳，慳時間同頻寬。")
    if error_text:
        advice += diagnose_failure(error_text)
    if not advice:
        advice.append("計劃正常：先預覽，確認刪除清單，再執行。")
    return advice

def ai_test_connection(slot, opener=None):
    """OpenAI 相容 /models 測試；opener 可注入做 mock 測試。"""
    if not slot.base_url:
        return {"ok": False, "error": "未設定 Base URL"}
    req = urllib.request.Request(slot.base_url.rstrip("/") + "/models")
    if slot.api_key:
        req.add_header("Authorization", f"Bearer {slot.api_key}")
    try:
        open_fn = opener or (lambda r: urllib.request.urlopen(r, timeout=10))
        with open_fn(req) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        models = [m.get("id", "") for m in data.get("data", [])]
        return {"ok": True, "models": models}
    except Exception as e:
        return {"ok": False, "error": str(e), "fallback": "已降級用本機規則建議，核心功能唔受影響。"}

# ---------- 設定／廣告架構 ----------
@dataclass
class AppSettings:
    language: str = "zh-Hant"; mode: str = "general"     # general advanced
    font_scale: str = "normal"                          # normal large xlarge
    high_contrast: bool = False; focus_mode: bool = False
    church_mode: bool = False; paid: bool = False
    ads_enabled: bool = False                           # v1 預設關閉，只係架構／示範位
    first_run_done: bool = False
    def ad_visible(self):
        if self.church_mode or self.paid or self.focus_mode:
            return False
        if self.font_scale == "xlarge":     # 長者特大字模式自動隱藏
            return False
        return self.ads_enabled
    def to_dict(self): return asdict(self)
    @classmethod
    def from_dict(cls, d):
        return cls(**{k: v for k, v in (d or {}).items() if k in cls.__dataclass_fields__})

def default_state_dir():
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home()))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "TwinPortSyncPro"
