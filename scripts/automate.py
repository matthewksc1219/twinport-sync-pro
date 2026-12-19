# -*- coding: utf-8 -*-
"""一鍵流水線：測試 → 三語完整性 → 密鑰／私隱掃描 → 打包 → SHA-256 → manifest → 合併報告。"""
import hashlib, json, re, subprocess, sys, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRET_PATTERNS = [
    re.compile(r"(?i)(password|api[_-]?key|secret|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"), re.compile(r"gsk_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]
SKIP_DIRS = {"__pycache__", ".git"}
SKIP_SUFFIX = {".pyc", ".zip", ".sha256"}

def run(cmd):
    print("+", " ".join(cmd))
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    tail = (result.stdout + result.stderr).strip().splitlines()[-6:]
    print("\n".join(tail))
    return result.returncode == 0, "\n".join(tail)

def secret_scan():
    problems = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(d in path.parts for d in SKIP_DIRS):
            continue
        if path.suffix in SKIP_SUFFIX or path.name == "automate.py":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for pattern in SECRET_PATTERNS:
            for m in pattern.finditer(text):
                # 測試用假密碼白名單
                if any(x in m.group(0) for x in ("secret123", "hunter2", "topsecret", "gsk_secret", "只存", "session only")):
                    continue
                problems.append(f"{path.relative_to(ROOT)}: {m.group(0)[:40]}")
    return problems

def main():
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent
    steps = []
    ok, tail = run([sys.executable, "-m", "unittest", "discover", "-s", "tests"])
    steps.append(("Python 測試", ok, tail))
    # Node WebApp 測試（如有 node）
    import shutil
    if shutil.which("node"):
        ok, tail = run(["node", "--test", "tests/webapp.test.mjs"])
        steps.append(("WebApp Node 測試", ok, tail))
    # 三語完整性
    sys.path.insert(0, str(ROOT))
    from twinport_i18n import check_completeness
    problems = check_completeness()
    steps.append(("三語完整性", not problems, "; ".join(problems) or "繁簡英字串齊全"))
    # 密鑰掃描
    problems = secret_scan()
    steps.append(("密鑰／私隱掃描", not problems, "; ".join(problems) or "乾淨"))
    if not all(ok for _name, ok, _t in steps):
        print("流水線失敗，唔打包。")
        for name, ok, tail in steps:
            print(f"{'✅' if ok else '❌'} {name}: {tail}")
        return 1
    # 打包（排除截圖大檔同快取）
    zip_path = out_dir / "TwinPortSyncPro.zip"
    files = []
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file() or any(d in path.parts for d in SKIP_DIRS):
                continue
            rel = path.relative_to(ROOT)
            if rel.parts[:2] == ("docs", "screenshots"):
                continue
            if path.suffix in SKIP_SUFFIX:
                continue
            zf.write(path, f"TwinPortSyncPro/{rel.as_posix()}")
            files.append({"path": rel.as_posix(), "size": path.stat().st_size,
                          "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    (out_dir / "TwinPortSyncPro.zip.sha256").write_text(
        f"{digest}  TwinPortSyncPro.zip\n", encoding="utf-8")
    manifest = {"name": "TwinPortSyncPro", "version": "1.1.0",
                "zip_sha256": digest, "files": files}
    (out_dir / "TwinPortSyncPro.manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    report = ["# TwinPort Sync Pro 流水線合併報告", ""]
    for name, ok, tail in steps:
        report.append(f"- {'✅' if ok else '❌'} {name}")
    report += [f"- 打包：{zip_path}（{len(files)} 個檔案）",
               f"- SHA-256：{digest}"]
    (out_dir / "TwinPortSyncPro-pipeline-report.md").write_text(
        "\n".join(report) + "\n", encoding="utf-8")
    print("\n".join(report))
    return 0

if __name__ == "__main__":
    sys.exit(main())
