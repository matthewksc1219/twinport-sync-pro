# -*- coding: utf-8 -*-
import io, json, os, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import twinport_core as core
import twinport_security as sec
from twinport_i18n import check_completeness, STRINGS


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
    def sync(self, mode="mirror", **kw):
        job = core.Job(name="t", left=str(self.left), right=str(self.right), mode=mode, **kw)
        le, re_ = core.LocalEndpoint(self.left), core.LocalEndpoint(self.right)
        snap = core.load_snapshot(self.state, "t")
        items, warnings = core.build_plan(job, le, re_, snapshot=snap or None)
        result = core.execute_plan(job, le, re_, items, state_dir=self.state,
                                   confirmed_mass_delete=True, confirmed_mass_overwrite=True,
                                   confirmed_health=True)
        return job, items, result


class TestSync(TmpCase):
    def test_mirror_copies_new(self):
        self.write(self.left, "a.txt", "hello")
        self.sync("mirror")
        self.assertEqual((self.right / "a.txt").read_text(), "hello")
    def test_mirror_deletes_extra_to_versions(self):
        self.write(self.right, "old.txt", "x")
        self.sync("mirror")
        self.assertFalse((self.right / "old.txt").exists())
        self.assertTrue(core.list_versions(self.right))
    def test_update_never_deletes(self):
        self.write(self.left, "a.txt", "1"); self.write(self.right, "keep.txt", "k")
        self.sync("update")
        self.assertTrue((self.right / "keep.txt").exists())
    def test_two_way_both_directions(self):
        self.write(self.left, "a.txt", "L"); self.write(self.right, "b.txt", "R")
        self.sync("two_way")
        self.assertTrue((self.right / "a.txt").exists() and (self.left / "b.txt").exists())
    def test_custom_no_delete(self):
        self.write(self.left, "a.txt", "1"); self.write(self.right, "x.txt", "x")
        job = core.Job(name="t", mode="custom", custom={"direction": "lr", "delete_extras": False})
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        self.assertFalse([i for i in items if i.action == "delete_r"])
    def test_custom_reverse(self):
        self.write(self.right, "a.txt", "R")
        job = core.Job(name="t", mode="custom", custom={"direction": "rl", "delete_extras": False})
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        core.execute_plan(job, core.LocalEndpoint(self.right), core.LocalEndpoint(self.left), items)
        self.assertTrue((self.left / "a.txt").exists())
    def test_hash_compare_detects_same_size_diff(self):
        self.write(self.left, "a.txt", "AAAA", 1000000); self.write(self.right, "a.txt", "BBBB", 1000000)
        job = core.Job(name="t", compare="hash")
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        self.assertEqual(items[0].category, "update")
    def test_size_compare_same(self):
        self.write(self.left, "a.txt", "AAAA"); self.write(self.right, "a.txt", "BBBB")
        job = core.Job(name="t", compare="size")
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        self.assertEqual(items[0].category, "same")
    def test_time_tolerance(self):
        self.write(self.left, "a.txt", "AAAA", 1000000); self.write(self.right, "a.txt", "AAAA", 1000001)
        job = core.Job(name="t", time_tolerance=2)
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        self.assertEqual(items[0].category, "same")
    def test_conflict_both_changed(self):
        self.write(self.left, "a.txt", "v1"); self.sync("two_way")
        self.write(self.left, "a.txt", "left-v2-longer"); self.write(self.right, "a.txt", "right-v2")
        _job, items, result = self.sync("two_way")
        self.assertTrue(result["conflicts"])
        copies = list(self.right.glob("*衝突副本*"))
        self.assertTrue(copies)
    def test_version_restore(self):
        self.write(self.left, "a.txt", "new-content-longer"); self.write(self.right, "a.txt", "old")
        self.sync("mirror")
        versions = core.list_versions(self.right)
        self.assertTrue(versions)
        core.restore_version(self.right, versions[0]["stamp"], "a.txt")
        self.assertEqual((self.right / "a.txt").read_text(), "old")
    def test_version_cleanup_preview(self):
        self.write(self.right, ".twinport-versions/20200101-000000/a.txt", "x")
        old = self.right / ".twinport-versions/20200101-000000"
        os.utime(old, (1000000, 1000000))
        preview = core.version_cleanup_preview(self.right, keep_days=30)
        self.assertEqual(len(preview), 1)
    def test_mass_delete_blocked(self):
        for i in range(5): self.write(self.right, f"{i}.txt", "x")
        job = core.Job(name="t", mode="mirror", mass_delete_count=2, mass_delete_ratio=0.9)
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        with self.assertRaises(core.MassDeleteBlocked):
            core.execute_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right), items)
    def test_mass_overwrite_blocked(self):
        for i in range(5):
            self.write(self.left, f"{i}.txt", "new-longer"); self.write(self.right, f"{i}.txt", "old")
        job = core.Job(name="t", mode="mirror", mass_overwrite_count=2, mass_overwrite_ratio=0.9)
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        with self.assertRaises(core.MassOverwriteBlocked):
            core.execute_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right), items)
    def test_filters_exclude_glob(self):
        self.write(self.left, "a.log", "x"); self.write(self.left, "b.txt", "y")
        job = core.Job(name="t", filters={"exclude": ["*.log"]})
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        self.assertFalse([i for i in items if i.rel == "a.log" and i.selected])
    def test_filters_extension_and_size(self):
        self.write(self.left, "a.txt", "12345"); self.write(self.left, "b.md", "1")
        job = core.Job(name="t", filters={"extensions": ["txt"], "min_size": 3})
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        selected = [i.rel for i in items if i.selected]
        self.assertEqual(selected, ["a.txt"])
    def test_ignore_presets(self):
        self.write(self.left, "node_modules/pkg/index.js", "x"); self.write(self.left, "a.txt", "y")
        job = core.Job(name="t")
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        self.assertFalse([i for i in items if "node_modules" in i.rel and i.selected])
    def test_move_detection(self):
        self.write(self.left, "new-name.txt", "same-content")
        self.write(self.right, "old-name.txt", "same-content")
        job = core.Job(name="t", mode="mirror")
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        self.assertTrue([i for i in items if i.category == "rename"])
        core.execute_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right), items)
        self.assertTrue((self.right / "new-name.txt").exists())
    def test_atomic_copy_no_part_left(self):
        self.write(self.left, "a.txt", "data"); self.sync("mirror")
        self.assertFalse(list(self.right.glob("*.twinport-part")))
    def test_preserve_mtime(self):
        self.write(self.left, "a.txt", "data", 1234567890); self.sync("mirror")
        self.assertAlmostEqual((self.right / "a.txt").stat().st_mtime, 1234567890, delta=2)
    def test_verify_hash(self):
        self.write(self.left, "sub/a.txt", "data"); self.sync("mirror")
        self.assertEqual(core.sha256_file(self.left / "sub/a.txt"),
                         core.sha256_file(self.right / "sub/a.txt"))
    def test_deselect_item(self):
        self.write(self.left, "a.txt", "1"); self.write(self.left, "b.txt", "2")
        job = core.Job(name="t")
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        for i in items:
            if i.rel == "b.txt": i.selected = False
        core.execute_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right), items)
        self.assertFalse((self.right / "b.txt").exists())
    def test_snapshot_saved(self):
        self.write(self.left, "a.txt", "1"); self.sync("mirror")
        self.assertIn("a.txt", core.load_snapshot(self.state, "t"))
    def test_lock_reentry(self):
        lock = self.root / "x.lock"
        with core.JobLock(lock):
            with self.assertRaises(core.SyncLocked):
                with core.JobLock(lock):
                    pass
    def test_symlink_skipped(self):
        self.write(self.left, "real.txt", "x")
        try:
            os.symlink(self.left / "real.txt", self.left / "link.txt")
        except OSError:
            self.skipTest("symlink not supported")
        tree = core.LocalEndpoint(self.left).list_tree()
        self.assertNotIn("link.txt", tree)
    def test_source_readonly(self):
        self.write(self.right, "a.txt", "R")
        job = core.Job(name="t", mode="two_way", source_readonly=True)
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        with self.assertRaises(PermissionError):
            core.execute_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right), items)
    def test_source_empty_health_block(self):
        for i in range(4): self.write(self.left, f"{i}.txt", "x")
        self.sync("mirror")
        for p in self.left.glob("*.txt"): p.unlink()
        job = core.Job(name="t", mode="mirror")
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        with self.assertRaises(core.SourceHealthBlocked):
            core.execute_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right),
                              items, state_dir=self.state, confirmed_mass_delete=True)
    def test_emergency_stop(self):
        self.write(self.left, "a.txt", "1")
        job = core.Job(name="t")
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right))
        stop = sec.EmergencyStop(); stop.stop()
        with self.assertRaises(InterruptedError):
            core.execute_plan(job, core.LocalEndpoint(self.left), core.LocalEndpoint(self.right),
                              items, emergency_stop=stop)


class TestPathsSecurity(TmpCase):
    def test_path_traversal_blocked(self):
        with self.assertRaises(ValueError):
            core.safe_join(self.root, "../evil.txt")
    def test_remote_traversal_blocked(self):
        with self.assertRaises(ValueError):
            core.safe_remote_rel("../../etc/passwd")
    def test_absolute_remote_blocked(self):
        with self.assertRaises(ValueError):
            core.safe_remote_rel("/etc/passwd")
    def test_windows_reserved_name(self):
        self.assertTrue(sec.validate_rel_path("CON.txt"))
        self.assertTrue(sec.validate_rel_path("aux"))
    def test_ads_colon(self):
        self.assertTrue(any("ADS" in p for p in sec.validate_rel_path("a.txt:hidden")))
    def test_trailing_dot_space(self):
        self.assertTrue(sec.validate_rel_path("name. "))
    def test_long_path(self):
        self.assertTrue(sec.validate_rel_path("a" * 300))
    def test_case_collision(self):
        self.assertTrue(core.find_name_collisions(["A.txt", "a.txt"]))
    def test_unicode_collision(self):
        nfd = "e\u0301.txt"; nfc = "\u00e9.txt"
        self.assertTrue(core.find_name_collisions([nfd, nfc]))
    def test_redact_url_password(self):
        out = sec.redact("ftp://user:secret123@host/path")
        self.assertNotIn("secret123", out)
    def test_redact_kv_and_bearer(self):
        out = sec.redact("password=hunter2 Authorization: Bearer abc.def")
        self.assertNotIn("hunter2", out); self.assertNotIn("abc.def", out)
    def test_redact_home_path(self):
        out = sec.redact("/home/kenny/docs/a.txt", home="/home/kenny", mask_paths=True)
        self.assertNotIn("kenny", out)
    def test_xxe_rejected(self):
        p = self.root / "evil.xml"
        p.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>')
        with self.assertRaises(ValueError):
            core.import_filezilla_sites(p)
    def test_xml_size_limit(self):
        p = self.root / "big.xml"; p.write_bytes(b"<x>" + b"a" * (6 * 1024 * 1024) + b"</x>")
        with self.assertRaises(ValueError):
            sec.safe_parse_xml(p)
    def test_job_schema_rejects_bad_mode(self):
        with self.assertRaises(ValueError):
            sec.validate_job_dict({"mode": "rm -rf"})
    def test_job_schema_rejects_control_chars(self):
        with self.assertRaises(ValueError):
            sec.validate_job_dict({"left": "a\nrm -rf /"})
    def test_command_injection_quoting(self):
        evil = 'a"; rm -rf /; echo "'
        quoted = sec.quote_posix(evil)
        self.assertTrue(quoted.startswith("'"))
        win = sec.quote_windows(evil)
        self.assertIn('""', win)
    def test_schedule_quoting(self):
        job = core.Job(name='x"; evil', schedule_daily="02:00")
        out = core.export_schedule(job, "cron")
        self.assertIn("'x\"", out)  # 已用單引號安全包住，唔會執行注入命令
    def test_rclone_preview_quoting(self):
        out = core.rclone_command_preview("a; rm -rf /", "remote:bucket")
        self.assertIn("'a; rm -rf /'", out)
        self.assertIn("--dry-run", out)
    def test_audit_hash_chain(self):
        p = self.root / "audit.jsonl"
        sec.audit_append(p, {"event": "sync", "password": "secret"})
        sec.audit_append(p, {"event": "done"})
        self.assertTrue(sec.audit_verify(p)["ok"])
        self.assertNotIn("secret", p.read_text())
    def test_audit_tamper_detected(self):
        p = self.root / "audit.jsonl"
        sec.audit_append(p, {"event": "a"}); sec.audit_append(p, {"event": "b"})
        lines = p.read_text().splitlines()
        rec = json.loads(lines[0]); rec["entry"]["event"] = "tampered"
        p.write_text(json.dumps(rec) + "\n" + lines[1] + "\n")
        self.assertFalse(sec.audit_verify(p)["ok"])
    def test_idle_lock(self):
        fired = []
        lock = sec.IdleLock(10, on_lock=lambda: fired.append(1))
        lock.touch(now=0)
        self.assertTrue(lock.check(now=11)); self.assertTrue(fired)
    def test_source_health(self):
        self.assertFalse(sec.source_health_check(0, 100)[0])
        self.assertFalse(sec.source_health_check(10, 100)[0])
        self.assertTrue(sec.source_health_check(90, 100)[0])


class TestCredentials(TmpCase):
    def test_site_password_never_written(self):
        mgr = core.SiteManager(self.root / "sites.json")
        mgr.add(core.Site(name="s", host="h", username="u", password="topsecret",
                          remember_password=True))
        self.assertNotIn("topsecret", (self.root / "sites.json").read_text())
    def test_ai_key_never_written(self):
        mgr = core.AIManager(self.root / "ai.json")
        mgr.add_slot(core.AISlot(provider="groq", api_key="gsk_secretkey"))
        self.assertNotIn("gsk_secretkey", (self.root / "ai.json").read_text())
    def test_remember_capability_honest(self):
        cap, note = sec.remember_capability()
        if cap is None:
            self.assertIn("停用", note)
        else:
            self.assertIn(cap, ("keyring", "vault"))
    def test_session_secrets_clear(self):
        s = sec.SessionSecrets(); s.set("a", "x"); s.clear()
        self.assertEqual(s.get("a"), "")
    def test_vault_requires_cryptography_or_works(self):
        vault = sec.EncryptedVault(self.root / "vault.json")
        if not sec.cryptography_available():
            with self.assertRaises(sec.CredentialStoreUnavailable):
                vault.create("long-master-password")
        else:
            vault.create("long-master-password")
            vault.set("site", "secret123")
            self.assertNotIn("secret123", (self.root / "vault.json").read_text())
            vault.lock()
            vault.unlock("long-master-password")
            self.assertEqual(vault.get("site"), "secret123")
            with self.assertRaises(ValueError):
                sec.EncryptedVault(self.root / "vault.json").unlock("wrong-password-123")
    def test_private_dir_permissions(self):
        d = sec.ensure_private_dir(self.root / "priv")
        if os.name != "nt":
            self.assertEqual(oct(d.stat().st_mode)[-3:], "700")
    def test_export_strips_secrets(self):
        mgr = core.SiteManager(self.root / "sites.json")
        mgr.add(core.Site(name="s", host="h", password="topsecret"))
        out = self.root / "export.json"; mgr.export_json(out)
        self.assertNotIn("topsecret", out.read_text())
    def test_report_redacts(self):
        result = {"job": "t", "done": [], "failed": [{"rel": "a", "error": "ftp://u:secret@h"}],
                  "bytes": 0, "speed_bps": 0, "conflicts": []}
        out = self.root / "r.json"; core.export_report(result, out, "json")
        self.assertNotIn("secret@", out.read_text())


class TestFTPParsing(unittest.TestCase):
    def test_mlsd_file(self):
        e = core.parse_mlsd_line("type=file;size=123;modify=20260102030405; hello.txt")
        self.assertEqual((e.rel, e.size, e.is_dir), ("hello.txt", 123, False))
    def test_mlsd_dir(self):
        e = core.parse_mlsd_line("type=dir;modify=20260102030405; folder")
        self.assertTrue(e.is_dir)
    def test_list_unix(self):
        e = core.parse_list_line("-rw-r--r-- 1 user group 456 Jan 02 2026 file.txt")
        self.assertEqual((e.rel, e.size), ("file.txt", 456))
    def test_list_unix_dir(self):
        e = core.parse_list_line("drwxr-xr-x 2 user group 4096 Feb 03 10:20 my folder")
        self.assertTrue(e.is_dir); self.assertEqual(e.rel, "my folder")
    def test_list_windows(self):
        e = core.parse_list_line("01-02-26  03:04PM              789 file.txt")
        self.assertEqual((e.rel, e.size), ("file.txt", 789))
    def test_list_windows_dir(self):
        e = core.parse_list_line("01-02-26  03:04PM       <DIR>          folder")
        self.assertTrue(e.is_dir)
    def test_resume_offset(self):
        self.assertEqual(core.ftp_resume_offset(50, 100), 50)
        self.assertEqual(core.ftp_resume_offset(100, 100), 0)
        self.assertEqual(core.ftp_resume_offset(0, 100), 0)
    def test_plain_ftp_warning_flag(self):
        self.assertTrue(core.Site(protocol="ftp").plain_warning())
        self.assertFalse(core.Site(protocol="ftps").plain_warning())
        self.assertTrue(core.Site(protocol="webdav").plain_warning())
    def test_ftps_verify_default_on(self):
        self.assertTrue(core.Site(protocol="ftps").verify_cert)
    def test_ftps_global_disable_refused(self):
        site = core.Site(protocol="ftps", host="example.invalid", verify_cert=False)
        with self.assertRaises(RuntimeError):
            core.FTPEndpoint(site).connect()
    def test_sftp_fingerprint_store(self):
        with tempfile.TemporaryDirectory() as d:
            store = core.FingerprintStore(Path(d) / "known.json")
            self.assertEqual(store.check("h", "SHA256:abc"), "new")
            store.save("h", "SHA256:abc")
            self.assertEqual(store.check("h", "SHA256:abc"), "ok")
            self.assertEqual(store.check("h", "SHA256:evil"), "changed")
    def test_host_fingerprint_format(self):
        self.assertTrue(core.host_fingerprint(b"keybytes").startswith("SHA256:"))


class FakeFTP:
    def __init__(self):
        self.files = {"a.txt": b"hello", "dir/b.txt": b"world!"}
        self.cwd_path = ""
    def set_pasv(self, v): pass
    def cwd(self, p): self.cwd_path = p
    def retrlines(self, cmd, cb):
        if cmd.startswith("MLSD"):
            raise Exception("MLSD not supported")
        rel = cmd[5:].strip()
        names = set()
        for path, data in self.files.items():
            if rel:
                if not path.startswith(rel + "/"): continue
                rest = path[len(rel) + 1:]
            else:
                rest = path
            first = rest.split("/")[0]
            if first in names: continue
            names.add(first)
            if "/" in rest:
                cb(f"drwxr-xr-x 2 u g 4096 Jan 02 2026 {first}")
            else:
                cb(f"-rw-r--r-- 1 u g {len(data)} Jan 02 2026 {first}")
    def retrbinary(self, cmd, cb, rest=0):
        rel = cmd[5:]
        cb(self.files[rel][rest or 0:])
    def storbinary(self, cmd, stream, rest=None):
        rel = cmd[5:]
        data = stream.read()
        if rest:
            self.files[rel] = self.files.get(rel, b"")[:rest] + data
        else:
            self.files[rel] = data
    def size(self, rel):
        return len(self.files[rel]) if rel in self.files else None
    def delete(self, rel): del self.files[rel]
    def rename(self, src, dst): self.files[dst] = self.files.pop(src)
    def mkd(self, rel): pass
    def sendcmd(self, cmd): return "200 ok"
    def quit(self): pass


class TestFakeRemote(TmpCase):
    def make_ep(self):
        fake = FakeFTP()
        ep = core.FTPEndpoint(core.Site(protocol="ftp", host="fake"), ftp_factory=lambda: fake)
        return ep, fake
    def test_ftp_list_tree(self):
        ep, _ = self.make_ep()
        self.assertEqual(sorted(ep.list_tree()), ["a.txt", "dir/b.txt"])
    def test_ftp_upload_atomic_rename(self):
        ep, fake = self.make_ep()
        ep.write_stream("new.txt", io.BytesIO(b"data"), 4)
        self.assertEqual(fake.files["new.txt"], b"data")
        self.assertNotIn("new.txt.twinport-part", fake.files)
    def test_ftp_download_resume(self):
        ep, fake = self.make_ep()
        local = self.root / "a.txt"
        Path(str(local) + ".twinport-part").write_bytes(b"he")
        size = ep.download_to("a.txt", local)
        self.assertEqual(local.read_bytes(), b"hello"); self.assertEqual(size, 5)
    def test_sync_local_to_fake_ftp(self):
        self.write(self.left, "up.txt", "upload-me")
        ep, fake = self.make_ep()
        job = core.Job(name="t", mode="update")
        items, _ = core.build_plan(job, core.LocalEndpoint(self.left), ep)
        core.execute_plan(job, core.LocalEndpoint(self.left), ep, items)
        self.assertEqual(fake.files["up.txt"], b"upload-me")
    def test_queue_pause_resume_cancel(self):
        q = core.TransferQueue()
        item = q.add("upload", "a", "a")
        q.pause(item.id); self.assertEqual(item.status, "paused")
        q.resume(item.id); self.assertEqual(item.status, "queued")
        q.set_priority(item.id, 5); self.assertEqual(item.priority, 5)
        q.cancel(item.id); self.assertEqual(item.status, "cancelled")
        q.retry(item.id); self.assertEqual(item.status, "queued")
    def test_queue_run_fake(self):
        ep, fake = self.make_ep()
        local = self.write(self.root, "q.txt", "queued-data")
        q = core.TransferQueue(parallel=1)
        item = q.add("upload", str(local), "q.txt")
        q.run(lambda: ep)
        self.assertEqual(item.status, "done")
        self.assertEqual(fake.files["q.txt"], b"queued-data")
    def test_sync_browser(self):
        b = core.SyncBrowser("/home/u/site", "/public_html")
        cur = b.enter("images")
        self.assertEqual(cur["remote"], "/public_html/images")
        self.assertTrue(cur["local"].endswith("images"))
        self.assertEqual(b.up()["rel"], "")
    def test_compare_directories(self):
        ep, _ = self.make_ep()
        self.write(self.left, "a.txt", "hello"); self.write(self.left, "only.txt", "x")
        result = core.compare_directories(core.LocalEndpoint(self.left), ep)
        self.assertIn("only.txt", result["only_left"])


# WebDAV mock server
DAV_FILES = {}
class DavHandler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _path(self):
        return unquote(self.path).lstrip("/")
    def do_PROPFIND(self):
        rel = self._path().rstrip("/")
        children = {}
        for path, data in DAV_FILES.items():
            if rel:
                if not path.startswith(rel + "/"): continue
                rest = path[len(rel) + 1:]
            else:
                rest = path
            first = rest.split("/")[0]
            children[first] = ("/" in rest, len(data))
        parts = ['<?xml version="1.0"?><multistatus xmlns="DAV:">']
        parts.append(f"<response><href>/{rel}</href><propstat><prop><resourcetype><collection/></resourcetype></prop></propstat></response>")
        for name, (is_dir, size) in children.items():
            href = f"/{rel + '/' if rel else ''}{name}{'/' if is_dir else ''}"
            rt = "<resourcetype><collection/></resourcetype>" if is_dir else "<resourcetype/>"
            parts.append(f"<response><href>{href}</href><propstat><prop>{rt}"
                         f"<getcontentlength>{size}</getcontentlength>"
                         f"<getlastmodified>Thu, 01 Jan 2026 00:00:00 GMT</getlastmodified>"
                         f"</prop></propstat></response>")
        parts.append("</multistatus>")
        body = "".join(parts).encode()
        self.send_response(207); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        data = DAV_FILES.get(self._path())
        if data is None: self.send_response(404); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def do_PUT(self):
        length = int(self.headers.get("Content-Length", 0))
        DAV_FILES[self._path()] = self.rfile.read(length)
        self.send_response(201); self.end_headers()
    def do_DELETE(self):
        DAV_FILES.pop(self._path(), None)
        self.send_response(204); self.end_headers()
    def do_MKCOL(self):
        self.send_response(201); self.end_headers()
    def do_MOVE(self):
        dest = unquote(self.headers.get("Destination", "")).split("/", 3)[-1]
        DAV_FILES[dest] = DAV_FILES.pop(self._path())
        self.send_response(201); self.end_headers()
    def do_HEAD(self):
        self.send_response(200 if self._path() in DAV_FILES else 404); self.end_headers()


class TestWebDAV(TmpCase):
    def setUp(self):
        super().setUp()
        DAV_FILES.clear(); DAV_FILES.update({"a.txt": b"hello", "dir/b.txt": b"world"})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), DavHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]
        self.ep = core.WebDAVEndpoint(core.Site(protocol="webdav", host="127.0.0.1",
                                                port=self.port, remote_path="/"))
    def tearDown(self):
        self.server.shutdown(); super().tearDown()
    def test_list_tree(self):
        self.assertEqual(sorted(self.ep.list_tree()), ["a.txt", "dir/b.txt"])
    def test_upload_download(self):
        self.ep.write_stream("new.txt", io.BytesIO(b"dav-data"), 8)
        self.assertEqual(DAV_FILES["new.txt"], b"dav-data")
        with self.ep.read_stream("new.txt") as s:
            self.assertEqual(s.read(), b"dav-data")
    def test_delete_rename(self):
        self.ep.rename("a.txt", "renamed.txt")
        self.assertIn("renamed.txt", DAV_FILES)
        self.ep.delete("renamed.txt")
        self.assertNotIn("renamed.txt", DAV_FILES)


class TestImportExport(TmpCase):
    def test_filezilla_import_no_password(self):
        p = self.root / "sitemanager.xml"
        p.write_text("""<FileZilla3><Servers><Server>
        <Host>ftp.example.com</Host><Port>21</Port><Protocol>3</Protocol>
        <User>kenny</User><Pass encoding="base64">c2VjcmV0</Pass>
        <Name>My Site</Name><RemoteDir>/public_html</RemoteDir>
        </Server></Servers></FileZilla3>""")
        sites, notes = core.import_filezilla_sites(p)
        self.assertEqual(sites[0].protocol, "ftps")
        self.assertEqual(sites[0].password, "")
        self.assertTrue(notes)
    def test_freefilesync_import(self):
        p = self.root / "job.ffs_gui"
        p.write_text("""<FreeFileSync><SyncConfig><Variant>TwoWay</Variant>
        <FolderPairs><FolderPair><Left>/a</Left><Right>/b</Right></FolderPair></FolderPairs>
        </SyncConfig></FreeFileSync>""")
        jobs, _notes = core.import_freefilesync(p)
        self.assertEqual(jobs[0].mode, "two_way")
        self.assertEqual((jobs[0].left, jobs[0].right), ("/a", "/b"))
    def test_job_export_import_strips(self):
        p = self.root / "jobs.json"
        core.export_jobs([core.Job(name="j", left="/a", right="/b")], p)
        jobs = core.import_jobs(p)
        self.assertEqual(jobs[0].name, "j")
    def test_site_manager_crud_search(self):
        mgr = core.SiteManager(self.root / "sites.json")
        mgr.add(core.Site(name="alpha", host="a.com", group="work"))
        mgr.add(core.Site(name="beta", host="b.com"))
        self.assertEqual(len(mgr.search("alpha")), 1)
        self.assertEqual(len(mgr.search("", group="work")), 1)
        mgr.duplicate("alpha")
        self.assertEqual(len(mgr.sites), 3)
        mgr.delete("beta")
        self.assertEqual(len(mgr.sites), 2)


class TestScheduleWatchAI(TmpCase):
    def test_export_schedule_windows(self):
        out = core.export_schedule(core.Job(name="j", schedule_daily="02:30"), "windows")
        self.assertIn("schtasks", out); self.assertIn("02:30", out)
    def test_export_schedule_cron(self):
        out = core.export_schedule(core.Job(name="j", schedule_daily="02:30"), "cron")
        self.assertTrue(out.startswith("30 2 * * *"))
    def test_export_schedule_launchd(self):
        out = core.export_schedule(core.Job(name="j", schedule_interval_min=30), "launchd")
        self.assertIn("<integer>1800</integer>", out)
    def test_next_daily(self):
        from datetime import datetime
        nxt = core.next_daily_run("02:00", now=datetime(2026, 1, 1, 3, 0))
        self.assertEqual(nxt.day, 2)
    def test_watcher_debounce(self):
        self.write(self.left, "a.txt", "1")
        w = core.FolderWatcher(self.left, debounce_sec=2)
        self.assertFalse(w.check_once(now=0))
        self.write(self.left, "b.txt", "2")
        self.assertFalse(w.check_once(now=1))   # 變化，開始 debounce
        self.assertFalse(w.check_once(now=2))   # 未夠 2 秒
        self.assertTrue(w.check_once(now=3.5))  # 停定，觸發
    def test_i18n_complete(self):
        self.assertEqual(check_completeness(), [])
        self.assertGreaterEqual(len(STRINGS["zh-Hant"]), 80)
    def test_ai_recommendations_local_first(self):
        recs = core.ai_recommendations()
        self.assertEqual(recs[0]["tier"], "local")
        self.assertEqual(recs[-1]["tier"], "paid")
    def test_ai_guess_provider(self):
        self.assertEqual(core.guess_provider("gsk_abc"), "groq")
        self.assertEqual(core.guess_provider("sk-or-abc"), "openrouter")
    def test_ai_slots_max_five(self):
        mgr = core.AIManager(self.root / "ai.json")
        for _ in range(5):
            mgr.add_slot(core.AISlot(provider="ollama"))
        with self.assertRaises(ValueError):
            mgr.add_slot(core.AISlot(provider="ollama"))
    def test_ai_mock_connection(self):
        class Resp:
            def read(self): return b'{"data":[{"id":"model-1"}]}'
            def __enter__(self): return self
            def __exit__(self, *a): pass
        slot = core.AISlot(provider="ollama", base_url="http://localhost:11434/v1")
        result = core.ai_test_connection(slot, opener=lambda req: Resp())
        self.assertTrue(result["ok"]); self.assertEqual(result["models"], ["model-1"])
    def test_ai_fallback_on_failure(self):
        def boom(req): raise OSError("connection refused")
        slot = core.AISlot(base_url="http://localhost:1/v1")
        result = core.ai_test_connection(slot, opener=boom)
        self.assertFalse(result["ok"]); self.assertIn("降級", result["fallback"])
    def test_ai_payload_no_content_no_paths(self):
        items = [core.PlanItem("delete_r", "/home/kenny/secret.txt", 10, category="delete")]
        payload = core.ai_metadata_payload(items, "password=hunter2 /home/kenny/x")
        text = json.dumps(payload)
        self.assertNotIn("hunter2", text)
    def test_ai_local_advice(self):
        items = [core.PlanItem("delete_r", "a", 1, category="delete")]
        self.assertTrue(any("刪" in a for a in core.ai_local_advice(items)))
    def test_ads_rules(self):
        s = core.AppSettings(ads_enabled=True)
        self.assertTrue(s.ad_visible())
        s.church_mode = True; self.assertFalse(s.ad_visible())
        s.church_mode = False; s.focus_mode = True; self.assertFalse(s.ad_visible())
        s.focus_mode = False; s.paid = True; self.assertFalse(s.ad_visible())
        self.assertFalse(core.AppSettings().ad_visible())  # v1 預設關閉
    def test_duplicate_report(self):
        self.write(self.left, "a.txt", "same"); self.write(self.left, "b.txt", "same")
        report = core.duplicate_report(self.left)
        self.assertEqual(report["wasted_bytes"], 4)
    def test_manifest_roundtrip(self):
        self.write(self.left, "a.txt", "data")
        manifest = self.root / "manifest.sha256"
        core.manifest_export(self.left, manifest)
        self.assertEqual(core.manifest_verify(self.left, manifest)["ok"], 1)
        self.write(self.left, "a.txt", "tampered")
        self.assertTrue(core.manifest_verify(self.left, manifest)["mismatch"])
    def test_history_hash_chain(self):
        self.write(self.left, "a.txt", "1"); self.sync("mirror")
        self.assertTrue(sec.audit_verify(self.state / "history.jsonl")["ok"])
        self.assertEqual(len(core.read_history(self.state)), 1)
    def test_report_formats(self):
        result = {"job": "t", "done": [], "failed": [], "bytes": 0, "speed_bps": 0, "conflicts": []}
        for fmt in ("md", "html", "json"):
            out = self.root / f"r.{fmt}"
            core.export_report(result, out, fmt)
            self.assertTrue(out.exists() and out.stat().st_size > 10)
    def test_diagnose(self):
        self.assertTrue(any("權限" in t for t in core.diagnose_failure("550 Permission denied")))
        self.assertTrue(any("TLS" in t for t in core.diagnose_failure("SSL certificate error")))


class TestCLI(TmpCase):
    def run_cli(self, *args):
        import subprocess
        return subprocess.run([sys.executable, str(Path(__file__).parent.parent / "twinport.py"), *args],
                              capture_output=True, text=True, timeout=60)
    def test_cli_compare_dry_run(self):
        self.write(self.left, "a.txt", "1")
        r = self.run_cli("compare", str(self.left), str(self.right),
                         "--state-dir", str(self.state))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.right / "a.txt").exists())
    def test_cli_sync(self):
        self.write(self.left, "a.txt", "1")
        r = self.run_cli("sync", str(self.left), str(self.right),
                         "--state-dir", str(self.state))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.right / "a.txt").exists())
    def test_cli_mass_delete_exit_code(self):
        for i in range(3): self.write(self.right, f"{i}.txt", "x")
        r = self.run_cli("sync", str(self.left), str(self.right),
                         "--state-dir", str(self.state))
        self.assertEqual(r.returncode, 3)
    def test_cli_password_in_url_rejected(self):
        r = self.run_cli("ftp", "ls", "ftp://user:secret@127.0.0.1/")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("secret@", r.stderr)
    def test_cli_export_schedule(self):
        r = self.run_cli("export-schedule", "--platform", "cron", "--daily", "02:00")
        self.assertEqual(r.returncode, 0)
        self.assertIn("0 2 * * *", r.stdout)
    def test_cli_verify(self):
        self.write(self.left, "a.txt", "data")
        manifest = str(self.root / "m.sha256")
        r = self.run_cli("verify", str(self.left), "--manifest", manifest, "--create")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_cli("verify", str(self.left), "--manifest", manifest)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
