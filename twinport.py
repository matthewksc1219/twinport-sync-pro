#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""雙向檔站 TwinPort Sync Pro 入口：無參數開 GUI；有參數行 CLI。

CLI 退出碼：0 成功、1 執行失敗、2 用法錯誤、3 大量刪除保護攔截、4 有檔案失敗。
"""
import argparse, getpass, json, os, sys, urllib.parse
from pathlib import Path

import twinport_core as core


def _job_from_args(args):
    job = core.Job(name=getattr(args, "name", "CLI 工作"), left=args.left, right=args.right,
                   mode=args.mode, compare=args.compare)
    if getattr(args, "conflict_policy", ""):
        job.conflict_policy = args.conflict_policy
    if getattr(args, "no_delta", False):
        job.use_delta = False
    return job


def _print_plan(items, warnings):
    for w in warnings:
        print(f"⚠ {w}")
    for i in items:
        mark = "✓" if i.selected else "–"
        print(f"{mark} [{i.category}] {i.rel}（{core.human_size(i.size)}）{i.reason}")
    print("統計：", json.dumps(core.plan_stats(items), ensure_ascii=False))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv == ["gui"]:
        from twinport_gui import main as gui_main
        gui_main()
        return 0
    parser = argparse.ArgumentParser(prog="twinport", description=core.APP_NAME)
    parser.add_argument("--version", action="version", version=core.VERSION)
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add_sync_args(p):
        p.add_argument("left"); p.add_argument("right")
        p.add_argument("--mode", choices=["mirror", "update", "two_way", "custom"], default="mirror")
        p.add_argument("--compare", choices=["time_size", "hash", "size"], default="time_size")
        p.add_argument("--name", default="CLI 工作")
        p.add_argument("--state-dir", default=str(core.default_state_dir()))
        p.add_argument("--conflict-policy", default="",
                       choices=["", "copy", "keep_left", "keep_right", "keep_both", "newer"],
                       help="衝突處理：copy=保留副本（預設）")
        p.add_argument("--no-delta", action="store_true", help="停用區塊級 delta")

    p = sub.add_parser("compare", help="預覽比較（唔改檔案）"); add_sync_args(p)
    p = sub.add_parser("health", help="執行前預檢＋健康分（唔改檔案）"); add_sync_args(p)
    p = sub.add_parser("sync", help="執行同步")
    add_sync_args(p)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--yes-mass-delete", action="store_true", help="明確確認大量刪除")
    p.add_argument("--report", default="")

    p = sub.add_parser("job", help="工作檔")
    job_sub = p.add_subparsers(dest="job_cmd", required=True)
    pr = job_sub.add_parser("run"); pr.add_argument("--file", required=True)
    pr.add_argument("--name", default=""); pr.add_argument("--dry-run", action="store_true")
    pr.add_argument("--yes-mass-delete", action="store_true")
    pr.add_argument("--state-dir", default=str(core.default_state_dir()))

    p = sub.add_parser("ftp", help="FTP/FTPS/SFTP/WebDAV")
    ftp_sub = p.add_subparsers(dest="ftp_cmd", required=True)
    for name in ("ls", "upload", "download", "probe"):
        pf = ftp_sub.add_parser(name)
        pf.add_argument("url", help="例如 ftps://user@host/path（禁止喺 URL 放密碼；用環境變數 TWINPORT_PASSWORD 或互動提示）")
        if name != "ls":
            pf.add_argument("local"); pf.add_argument("remote")

    p = sub.add_parser("watch", help="監察資料夾即時同步")
    p.add_argument("left"); p.add_argument("right")
    p.add_argument("--mode", default="mirror"); p.add_argument("--compare", default="time_size")
    p.add_argument("--name", default="監察工作"); p.add_argument("--state-dir", default=str(core.default_state_dir()))
    p.add_argument("--max-cycles", type=int, default=0)

    p = sub.add_parser("verify", help="校驗清單")
    p.add_argument("folder"); p.add_argument("--manifest", required=True)
    p.add_argument("--create", action="store_true")

    p = sub.add_parser("export-schedule", help="匯出排程指令")
    p.add_argument("--platform", choices=["windows", "cron", "launchd"], required=True)
    p.add_argument("--name", default="排程工作")
    p.add_argument("--interval-min", type=int, default=0)
    p.add_argument("--daily", default="")

    p = sub.add_parser("console", help="iPad 控制台（預設只綁本機）")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--lan", action="store_true", help="綁區網畀同一 Wi-Fi 嘅 iPad（HTTP 未加密，要信任網絡）")
    p.add_argument("--jobs", default="")
    p.add_argument("--state-dir", default=str(core.default_state_dir()))
    p = sub.add_parser("duplicates", help="重複檔案報告"); p.add_argument("folder")
    p = sub.add_parser("rclone-preview", help="rclone 指令預覽（唔自動執行）")
    p.add_argument("src"); p.add_argument("dst"); p.add_argument("--mode", default="sync")

    args = parser.parse_args(argv)
    try:
        if args.cmd in ("compare", "sync", "health"):
            job = _job_from_args(args)
            left = core.endpoint_from_spec(job.left)
            right = core.endpoint_from_spec(job.right)
            snap = core.load_snapshot(args.state_dir, job.name)
            items, warnings = core.build_plan(job, left, right, snapshot=snap or None)
            _print_plan(items, warnings)
            if args.cmd == "health":
                report = core.preflight(job, left, right, items=items, snapshot=snap or None)
                print(core.preflight_report_text(report))
                conflicts = core.collect_conflicts(items, left, right)
                if conflicts:
                    print("衝突處理中心預覽（預設保留兩邊）：")
                    for step in core.conflict_preview(conflicts):
                        print(f"  • {step['rel']}：{step['description']}")
                return 0 if report["safe_to_run"] else 3
            if args.cmd == "compare" or getattr(args, "dry_run", False):
                print("（預覽模式，冇改任何檔案）")
                return 0
            result = core.execute_plan(job, left, right, items,
                                       confirmed_mass_delete=args.yes_mass_delete,
                                       state_dir=args.state_dir)
            print(core.report_markdown(result))
            if args.report:
                fmt = "html" if args.report.endswith(".html") else "json" if args.report.endswith(".json") else "md"
                core.export_report(result, args.report, fmt)
            return 4 if result["failed"] else 0
        if args.cmd == "job":
            jobs = core.import_jobs(args.file)
            job = next((j for j in jobs if not args.name or j.name == args.name), None)
            if not job:
                print("搵唔到指定工作", file=sys.stderr); return 2
            left = core.endpoint_from_spec(job.left)
            right = core.endpoint_from_spec(job.right)
            snap = core.load_snapshot(args.state_dir, job.name)
            items, warnings = core.build_plan(job, left, right, snapshot=snap or None)
            _print_plan(items, warnings)
            if args.dry_run:
                return 0
            result = core.execute_plan(job, left, right, items,
                                       confirmed_mass_delete=args.yes_mass_delete,
                                       state_dir=args.state_dir)
            print(core.report_markdown(result))
            return 4 if result["failed"] else 0
        if args.cmd == "ftp":
            parsed = urllib.parse.urlparse(args.url)
            if parsed.password:
                print("保安：禁止喺命令列 URL 放密碼（會入 process list／shell history）。"
                      "請改用環境變數 TWINPORT_PASSWORD 或互動提示。", file=sys.stderr)
                return 2
            password = os.environ.get("TWINPORT_PASSWORD", "")
            if not password and sys.stdin.isatty():
                password = getpass.getpass("密碼（輸入時唔會顯示）：")
            url = args.url
            if password and parsed.username:
                netloc = f"{parsed.username}:{urllib.parse.quote(password, safe='')}@{parsed.hostname}"
                if parsed.port: netloc += f":{parsed.port}"
                url = urllib.parse.urlunparse(parsed._replace(netloc=netloc))
            ep = core.endpoint_from_spec(url)
            if args.ftp_cmd == "probe":
                if isinstance(ep, core.FTPEndpoint):
                    print(core.ftp_capability_report_text(core.probe_ftp_capabilities(ep)))
                elif isinstance(ep, core.S3Endpoint):
                    tree = ep.list_tree()
                    print(f"S3 bucket {ep.bucket}（{ep.region}）：{len(tree)} 個物件")
                    print("憑證只存工作階段／環境變數；真雲端連線以今次結果為準。")
                else:
                    print("probe 只支援 FTP/FTPS/S3 端點。")
                return 0
            if args.ftp_cmd == "ls":
                if hasattr(ep, "list_dir"):
                    for e in ep.list_dir(""):
                        print(("📁 " if e.is_dir else "📄 ") + f"{e.rel}（{core.human_size(e.size)}）")
                else:
                    for rel, e in sorted(ep.list_tree().items()):
                        print(f"📄 {rel}（{core.human_size(e.size)}）")
                return 0
            if args.ftp_cmd == "upload":
                data = Path(args.local).read_bytes()
                import io
                ep.write_stream(args.remote, io.BytesIO(data), len(data), resume_offset=1)
                print(f"已上載 {args.local} → {args.remote}（{core.human_size(len(data))}）")
                return 0
            if args.ftp_cmd == "download":
                if hasattr(ep, "download_to"):
                    size = ep.download_to(args.remote, args.local)
                else:
                    with ep.read_stream(args.remote) as s:
                        data = s.read()
                    Path(args.local).write_bytes(data); size = len(data)
                print(f"已下載 {args.remote} → {args.local}（{core.human_size(size)}）")
                return 0
        if args.cmd == "watch":
            job = core.Job(name=args.name, left=args.left, right=args.right,
                           mode=args.mode, compare=args.compare)
            def do_sync():
                left = core.endpoint_from_spec(job.left)
                right = core.endpoint_from_spec(job.right)
                snap = core.load_snapshot(args.state_dir, job.name)
                items, _w = core.build_plan(job, left, right, snapshot=snap or None)
                result = core.execute_plan(job, left, right, items, state_dir=args.state_dir)
                print(f"監察同步完成：{len(result['done'])} 項", flush=True)
            watcher = core.FolderWatcher(args.left)
            watcher.watch(do_sync, max_cycles=args.max_cycles or None)
            return 0
        if args.cmd == "verify":
            if args.create:
                n = core.manifest_export(args.folder, args.manifest)
                print(f"已建立校驗清單：{n} 個檔案")
                return 0
            result = core.manifest_verify(args.folder, args.manifest)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if not result["mismatch"] and not result["missing"] else 4
        if args.cmd == "export-schedule":
            job = core.Job(name=args.name, schedule_interval_min=args.interval_min,
                           schedule_daily=args.daily)
            print(core.export_schedule(job, args.platform))
            return 0
        if args.cmd == "console":
            import socket as _socket
            from twinport_console import ConsoleServer, LAN_WARNING
            jobs = core.import_jobs(args.jobs) if args.jobs else []
            server = ConsoleServer(jobs, args.state_dir, port=args.port, lan=args.lan).start()
            lan_ip = ""
            if args.lan:
                print(LAN_WARNING)
                try:
                    sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
                    sock.connect(("8.8.8.8", 80)); lan_ip = sock.getsockname()[0]; sock.close()
                except Exception:
                    pass
            info = server.pairing_info(lan_ip)
            print(f"iPad 控制台：{info['url']}")
            print(f"配對碼（一次性）：{info['pairing_code']}")
            print(info["warning"])
            print("按 Ctrl+C 停止。")
            try:
                server.thread.join()
            except KeyboardInterrupt:
                server.stop()
            return 0
        if args.cmd == "duplicates":
            print(json.dumps(core.duplicate_report(args.folder), ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "rclone-preview":
            print(json.dumps(core.rclone_detect(), ensure_ascii=False))
            print(core.rclone_command_preview(args.src, args.dst, args.mode))
            print("（只係預覽，唔會自動執行；雲端憑證由你自己喺 rclone 管理）")
            return 0
    except (core.MassOverwriteBlocked, core.SourceHealthBlocked) as e:
        print(f"🛑 {e}", file=sys.stderr)
        return 3
    except core.MassDeleteBlocked as e:
        print(f"🛑 {e}\n如確認，請加 --yes-mass-delete 重新執行。", file=sys.stderr)
        return 3
    except Exception as e:
        print(f"失敗：{e}", file=sys.stderr)
        for tip in core.diagnose_failure(str(e)):
            print(f"💡 {tip}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
