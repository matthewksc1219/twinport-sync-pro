# -*- coding: utf-8 -*-
"""雙向檔站 GUI：一般模式（大字大掣三步）＋進階模式（分頁專業功能）。"""
import json, os, threading
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

import twinport_core as core
import twinport_security as sec
from twinport_i18n import t, LANGS

FONT_SIZES = {"normal": 12, "large": 15, "xlarge": 19}

class TwinPortApp(tk.Tk):
    def __init__(self, state_dir=None):
        super().__init__()
        self.state_dir = Path(state_dir or core.default_state_dir())
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.settings = self._load_settings()
        self.lang = self.settings.language
        self.title(t(self.lang, "app_name"))
        self.geometry("1080x760")
        self.minsize(860, 600)
        self.jobs = self._load_jobs()
        self.sites = core.SiteManager(self.state_dir / "sites.json")
        self.ai = core.AIManager(self.state_dir / "ai.json")
        self.queue = core.TransferQueue()
        self.current_plan = []
        self.current_job = None
        self.ftp_ep = None
        self.emergency = core.sec.EmergencyStop()
        self.idle_lock = sec.IdleLock(300, on_lock=self._on_idle_lock)
        self.bind_all('<Any-KeyPress>', lambda e: self.idle_lock.touch())
        self.bind_all('<Any-Button>', lambda e: self.idle_lock.touch())
        self.after(30000, self._check_idle)
        self._build()
        self._apply_theme()
        self.show_mode(self.settings.mode)
        if not self.settings.first_run_done:
            self.after(300, self._first_run)

    # ---------- 設定持久化 ----------
    def _load_settings(self):
        p = self.state_dir / "settings.json"
        try:
            return core.AppSettings.from_dict(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            return core.AppSettings()
    def save_settings(self):
        self.settings.language = self.lang
        core.write_json_0600(self.state_dir / "settings.json", self.settings.to_dict())
    def _load_jobs(self):
        p = self.state_dir / "jobs.json"
        try:
            return [core.Job.from_dict(d) for d in json.loads(p.read_text(encoding="utf-8"))]
        except Exception:
            return [core.Job(name="工作 1")]
    def save_jobs(self):
        core.write_json_0600(self.state_dir / "jobs.json", [j.to_dict(strip=True) for j in self.jobs])

    def L(self, key):
        return t(self.lang, key)
    def font(self, scale=1.0, bold=False):
        size = int(FONT_SIZES[self.settings.font_scale] * scale)
        return ("TkDefaultFont", size, "bold" if bold else "normal")

    # ---------- 版面 ----------
    def _build(self):
        self.top = tk.Frame(self, padx=18, pady=12)
        self.top.pack(fill="x")
        self.title_lbl = tk.Label(self.top, text=self.L("app_name"), font=self.font(1.5, True))
        self.title_lbl.pack(side="left")
        self.tag_lbl = tk.Label(self.top, text=self.L("tagline"), font=self.font(0.95))
        self.tag_lbl.pack(side="left", padx=14)
        self.mode_btn = tk.Button(self.top, font=self.font(1.05, True), padx=18, pady=8,
                                  command=self.toggle_mode)
        self.mode_btn.pack(side="right")
        tk.Button(self.top, text="🛑 緊急停止", font=self.font(1.05, True), padx=14, pady=8,
                  fg="#b00020", command=self.emergency_stop).pack(side="right", padx=8)
        self.lang_var = tk.StringVar(value=self.lang)
        lang_menu = ttk.Combobox(self.top, textvariable=self.lang_var, values=list(LANGS),
                                 state="readonly", width=10)
        lang_menu.pack(side="right", padx=10)
        lang_menu.bind("<<ComboboxSelected>>", self._change_lang)
        self.body = tk.Frame(self)
        self.body.pack(fill="both", expand=True)
        self.ad_lbl = tk.Label(self, text=self.L("ad_demo"), font=self.font(0.85), pady=6)
        self._build_general()
        self._build_advanced()
        self.status = tk.Label(self, text="", font=self.font(0.95), anchor="w", padx=18, pady=8)
        self.status.pack(fill="x")
        self.bind("<Control-p>", lambda e: self.preview_general())
        self.bind("<Control-Return>", lambda e: self.run_general())
        self.bind("<Control-m>", lambda e: self.toggle_mode())
        self.bind("<F5>", lambda e: self.refresh_history())

    def _build_general(self):
        self.general = tk.Frame(self.body, padx=28, pady=18)
        cards = [("card_backup", "update"), ("card_twoway", "two_way"),
                 ("card_upload", "upload"), ("card_download", "download")]
        self.card_mode = tk.StringVar(value="update")
        grid = tk.Frame(self.general)
        grid.pack(fill="x", pady=8)
        for i, (key, mode) in enumerate(cards):
            frame = tk.Frame(grid, relief="groove", borderwidth=2, padx=16, pady=14)
            frame.grid(row=i // 2, column=i % 2, sticky="nsew", padx=10, pady=10)
            grid.columnconfigure(i % 2, weight=1)
            tk.Radiobutton(frame, text=self.L(key), variable=self.card_mode, value=mode,
                           font=self.font(1.25, True)).pack(anchor="w")
            tk.Label(frame, text=self.L(key + "_desc"), font=self.font(1.0),
                     wraplength=420, justify="left").pack(anchor="w", pady=6)
        steps = tk.Frame(self.general, pady=10)
        steps.pack(fill="x")
        self.src_var, self.dst_var = tk.StringVar(), tk.StringVar()
        for row, (label_key, var) in enumerate([("step1", self.src_var), ("step2", self.dst_var)]):
            tk.Label(steps, text=self.L(label_key), font=self.font(1.1, True)).grid(
                row=row, column=0, sticky="w", pady=8)
            tk.Entry(steps, textvariable=var, font=self.font(1.05), width=52).grid(
                row=row, column=1, sticky="ew", padx=12, pady=8)
            tk.Button(steps, text=self.L("choose_folder"), font=self.font(1.05), padx=14, pady=6,
                      command=lambda v=var: self._choose(v)).grid(row=row, column=2, pady=8)
        steps.columnconfigure(1, weight=1)
        tk.Label(self.general, text=self.L("step3"), font=self.font(1.1, True)).pack(anchor="w", pady=(12, 4))
        self.plan_text = tk.Text(self.general, height=9, font=self.font(1.0), wrap="word")
        self.plan_text.pack(fill="both", expand=True, pady=6)
        btns = tk.Frame(self.general, pady=10)
        btns.pack(fill="x")
        tk.Button(btns, text=self.L("preview"), font=self.font(1.2, True), padx=26, pady=12,
                  command=self.preview_general).pack(side="left", padx=8)
        tk.Button(btns, text=self.L("start_sync"), font=self.font(1.2, True), padx=26, pady=12,
                  command=self.run_general).pack(side="left", padx=8)

    def _build_advanced(self):
        self.advanced = tk.Frame(self.body, padx=18, pady=10)
        self.notebook = ttk.Notebook(self.advanced)
        self.notebook.pack(fill="both", expand=True)
        self._tab_sync(); self._tab_ftp(); self._tab_queue()
        self._tab_health(); self._tab_schedule(); self._tab_history(); self._tab_settings()

    def _tab_sync(self):
        tab = tk.Frame(self.notebook, padx=16, pady=14)
        self.notebook.add(tab, text=self.L("sync_jobs"))
        self.job_list = tk.Listbox(tab, font=self.font(1.0), height=6)
        self.job_list.pack(fill="x", pady=6)
        self._refresh_job_list()
        form = tk.Frame(tab); form.pack(fill="x", pady=8)
        self.adv_left, self.adv_right = tk.StringVar(), tk.StringVar()
        self.adv_mode = tk.StringVar(value="mirror")
        self.adv_compare = tk.StringVar(value="time_size")
        rows = [(self.L("left"), self.adv_left), (self.L("right"), self.adv_right)]
        for r, (label, var) in enumerate(rows):
            tk.Label(form, text=label, font=self.font()).grid(row=r, column=0, sticky="w", pady=6)
            tk.Entry(form, textvariable=var, font=self.font(), width=64).grid(row=r, column=1, sticky="ew", padx=10)
            tk.Button(form, text=self.L("choose_folder"), font=self.font(),
                      command=lambda v=var: self._choose(v)).grid(row=r, column=2)
        form.columnconfigure(1, weight=1)
        opts = tk.Frame(tab); opts.pack(fill="x", pady=6)
        tk.Label(opts, text=self.L("mode"), font=self.font()).pack(side="left")
        for val, key in [("mirror","mode_mirror"),("update","mode_update"),
                         ("two_way","mode_twoway"),("custom","mode_custom")]:
            tk.Radiobutton(opts, text=self.L(key), variable=self.adv_mode, value=val,
                           font=self.font(0.95)).pack(side="left", padx=6)
        opts2 = tk.Frame(tab); opts2.pack(fill="x", pady=4)
        tk.Label(opts2, text=self.L("compare_by"), font=self.font()).pack(side="left")
        for val, key in [("time_size","compare_time_size"),("hash","compare_hash"),("size","compare_size")]:
            tk.Radiobutton(opts2, text=self.L(key), variable=self.adv_compare, value=val,
                           font=self.font(0.95)).pack(side="left", padx=6)
        self.adv_plan = tk.Text(tab, height=12, font=self.font(0.95), wrap="word")
        self.adv_plan.pack(fill="both", expand=True, pady=8)
        btns = tk.Frame(tab); btns.pack(fill="x")
        for text, cmd in [(self.L("dry_run"), self.preview_advanced),
                          (self.L("run_now"), self.run_advanced),
                          (self.L("add_job"), self.add_job),
                          (self.L("export_job"), self.export_jobs_gui),
                          (self.L("import_ffs"), self.import_ffs_gui)]:
            tk.Button(btns, text=text, font=self.font(), padx=14, pady=8, command=cmd).pack(side="left", padx=5)

    def _tab_ftp(self):
        tab = tk.Frame(self.notebook, padx=16, pady=14)
        self.notebook.add(tab, text=self.L("ftp_transfer"))
        conn = tk.Frame(tab); conn.pack(fill="x", pady=6)
        self.ftp_host, self.ftp_user, self.ftp_pass = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.ftp_proto = tk.StringVar(value="ftps")
        self.ftp_port = tk.StringVar(value="21")
        fields = [(self.L("protocol"), None), (self.L("host"), self.ftp_host),
                  (self.L("port"), self.ftp_port), (self.L("username"), self.ftp_user),
                  (self.L("password"), self.ftp_pass)]
        for c, (label, var) in enumerate(fields):
            tk.Label(conn, text=label, font=self.font(0.95)).grid(row=0, column=c, sticky="w", padx=4)
            if var is None:
                ttk.Combobox(conn, textvariable=self.ftp_proto, state="readonly", width=13,
                             values=["ftp","ftps","ftps_implicit","sftp","webdav","webdavs","s3"]).grid(row=1, column=c, padx=4)
            else:
                tk.Entry(conn, textvariable=var, font=self.font(0.95), width=16,
                         show="•" if var is self.ftp_pass else "").grid(row=1, column=c, padx=4)
        tk.Button(conn, text=self.L("connect"), font=self.font(1.0, True), padx=16, pady=6,
                  command=self.connect_ftp).grid(row=1, column=5, padx=8)
        self.ftp_warn = tk.Label(tab, text="", font=self.font(0.95), fg="#b00020", wraplength=940, justify="left")
        self.ftp_warn.pack(fill="x", pady=4)
        panes = tk.Frame(tab); panes.pack(fill="both", expand=True, pady=6)
        tk.Label(panes, text=self.L("local"), font=self.font(1.0, True)).grid(row=0, column=0, sticky="w")
        tk.Label(panes, text=self.L("remote"), font=self.font(1.0, True)).grid(row=0, column=1, sticky="w")
        self.local_list = tk.Listbox(panes, font=self.font(0.95), height=13)
        self.remote_list = tk.Listbox(panes, font=self.font(0.95), height=13)
        self.local_list.grid(row=1, column=0, sticky="nsew", padx=(0, 8))
        self.remote_list.grid(row=1, column=1, sticky="nsew", padx=(8, 0))
        panes.columnconfigure(0, weight=1); panes.columnconfigure(1, weight=1)
        self.local_dir = tk.StringVar(value=str(Path.home()))
        tk.Entry(tab, textvariable=self.local_dir, font=self.font(0.95)).pack(fill="x", pady=4)
        btns = tk.Frame(tab); btns.pack(fill="x", pady=4)
        for text, cmd in [(self.L("upload"), self.upload_selected),
                          (self.L("download"), self.download_selected),
                          (self.L("site_manager"), self.site_manager_gui),
                          (self.L("import_sites"), self.import_sites_gui),
                          (self.L("compare_dirs"), self.compare_dirs_gui),
                          (self.L("ftp_probe"), self.probe_ftp_gui)]:
            tk.Button(btns, text=text, font=self.font(0.95), padx=12, pady=7, command=cmd).pack(side="left", padx=4)
        cap, cap_note = sec.remember_capability()
        tk.Label(tab, text="密碼預設只存工作階段。" + cap_note, font=self.font(0.9),
                 wraplength=940, justify="left").pack(fill="x", pady=4)
        self.ftp_log = tk.Text(tab, height=5, font=self.font(0.9), wrap="word")
        self.ftp_log.pack(fill="x", pady=6)
        self.refresh_local_list()

    def _tab_health(self):
        tab = tk.Frame(self.notebook, padx=16, pady=14)
        self.notebook.add(tab, text=self.L("health_check"))
        tk.Label(tab, text=self.L("conflict_center") + "／" + self.L("preflight"),
                 font=self.font(1.15, True)).pack(anchor="w", pady=6)
        tk.Label(tab, text="用進階同步分頁嘅左／右路徑（或 site:名稱、s3://bucket/前綴）做預檢；"
                           "衝突逐項預覽後批量套用規則，覆蓋前入版本保留，可 Undo。",
                 font=self.font(), wraplength=920, justify="left").pack(anchor="w", pady=4)
        self.health_text = tk.Text(tab, height=18, font=self.font(0.95), wrap="word")
        self.health_text.pack(fill="both", expand=True, pady=8)
        self.conflict_choice = tk.StringVar(value="keep_both")
        row = tk.Frame(tab); row.pack(fill="x", pady=4)
        for val, key in [("keep_left","keep_left"),("keep_right","keep_right"),
                         ("keep_both","keep_both"),("newer","keep_newer")]:
            tk.Radiobutton(row, text=self.L(key), variable=self.conflict_choice,
                           value=val, font=self.font()).pack(side="left", padx=8)
        btns = tk.Frame(tab); btns.pack(fill="x", pady=6)
        for text, cmd in [(self.L("preflight"), self.preflight_gui),
                          (self.L("preview"), self.conflict_preview_gui),
                          (self.L("apply_rule"), self.conflict_apply_gui),
                          (self.L("undo"), self.conflict_undo_gui)]:
            tk.Button(btns, text=text, font=self.font(), padx=16, pady=9,
                      command=cmd).pack(side="left", padx=5)
        self.last_undo_ids = []
    def _health_endpoints(self):
        job = self._job_from_advanced()
        if not job.left:
            job.left, job.right = self.src_var.get(), self.dst_var.get()
        left = core.endpoint_from_spec(job.left, self.sites.sites)
        right = core.endpoint_from_spec(job.right, self.sites.sites)
        return job, left, right
    def preflight_gui(self):
        try:
            job, left, right = self._health_endpoints()
            snap = core.load_snapshot(self.state_dir, job.name)
            items, _w = core.build_plan(job, left, right, snapshot=snap or None)
            self.current_plan, self.current_job = items, job
            report = core.preflight(job, left, right, items=items, snapshot=snap or None)
            self.health_text.delete("1.0", "end")
            self.health_text.insert("1.0", core.preflight_report_text(report))
        except Exception as e:
            messagebox.showerror(self.L("failed"), sec.redact(str(e)))
    def conflict_preview_gui(self):
        try:
            job, left, right = self._health_endpoints()
            if not self.current_plan:
                self.preflight_gui()
            conflicts = core.collect_conflicts(self.current_plan, left, right)
            self.health_text.delete("1.0", "end")
            if not conflicts:
                self.health_text.insert("1.0", "冇衝突檔案。")
                return
            for step in core.conflict_preview(conflicts, default_choice=self.conflict_choice.get()):
                self.health_text.insert("end", f"• {step['rel']}：{step['description']}\n")
        except Exception as e:
            messagebox.showerror(self.L("failed"), sec.redact(str(e)))
    def conflict_apply_gui(self):
        try:
            job, left, right = self._health_endpoints()
            if not self.current_plan:
                self.preflight_gui()
            conflicts = core.collect_conflicts(self.current_plan, left, right)
            if not conflicts:
                messagebox.showinfo(self.L("conflict_center"), "冇衝突檔案。"); return
            if not messagebox.askyesno(self.L("conflict_center"),
                                       "按所揀規則處理全部衝突？覆蓋前會入版本保留，可 Undo。"):
                return
            result = core.resolve_conflicts(job, left, right, conflicts,
                                            default_choice=self.conflict_choice.get(),
                                            state_dir=self.state_dir)
            self.last_undo_ids = result["undo_ids"]
            self.health_text.delete("1.0", "end")
            self.health_text.insert("1.0", f"完成 {len(result['done'])} 項，"
                                           f"失敗 {len(result['failed'])} 項。\n")
            for f in result["failed"]:
                self.health_text.insert("end", f"🛑 {f['rel']}：{f['error']}\n")
            self.refresh_history()
        except Exception as e:
            messagebox.showerror(self.L("failed"), sec.redact(str(e)))
    def conflict_undo_gui(self):
        try:
            if not self.last_undo_ids:
                messagebox.showinfo(self.L("undo"), "今次工作階段未有可 Undo 嘅衝突處理。"); return
            _job, left, right = self._health_endpoints()
            for undo_id in reversed(self.last_undo_ids):
                core.undo_conflict(self.state_dir, undo_id, left, right)
            self.last_undo_ids = []
            self.health_text.insert("end", "已 Undo，還原被覆蓋版本。\n")
        except Exception as e:
            messagebox.showerror(self.L("failed"), sec.redact(str(e)))
    def probe_ftp_gui(self):
        if not self.ftp_ep:
            messagebox.showinfo(self.L("ftp_probe"), "請先連線。"); return
        try:
            if isinstance(self.ftp_ep, core.FTPEndpoint):
                text = core.ftp_capability_report_text(core.probe_ftp_capabilities(self.ftp_ep))
            elif isinstance(self.ftp_ep, core.S3Endpoint):
                text = (f"S3 bucket {self.ftp_ep.bucket}（{self.ftp_ep.region}）："
                        f"{len(self.ftp_ep.list_tree())} 個物件。\n" + self.L("cloud_unverified"))
            else:
                text = "能力探測只支援 FTP/FTPS/S3。"
            self.ftp_log.insert("end", text + "\n")
        except Exception as e:
            self.ftp_log.insert("end", f"探測失敗：{sec.redact(str(e))}\n")
    def _tab_queue(self):
        tab = tk.Frame(self.notebook, padx=16, pady=14)
        self.notebook.add(tab, text=self.L("queue"))
        self.queue_list = tk.Listbox(tab, font=self.font(0.95), height=16)
        self.queue_list.pack(fill="both", expand=True, pady=8)
        btns = tk.Frame(tab); btns.pack(fill="x")
        for text, cmd in [(self.L("pause"), lambda: self._queue_action("pause")),
                          (self.L("resume"), lambda: self._queue_action("resume")),
                          (self.L("retry"), lambda: self._queue_action("retry")),
                          (self.L("cancel"), lambda: self._queue_action("cancel"))]:
            tk.Button(btns, text=text, font=self.font(), padx=16, pady=8, command=cmd).pack(side="left", padx=5)

    def _tab_schedule(self):
        tab = tk.Frame(self.notebook, padx=16, pady=14)
        self.notebook.add(tab, text=self.L("schedule_watch"))
        tk.Label(tab, text=self.L("watch_folder"), font=self.font(1.1, True)).pack(anchor="w", pady=8)
        tk.Label(tab, text="監察左邊資料夾，變化停定 2 秒後自動同步（polling＋debounce）。",
                 font=self.font(), wraplength=900, justify="left").pack(anchor="w")
        self.sched_interval = tk.StringVar(value="60")
        self.sched_daily = tk.StringVar(value="02:00")
        for label, var in [(self.L("schedule_interval"), self.sched_interval),
                           (self.L("schedule_daily"), self.sched_daily)]:
            row = tk.Frame(tab); row.pack(fill="x", pady=8)
            tk.Label(row, text=label, font=self.font()).pack(side="left")
            tk.Entry(row, textvariable=var, font=self.font(), width=12).pack(side="left", padx=10)
        btns = tk.Frame(tab); btns.pack(fill="x", pady=10)
        for platform in ("windows", "cron", "launchd"):
            tk.Button(btns, text=f"{self.L('export_schedule')}：{platform}", font=self.font(),
                      padx=14, pady=8, command=lambda p=platform: self.export_schedule_gui(p)).pack(side="left", padx=5)
        self.sched_text = tk.Text(tab, height=9, font=self.font(0.9), wrap="word")
        self.sched_text.pack(fill="both", expand=True, pady=8)

    def _tab_history(self):
        tab = tk.Frame(self.notebook, padx=16, pady=14)
        self.notebook.add(tab, text=self.L("history_reports"))
        self.history_text = tk.Text(tab, height=20, font=self.font(0.95), wrap="word")
        self.history_text.pack(fill="both", expand=True, pady=8)
        btns = tk.Frame(tab); btns.pack(fill="x")
        tk.Button(btns, text=self.L("export_report"), font=self.font(), padx=16, pady=8,
                  command=self.export_report_gui).pack(side="left", padx=5)
        tk.Button(btns, text=self.L("duplicate_report"), font=self.font(), padx=16, pady=8,
                  command=self.duplicate_gui).pack(side="left", padx=5)
        self.refresh_history()

    def _tab_settings(self):
        tab = tk.Frame(self.notebook, padx=16, pady=14)
        self.notebook.add(tab, text=self.L("settings_ai"))
        self.font_var = tk.StringVar(value=self.settings.font_scale)
        row = tk.Frame(tab); row.pack(fill="x", pady=8)
        tk.Label(row, text=self.L("font_size"), font=self.font(1.05, True)).pack(side="left")
        for val, key in [("normal","font_normal"),("large","font_large"),("xlarge","font_xlarge")]:
            tk.Radiobutton(row, text=self.L(key), variable=self.font_var, value=val,
                           font=self.font(), command=self._apply_font).pack(side="left", padx=8)
        self.hc_var = tk.BooleanVar(value=self.settings.high_contrast)
        self.focus_var = tk.BooleanVar(value=self.settings.focus_mode)
        self.church_var = tk.BooleanVar(value=self.settings.church_mode)
        for var, key in [(self.hc_var,"high_contrast"),(self.focus_var,"focus_mode"),(self.church_var,"church_mode")]:
            tk.Checkbutton(tab, text=self.L(key), variable=var, font=self.font(),
                           command=self._apply_toggles).pack(anchor="w", pady=5)
        tk.Label(tab, text=self.L("ai_assistant"), font=self.font(1.15, True)).pack(anchor="w", pady=(16, 4))
        tk.Label(tab, text=self.L("ai_note") + "\n" + self.L("ai_local_first"),
                 font=self.font(), wraplength=920, justify="left").pack(anchor="w", pady=4)
        self.ai_text = tk.Text(tab, height=11, font=self.font(0.95), wrap="word")
        self.ai_text.pack(fill="both", expand=True, pady=8)
        lines = [f"• {p['name']} — {p['note']}" for p in core.ai_recommendations()]
        self.ai_text.insert("1.0", "\n".join(lines))
        self.ai_text.configure(state="disabled")

    # ---------- 行為 ----------
    def _apply_theme(self):
        bg = "#000000" if self.settings.high_contrast else ("#f4f6f5" if self.settings.focus_mode else "#eef4f2")
        fg = "#ffffff" if self.settings.high_contrast else "#17352e"
        for widget in (self, self.top, self.body, self.general, self.advanced):
            try: widget.configure(bg=bg)
            except Exception: pass
        for lbl in (self.title_lbl, self.tag_lbl, self.status):
            lbl.configure(bg=bg, fg=fg)
        if self.settings.ad_visible():
            self.ad_lbl.pack(fill="x", before=self.status)
        else:
            self.ad_lbl.pack_forget()
    def _apply_font(self):
        self.settings.font_scale = self.font_var.get(); self.save_settings()
        self.status.configure(text="字體大小已記住，重新開啟程式後全面套用。")
    def _apply_toggles(self):
        self.settings.high_contrast = self.hc_var.get()
        self.settings.focus_mode = self.focus_var.get()
        self.settings.church_mode = self.church_var.get()
        self.save_settings(); self._apply_theme()
    def _change_lang(self, _event=None):
        self.lang = self.lang_var.get(); self.save_settings()
        self.status.configure(text="語言已記住，重新開啟程式後全面套用 / Language saved, restart to apply everywhere.")
    def _choose(self, var):
        path = filedialog.askdirectory()
        if path: var.set(path)
    def show_mode(self, mode):
        self.settings.mode = mode; self.save_settings()
        if mode == "general":
            self.advanced.pack_forget(); self.general.pack(fill="both", expand=True)
            self.mode_btn.configure(text=self.L("advanced_mode"))
        else:
            self.general.pack_forget(); self.advanced.pack(fill="both", expand=True)
            self.mode_btn.configure(text=self.L("general_mode"))
    def toggle_mode(self):
        self.show_mode("advanced" if self.settings.mode == "general" else "general")
    def _first_run(self):
        win = tk.Toplevel(self); win.title(self.L("first_run_title")); win.geometry("560x340")
        tk.Label(win, text=self.L("first_run_title"), font=self.font(1.4, True), pady=14).pack()
        tk.Label(win, text=self.L("first_run_body"), font=self.font(1.05),
                 wraplength=480, justify="left").pack(padx=24, pady=10)
        def pick(mode):
            self.settings.first_run_done = True; self.save_settings(); self.show_mode(mode); win.destroy()
        tk.Button(win, text=self.L("use_general"), font=self.font(1.15, True), padx=22, pady=12,
                  command=lambda: pick("general")).pack(pady=8)
        tk.Button(win, text=self.L("use_advanced"), font=self.font(1.15, True), padx=22, pady=12,
                  command=lambda: pick("advanced")).pack(pady=8)

    def emergency_stop(self):
        self.emergency.stop()
        self.status.configure(text="已緊急停止：傳輸／同步會即時中止。重新執行前會自動解除。")
    def _on_idle_lock(self):
        self.ftp_pass.set("")
        self.status.configure(text="閒置已自動上鎖敏感設定，密碼欄已清除。")
    def _check_idle(self):
        self.idle_lock.check()
        self.after(30000, self._check_idle)
    def _job_from_general(self):
        mode = self.card_mode.get()
        if mode in ("upload", "download"):
            raise ValueError("上載／下載請用進階模式嘅 FTP 傳輸分頁連線網站空間。")
        return core.Job(name="一般模式工作", left=self.src_var.get(), right=self.dst_var.get(),
                        mode=mode, versioning=True)
    def _render_plan(self, widget, items, warnings):
        widget.delete("1.0", "end")
        stats = core.plan_stats(items)
        if not any(i.selected for i in items):
            widget.insert("end", self.L("nothing_to_do") + "\n")
        deletes = [i for i in items if i.category in ("delete", "update") and i.selected]
        if deletes:
            widget.insert("end", self.L("will_delete") + "\n")
            for i in deletes[:40]:
                widget.insert("end", f"  • {i.rel}（{core.human_size(i.size)}）\n")
            widget.insert("end", "\n")
        for cat in ("new", "update", "delete", "rename", "conflict", "same", "skip"):
            if cat in stats:
                widget.insert("end", f"{self.L('action_' + cat)}：{stats[cat]['count']} {self.L('files')}"
                                     f"（{core.human_size(stats[cat]['bytes'])}）\n")
        for w in warnings:
            widget.insert("end", f"⚠ {w}\n")
        for tip in core.ai_local_advice(items):
            widget.insert("end", f"💡 {tip}\n")
    def preview_general(self):
        try:
            job = self._job_from_general()
            left, right = core.endpoint_from_spec(job.left), core.endpoint_from_spec(job.right)
            snap = core.load_snapshot(self.state_dir, job.name)
            items, warnings = core.build_plan(job, left, right, snapshot=snap or None)
            self.current_plan, self.current_job = items, job
            self._render_plan(self.plan_text, items, warnings)
            report = core.preflight(job, left, right, items=items, snapshot=snap or None)
            self.plan_text.insert("1.0", f"{self.L('health_score')} {report['score']}/100　"
                                         f"{report['verdict']}\n\n")
        except Exception as e:
            messagebox.showerror(self.L("failed"), str(e))
    def run_general(self):
        if not self.current_plan:
            self.preview_general()
            if not self.current_plan:
                return
        job = self.current_job
        left, right = core.endpoint_from_spec(job.left), core.endpoint_from_spec(job.right)
        try:
            self.emergency.reset()
            result = core.execute_plan(job, left, right, self.current_plan, state_dir=self.state_dir, emergency_stop=self.emergency)
        except core.MassDeleteBlocked as e:
            if messagebox.askyesno(self.L("mass_delete_warn"), str(e)):
                result = core.execute_plan(job, left, right, self.current_plan,
                                           confirmed_mass_delete=True, state_dir=self.state_dir, emergency_stop=self.emergency)
            else:
                return
        except Exception as e:
            messagebox.showerror(self.L("failed"), str(e)); return
        self.status.configure(text=f"{self.L('done')}：{len(result['done'])} 項，"
                                   f"{core.human_size(result['bytes'])}")
        self.current_plan = []
        self.refresh_history()
    def _job_from_advanced(self):
        return core.Job(name="進階工作", left=self.adv_left.get(), right=self.adv_right.get(),
                        mode=self.adv_mode.get(), compare=self.adv_compare.get())
    def preview_advanced(self):
        try:
            job = self._job_from_advanced()
            left = core.endpoint_from_spec(job.left, self.sites.sites)
            right = core.endpoint_from_spec(job.right, self.sites.sites)
            snap = core.load_snapshot(self.state_dir, job.name)
            items, warnings = core.build_plan(job, left, right, snapshot=snap or None)
            self.current_plan, self.current_job = items, job
            self._render_plan(self.adv_plan, items, warnings)
            for i in items:
                if i.selected:
                    self.adv_plan.insert("end", f"[{i.category}] {i.rel} — {i.reason}\n")
        except Exception as e:
            messagebox.showerror(self.L("failed"), str(e))
    def run_advanced(self):
        if not self.current_plan:
            self.preview_advanced()
        job = self.current_job
        if not job:
            return
        left = core.endpoint_from_spec(job.left, self.sites.sites)
        right = core.endpoint_from_spec(job.right, self.sites.sites)
        try:
            self.emergency.reset()
            result = core.execute_plan(job, left, right, self.current_plan, state_dir=self.state_dir, emergency_stop=self.emergency)
        except core.MassDeleteBlocked as e:
            if not messagebox.askyesno(self.L("mass_delete_warn"), str(e)):
                return
            result = core.execute_plan(job, left, right, self.current_plan,
                                       confirmed_mass_delete=True, state_dir=self.state_dir, emergency_stop=self.emergency)
        self.status.configure(text=f"{self.L('done')}：{len(result['done'])} 項")
        self.refresh_history()
    def _refresh_job_list(self):
        self.job_list.delete(0, "end")
        for j in self.jobs:
            self.job_list.insert("end", f"{j.name}：{j.left} ↔ {j.right}（{j.mode}）")
    def add_job(self):
        job = self._job_from_advanced()
        job.name = f"工作 {len(self.jobs) + 1}"
        self.jobs.append(job); self.save_jobs(); self._refresh_job_list()
    def export_jobs_gui(self):
        path = filedialog.asksaveasfilename(defaultextension=".json")
        if path:
            core.export_jobs(self.jobs, path)
            self.status.configure(text="工作已匯出（不含密碼／Key）。")
    def import_ffs_gui(self):
        path = filedialog.askopenfilename(filetypes=[("FreeFileSync", "*.ffs_gui *.ffs_batch"), ("All", "*.*")])
        if not path: return
        jobs, notes = core.import_freefilesync(path)
        self.jobs.extend(jobs); self.save_jobs(); self._refresh_job_list()
        messagebox.showinfo(self.L("import_ffs"), "\n".join(notes))

    # ---------- FTP ----------
    def refresh_local_list(self):
        self.local_list.delete(0, "end")
        try:
            for p in sorted(Path(self.local_dir.get()).iterdir()):
                self.local_list.insert("end", ("📁 " if p.is_dir() else "📄 ") + p.name)
        except Exception as e:
            self.local_list.insert("end", str(e))
    def connect_ftp(self):
        proto = self.ftp_proto.get()
        site = core.Site(name="快速連線", protocol=proto, host=self.ftp_host.get(),
                         port=int(self.ftp_port.get() or 0), username=self.ftp_user.get(),
                         bucket=self.ftp_host.get() if proto == "s3" else "",
                         access_key=self.ftp_user.get() if proto == "s3" else "",
                         secret_key=self.ftp_pass.get() if proto == "s3" else "",
                         password=self.ftp_pass.get())
        self.ftp_warn.configure(text=self.L("plain_ftp_warn") if site.plain_warning() else "")
        if site.plain_warning() and not messagebox.askyesno("保安警告", self.L("plain_ftp_warn") + "\n\n仍然連線？"):
            return
        try:
            self.ftp_ep = core.endpoint_from_site(site)
            if hasattr(self.ftp_ep, "connect"):
                self.ftp_ep.connect()
            self.remote_list.delete(0, "end")
            if hasattr(self.ftp_ep, "list_dir"):
                for e in self.ftp_ep.list_dir(""):
                    self.remote_list.insert("end", ("📁 " if e.is_dir else "📄 ") + e.rel)
            else:
                for rel in sorted(self.ftp_ep.list_tree()):
                    self.remote_list.insert("end", "📄 " + rel)
            self.ftp_log.insert("end", f"已連線 {site.protocol}://{site.host}\n")
        except Exception as e:
            self.ftp_log.insert("end", f"連線失敗：{sec.redact(str(e))}\n")
            for tip in core.diagnose_failure(str(e)):
                self.ftp_log.insert("end", f"💡 {tip}\n")
    def upload_selected(self):
        sel = self.local_list.curselection()
        if not sel or not self.ftp_ep:
            messagebox.showinfo(self.L("upload"), "請先連線並揀本機檔案。"); return
        name = self.local_list.get(sel[0])[2:]
        item = self.queue.add("upload", str(Path(self.local_dir.get()) / name), name)
        self._refresh_queue()
        threading.Thread(target=self._run_queue, daemon=True).start()
    def download_selected(self):
        sel = self.remote_list.curselection()
        if not sel or not self.ftp_ep:
            messagebox.showinfo(self.L("download"), "請先連線並揀遠端檔案。"); return
        name = self.remote_list.get(sel[0])[2:]
        item = self.queue.add("download", str(Path(self.local_dir.get()) / name), name)
        self._refresh_queue()
        threading.Thread(target=self._run_queue, daemon=True).start()
    def _run_queue(self):
        ep = self.ftp_ep
        self.queue.run(lambda: ep)
        self.after(0, self._refresh_queue)
        self.after(0, self.refresh_local_list)
    def _refresh_queue(self):
        self.queue_list.delete(0, "end")
        for i in self.queue.items:
            self.queue_list.insert("end", f"#{i.id} [{i.status}] {i.direction} {i.remote_rel} {i.error}")
    def _queue_action(self, action):
        sel = self.queue_list.curselection()
        if not sel: return
        item = self.queue.items[sel[0]]
        getattr(self.queue, action)(item.id)
        self._refresh_queue()
    def site_manager_gui(self):
        win = tk.Toplevel(self); win.title(self.L("site_manager")); win.geometry("620x420")
        lst = tk.Listbox(win, font=self.font(0.95)); lst.pack(fill="both", expand=True, padx=16, pady=12)
        for s in self.sites.sites:
            lst.insert("end", f"{s.name} — {s.protocol}://{s.host}（{s.group}）")
        tk.Label(win, text="密碼預設只存工作階段；匯出永遠剔除密碼。",
                 font=self.font(0.95)).pack(pady=8)
    def import_sites_gui(self):
        path = filedialog.askopenfilename(filetypes=[("FileZilla", "*.xml"), ("All", "*.*")])
        if not path: return
        sites, notes = core.import_filezilla_sites(path)
        for s in sites:
            try: self.sites.add(s)
            except ValueError: pass
        messagebox.showinfo(self.L("import_sites"), "\n".join(notes))
    def compare_dirs_gui(self):
        if not self.ftp_ep:
            messagebox.showinfo(self.L("compare_dirs"), "請先連線。"); return
        result = core.compare_directories(core.LocalEndpoint(self.local_dir.get()), self.ftp_ep)
        self.ftp_log.insert("end", json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    def export_schedule_gui(self, platform):
        job = core.Job(name="排程工作",
                       schedule_interval_min=int(self.sched_interval.get() or 0),
                       schedule_daily=self.sched_daily.get())
        self.sched_text.delete("1.0", "end")
        self.sched_text.insert("1.0", core.export_schedule(job, platform))
    def refresh_history(self):
        if not hasattr(self, "history_text"):
            return
        self.history_text.delete("1.0", "end")
        for r in core.read_history(self.state_dir, 30):
            self.history_text.insert("end", f"{r.get('started','')} {r.get('job','')} "
                                            f"成功 {len(r.get('done',[]))} 失敗 {len(r.get('failed',[]))} "
                                            f"{core.human_size(r.get('bytes',0))}\n")
    def export_report_gui(self):
        history = core.read_history(self.state_dir, 1)
        if not history:
            messagebox.showinfo(self.L("export_report"), "未有歷史紀錄。"); return
        path = filedialog.asksaveasfilename(defaultextension=".md")
        if path:
            core.export_report(history[-1], path, "md")
    def duplicate_gui(self):
        folder = filedialog.askdirectory()
        if not folder: return
        report = core.duplicate_report(folder)
        self.history_text.delete("1.0", "end")
        self.history_text.insert("1.0", json.dumps(report, ensure_ascii=False, indent=2))

def main():
    app = TwinPortApp()
    app.mainloop()

if __name__ == "__main__":
    main()
