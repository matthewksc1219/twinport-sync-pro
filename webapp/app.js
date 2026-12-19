import {t, classify, planStats, findDuplicates, manifestText, sha256Hex,
        parseFileZilla, parseFreeFileSync, stripSecrets, escapeHtml, adVisible,
        desktopJobFile, redact, healthPreflight, conflictEntries, conflictPreview,
        s3SiteConfig, parseS3Sites} from "./core.js";

const $ = id => document.getElementById(id);
const settings = JSON.parse(localStorage.getItem("twinport-settings") || "{}");
settings.lang = settings.lang || "zh-Hant";
settings.mode = settings.mode || "general";
settings.fontScale = settings.fontScale || "normal";
settings.adsEnabled = false; // v1 預設關閉，只係示範位架構
let jobs = JSON.parse(localStorage.getItem("twinport-jobs") || "[]");
let sites = JSON.parse(localStorage.getItem("twinport-sites") || "[]");
let leftEntries = [], rightEntries = [], lastPlan = [];
const L = k => t(settings.lang, k);

function saveSettings(){
  const {lang, mode, fontScale, highContrast, focusMode, churchMode} = settings;
  localStorage.setItem("twinport-settings",
    JSON.stringify({lang, mode, fontScale, highContrast, focusMode, churchMode}));
}
function applyI18n(){
  document.documentElement.lang = settings.lang;
  $("appTitle").textContent = L("app_name");
  $("tagline").textContent = L("tagline");
  $("modeBtn").textContent = settings.mode === "general" ? L("advanced") : L("general");
  $("offlineNote").textContent = L("offline_note");
  $("limitNote").textContent = L("limit_note");
  $("ftpLimit").textContent = L("limit_note");
  $("corsNote").textContent = L("cors_note");
  $("installSteps").textContent = L("install_steps");
  $("backupReminder").textContent = L("backup_reminder");
  document.querySelectorAll("[data-i18n]").forEach(el => el.textContent = L(el.dataset.i18n));
  const navKeys = {compare:"compare", jobs:"jobs_sites", health:"health", webdav:"webdav", ftp:"ftp_note", history:"history", settings:"settings"};
  document.querySelectorAll(".nav-btn").forEach(b => b.textContent = L(navKeys[b.dataset.section]));
  $("previewBtn").textContent = L("preview");
  $("dupBtn").textContent = L("duplicates");
  $("manifestBtn").textContent = L("manifest");
  $("exportPlanBtn").textContent = L("export_plan");
  $("exportJobsBtn").textContent = L("export_desktop");
  $("exportDesktopBtn").textContent = L("export_desktop");
  $("davConnect").textContent = L("connect");
  $("healthBtn").textContent = L("health");
  $("conflictBtn").textContent = L("preview");
  $("exportConflictBtn").textContent = L("export_plan");
  $("exportS3Btn").textContent = L("export_s3");
  [...$("conflictChoice").options].forEach(o => o.textContent = L(o.value === "newer" ? "keep_newer" : o.value));
  $("adSlot").textContent = L("ad_demo");
  $("adSlot").classList.toggle("hidden", !adVisible(settings));
  document.body.className = `font-${settings.fontScale}` +
    (settings.highContrast ? " high-contrast" : "") + (settings.focusMode ? " focus" : "");
  $("langSel").value = settings.lang;
  $("fontSel").value = settings.fontScale;
  $("contrastChk").checked = Boolean(settings.highContrast);
  $("focusChk").checked = Boolean(settings.focusMode);
  $("churchChk").checked = Boolean(settings.churchMode);
  // 一般模式只顯示比較＋設定；進階先顯示全部
  document.querySelectorAll(".nav-btn").forEach(b => {
    const advancedOnly = ["webdav","ftp","history"].includes(b.dataset.section);
    b.classList.toggle("hidden", settings.mode === "general" && advancedOnly);
  });
}
async function filesToEntries(fileList){
  const entries = [];
  for (const f of fileList){
    entries.push({rel: f.webkitRelativePath || f.name, size: f.size, mtime: f.lastModified, file: f});
  }
  return entries;
}
async function addHashes(entries){
  for (const e of entries){
    if (!e.hash && e.file) e.hash = await sha256Hex(await e.file.arrayBuffer());
  }
}
function download(name, text, type = "text/plain"){
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], {type}));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
async function saveHistory(entry){
  const clean = stripSecrets(entry);
  try{
    const db = await new Promise((res, rej) => {
      const req = indexedDB.open("twinport", 1);
      req.onupgradeneeded = () => req.result.createObjectStore("history", {autoIncrement: true});
      req.onsuccess = () => res(req.result); req.onerror = () => rej(req.error);
    });
    db.transaction("history", "readwrite").objectStore("history")
      .add({...clean, at: new Date().toISOString()});
  }catch(e){ /* IndexedDB 不可用時靜默降級 */ }
}
async function renderHistory(){
  try{
    const db = await new Promise((res, rej) => {
      const req = indexedDB.open("twinport", 1);
      req.onupgradeneeded = () => req.result.createObjectStore("history", {autoIncrement: true});
      req.onsuccess = () => res(req.result); req.onerror = () => rej(req.error);
    });
    const all = await new Promise(res => {
      const req = db.transaction("history").objectStore("history").getAll();
      req.onsuccess = () => res(req.result || []);
    });
    $("historyOut").textContent = all.slice(-30).map(h =>
      `${h.at} ${h.kind || ""} ${JSON.stringify(h.stats || {})}`).join("\n") || "—";
  }catch(e){ $("historyOut").textContent = "—"; }
}
function renderJobs(){
  $("jobsOut").textContent =
    jobs.map(j => `工作：${j.name} ${j.left || ""} ↔ ${j.right || ""}（${j.mode || ""}）`).join("\n") +
    (sites.length ? "\n" + sites.map(s => `站點：${s.name} ${s.protocol}://${s.host}`).join("\n") : "") || "—";
}

// 導覽
document.querySelectorAll(".nav-btn").forEach(btn => btn.addEventListener("click", () => {
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  document.querySelectorAll(".panel").forEach(p =>
    p.classList.toggle("hidden", p.dataset.panel !== btn.dataset.section));
  if (btn.dataset.section === "history") renderHistory();
}));
$("langSel").addEventListener("change", e => { settings.lang = e.target.value; saveSettings(); applyI18n(); });
$("modeBtn").addEventListener("click", () => {
  settings.mode = settings.mode === "general" ? "advanced" : "general";
  saveSettings(); applyI18n();
});
$("fontSel").addEventListener("change", e => { settings.fontScale = e.target.value; saveSettings(); applyI18n(); });
$("contrastChk").addEventListener("change", e => { settings.highContrast = e.target.checked; saveSettings(); applyI18n(); });
$("focusChk").addEventListener("change", e => { settings.focusMode = e.target.checked; saveSettings(); applyI18n(); });
$("churchChk").addEventListener("change", e => { settings.churchMode = e.target.checked; saveSettings(); applyI18n(); });

// 檔案揀選（webkitdirectory feature-detect；Safari 無就多選檔案，唔報錯）
for (const id of ["leftFiles", "rightFiles"]){
  const input = $(id);
  if ("webkitdirectory" in input && window.showDirectoryPicker) input.setAttribute("webkitdirectory", "");
}
$("leftFiles").addEventListener("change", async e => {
  leftEntries = await filesToEntries(e.target.files);
  $("leftCount").textContent = `${leftEntries.length} 個檔案`;
});
$("rightFiles").addEventListener("change", async e => {
  rightEntries = await filesToEntries(e.target.files);
  $("rightCount").textContent = `${rightEntries.length} 個檔案`;
});
document.addEventListener("dragover", e => e.preventDefault());
document.addEventListener("drop", async e => {
  e.preventDefault();
  leftEntries = await filesToEntries(e.dataTransfer.files);
  $("leftCount").textContent = `${leftEntries.length} 個檔案（拖放）`;
});

$("previewBtn").addEventListener("click", async () => {
  if ($("compareBy").value === "hash"){ await addHashes(leftEntries); await addHashes(rightEntries); }
  lastPlan = classify(leftEntries, rightEntries,
    {mode: $("syncMode").value, compare: $("compareBy").value});
  const stats = planStats(lastPlan);
  $("planOut").innerHTML = Object.entries(stats).map(([cat, s]) =>
    `<div>${escapeHtml(L(cat))}：${s.count} 個檔案</div>`).join("") +
    lastPlan.slice(0, 100).map(i =>
      `<div>[${escapeHtml(L(i.category))}] ${escapeHtml(i.rel)}</div>`).join("");
  saveHistory({kind: "compare", stats});
});
$("dupBtn").addEventListener("click", async () => {
  await addHashes(leftEntries);
  const groups = findDuplicates(leftEntries);
  $("planOut").textContent = groups.length
    ? groups.map(g => `重複（浪費 ${g.wasted} bytes）：${g.files.join("、")}`).join("\n")
    : "冇重複檔案。";
});
$("manifestBtn").addEventListener("click", async () => {
  await addHashes(leftEntries);
  download("manifest.sha256", manifestText(leftEntries));
});
$("exportPlanBtn").addEventListener("click", () => {
  download("sync-plan.json", JSON.stringify(stripSecrets({plan: lastPlan}), null, 2), "application/json");
});

// 匯入／匯出
$("importFile").addEventListener("change", async e => {
  const file = e.target.files[0]; if (!file) return;
  try{
    const text = await file.text();
    if (file.name.endsWith(".json")){
      const data = stripSecrets(JSON.parse(text));
      const s3Sites = parseS3Sites(data);
      if (s3Sites.length){
        sites = [...sites.filter(s => s.protocol !== "s3"), ...s3Sites];
        const s = s3Sites[0];
        $("s3Endpoint").value = s.endpoint || ""; $("s3Region").value = s.region || "us-east-1";
        $("s3Bucket").value = s.bucket || "";
        $("s3Out").textContent = L("s3_cloud") + "：" + (s.bucket || "");
      } else {
        jobs = Array.isArray(data) ? data : jobs;
      }
    } else if (text.includes("<Server>")){
      sites = parseFileZilla(text);
    } else {
      jobs = parseFreeFileSync(text);
    }
    localStorage.setItem("twinport-jobs", JSON.stringify(stripSecrets(jobs)));
    localStorage.setItem("twinport-sites", JSON.stringify(stripSecrets(sites)));
    renderJobs();
  }catch(err){
    $("jobsOut").textContent = redact(String(err.message || err));
  }
});
$("exportJobsBtn").addEventListener("click", () => download("twinport-jobs.json", desktopJobFile(jobs), "application/json"));
$("exportDesktopBtn").addEventListener("click", () => download("twinport-jobs.json", desktopJobFile(jobs), "application/json"));

// WebDAV（密碼只存工作階段記憶體，唔入任何儲存）
let davPassword = "";
function davHeaders(){
  const user = $("davUser").value;
  return user ? {Authorization: "Basic " + btoa(user + ":" + davPassword)} : {};
}
$("davConnect").addEventListener("click", async () => {
  davPassword = $("davPass").value;
  const url = $("davUrl").value;
  if (url.startsWith("http://") && !confirm("警告：HTTP 未加密，密碼同檔案會明文傳輸。建議用 HTTPS。仍然連線？")) return;
  try{
    const resp = await fetch(url, {method: "PROPFIND", headers: {...davHeaders(), Depth: "1"}});
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const text = await resp.text();
    const names = [...text.matchAll(/<[^>]*href[^>]*>([^<]+)</g)].map(m => decodeURIComponent(m[1]));
    $("davOut").innerHTML = names.map(n => `<div>${escapeHtml(n)}</div>`).join("");
  }catch(err){
    $("davOut").textContent = L("cors_note") + "\n" + redact(String(err.message || err));
  }
});
$("davUploadFile").addEventListener("change", async e => {
  const file = e.target.files[0]; if (!file) return;
  davPassword = $("davPass").value;
  const base = $("davUrl").value.replace(/\/?$/, "/");
  try{
    const resp = await fetch(base + encodeURIComponent(file.name),
      {method: "PUT", headers: davHeaders(), body: file});
    $("davOut").textContent = resp.ok ? `${L("done")}：${file.name}` : `HTTP ${resp.status}`;
  }catch(err){
    $("davOut").textContent = L("cors_note");
  }
});

// AI 槽（Key 只存 sessionStorage）
const aiBox = $("aiSlots");
for (let i = 0; i < 5; i++){
  const row = document.createElement("label");
  row.innerHTML = `Agent ${i + 1} Key（session）`;
  const input = document.createElement("input");
  input.type = "password"; input.autocomplete = "off";
  input.value = sessionStorage.getItem("twinport-ai-" + i) || "";
  input.addEventListener("change", () => sessionStorage.setItem("twinport-ai-" + i, input.value));
  row.appendChild(input); aiBox.appendChild(row);
}

// 儲存配額／持久化
(async () => {
  try{
    if (navigator.storage?.persist) await navigator.storage.persist();
    if (navigator.storage?.estimate){
      const {usage = 0, quota = 0} = await navigator.storage.estimate();
      $("storageOut").textContent =
        `已用 ${(usage / 1048576).toFixed(1)} MB / 配額 ${(quota / 1048576).toFixed(0)} MB`;
    }
  }catch(e){ /* 唔支援就唔顯示 */ }
})();

document.addEventListener("keydown", e => {
  if ((e.metaKey || e.ctrlKey) && e.key === "p"){ e.preventDefault(); $("previewBtn").click(); }
  if ((e.metaKey || e.ctrlKey) && e.key === "m"){ e.preventDefault(); $("modeBtn").click(); }
});

if ("serviceWorker" in navigator){
  navigator.serviceWorker.register("sw.js").catch(() => {});
}
applyI18n(); renderJobs();

// v1.1.0 健康預檢／衝突引導／S3 設定（secret 只存工作階段記憶體，匯出剔除）
let lastConflictPreview = [];
$("healthBtn").addEventListener("click", () => {
  const report = healthPreflight({leftCount: leftEntries.length,
    rightCount: rightEntries.length, plan: lastPlan,
    plainHttp: $("s3Endpoint").value.startsWith("http://")});
  const icon = {pass:"✅", warn:"🟡", fail:"🛑"};
  $("healthOut").innerHTML =
    `<div><strong>${escapeHtml(L("health_score"))} ${report.score}/100　${escapeHtml(L(report.verdictKey))}</strong></div>` +
    report.checks.map(c => `<div>${icon[c.status]} ${escapeHtml(L(c.key))}` +
      `${c.deduct ? " (-" + c.deduct + ")" : ""}：${escapeHtml(c.detail)}</div>`).join("");
  saveHistory({kind:"health", stats:{score:report.score}});
});
$("conflictBtn").addEventListener("click", () => {
  const entries = conflictEntries(lastPlan, leftEntries, rightEntries);
  lastConflictPreview = conflictPreview(entries, $("conflictChoice").value);
  $("conflictOut").innerHTML = lastConflictPreview.length
    ? lastConflictPreview.map(s => `<div>• ${escapeHtml(s.rel)}：${escapeHtml(L(s.effective === "newer" ? "keep_newer" : s.effective))}</div>`).join("")
    : "—";
});
$("exportConflictBtn").addEventListener("click", () =>
  download("conflict-plan.json", JSON.stringify(stripSecrets({conflicts:lastConflictPreview}), null, 2), "application/json"));
$("exportS3Btn").addEventListener("click", () => {
  const endpoint = $("s3Endpoint").value.trim();
  if (endpoint.startsWith("http://") &&
      !confirm("警告：HTTP 未加密，建議改用 HTTPS。仍然匯出設定？")) return;
  const config = s3SiteConfig({endpoint, region:$("s3Region").value.trim(),
    bucket:$("s3Bucket").value.trim()});
  // access/secret 故意唔入匯出檔；只留喺今次工作階段輸入框
  download("twinport-s3-site.json", JSON.stringify([config], null, 2), "application/json");
  $("s3Out").textContent = L("export_s3") + "：" + config.bucket;
});
