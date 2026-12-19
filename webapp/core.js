// 雙向檔站 WebApp 核心邏輯（可測模組，零外部資源、零追蹤）
export const LANGS = ["zh-Hant", "zh-Hans", "en"];
export const STRINGS = {
"zh-Hant": {app_name:"雙向檔站 TwinPort Sync Pro",tagline:"iPad 上比較、檢查、匯出計劃；完整同步交桌面版",
 general:"一般模式",advanced:"進階模式",compare:"比較兩組檔案",pick_left:"揀左邊檔案",pick_right:"揀右邊檔案",
 preview:"預覽分類",duplicates:"重複檔案",manifest:"校驗清單",export_plan:"匯出計劃",
 jobs_sites:"工作／站點",webdav:"WebDAV",ftp_note:"FTP／FTPS／SFTP 說明",history:"歷史紀錄",settings:"設定",
 install_title:"加入 iPad 主畫面",install_steps:"1. 撳 Safari 分享掣　2. 揀「加入主畫面」　3. 撳「加入」",
 offline_note:"首次開啟需要網絡，之後離線可用。",limit_note:"iPad Safari 唔支援資料夾揀選器，瀏覽器亦不能直接連 FTP／FTPS／SFTP 或背景同步；完整功能請用桌面版或桌面 iPad 控制台。",
 new:"新增",update:"更新",delete:"刪除",same:"相同",conflict:"衝突",skip:"略過",
 connect:"連線",upload:"上載",download:"下載",host:"主機網址",username:"用戶名",password:"密碼（只存今次工作階段）",
 language:"語言",font:"字體",high_contrast:"高對比",focus:"專注模式",church:"教會／機構模式（永不賣廣告）",
 export_desktop:"匯出桌面工作檔",import_config:"匯入設定",ai:"AI 助手（可選）",ad_demo:"廣告示範位（未接真廣告）",
 cors_note:"如果連唔到，可能係伺服器 CORS 設定阻擋瀏覽器。請改用桌面版或桌面控制台，唔好繞過瀏覽器保安。",
 storage:"儲存空間",backup_reminder:"記得定期匯出備份設定檔。",done:"完成"},
"zh-Hans": {app_name:"双向档站 TwinPort Sync Pro",tagline:"iPad 上比较、检查、导出计划；完整同步交桌面版",
 general:"一般模式",advanced:"进阶模式",compare:"比较两组文件",pick_left:"选左边文件",pick_right:"选右边文件",
 preview:"预览分类",duplicates:"重复文件",manifest:"校验清单",export_plan:"导出计划",
 jobs_sites:"工作／站点",webdav:"WebDAV",ftp_note:"FTP／FTPS／SFTP 说明",history:"历史纪录",settings:"设置",
 install_title:"加入 iPad 主画面",install_steps:"1. 按 Safari 分享按钮　2. 选「加入主画面」　3. 按「加入」",
 offline_note:"首次开启需要网络，之后离线可用。",limit_note:"iPad Safari 不支援文件夹选择器，浏览器也不能直接连 FTP／FTPS／SFTP 或背景同步；完整功能请用桌面版或桌面 iPad 控制台。",
 new:"新增",update:"更新",delete:"删除",same:"相同",conflict:"冲突",skip:"略过",
 connect:"连接",upload:"上传",download:"下载",host:"主机网址",username:"用户名",password:"密码（只存今次工作阶段）",
 language:"语言",font:"字体",high_contrast:"高对比",focus:"专注模式",church:"教会／机构模式（永不卖广告）",
 export_desktop:"导出桌面工作档",import_config:"导入设置",ai:"AI 助手（可选）",ad_demo:"广告示范位（未接真广告）",
 cors_note:"如果连不到，可能是服务器 CORS 设置阻挡浏览器。请改用桌面版或桌面控制台，不要绕过浏览器保安。",
 storage:"储存空间",backup_reminder:"记得定期导出备份设置档。",done:"完成"},
"en": {app_name:"TwinPort Sync Pro",tagline:"Compare, check and export plans on iPad; full sync runs on desktop",
 general:"Simple mode",advanced:"Advanced mode",compare:"Compare two file sets",pick_left:"Pick left files",pick_right:"Pick right files",
 preview:"Preview categories",duplicates:"Duplicate files",manifest:"Checksum manifest",export_plan:"Export plan",
 jobs_sites:"Jobs / sites",webdav:"WebDAV",ftp_note:"About FTP / FTPS / SFTP",history:"History",settings:"Settings",
 install_title:"Add to iPad Home Screen",install_steps:"1. Tap Safari Share　2. Choose Add to Home Screen　3. Tap Add",
 offline_note:"First open needs network; afterwards it works offline.",limit_note:"iPad Safari has no folder picker and browsers cannot connect directly to FTP/FTPS/SFTP or sync in the background. Use the desktop app or desktop iPad console for full features.",
 new:"New",update:"Update",delete:"Delete",same:"Same",conflict:"Conflict",skip:"Skipped",
 connect:"Connect",upload:"Upload",download:"Download",host:"Host URL",username:"Username",password:"Password (this session only)",
 language:"Language",font:"Font",high_contrast:"High contrast",focus:"Focus mode",church:"Church / organisation mode (never shows ads)",
 export_desktop:"Export desktop job file",import_config:"Import settings",ai:"AI assistant (optional)",ad_demo:"Ad placeholder (no real ads)",
 cors_note:"If connection fails, the server CORS policy may block browsers. Use the desktop app or console; do not bypass browser security.",
 storage:"Storage",backup_reminder:"Export a backup of your settings regularly.",done:"Done"}};

export function t(lang, key){ return (STRINGS[lang]||STRINGS["zh-Hant"])[key] || STRINGS["zh-Hant"][key] || key; }
export function checkI18n(){
  const base = Object.keys(STRINGS["zh-Hant"]).sort().join(",");
  return LANGS.filter(l => Object.keys(STRINGS[l]).sort().join(",") !== base);
}
export function escapeHtml(s){
  return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
const SECRET_KEYS = new Set(["password","passwd","pass","api_key","apikey","key","token","secret"]);
export function stripSecrets(obj){
  if (Array.isArray(obj)) return obj.map(stripSecrets);
  if (obj && typeof obj === "object"){
    const out = {};
    for (const [k,v] of Object.entries(obj)) if (!SECRET_KEYS.has(k.toLowerCase())) out[k] = stripSecrets(v);
    return out;
  }
  return obj;
}
export function redact(text){
  return String(text)
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^/@\s:]+:)[^/@\s]+(@)/gi, "$1•••$2")
    .replace(/\b(password|api[_-]?key|token|secret)\b\s*[:=]\s*\S+/gi, "$1=•••")
    .replace(/\bBearer\s+[A-Za-z0-9._-]+/gi, "Bearer •••");
}
export async function sha256Hex(data){
  const buf = data instanceof ArrayBuffer ? data : new TextEncoder().encode(String(data));
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2,"0")).join("");
}
export function matchFilters(entry, filters = {}){
  const name = entry.rel.split("/").pop();
  const glob = (pat, s) => new RegExp("^" + pat.replace(/[.+^${}()|[\]\\]/g,"\\$&").replace(/\*/g,".*").replace(/\?/g,".") + "$").test(s);
  if ((filters.exclude||[]).some(p => glob(p, entry.rel) || glob(p, name))) return false;
  if ((filters.include||[]).length && !filters.include.some(p => glob(p, entry.rel) || glob(p, name))) return false;
  if (filters.minSize && entry.size < filters.minSize) return false;
  if (filters.maxSize && entry.size > filters.maxSize) return false;
  return true;
}
// entries: {rel,size,mtime,hash?}；mode: mirror/update/two_way；compare: time_size/hash/size
export function classify(leftList, rightList, opts = {}){
  const mode = opts.mode || "mirror", compare = opts.compare || "time_size", tol = opts.tolerance ?? 2000;
  const left = new Map(leftList.filter(e=>matchFilters(e,opts.filters)).map(e=>[e.rel,e]));
  const right = new Map(rightList.filter(e=>matchFilters(e,opts.filters)).map(e=>[e.rel,e]));
  const items = [];
  const equal = (a,b) => compare==="size" ? a.size===b.size
    : compare==="hash" ? Boolean(a.hash && b.hash && a.hash===b.hash)
    : a.size===b.size && Math.abs(a.mtime-b.mtime)<=tol;
  for (const rel of [...new Set([...left.keys(),...right.keys()])].sort()){
    const l = left.get(rel), r = right.get(rel);
    if (l && !r) items.push({action: mode==="two_way"?"copy_lr":"copy_lr", category:"new", rel, size:l.size});
    else if (r && !l){
      if (mode==="mirror") items.push({action:"delete_r", category:"delete", rel, size:r.size});
      else if (mode==="two_way") items.push({action:"copy_rl", category:"new", rel, size:r.size});
      else items.push({action:"skip", category:"skip", rel, size:r.size});
    } else if (equal(l,r)) items.push({action:"same", category:"same", rel, size:l.size});
    else if (mode==="two_way" && compare!=="hash" && Math.abs(l.mtime-r.mtime)<=tol && l.size!==r.size)
      items.push({action:"conflict", category:"conflict", rel, size:Math.max(l.size,r.size)});
    else items.push({action: mode==="two_way" && r.mtime>l.mtime ? "copy_rl":"copy_lr", category:"update", rel, size:l.size});
  }
  return items;
}
export function planStats(items){
  const stats = {};
  for (const i of items){ stats[i.category] = stats[i.category] || {count:0,bytes:0};
    stats[i.category].count++; stats[i.category].bytes += i.size; }
  return stats;
}
export function findDuplicates(entries){
  const byKey = new Map();
  for (const e of entries){
    if (!e.hash) continue;
    const k = e.size + ":" + e.hash;
    byKey.set(k, [...(byKey.get(k)||[]), e.rel]);
  }
  return [...byKey.entries()].filter(([,f])=>f.length>1)
    .map(([k,files])=>({size:Number(k.split(":")[0]), files, wasted:Number(k.split(":")[0])*(files.length-1)}));
}
export function manifestText(entries){
  return entries.filter(e=>e.hash).sort((a,b)=>a.rel.localeCompare(b.rel))
    .map(e=>`${e.hash}  ${e.rel}`).join("\n") + "\n";
}
export function verifyManifest(entries, text){
  const byRel = new Map(entries.map(e=>[e.rel,e.hash]));
  const result = {ok:0, mismatch:[], missing:[]};
  for (const line of text.split(/\r?\n/)){
    if (!line.trim()) continue;
    const [hash, rel] = line.split(/  /, 2);
    if (!byRel.has(rel)) result.missing.push(rel);
    else if (byRel.get(rel) !== hash) result.mismatch.push(rel);
    else result.ok++;
  }
  return result;
}
const MAX_IMPORT = 5*1024*1024;
export function assertImportSafe(text){
  if (new Blob([text]).size > MAX_IMPORT) throw new Error("匯入檔過大，已拒絕。");
  if (/<!DOCTYPE|<!ENTITY|SYSTEM\s+["']/i.test(text)) throw new Error("匯入檔含外部實體（XXE 風險），已拒絕。");
}
export function parseFileZilla(text){
  assertImportSafe(text);
  const sites = [];
  for (const block of text.match(/<Server>[\s\S]*?<\/Server>/g) || []){
    const get = tag => { const m = block.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`)); return m?m[1].trim():""; };
    const proto = {"0":"ftp","1":"sftp","3":"ftps","4":"ftps_implicit"}[get("Protocol")] || "ftp";
    sites.push({name:get("Name")||get("Host"), host:get("Host"), port:Number(get("Port")||0),
      protocol:proto, username:get("User"), remote_path:get("RemoteDir")||"/"}); // 永不匯入密碼
  }
  return sites;
}
export function parseFreeFileSync(text){
  assertImportSafe(text);
  const variant = (text.match(/<Variant>([\s\S]*?)<\/Variant>/)||[])[1]?.trim() || "";
  const mode = {"TwoWay":"two_way","Mirror":"mirror","Update":"update","Custom":"custom"}[variant] || "mirror";
  const jobs = [];
  for (const block of text.match(/<FolderPair>[\s\S]*?<\/FolderPair>/g) || []){
    const left = (block.match(/<Left>([\s\S]*?)<\/Left>/)||[])[1]?.trim() || "";
    const right = (block.match(/<Right>([\s\S]*?)<\/Right>/)||[])[1]?.trim() || "";
    if (left && right) jobs.push({name:`匯入工作 ${jobs.length+1}`, left, right, mode});
  }
  return jobs;
}
export function adVisible(settings){
  if (!settings.adsEnabled || settings.churchMode || settings.paid || settings.focusMode) return false;
  if (settings.fontScale === "xlarge") return false;
  return true;
}
export function desktopJobFile(jobs){
  return JSON.stringify(stripSecrets(jobs), null, 2);
}
