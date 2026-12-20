import test from "node:test";
import assert from "node:assert";
import {readFileSync} from "node:fs";
import {checkI18n, classify, planStats, findDuplicates, manifestText, verifyManifest,
        sha256Hex, escapeHtml, stripSecrets, redact, parseFileZilla, parseFreeFileSync,
        desktopJobFile, healthPreflight, conflictEntries, conflictPreview,
        s3SiteConfig, parseS3Sites} from "../webapp/core.js";

test("三語完整性", () => assert.deepEqual(checkI18n(), []));
test("比較分類：新增", () => {
  const items = classify([{rel:"a.txt",size:1,mtime:0}], [], {mode:"mirror"});
  assert.equal(items[0].category, "new");
});
test("比較分類：鏡像刪除", () => {
  const items = classify([], [{rel:"a.txt",size:1,mtime:0}], {mode:"mirror"});
  assert.equal(items[0].category, "delete");
});
test("比較分類：更新模式唔刪", () => {
  const items = classify([], [{rel:"a.txt",size:1,mtime:0}], {mode:"update"});
  assert.equal(items[0].category, "skip");
});
test("比較分類：相同", () => {
  const items = classify([{rel:"a",size:1,mtime:1000}],[{rel:"a",size:1,mtime:1000}],{});
  assert.equal(items[0].category, "same");
});
test("比較分類：雜湊唔同", () => {
  const items = classify([{rel:"a",size:1,mtime:0,hash:"x"}],[{rel:"a",size:1,mtime:0,hash:"y"}],
    {compare:"hash"});
  assert.equal(items[0].category, "update");
});
test("計劃統計", () => {
  const stats = planStats(classify([{rel:"a",size:10,mtime:0}],[],{}));
  assert.equal(stats.new.bytes, 10);
});
test("SHA-256 已知值", async () => {
  assert.equal(await sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});
test("重複偵測", () => {
  const groups = findDuplicates([{rel:"a",size:4,hash:"h"},{rel:"b",size:4,hash:"h"}]);
  assert.equal(groups[0].wasted, 4);
});
test("校驗清單生成與驗證", () => {
  const entries = [{rel:"a.txt",hash:"abc"}];
  assert.equal(verifyManifest(entries, manifestText(entries)).ok, 1);
  assert.equal(verifyManifest([{rel:"a.txt",hash:"zzz"}], manifestText(entries)).mismatch.length, 1);
});
test("XSS 跳脫", () => {
  assert.equal(escapeHtml('<img onerror="x">'), "&lt;img onerror=&quot;x&quot;&gt;");
});
test("密碼唔儲存：stripSecrets", () => {
  const out = stripSecrets({name:"s", password:"secret", nested:{api_key:"k"}});
  assert.equal(JSON.stringify(out).includes("secret"), false);
});
test("redact URL 密碼", () => {
  assert.equal(redact("ftp://u:secret@h").includes("secret"), false);
});
test("FileZilla 匯入唔含密碼", () => {
  const sites = parseFileZilla(`<Server><Host>h</Host><Port>21</Port><Protocol>3</Protocol>
    <User>u</User><Pass>c2VjcmV0</Pass><Name>S</Name></Server>`);
  assert.equal(sites[0].protocol, "ftps");
  assert.equal("password" in sites[0], false);
});
test("XXE 匯入被拒", () => {
  assert.throws(() => parseFileZilla('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><Server></Server>'));
});
test("FreeFileSync 匯入", () => {
  const jobs = parseFreeFileSync(`<Variant>TwoWay</Variant>
    <FolderPair><Left>/a</Left><Right>/b</Right></FolderPair>`);
  assert.equal(jobs[0].mode, "two_way");
});
test("桌面工作檔剔除密碼", () => {
  assert.equal(desktopJobFile([{name:"j",password:"x"}]).includes('"x"'), false);
});
test("冇廣告版：無廣告位/AdSense/去廣告開關", () => {
  const html = readFileSync(new URL("../webapp/index.html", import.meta.url), "utf8");
  const app = readFileSync(new URL("../webapp/app.js", import.meta.url), "utf8");
  assert.equal(html.includes('id="adSlot"'), false);
  assert.equal(/adsense|adVisible|adsEnabled|廣告示範|示範位|去廣告/i.test(html + app), false);
});
test("CSP 嚴格且無外部資源", () => {
  const html = readFileSync(new URL("../webapp/index.html", import.meta.url), "utf8");
  assert.ok(html.includes("Content-Security-Policy"));
  assert.ok(html.includes("default-src 'self'"));
  assert.equal(/https?:\/\/(?!example\.com)/.test(html.replace("https://example.com/dav/","")), false);
});
test("密碼唔入 localStorage", () => {
  const app = readFileSync(new URL("../webapp/app.js", import.meta.url), "utf8");
  assert.equal(/localStorage\.setItem\([^)]*pass/i.test(app), false);
  assert.ok(app.includes("sessionStorage"));
});

test("v1.1 健康預檢：健康高分", () => {
  const r = healthPreflight({leftCount:3, rightCount:0, plan:[{category:"new",size:10}]});
  assert.ok(r.score >= 90); assert.equal(r.safeToRun, true);
});
test("v1.1 健康預檢：大量刪除扣分", () => {
  const plan = Array.from({length:150}, (_,i)=>({category:"delete",action:"delete_r",rel:"f"+i,size:1}));
  const r = healthPreflight({leftCount:0, rightCount:150, plan});
  assert.equal(r.safeToRun, false);
  assert.ok(r.checks.some(c=>c.key==="check_delete"&&c.status==="fail"));
});
test("v1.1 衝突引導：較新者", () => {
  const plan = [{category:"conflict", rel:"a.txt", size:5}];
  const entries = conflictEntries(plan, [{rel:"a.txt",size:5,mtime:5000}],
                                  [{rel:"a.txt",size:5,mtime:1000}]);
  assert.equal(conflictPreview(entries, "newer")[0].effective, "keep_left");
  assert.equal(conflictPreview(entries, "keep_both")[0].effective, "keep_both");
});
test("v1.1 S3 設定匯出剔除 secret", () => {
  const cfg = s3SiteConfig({bucket:"b", region:"ap-east-1",
    access_key:"AK", secret_key:"SK", session_token:"ST"});
  const text = JSON.stringify(cfg);
  assert.equal(text.includes("SK"), false);
  assert.equal(text.includes("AK"), false);
  assert.equal(cfg.bucket, "b");
});
test("v1.1 S3 設定匯入剔除 secret", () => {
  const sites = parseS3Sites([{protocol:"s3", bucket:"b", secret_key:"SK"}]);
  assert.equal(sites.length, 1);
  assert.equal(JSON.stringify(sites).includes("SK"), false);
});
test("v1.1 stripSecrets 剔除 S3 secret", () => {
  assert.deepEqual(stripSecrets({secret_key:"x", access_key:"y", bucket:"b"}), {bucket:"b"});
});
