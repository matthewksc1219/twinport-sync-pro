# Changelog
## 1.0.1 (2026-12-19)
- 修復 Windows 打包圖示腳本中文輸出編碼（UTF-8 reconfigure）。
- GitHub Actions macOS runner 更新：macos-14 已退役，改用 macos-15（Apple Silicon）
  與 macos-15-intel（Intel）；打包矩陣 fail-fast 關閉，單一平台失敗不取消其他平台。
## 1.0.0 (2026-12-19)
- 同步引擎：雙向／鏡像／更新／自訂、時間大小／雜湊／大小比較、預覽分類、
  移動改名偵測、過濾器、版本保留還原、衝突副本、原子複製、傳後校驗。
- FTP/FTPS/SFTP(可選 paramiko)/WebDAV、站點管理、雙窗格、傳輸佇列續傳、
  速度限制、FileZilla/FreeFileSync 匯入。
- 保安：憑證保險庫、TLS 不降級、指紋釘選、XXE/命令注入/路徑穿越防護、
  大量刪除覆蓋與來源變空保護、審計雜湊鏈、緊急停止、零遙測。
- iPad：PWA WebApp（離線、檔案比較、WebDAV）＋桌面 iPad 控制台（配對權杖）。
- 一般／進階雙模式、繁簡英三語、字體三檔、高對比、專注模式。
- AI 助手可選（最多 5 槽，本地／免費優先）；廣告只做架構示範位，預設關閉。
