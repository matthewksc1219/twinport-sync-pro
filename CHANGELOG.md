# Changelog
## 1.1.1 (2026-12-19)
- 冇廣告版（Kenny 2026-12-19 定案）：移除桌面版同 WebApp 廣告示範位、ads_enabled/paid 設定同 ad_visible/adVisible 邏輯，唔賣廣告，全部功能開放任何人使用；舊設定檔殘留欄位自動忽略。
## 1.1.0 (2026-12-19)
- S3 相容雲端原生支援：標準庫 SigV4 簽名（零第三方依賴）、ListObjectsV2 分頁、
  上載／下載／刪除／改名（Copy）、Multipart 分段上載、傳後 ETag/大小校驗；
  本機↔S3 鏡像／更新／雙向計劃。本機 mock server 測試，真雲端未驗誠實標示。
  access/secret/session 只存工作階段或保險庫，匯出剔除；endpoint 預設 HTTPS。
- 區塊級 delta 本機複製：固定區塊雜湊比對，CoW clone 只寫變更區塊，
  全檔 SHA-256 校驗＋原子取代，中斷唔整爛目標；報告節省寫入量。
- 衝突處理中心：集中列出、逐項保留左／右／兩邊／較新者、批量規則、
  操作前預覽、Undo 紀錄（覆蓋前入版本保留）。
- 同步健康分＋預檢：可達性、空間、大量刪除／覆蓋、衝突、時鐘偏差、權限、
  明文協定，0-100 透明扣分，一般模式一句講清安唔安全執行。
- FTP/FTPS 伺服器能力探測：MLSD/REST/UTF8/TLS/SIZE/MDTM/HASH，唔支援誠實提示
  並自動降級（LIST、唔扮續傳）。
- WebApp：健康預檢清單、衝突處理引導、S3 設定匯入匯出（剔除 secret），
  iPad 優先、離線、三語。
- 三語字串 126→151 對齊；Python 測試 124→150、WebApp 20→26。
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
