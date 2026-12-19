# 雙向檔站 TwinPort Sync Pro v1.0.0

同步、備份、FTP 傳輸一站搞掂。類似 FreeFileSync + FileZilla，另加 iPad WebApp
同桌面 iPad 控制台。工作名，正式商標／域名／社交未查核。

## 三層點用
- **桌面版**（Windows／macOS／Linux）：完整同步（雙向／鏡像／更新／自訂）、
  FTP／FTPS／SFTP／WebDAV、版本保留、排程監察、報告。`python3 twinport.py`
- **WebApp PWA**（`webapp/`，iPad 優先）：加入主畫面、離線可用；檔案比較、
  雜湊、重複偵測、校驗清單、工作匯入匯出、WebDAV。瀏覽器不能直連
  FTP／FTPS／SFTP（誠實限制，見手冊）。
- **iPad 控制台**：桌面版開啟後，iPad 同一 Wi-Fi 配對，預覽／執行已儲存工作。
  `python3 twinport.py console --lan --jobs jobs.json`

## 保安要點
密碼預設只存工作階段；記住只可經 OS 憑證庫或主密碼加密保險庫，絕不明文存檔。
FTPS 驗證憑證不降級、SFTP 指紋變更硬停止、明文 FTP 警告、預覽先行、
版本保留、大量刪除／覆蓋保護、來源變空保護、審計雜湊鏈、零遙測。
詳見 SECURITY.md 與 docs/SECURITY_MODEL.md。

## 開發
- 測試：`python3 -m unittest discover -s tests` + `node --test tests/webapp.test.mjs`
- 一鍵流水線：`python3 scripts/automate.py`
- 文件：docs/zh-Hant、docs/zh-Hans、docs/en；產品比較 docs/PRODUCT_COMPARISON.md
