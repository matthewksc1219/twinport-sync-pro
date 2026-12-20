# 雙向檔站 TwinPort Sync Pro v1.1.1

冇廣告版、免費、任何人都可以用。
无广告版、免费、任何人都可以使用。
Ad-free and free for everyone to use.

同步、備份、FTP 傳輸一站搞掂。類似 FreeFileSync + FileZilla，另加 iPad WebApp
同桌面 iPad 控制台。工作名，正式商標／域名／社交未查核。

## 三層點用
- **桌面版**（Windows／macOS／Linux）：完整同步（雙向／鏡像／更新／自訂）、
  FTP／FTPS／SFTP／WebDAV／S3 相容雲端、版本保留、排程監察、報告。
  `python3 twinport.py`
- **v1.1.0 加強**：S3 原生支援（標準庫 SigV4、Multipart 分段、ETag 校驗，
  本機↔S3 鏡像／更新；真雲端未驗，請先用細檔測試）、區塊級 delta
  （大檔只寫變更區塊＋SHA-256 校驗＋原子取代）、衝突處理中心
  （逐項保留左／右／兩邊／較新者、批量規則、Undo）、同步健康分預檢
  （0-100 透明扣分，一般模式一句講清安唔安全）、FTP 伺服器能力探測
  （MLSD/REST/UTF8/TLS，唔支援誠實降級）。CLI：`twinport.py health 左 右`、
  `twinport.py ftp probe ftps://user@host/`、S3 用 `s3://bucket/前綴`
  （憑證經環境變數 AWS_ACCESS_KEY_ID／AWS_SECRET_ACCESS_KEY，禁止放 URL）。
- **WebApp PWA**（`webapp/`，iPad 優先）：加入主畫面、離線可用；檔案比較、
  雜湊、重複偵測、校驗清單、健康預檢、衝突引導、S3 設定匯入匯出（剔除 secret）、WebDAV。瀏覽器不能直連
  FTP／FTPS／SFTP（誠實限制，見手冊）。
- **iPad 控制台**：桌面版開啟後，iPad 同一 Wi-Fi 配對，預覽／執行已儲存工作。
  `python3 twinport.py console --lan --jobs jobs.json`

## 保安要點
密碼預設只存工作階段；記住只可經 OS 憑證庫或主密碼加密保險庫，絕不明文存檔。
FTPS 驗證憑證不降級、SFTP 指紋變更硬停止、明文 FTP 警告、預覽先行、
版本保留、大量刪除／覆蓋保護、來源變空保護、審計雜湊鏈、零遙測。
S3 access/secret 只存工作階段或保險庫，匯出剔除；endpoint 預設 HTTPS，HTTP 警告。
詳見 SECURITY.md 與 docs/SECURITY_MODEL.md。

## 開發
- 測試：`python3 -m unittest discover -s tests` + `node --test tests/webapp.test.mjs`
- 一鍵流水線：`python3 scripts/automate.py`
- 文件：docs/zh-Hant、docs/zh-Hans、docs/en；產品比較 docs/PRODUCT_COMPARISON.md

## 授權

MIT License 開源，冇廣告版、免費、任何人都可以用。見 [LICENSE](LICENSE)。
