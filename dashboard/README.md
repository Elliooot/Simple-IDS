# SimpleIDS 儀表板

讀取 SimpleIDS 的 JSON log（EVE 風格），在瀏覽器裡顯示告警時間軸、來源 IP 排行、規則命中排行、目的 port 排行和引擎統計圖表。

- **只讀 log**：不連結 libpcap，不需要 root，也不影響 SimpleIDS 的 seccomp／sandbox 和 `make test`。
- **沒有外部相依**：後端只用 Go 標準函式庫；前端是原生 JS + SVG，用 `embed` 打包進同一個執行檔，不需要 CDN，離線也能用。
- **介面約定**：log 格式定義在 [`docs/eve-schema.json`](../docs/eve-schema.json)。`make schema`（包含在 `make test` 裡）會檢查 SimpleIDS 對所有回歸 pcap 寫出的每一行都符合這份 schema。物件是封閉的（`additionalProperties: false`），所以 `output.c` 新增欄位卻沒有更新 schema，CI 就會失敗。

## 建置與執行

需要 Go 1.22 以上版本。

```sh
make dashboard                       # 產生 build/simpleids-dashboard
make dashboard-test                  # gofmt + go vet + go test -race

# 追蹤即時 log（預設路徑同 SimpleIDS 的 logs/ids.log），開 http://127.0.0.1:8080/
sudo ./SimpleIDS -i lo --stats-interval 10 &
./build/simpleids-dashboard

# 離線：先分析 pcap，再看結果
./SimpleIDS -r capture.pcap -l run.log -q --stats-interval 1
./build/simpleids-dashboard -log run.log -follow=false

# 或直接接 stdout
./SimpleIDS -r capture.pcap -l - -q | ./build/simpleids-dashboard -log -
```

| 選項 | 預設 | 說明 |
|---|---|---|
| `-log PATH` | `logs/ids.log` | 要讀的 log；`-` 代表 stdin |
| `-listen ADDR` | `127.0.0.1:8080` | 監聽位址 |
| `-follow` | `true` | 持續讀新寫入的行，並跟著 log 輪替 |
| `-rotated` | `true` | 啟動時先讀 `LOG.N` … `LOG.1`（SimpleIDS 的 `--log-max-files` 產生的舊檔） |
| `-poll D` | `1s` | 多久檢查一次新資料 |
| `-max-alerts N` | `200000` | 記憶體裡最多保留幾筆告警，超過時丟掉最舊的並計數 |
| `-max-stats N` | `50000` | 最多保留幾筆 stats 事件 |
| `-allow-host LIST` | | 額外允許的 `Host` 名稱（逗號分隔），例如透過 SSH tunnel 用別的名稱連線時 |

統計圖表需要 log 裡有 `event_type:"stats"`：執行 SimpleIDS 時要加 `--stats-interval S`，或送 `kill -USR1 <pid>`。

## 畫面

- **篩選列**：時間範圍（全部／15 分鐘／1 小時／6 小時／24 小時／7 天）、來源（特徵規則／異常偵測）、優先級。點排行榜上的來源 IP 或規則可以下鑽，篩選條件會顯示成可移除的標籤。所有篩選都記在網址的 `#` 後面，可以直接分享連結。時間範圍是相對於 **log 裡最新一筆事件**，而不是現在的時間，所以分析幾年前的 pcap 也能正常篩選。
- **摘要**：告警數（特徵／異常）、P1 告警、不同來源 IP 數、命中規則數，以及最新一筆 stats 的封包數、丟包率（只有即時擷取才有）、RSS 高峰。
- **告警時間軸**：依優先級堆疊的長條圖，會自動挑選間隔，讓整個範圍不超過 120 格。
- **引擎統計**：pps、Mbit/s、活躍 flow、記憶體（重組 buffer 與 RSS 高峰）。有 `--measure-latency` 時另外顯示每封包延遲，即時擷取時另外顯示丟包率。每張圖各自一個 y 軸，不做雙軸圖。
- **最近的告警**：點一列可以展開，看 payload、分類、flow id。
- 時間軸和統計圖都有「表格」檢視；畫面會跟著系統切換淺色／深色模式。

## API

全部都是 `GET`，回傳 JSON。時間格式是 RFC 3339。

| 端點 | 參數 |
|---|---|
| `/api/overview` | 篩選參數，加上 `top`（1–100，預設 10）、`recent`（0–500，預設 50） |
| `/api/alerts` | 篩選參數，加上 `offset`、`limit`（1–1000，預設 100）；結果由新到舊排列 |
| `/api/stats` | `from`、`to`、`window`、`points`（2–5000，降取樣後的點數上限，預設 400） |
| `/api/status` | 讀取進度：已讀的檔案、offset、輪替次數、無效行數 |

篩選參數：`from`、`to`、`window`（例如 `15m`、`24h`，代表最新事件之前的這段時間）、`src`、`dest`、`sid`、`source`（`signature`／`anomaly`）、`priority`（`4` 代表 P4 以上）。

## 安全設計

log 裡的 payload 是攻擊者送來的內容，`msg`、IP 也可能被間接影響，所以：

- 前端只用 `textContent` 和 text node 放入資料，不使用 `innerHTML`。另外加上嚴格的 CSP（`script-src 'self'`，不允許 inline script）、`X-Frame-Options: DENY`、`nosniff`；JSON 回應會把 `<`、`>` 跳脫成 `<`、`>`。
- 預設只監聽 loopback，並檢查 `Host` header，防止 DNS rebinding 讓惡意網頁讀取告警資料。如果改成監聽其他位址，就不檢查 `Host`，因為那是使用者自己決定要對外開放。這個 dashboard 沒有登入機制，要開放給別人用時，請放在有驗證的 reverse proxy 後面，或改用 SSH tunnel。
- 只接受 `GET`／`HEAD`；HTTP server 有 header／讀寫逾時與大小上限。
- 解析 log 時，單行上限 64 KiB，超過就略過並計數；字串截到 4 KiB；1970 年以前的時間戳會被拒絕；告警和 stats 都存在固定容量的 ring buffer 裡，記憶體用量有上限。
- `FuzzParseLine`（Go 原生 fuzzing）會把任意輸入送進 parser 和所有彙總函式，CI 每次跑 30 秒：`go test -run '^$' -fuzz FuzzParseLine -fuzztime 60s .`。

## 測試資料

`testdata/sample.log` 是 SimpleIDS 對 5 個回歸 pcap 的真實輸出（226 筆告警、24 筆 stats）。`make schema` 會驗證這份檔案，`TestParseFixture` 會核對事件數量。log 格式改變時，用 `make dashboard-fixture` 重新產生；如果事件數量改變，要同時更新 `TestParseFixture`。
