# CMAA Dynamic Sandbox Cloud Adapter (`ops/dynamic-sandbox`)

本目錄為 **CMAA 平台端專屬的動態沙箱 Cloud Adapter**，透過固定介面（Seam）與實驗室的動態分析引擎（`android-detection-system`）解耦。

---

## 一、架構設計（Deep Module & Seam Separation）

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Core Engine Module（實驗室維護：android-detection-system）           │
│  Frida/ + APIMonitor-beta/ + pdf-generator/                          │
│                                                                      │
│  對外 Interface（固定契約）:                                          │
│   1. POST /upload  （libmagic 內容辨識支援 application/vnd.android.package-archive）│
│   2. WS   /ws      （Start / auto / tauto）                          │
│   3. GET  /result?format=json                                        │
│   4. Product_PDF(payload)                                            │
└──────────────────┬───────────────────────────────┬───────────────────┘
                   │ (Seam)                        │ (Seam)
      ┌────────────▼────────────┐     ┌────────────▼────────────┐
      │   Lab Adapter（實驗室）  │     │ Cloud Adapter（本目錄）  │
      │  - docker-compose.yml   │     │ - start_all.sh          │
      │  - 留存 var/jobs 紀錄    │     │ - wrapper.py            │
      │  - 綁 127.0.0.1          │     │ - service_process.py    │
      └─────────────────────────┘     └─────────────────────────┘
```

### 為什麼這樣設計？
1. **互不干擾（Locality）**：實驗室可自由調整本機的 `docker-compose.yml`、保留分析紀錄或本機測試環境；平台端獨立維護 EC2 冷啟動、IMDS 隔離、跨機網路與自動清理，更新引擎時不會再覆蓋壞雲端啟動層。
2. **無狀態冷啟動（Stateless EC2）**：
   - `start_all.sh` 預設 `WRAPPER_CLEANUP=1`（分析完自動 `pm clear` / `pm uninstall` 目標 App），且每次開機自動清空殘留的 `var/jobs/*` 與 `Frida/web_upload/*.apk`，避免 19 GB EBS 爆滿或殘留前人 APK。
   - `adb root` 容錯重連（`timeout 10 ... || true` + 重試迴圈），避免 TCP `adbd` 重啟中斷開機。
   - `service_process.py` 啟動時清除過期 `.pid.json`，避免 EC2 重開機 PID 重用卡死。
3. **跨機與相容性契約**：
   - `wrapper.py` 預設綁定 `0.0.0.0:5002`（由 `WRAPPER_BIND` 控制），供 `cmaa-server` 內網呼叫。
   - 自動偵測 `websockets.connect` 支援 `additional_headers`（`websockets >= 14`）或 `extra_headers`。
   - 平台端 [sandboxAdapter.ts](../../server/services/sandboxAdapter.ts) 輪詢 `/job_status/<id>` 遇到 HTTP `500` 時直接解析 JSON 錯誤原因並 fail-fast，不再無效重試 10 分鐘。

---

## 二、檔案說明

| 檔案 | 對應 EC2 路徑（零覆蓋平行目錄） | 用途 |
|---|---|---|
| `start_all.sh` | `/home/ubuntu/cmaa-dynamic-adapter/start_all.sh` | EC2 冷啟動腳本（透過 `ENGINE_DIR` 指向唯讀引擎目錄，不覆蓋任何上游檔案） |
| `wrapper.py` | `/home/ubuntu/cmaa-dynamic-adapter/wrapper.py` | 雲端 HTTP 非同步包裝層（`:5002`，`/health`、`/analyze_dynamic?async=true`、`/job_status/<id>`） |
| `service_process.py` | `/home/ubuntu/cmaa-dynamic-adapter/service_process.py` | 受管背景行程啟動器（啟動時自動清理過期 `.pid.json`） |
| `deploy_dynamic_sandbox.sh` | 本機執行部署 | 預檢（契約/行為測試 + 語法檢查）→ EC2 備份 → 雙目錄同步 → `--check` → `/health` 驗證 → 失敗自動回滾 |
| `cmaa-dynamic.env.example` | `/etc/cmaa-dynamic.env` | EC2 systemd `EnvironmentFile` 範本（含 `ENGINE_DIR=/home/ubuntu/android-detection-system`） |

---

## 三、使用方法（Zero-Overlay 平行目錄部署流程）

### 1. 首次在 EC2 設定環境變數與 Systemd
將 `cmaa-dynamic.env.example` 複製為 `/etc/cmaa-dynamic.env`（確認 `ENGINE_DIR` 指向唯讀引擎目錄），並確認 `/etc/systemd/system/cmaa-sandbox.service` 包含：
```ini
[Service]
Type=oneshot
RemainAfterExit=yes
User=ubuntu
EnvironmentFile=/etc/cmaa-dynamic.env
ExecStart=/bin/bash /home/ubuntu/cmaa-dynamic-adapter/start_all.sh
```

### 2. 更新動態分析引擎或 Cloud Adapter 時
核心引擎目錄（`/home/ubuntu/android-detection-system`）維持完全唯讀，可直接 `git pull --ff-only`，不覆蓋任何檔案：
1. 本機執行預檢（測試 + 語法檢查）：
   ```bash
   bash ops/dynamic-sandbox/deploy_dynamic_sandbox.sh --check-only
   ```
2. 執行自動化部署（含 EC2 備份、雙目錄同步、`--check` 預檢、重啟、`http://172.31.22.42:5002/health` 驗證與失敗自動回滾）：
   ```bash
   EC2_SSH_TARGET=ubuntu@<EC2_HOST> bash ops/dynamic-sandbox/deploy_dynamic_sandbox.sh
   ```
