# ReHarn AI Agent Playbook (v0.6.0)

> [English](agent-playbook.md) | **繁體中文**

**以 AI Agent 身分操作 ReHarn 前，請先完整閱讀本頁。**  
若需要 Host-Agent 模式的逐步執行指令與實戰踩雷清單，請一併閱讀 [`docs/maintainer.zh-TW.md`](maintainer.zh-TW.md)。

ReHarn 是一個 fail-closed 的手術式 Clean-Room 重構 Harness。每一輪執行都嚴格沿著 **KP0 -> KP1a -> KP1b -> KP1c -> KP2a -> KP2b -> KP3 -> KP4** 推進，具備隔離角色、確定性閘門與「零靜默降級」原則。

---

## 1. Step 0：確認 5-Role 模型陣容（強制）

在掃描或派發任何角色之前，Maintainer **必須**與人類確認 5-Role 模型陣容（或確認已寫入 `reharn.toml`）：

| 角色 | 階段 | 模型家族要求 | 可看內容 | 絕對不可看 |
|---|---|---|---|---|
| **Scanner** (`restructure_agent`) | KP1a | Builder 家族 | `legacy_root`（唯讀）、KP0 `SurfaceBaseline` | — |
| **Overall Auditor** (`overall_auditor`) | KP1c、KP4 | **跨家族**（須不同於 Builder/Architect） | `structure_map.md`（KP1c）；`kp4.diff` + 目標檔（KP4） | `decisions.json`（API 模式紀錄） |
| **Architect** (`architect`) | KP2a | Builder 家族 | `structure_map.md`、legacy 單元檔 | — |
| **Cold Auditor** (`cold_auditor`) | KP2b | **跨家族** | `structure_map.md`、legacy 單元、`design.md`、`test_blind.py` | `decisions.json`（API 模式紀錄） |
| **Code Builder** (`code_builder`) | KP3 | Builder 家族 | `structure_map.md`、legacy 單元、`design.md` | **`test_blind.py`**、原始 probe stdout/stderr |

- **禁止靜默降級（No Silent Fallback）**：若設定的模型失敗（驗證、配額、網路），**立刻停止並回報錯誤給人類**，絕對不可偷偷改用其他模型。

---

## 2. Maintainer 規則（允許閱讀，嚴禁越權代工）

- **Maintainer 留在主對話與人類協作。**
- **允許**：
  - 閱讀任何專案檔案、`SurfaceBaseline`、`reconstruction_map.md`、`structure_map.md`、`design.md`、`test_blind.py`、`AuditReport`、`HumanCard` 與 CLI 收據，以檢視、診斷並向人類說明結果。
  - 執行 ReHarn 確定性閘門、測試與 14 個 CLI 指令（包含 `reharn doctor`、`reharn scan`、`reharn packet`、`reharn record-audit`、`reharn gate kp1|kp3|kp4`、`reharn export-patch`、`reharn report`；`gate kp3`/`kp4` 預設強制驗收 KP1c/KP2b 跨家族稽核收據與 `legacy_root` 雜湊完整性），並如實回報確切 exit code 與 findings。
  - 帶領人類完成 KP1a -> KP1b 三視角審閱，並**僅在取得明確 H1 人類核准後**產出/更新 `structure_map.md`。
  - 派發零歷史的隔離角色，並在角色間轉送退件（bounce）回饋。
- **嚴格禁止（絕不代做其他角色的工作）**：
  - **絕不**手寫 `reconstruction_map.md`（由 KP1a `restructure_agent` 負責）。
  - **絕不**手寫 `design.md` 或 `test_blind.py`（由 KP2a `architect` 負責）。
  - **絕不**手寫或修改目標 `.py` 單元實作（由 KP3 盲寫 `code_builder` 負責）——連改 1 行都不行！
  - **絕不**跳過 KP1a -> KP1b 三視角審閱，或代替人類自簽 KP1b。
  - **絕不**偽造 KP1c / KP2b / KP4 稽核結論。
  - **絕不**在任何情況下修改 `legacy_root`。

> **核心原則**：Playbook **不會**禁止 Maintainer 閱讀內部產物；它禁止的是 Maintainer 越權代做隔離角色的工作。

---

## 3. KP0 -> KP4 管線與強制審閱閘門

| 階段 | 執行者 | 閘門與產物 |
|---|---|---|
| **KP0** | 系統 | 對 legacy 執行 `Map-to-Env` + `Zone` -> 封存 `SurfaceBaseline` + `public_inventory.json`。 |
| **KP1a** | `restructure_agent`（零歷史） | 產出 `reconstruction_map.md`（掃描報告——**尚未**成為鎖定的 `structure_map.md`）。 |
| **KP1a -> KP1b 審閱** | **Maintainer + 人類** | **強制**：載入 [`skills/reharn-map-review/SKILL.md`](../skills/reharn-map-review/SKILL.md)，提出三視角簡報（地圖訊號、根因、後果評估），切分 `preserve` / `adapt` / `reconstruct` 並鎖定能力區邊界（**Human Checkpoint H1**）。取得人類核准後，才由 Maintainer 升級為 `structure_map.md`。 |
| **KP1c** | `overall_auditor`（跨家族） | 冷稽核鎖定的 `structure_map.md`（須取得 `VERDICT: PASS` 才能進入 KP2）。 |
| **KP2a** | `architect`（零歷史，逐單元） | 撰寫 `units/<id>/design.md` + `units/<id>/test_blind.py`。 |
| **KP2b** | `cold_auditor`（跨家族，逐單元） | 稽核 `design.md` + `test_blind.py`（須取得 `VERDICT: PASS` 才能進入 KP3）。 |
| **KP3** | 盲寫 `code_builder`（對 `test_blind.py` 100% 盲目） | 寫入替代檔至 `overlay/<unit.file>`，由 ReHarn 靜態/環境/載入閘門與合併後 `test_blind.py` 驗證。 |
| **KP4** | 系統 + `overall_auditor`（跨家族） | 將封存的 `overlay/` 套用到全新 `legacy_root` 副本 -> `target_repo`；驗證全部確定性閘門（`preserve` SHA-256、靜態/環境/載入、`PublicSurface`、盲測套件、上游測試、`legacy_root` 乾淨）-> `overall_auditor` 最終 diff 稽核 `VERDICT: PASS`。 |

---

## 4. 退件規則（絕不直接手補）

- **KP1c `BLOCK`**：若影響範圍或能力區，與人類討論（**H2**），經人類核准後更新 `structure_map.md`，再重送 `overall_auditor`。
- **KP2b `BLOCK`**：將確切 findings 退回該單元的 `architect` 修正 `design.md` / `test_blind.py`，再重送 `cold_auditor` 直到 `VERDICT: PASS`。
- **KP3 閘門或盲測失敗**：
  - 診斷根因（靜態/環境違規、真實實作 bug、Python stdlib 版本差異，或盲測本身有誤）。
  - 程式碼/靜態問題退回 `code_builder`（**絕不洩漏 `test_blind.py` 內容**，僅描述行為或閘門失敗現象）。
  - 盲測本身有誤則退回 `architect`（若變更規格須重驗 KP2b）。
- **KP4 `BLOCK`**：將阻擋項退回受影響單元的 `architect`（測試/設計）與 `code_builder`（實作），重跑全部 KP4 確定性閘門，並重送 `kp4.diff` 給 `overall_auditor` 直到 `VERDICT: PASS`。

---

## 5. 不可覆寫的系統保證

1. **跨模型多樣性**：`overall_auditor` 與 `cold_auditor` 必須使用不同於 `restructure_agent` / `architect` / `code_builder` 的模型家族。
2. **Host-Only `reharn.toml`**：`reharn.toml` 只管端點、`room_driver`、`target_venv`、`network_mode` 與預算——絕不放 `TargetPolicy` 或 `[repo_cut]`（只屬於 `structure_map.md`）。
3. **收據制回報（Receipt-Only Reporting）**：只回報實際跑過的指令 exit code、閘門 findings、測試通過數與稽核結論，絕不未跑先喊過。
