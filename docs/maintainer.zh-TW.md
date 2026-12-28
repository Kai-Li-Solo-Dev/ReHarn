# ReHarn Maintainer 操作手冊（Host-Agent Zero-API 模式，v0.6.0）

> [English](maintainer.md) | **繁體中文**

本手冊是 **Maintainer** 在宿主 AI 編碼代理（Antigravity、Claude Code、Cursor）內以零外部 API 端點方式操作 ReHarn 的逐步作業 SOP。  
請先閱讀 [`docs/agent-playbook.zh-TW.md`](agent-playbook.zh-TW.md) 以掌握不可妥協的角色規範。

> **目前 CLI 狀態（v0.6.0）**：全部 **14 個 CLI 指令**（6 個 All-API Porcelain + 8 個 Host-Agent Zero-LLM Plumbing：`reharn doctor`、`reharn init`、`reharn scan`、`reharn gate kp1|kp3|kp4`、`reharn packet --role ...`、`reharn record-audit`、`reharn export-patch`、`reharn report`）皆已上線。`scan` 支援 `--run-tests` 與 `--timeout <秒數 >= 5>`（由 `scan_plan_core` 自動分批與壓縮追蹤），`gate kp3`/`kp4` 預設強制驗收簽章收據、單檔 `--noconftest` 盲測隔離、執行前盲測 AST 檢查、零暗點阻擋與 KP0 `legacy_root` 雜湊完整性。
>
> **操作者分離（P9）**：`record-audit` 強制要求明確傳入 `--auditor-family` 與外部 `0o600` HMAC 金鑰（`--audit-key` / `REHARN_AUDIT_KEY_FILE`，`>= 32` bytes，且位於 repo/run-dir/overlay/target/venv 之外）。由於 HMAC 為對稱式且 `0o600` 擋不住同 UID 程序，金鑰必須由人類／CI 操作者保存於獨立 UID、獨立主機或 CI secret。Maintainer 開發期使用 `--allow-unverified-receipts`（明列 `UncheckedItem`、exit `1`）；正式簽章與綠燈 `gate kp3` / `gate kp4 --require-kp4-receipt`（綁定即時 `kp4.diff` SHA-256）由持有金鑰的人類／CI 執行。`--audit-key` 禁止與 `--allow-unsandboxed` 併用（`AUDIT_KEY_UNSANDBOXED_FORBIDDEN`）。

---

## 1. 事前檢查清單（啟動任何目標 Repo 前）

1. **與人類確認 5-Role 模型陣容（Step 0）**：
   - 記錄各角色：`restructure_agent`（KP1a）、`overall_auditor`（KP1c/KP4）、`architect`（KP2a）、`cold_auditor`（KP2b）、`code_builder`（KP3）。
   - 確認跨家族多樣性（Auditors != Builders）。
2. **準備乾淨的工作路徑（絕不修改 `legacy_root`！）**：
   - 唯讀基準：`benchmarks/repos/<repo>`（shallow clone；全程 `git status` 必須保持乾淨）。
   - 專用 venv：`benchmarks/.venvs/<repo>`，以**系統 Python** 建立：
     ```bash
     uv venv --seed --python /usr/bin/python3 benchmarks/.venvs/<repo>
     ```
     > **踩雷 #1**：務必加上 `--seed`（讓 KP4 `pip wheel` 發布閘門有 `pip` 可用，`reharn doctor --venv` 會以純唯讀方式檢查 `pip`），並鎖定 `--python /usr/bin/python3`（絕不要用 standalone `uv` CPython `~/.local/share/uv/...`，它在 `bwrap` 內可能 `execvp` 失敗）。
   - 執行目錄（已 gitignore）：`benchmarks/.runs/<repo>/`，結構如下：
     - `units/<unit_id>/{design.md, test_blind.py}`
     - `overlay/<relative/file.py>`（**僅放**重構後的 `.py` 檔——絕不放 `.pyc`、`__pycache__` 或 `.build_manifest.json`！）
     - `metadata/{.build_manifest.json, kp4.diff}`（一律放在 `overlay/` **外部**）
     - `target_<repo>/`（KP4 階段全新複製的 `legacy_root` + 套用 overlay）

---

## 2. 逐階段 SOP（KP0 -> KP4）

### KP0 — 靜態 Map-to-Env 與基準表面
- 對 `legacy_root` 執行 `reharn scan`（`parse_and_map`、`extract_static_env`、`extract_public_surface`）。
- 執行既有上游測試，建立社群回歸基準與 `HIT`/`DARK` 覆蓋圖。
  > **踩雷 #2（真實專案測試特性）**：部分上游專案使用非 `test_*.py` 檔名（如 `test/test.py`）、直接寫入 FD（與 `pytest` capture 衝突），或啟動互動式 `pexpect` PTY 導致在無 `/dev/pts` 的 `bwrap` 內逾時。請改用 `unittest` 或明確 `-k` 排除 PTY 測試並誠實標註 `PTY_SKIPPED`。
- 將 KP0 基準封存於 `metadata/surface_baseline.json`。

### KP1a — 零歷史 Scanner
- 派發零歷史 `restructure_agent`，僅提供唯讀 `legacy_root` 與 KP0 `surface_baseline.json`。
- 產出目標：`benchmarks/<repo>_reconstruction_map.md`（掃描報告，**尚未**成為鎖定的 `structure_map.md`）。

### KP1a -> KP1b — 三視角人類審閱（**Human Checkpoint H1**）
- **先停下來，此時還不要呼叫 `overall_auditor`。**
- 載入 [`skills/reharn-map-review/SKILL.md`](../skills/reharn-map-review/SKILL.md)，帶領人類檢視：
  1. 地圖在說什麼（結構與資料流）。
  2. 真正的安全/結構根因（含 over-cut / under-cut 檢查）。
  3. 不修 vs. 重構的實際後果與相容性衝擊。
- 與人類確認 `preserve` / `adapt` / `reconstruct` 裁切與**不可縮水的社群能力區邊界**。
- **取得人類明確 H1 核准後**，由 Maintainer 產出 `benchmarks/<repo>_structure_map.md` 並執行 `reharn gate kp1 --json` 驗證（`0` findings）。

### KP1c — `structure_map.md` 跨家族冷稽核
- 派發跨家族 `overall_auditor`（如 Claude Opus）以**唯讀模式**審查 `structure_map.md` 與唯讀 `legacy_root`。
- 明確指示外部 CLI 稽核者：*「Do NOT write or execute any scripts or shell commands; use ONLY read-only file reads.」*
- 必須取得明確 `VERDICT: PASS` 才可進入 KP2。

### KP2a & KP2b — 平行單元設計與冷稽核
- 為每個單元派發零歷史 `architect`（獨立單元可平行執行），產出 `units/<id>/{design.md, test_blind.py}`。
- 每個單元完成 KP2a 後，立刻送跨家族 `cold_auditor`（如 Claude Sonnet，唯讀模式）審查能力區相容性、安全完整性、靜態閘門可行性（`CC <= 6`、`nesting <= 3`、`lines <= 25`、`0 ast.IfExp`、載入純度、靜態 env）與盲測品質。
- 若 `VERDICT: BLOCK`：退回該單元 `architect` 修正並重審直到 `VERDICT: PASS`；若牽涉真實的**安全 vs. 相容性取捨**，暫停並提出 2–3 個明確選項請人類拍板（**Human Checkpoint H2**）。

### KP3 — 盲寫 Code Builder 與確定性單元驗證
- 為每個 KP2b `PASS` 的單元派發零歷史 `code_builder`：
  - **嚴格盲寫**：只給 `structure_map.md`、唯讀 legacy 單元檔與 `design.md`，**絕不**提及、連結或貼出 `test_blind.py`。
  - 產出：`benchmarks/.runs/<repo>/overlay/<unit.file>`。
- 確定性驗證：
  1. 清除 `overlay/` 內任何 `__pycache__`（**踩雷 #3**：`overlay/` 內有 `.pyc` 會直接 fail-closed，跑 Python 請一律帶 `-B`）。
  2. 跑靜態/環境/載入閘門：要求 `0` parse findings、`0` env findings、`0` load events、`0 ast.IfExp`，且所有函式在 `max_cc / max_nesting / max_lines` 內。
     > **踩雷 #4**：避免寫裸的 `if "KEY" in os.environ:`（會觸發 `ENV_DYNAMIC_KEY`），請改用 `val = os.environ.get("KEY")` + `if val is not None:`。
  3. 在暫存合併目錄（`legacy + overlay`）下用目標 venv 跑 `test_blind.py` 與對應上游測試。
  4. 失敗時只回報行為或閘門症狀給 `code_builder`（絕不洩漏盲測程式碼），絕不自己手改實作。

### KP4 — Overlay 套用、確定性閘門與最終 Diff 稽核
1. 確認 `overlay/` 內無 `__pycache__` 或 metadata 檔。
2. 執行 `reharn gate kp4` 與 `reharn export-patch`，產出 `metadata/.build_manifest.json` 與 `metadata/kp4.diff`。
3. 驗證全部確定性閘門：
   - `preserve_verified=True`（所有 `preserve` 檔 SHA-256 完全一致）。
   - 靜態 / 環境 / 載入閘門 `0` findings、`PublicSurface` 完全一致（`0` breaks）。
   - 以 **`pytest -q --import-mode=importlib`** 合跑全部盲測套件（**踩雷 #5**：每個單元都叫 `test_blind.py`，必加此參數）。
   - 上游社群測試套件全數通過。
   - `git -C <legacy_root> status --short` 為空。
4. 派發跨家族 `overall_auditor`（唯讀 diff 稽核）審查 `structure_map.md`、`metadata/kp4.diff` 與重構檔，取得 **`VERDICT: PASS`**（若 `BLOCK`，退回受影響單元修正並重跑全套閘門直到 `PASS`）。

---

## 3. 結案與收據封存（**Human Checkpoints H3 & H4**）

1. 將簽核版 diff 複製至 `benchmarks/patches/<repo>_<short_sha>_kp4.diff`。
2. 更新 `benchmarks/open_repo_targets.md`（狀態 `kp4_pass` 與確切收據數據）。
3. 執行 `legacy` vs. `target` 並排實測（正常用法與攻擊 payload 對照）。
4. 提出交付選項（**H4**：本機 commit、推送個人 fork、拆上游 PR，或挑選下一個目標 **H3**）。

---

## 4. 人類檢查點速查表（絕不自動越權決定）

| 檢查點 | 階段 | 由人類決定 |
|---|---|---|
| **H1** | KP1a -> KP1b | `preserve` vs `reconstruct` 裁切與不可縮水的合法能力區邊界。 |
| **H2** | KP1c / KP2b / KP4 | 真實的安全 vs. 相容性取捨（2–3 個明確選項）。 |
| **H3** | 佇列 | 下一個要重構哪個專案與哪些可達熱點。 |
| **H4** | KP4 後 | 本機加固版、個人 fork 分支、或上游 PR。 |

---

## 5. 角色派發速查（Host-Agent 模式）

- **Builder 家族（`restructure_agent`、`architect`、`code_builder`）**：使用全新的零歷史 subagent，絕不把 KP2a Architect 對話拿來做 KP3 Builder。
- **跨家族稽核者（`overall_auditor`、`cold_auditor`）**：透過外部跨家族 CLI 以無狀態唯讀模式執行（如 `claude -p --model <opus|sonnet> --tools "Read,Grep,Glob"`），並明確要求只做唯讀檢視。
- **`decisions.json`**：僅存在於 All-API 模式；在 Host-Agent 模式下，單純不要把對話歷史或決策日誌傳給冷稽核者即可。

*(確定性 Python 閘門範本見英文版 [`docs/maintainer.md`](maintainer.md#5-copy-pasteable-deterministic-gate-recipes-host-agent-mode) 第 5 節。)*
