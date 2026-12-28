# ReHarn 0.6.0

> [English](README.md) | **繁體中文**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Fail-closed 手術式 Clean-Room 重構 Harness**，由 **Map-to-Env** 與 **Zone + pytest/unittest** 驅動。

**你掌握地圖與能力邊界；隔離的 AI 角色負責重建與驗證程式碼。**  
ReHarn 專為開發者修補與加固既有專案而設計：它會掃描真實開源 Python 專案（`legacy_root` 全程 100% 唯讀），找出看不見的安全與結構熱點，鎖定手術式的 `preserve` / `adapt` / `reconstruct` 裁切計畫，並透過確定性的 KP0–KP4 閘門驅動零歷史、跨家族的 AI 角色完成重建。

---

## 已驗證成果

- **ReHarn `0.6.0` 前置掃描規劃（`scan_plan_core`）、精簡 Zone 追蹤、操作者分離 HMAC 收據保管與 `local_gates` 拆分自我升級** — 以 ReHarn 重構自身（`4b28b69` → `0.6.0`，29 單元：14 個 `preserve` 單元 / 21 檔 SHA-256 完全一致，10 個 `adapt` 單元 + 5 個全新單元：`scan_plan_core`、`local_sandbox`、`local_receipts`、`local_scan`、`local_gate_stages`），將 2,725 行的 `local_gates.py` 拆分為 5 個高內聚模組（0 破壞性變更），新增純 stdlib `scan_plan_core` 做大專案批次掃描與高風險測試隔離、共設計 Python 3.11+ `co_qualname` + `first_lineno` 函式 ID（含 `@property`／條件式定義消歧與 `@overload` 略過）配整數索引 O(1) `compact_hits` 追蹤與 4 MiB 保 hit 壓縮、將 P7 逾時 flush 移入 Parent Supervisor（`select` 期限 + fork-safe 無鎖 `SIGTERM` `os._exit(124)`）、全面隔離沙箱 `HOME`（`bwrap` `/home/sandbox` 與重設 `0o700` `.reharn_home`）、強制 P9 操作者分離 canonical-JSON HMAC-SHA256 稽核收據保管（外部 `0o600` 金鑰 `O_NOFOLLOW` + `fstat`、必填 `--auditor-family`、`AUDIT_KEY_UNSANDBOXED_FORBIDDEN`、`gate kp4 --require-kp4-receipt` 綁定即時 `kp4.diff` SHA-256、全面封鎖 overlay/surface_tests symlink）、強化 P10 `doctor` 沙箱 PATH `python3` 與 `pip` `BLOCKING` 檢查、CI 啟用 Linux `bubblewrap` 完整 E2E，並達成 **全 29 單元 `0 dark`（`1,153/1,153` hit）**。**`641` 項盲測 + `242` 子測試全過**、**`3/3` 真實 `bwrap` E2E 通過**、**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核自我升級補丁：[`benchmarks/patches/reharn_self_4b28b69_kp4.diff`](benchmarks/patches/reharn_self_4b28b69_kp4.diff)
- **ReHarn `0.5.0` Core vs. Supply 四介面重構與防偽造加固自我升級** — 以 ReHarn 重構自身（`c70e12a` → `0.5.0`，24 單元：10 個 `preserve` 單元 / 17 檔 SHA-256 完全一致，13 個 `adapt` 單元 + 1 個全新 `py_toolchain` 單元），將原本混雜的 `LanguageAdapter` 拆分為 4 個語言無關 Supply Port（`LanguageAdapter`、`TestSupply`、`ToolchainSupply`、`SandboxDriver`），導入雙行程 Parent Supervisor（父行程獨占 `nonce` + FD-3、`PR_SET_DUMPABLE=0`、防死鎖 framed pipe）、無條件 `FORBIDDEN_PROBE_TAMPER` 封鎖、排除 docstring 行數 + `--doctest-modules` 探索 + `verify_test_count_preserved` 防測試數退化、單檔 `--noconftest` 盲測隔離、純唯讀 `doctor --venv` `pip` 檢查，以及 Host-Agent 收據保管閘門（第 14 個 CLI 指令 `reharn record-audit`、`LEGACY_ROOT_MUTATED` KP0 雜湊比對、零暗點阻擋）。**`538` 項盲測 + `240` 子測試全過**、**`3/3` 真實 `bwrap` E2E 通過**、**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核自我升級補丁：[`benchmarks/patches/reharn_self_c70e12a_kp4.diff`](benchmarks/patches/reharn_self_c70e12a_kp4.diff)
- **ReHarn `0.4.4` Host-Agent 沙盒保管與雙層掃描自我升級** — 以 ReHarn 重構自身（`d3bb949` → `0.4.4`，23 單元：14 個 `preserve` 單元 / 21 檔 SHA-256 完全一致，9 個 `adapt` 單元），將 Host-Agent `scan`/`gate kp3`/`gate kp4` 全數接入 OS `bwrap`/`seatbelt` + Zone FD-3（預設 fail-closed）、加入完整 Map-to-Env 熱點與 `scan --unit <id>`、原生 Anthropic `/v1/messages` 支援與 `reharn --help`。**`426` 項盲測 + `89` 子測試全過**、**`3/3` 真實 `bwrap` E2E 通過**、**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核自我升級補丁：[`benchmarks/patches/reharn_self_d3bb949_kp4.diff`](benchmarks/patches/reharn_self_d3bb949_kp4.diff)
- **`lexiforest/curl_cffi`（`0.18.0b1` @ `2002eb0`，Scale 2）** — 3 單元手術式安全重構（`cookies.py`、`cache.py`、`utils.py`；將 480 行 `CC=115` 的 `set_curl_options()` 拆解至 `CC <= 6`、`lines <= 25`），**25/28 檔（89.3%）`preserve` 位元組完全一致**、`0` PublicSurface 破壞、**`129` 項盲測全過**、**`462` 項上游社群 pytest 全過**（`296` 核心測試 + `166` async/impersonate/upload，零回歸），**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核補丁：[`benchmarks/patches/curl_cffi_2002eb0_kp4.diff`](benchmarks/patches/curl_cffi_2002eb0_kp4.diff)
- **`jaraco/jaraco.context`（`v6.0.1` @ `088151e`，CVE-2026-23949）** — 單單元安全重構（`jaraco/context/__init__.py`），封死 Zip Slip 路徑穿越（`foo/../../pwned.txt`、`foo//etc/passwd`、`served/link -> ..` 實測從 `ALLOWED` 翻轉為 `BLOCKED`），`CC <= 5`、`nesting <= 3`、`lines <= 16`、`0` load events、**`63` 項盲測全過**，**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核補丁：[`benchmarks/patches/jaraco.context_v6.0.1_088151e_kp4.diff`](benchmarks/patches/jaraco.context_v6.0.1_088151e_kp4.diff)
- **ReHarn `0.4.3` Scale-2 加固與零豁免金鑰保管自我升級** — 以 ReHarn 重構自身（`3fd6c42` → `0.4.3`，23 單元：14 個 `preserve` 單元 / 21 檔 SHA-256 完全一致，9 個 `adapt` 單元：`map_core`、`map_to_env_core`、`py_static`、`py_zone_probe`、`room_driver`、`repo_io`、`model_gateway`、`local_gates`、`host_ops`），移除 `room_driver` 動態環境變數豁免（零 `"*"`）、加入 `model_gateway` `0o700`/`0o600` 金鑰保管，並修復 >64KB FD-3 pipe deadlock、`src/`-layout `PYTHONPATH`、PEP 263 解碼與 `os.environ.*` AST 繞過。**`368` 項盲測 + `86` 子測試全過**、**`3/3` 真實 `bwrap` E2E 通過**、**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核自我升級補丁：[`benchmarks/patches/reharn_self_3fd6c42_kp4.diff`](benchmarks/patches/reharn_self_3fd6c42_kp4.diff)
- **`pypa/wheel`（最新 `main` @ `f5ccd6d`）** — 4 單元手術式安全重構（`wheelfile.py`、`unpack.py`、`pack.py`、`tags.py`），**11/11 `preserve` 檔位元組完全一致**、`0` 公開介面/CLI 破壞、全單元 `CC <= 6` / `nesting <= 3` / `lines <= 25` / `0` load events、**`147` 項盲測全過**、**`75` 項上游 pytest 全過**，**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核補丁：[`benchmarks/patches/wheel_f5ccd6d_kp4.diff`](benchmarks/patches/wheel_f5ccd6d_kp4.diff)
- **`kislyuk/argcomplete`（最新 `main` @ `b3d7e03`）** — 4 單元手術式安全重構（`_check_module.py`、`shell_integration.py`、`_check_console_script.py`、`activate_global_python_argcomplete.py`），**11/11 `preserve` 檔位元組完全一致**、`0` PublicSurface 破壞、全單元 `CC <= 5` / `nesting <= 2` / `lines <= 18` / `0` load events、**`124` 項盲測 + `149` 子測試全過**、**`79` 項上游 unittest 通過**，**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核補丁：[`benchmarks/patches/argcomplete_b3d7e03_kp4.diff`](benchmarks/patches/argcomplete_b3d7e03_kp4.diff)
  - 完整掃描總帳與指標：[`benchmarks/open_repo_targets.md`](benchmarks/open_repo_targets.md)
- **ReHarn `0.4.2` 自我升級與驗證** — 以 ReHarn 重構自身（`b6374d4` → `0.4.2`，23 單元：18 個 `preserve` 單元 SHA-256 完全一致，3 個 `adapt` + 2 個全新 Zero-LLM Plumbing 單元 `local_gates` 與 `host_ops`），交付完整 **C1–C6 Host-Agent CLI 指令**（`doctor`、`init`、`scan`、`gate kp1|kp3|kp4`、`packet`、`export-patch`、`report`），**`303` 項盲測 + `61` 子測試全過**、**`3/3` 真實 `bwrap` E2E 通過**，**Claude Opus KP1c & KP4 `VERDICT: PASS`**。
  - 簽核自我升級補丁：[`benchmarks/patches/reharn_self_b6374d4_kp4.diff`](benchmarks/patches/reharn_self_b6374d4_kp4.diff)

---

## 2 種執行模式

1. **Host-Agent（Zero-API）模式** *（在 Antigravity / Claude Code / Cursor 內的主要工作流）*
   - Maintainer 留在主對話與人類協作：先請人類確認 5-Role 模型陣容，再為每個階段派出零歷史的獨立 subagent / CLI，並透過 ReHarn 確定性的 `core/` 與 `bwrap` 閘門把關每一次交接。
   - 完整操作手冊見 [`docs/maintainer.zh-TW.md`](docs/maintainer.zh-TW.md)。
2. **All-API / 自動化模式**
   - 在獨立於目標 repo 外的 `reharn.toml`（範本：[`reharn.toml.example`](reharn.toml.example)）設定端點與 `room_driver`，透過 `REHARN_CONFIG=/path/to/reharn.toml` 傳入，確保 `legacy_root` 絕不被修改。

---

## 人類 vs. AI 分工邊界

- **人類負責（H1–H4）**：
  - **H1（KP1b 地圖裁切）**：核准 `preserve` vs `reconstruct` 邊界，並鎖定「絕不可縮水」的合法能力區。
  - **H2（安全與相容性取捨）**：針對稽核揭露的真實邊角取捨做出拍板。
  - **H3（目標與風險排序）**：決定下一個要重構哪個專案、以及哪些熱點具有實戰可達性。
  - **H4（交付方式）**：決定簽核後的補丁留作本機加固版、推上個人 fork，或拆分送交上游 PR。
- **ReHarn 與隔離角色負責**：
  - 確定性的靜態 / 環境變數 / 載入純度 / 公開介面 / `preserve` 雜湊閘門、`bwrap` 沙盒隔離、盲測執行（KP3 Code Builder 絕不見 `test_blind.py`），以及跨家族冷稽核（KP1c / KP2b / KP4）。

---

## 快速開始

```bash
# 1. 從 PyPI 安裝（或從原始碼安裝：pip install -e ".[dev]"）
pip install reharn

# 2. 檢查安裝與沙箱就緒（需有含 pip 的 venv）
reharn --help
reharn doctor --venv /path/to/venv --json

# 3. 驗證 ReHarn 自身盲測（從原始碼目錄執行）
pytest -q --import-mode=importlib units/*/test_blind.py

# 4. 產生 host-only 組態檔（API 模式）或依 docs/maintainer.zh-TW.md 執行（Host-Agent 模式）
reharn init --mode api --output /tmp/reharn.toml
```

---

## 文件導覽

| 文件 | 讀者 | 用途 |
|---|---|---|
| [**AI Agent Playbook**](docs/agent-playbook.zh-TW.md)（[EN](docs/agent-playbook.md)） | **所有 AI Agent（必讀）** | 不可妥協的角色邊界、盲寫規則、KP0–KP4 契約、退件規則。 |
| [**Maintainer 操作手冊**](docs/maintainer.zh-TW.md)（[EN](docs/maintainer.md)） | **Host-Agent Maintainer** | KP0–KP4 逐步操作 SOP、人類檢查點 H1–H4、實戰踩雷筆記。 |
| [**Map Review Skill**](skills/reharn-map-review/SKILL.md) | **Maintainer（KP1a -> KP1b）** | 鎖定 `structure_map.md` 前的三視角審閱流程（地圖訊號、根因、後果評估）。 |
| [**架構與 29 單元契約**](structure_map.md) | **貢獻者 / 稽核者** | ReHarn 自身的 Core / 4-Port Supply Adapters / Porcelain + Plumbing Units 架構與不變量。 |
| [**驗收標準**](acceptance.md) | **稽核者** | KP0–KP4 通過與阻擋的驗收定義。 |
| [**實戰紀錄與 CLI 佇列**](benchmarks/open_repo_targets.md) | **人類與 Maintainer** | 真實開源專案掃描總帳、簽核收據與 CLI C1–C6 進度。 |

---

## 授權條款（License）

- **ReHarn** 採用 **[Apache License 2.0](LICENSE)** 開源授權，供所有開發者自由稽核、手術式修補與加固既有程式碼庫。
- **配套生態系**：若需要從零創造與長期工程治理，請參閱 **[Zhiyi](https://github.com/Kai-Li-Solo-Dev/Zhiyi)**。
