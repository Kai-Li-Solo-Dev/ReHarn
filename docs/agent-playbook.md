# ReHarn AI Agent Playbook (v0.6.0)

> **English** | [繁體中文](agent-playbook.zh-TW.md)

**Read this page first before operating ReHarn as an AI Agent.**  
For step-by-step Host-Agent execution commands and real-world gotchas, also read [`docs/maintainer.md`](maintainer.md).

ReHarn is a fail-closed surgical Clean-Room reconstruction harness. Every run moves strictly through **KP0 -> KP1a -> KP1b -> KP1c -> KP2a -> KP2b -> KP3 -> KP4** with isolated roles, deterministic gates, and zero silent fallbacks.

---

## 1. Step 0: Confirm the 5-Role Model Lineup (Mandatory)

Before scanning or dispatching any role, the Maintainer **MUST** confirm the 5-role lineup with the human (or verify it is set in `reharn.toml`):

| Role | Stage | Family Requirement | Sees | NEVER Sees |
|---|---|---|---|---|
| **Scanner** (`restructure_agent`) | KP1a | Builder family | `legacy_root` (read-only), KP0 `SurfaceBaseline` | — |
| **Overall Auditor** (`overall_auditor`) | KP1c, KP4 | **Cross-family** (different from Builder/Architect) | `structure_map.md` (KP1c); `kp4.diff` + target files (KP4) | `decisions.json` (API-mode log) |
| **Architect** (`architect`) | KP2a | Builder family | `structure_map.md`, legacy unit file | — |
| **Cold Auditor** (`cold_auditor`) | KP2b | **Cross-family** | `structure_map.md`, legacy unit, `design.md`, `test_blind.py` | `decisions.json` (API-mode log) |
| **Code Builder** (`code_builder`) | KP3 | Builder family | `structure_map.md`, legacy unit, `design.md` | **`test_blind.py`**, raw probe stdout/stderr |

- **No Silent Fallback**: If a configured model fails (auth, quota, network), **STOP and report the error to the human**. Never silently substitute another model.

---

## 2. The Maintainer Rule (Read Allowed, Role Usurpation Forbidden)

- **Maintainer lives in the main conversation with the human.**
- **Allowed**:
  - Read any repository file, `SurfaceBaseline`, `reconstruction_map.md`, `structure_map.md`, `design.md`, `test_blind.py`, `AuditReport`s, `HumanCard`s, and CLI receipts to inspect, diagnose, and explain results to the human.
  - Run deterministic ReHarn gates, tests, and CLI commands (in **Host-Agent mode**, use the 14 CLI verbs including `reharn doctor`, `reharn scan`, `reharn packet`, `reharn record-audit`, `reharn gate kp1|kp3|kp4`, `reharn export-patch`, and `reharn report` in [`docs/maintainer.md`](maintainer.md); `gate kp3`/`kp4` enforce KP1c/KP2b audit receipt custody and `legacy_root` hash integrity by default; do **not** run All-API `reharn scan-reconstruct` / `build-unit` without API endpoints), and report exact exit codes and findings verbatim.
  - Lead the KP1a -> KP1b 3-viewpoint review with the human and author/update `structure_map.md` **only after explicit H1 human approval**.
  - Dispatch isolated zero-history roles and route bounce feedback between them.
- **HARD FORBIDDEN (Never do another agent's job)**:
  - **Never** hand-write `reconstruction_map.md` (owned by `restructure_agent` via KP1a).
  - **Never** hand-write `design.md` or `test_blind.py` (owned by `architect` via KP2a).
  - **Never** hand-write or patch target `.py` unit implementations (owned by blind `code_builder` via KP3) — not even a 1-line fix!
  - **Never** skip the KP1a -> KP1b 3-viewpoint human review or self-approve KP1b on behalf of the human.
  - **Never** forge KP1c / KP2b / KP4 audit verdicts.
  - **Never** mutate `legacy_root` under any circumstance.

> **Core Principle**: The Playbook does **not** ban the Maintainer from reading what is inside; it stops the Maintainer from doing jobs assigned to the isolated agents.

---

## 3. The KP0 -> KP4 Pipeline & Mandatory Review Gate

| Stage | Actor | Gate & Output |
|---|---|---|
| **KP0** | System | Legacy `Map-to-Env` + `Zone` -> seals `SurfaceBaseline` + `public_inventory.json`. |
| **KP1a** | `restructure_agent` (zero-history) | Produces `reconstruction_map.md` (scan report — **not** yet the locked `structure_map.md`). |
| **KP1a -> KP1b Review** | **Maintainer + Human** | **Mandatory**: Load [`skills/reharn-map-review/SKILL.md`](../skills/reharn-map-review/SKILL.md). Present 3 viewpoints (what the map tells, root causes, outcome effects), cut `preserve` / `adapt` / `reconstruct`, and lock the ability-zone boundary (**Human Checkpoint H1**). Only after human approval does Maintainer promote to `structure_map.md`. |
| **KP1c** | `overall_auditor` (cross-family) | Cold audit of locked `structure_map.md` (`VERDICT: PASS` required before KP2). |
| **KP2a** | `architect` (zero-history, per unit) | Writes `units/<id>/design.md` + `units/<id>/test_blind.py`. |
| **KP2b** | `cold_auditor` (cross-family, per unit) | Audits `design.md` + `test_blind.py` (`VERDICT: PASS` required before KP3). |
| **KP3** | Blind `code_builder` (100% blind to `test_blind.py`) | Writes replacement file into `overlay/<unit.file>`. Verified by ReHarn static/env/load gates + `test_blind.py` on merged `legacy + overlay`. |
| **KP4** | System + `overall_auditor` (cross-family) | Applies sealed `overlay/` onto fresh copy of `legacy_root` -> `target_repo`; verifies all deterministic gates (`preserve` SHA-256, static/env/load, `PublicSurface`, blind suites, upstream tests, clean `legacy_root`) -> `overall_auditor` final diff audit `VERDICT: PASS`. |

---

## 4. Bounce Rules (Never Patch Directly)

- **KP1c `BLOCK`**: Discuss findings with human if they affect scope/ability zone (**H2**), update `structure_map.md` (with human approval), and re-audit with `overall_auditor`.
- **KP2b `BLOCK`**: Bounce exact findings back to that unit's `architect` to fix `design.md` / `test_blind.py`, then re-audit with `cold_auditor` until `VERDICT: PASS`.
- **KP3 Gate or Blind-Test Failure**:
  - Diagnose root cause (static/env violation, real implementation bug, Python stdlib version quirk, or broken blind test).
  - Route code/static fixes to `code_builder` (**without leaking `test_blind.py` contents** — describe only the behavioral/gate failure).
  - Route blind-test bugs to `architect` (+ re-verify KP2b if spec changed).
- **KP4 `BLOCK`**: Bounce blocker to the affected unit's `architect` (test/design) and `code_builder` (implementation), re-run ALL deterministic KP4 gates, and re-submit `kp4.diff` to `overall_auditor` until `VERDICT: PASS`.

---

## 5. Non-Overridable System Guarantees

1. **Cross-Model Diversity**: `overall_auditor` and `cold_auditor` must use a different model family from `restructure_agent` / `architect` / `code_builder`.
2. **Host-Only `reharn.toml`**: `reharn.toml` owns endpoints, `room_driver`, `target_venv`, `network_mode`, and budgets only — never `TargetPolicy` or `[repo_cut]` (owned solely by `structure_map.md`).
3. **Receipt-Only Reporting & Operator Separation (P9)**: Report only verified command exit codes, gate findings, test counts, and audit verdicts. Never claim pass without running the gate. Under Host-Agent mode, the external `0o600` HMAC signing key (`--audit-key` / `REHARN_AUDIT_KEY_FILE`) MUST be held exclusively by the Human / CI operator under a separate UID, separate host, or CI secret store — never given to the Maintainer agent. Maintainer uses `--allow-unverified-receipts` (exit `1`) for dev diagnostics, while the Human / CI operator signs verified reports (`reharn record-audit --auditor-family <fam> --audit-key <path>`) and runs green `gate kp3` / `gate kp4 --require-kp4-receipt`.
