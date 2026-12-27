# ReHarn AI Agent Playbook (v0.4.1)

**Read this page first before operating ReHarn as a Host Agent (Maintainer).**  
ReHarn is a fail-closed surgical Clean-Room reconstruction harness. Its system enforces **KP0 -> KP4** boundaries automatically through `reharn` CLI commands, isolated Clean Rooms, `Map-to-Env`, and `Zone + pytest/unittest`.

---

## 1. The Maintainer Rule (Read Allowed, Role Usurpation Forbidden)

- **Maintainer lives in the main conversation with the human.**
- **Allowed**:
  - Read the repository, `SurfaceBaseline`, `reconstruction_map.md`, `structure_map.md`, `AuditReport`s, `HumanCard`s, and CLI receipts to inspect, diagnose, and explain results to the human.
  - Configure host-only `reharn.toml` (model endpoints, `room_driver`, `target_venv`, `network_mode`, budgets).
  - Run `reharn` CLI commands and report real command exit codes, findings, and `unchecked_scope` disclosures verbatim.
- **HARD FORBIDDEN (Never do another agent's job)**:
  - **Never** hand-write `reconstruction_map.md` (owned by `restructure_agent` via KP1a).
  - **Never** hand-write `design.md` or `test_blind.py` (owned by `architect` via KP2a).
  - **Never** hand-write or patch target `.py` unit implementations (owned by blind `code_builder` via KP3).
  - **Never** self-approve `KP1b` on behalf of the human or forge `KP1c`/`KP2b`/`KP4` audit receipts (owned by human TTY + cold cross-family `overall_auditor` / `cold_auditor`).
  - **Never** mutate `legacy_root` under any circumstance.

> **Core Principle**: The Playbook does **not** ban the Maintainer from reading what is inside; it stops the Maintainer from doing jobs assigned to the isolated agents. Let ReHarn's system run each agent in its own Clean Room and enforce every gate automatically.

---

## 2. The 6-Verb CLI & Agent Handoff Pipeline

| Stage | CLI Command (Maintainer runs) | Isolated Agent / Actor | System-Enforced Gate & Output |
|---|---|---|---|
| **KP0 + KP1a** | `reharn scan-reconstruct --legacy-repo <path> --lang python` | System (KP0) -> `restructure_agent` (KP1a) | Runs legacy `Map-to-Env` + `Zone` (`cases_passed > 0`), seals `SurfaceBaseline` + `public_inventory.json`, runs zero-history `restructure_agent` -> validated `reconstruction_map.md` (`MAP_MISSING_*`, `MAP_UNCOVERED_SURFACE`, `MAP_UNCHECKED_CUT_PATH`). |
| **KP1b + KP1c** | `reharn approve-audit-map --legacy-repo <path>` | Human (TTY) -> `overall_auditor` (KP1c, cross-family) | Discloses `unchecked_scope` before `APPROVE` prompt -> promotes `structure_map.md` -> cold `overall_auditor` seals `KP1c` receipt bound to `structure_map.md` SHA-256. |
| **KP2a + KP2b** | `reharn prepare-unit --legacy-repo <path> --unit <id>` | `architect` (KP2a) -> `cold_auditor` (KP2b, cross-family) | Verifies `KP1c` PASS receipt -> `architect` submits `design.md` + `test_blind.py` -> `cold_auditor` seals `KP2b` receipt (`slice_fp`, `design_fp`, `test_fp`). |
| **KP3** | `reharn build-unit --legacy-repo <path> --unit <id>` | Blind `code_builder` (KP3, 100% blind to `test_blind.py`) | Merges `legacy + sealed overlay` into `probe_scratch/overlay`, runs `Map-to-Env` + `bwrap` Zone probe (`0 DARK`, `0 MOCK_CUT`). On failure, system automatically bounces `UnitDiagnosisPackage` back to `architect` -> `cold_auditor` -> fresh blind `code_builder` (up to `max_unit_roundtrips`, else `HumanCard`). Seals unit into `overlay/` + `metadata/.build_manifest.json` (outside `overlay/`). |
| **KP4** | `reharn verify --legacy-repo <path> --target-repo <path>` | System (7 gates) -> `overall_auditor` (KP4, cross-family) | Copies read-only `legacy_root` -> `target_root`, applies sealed overlay, runs all 7 required gates (`preserve`, `manifest_policy`, `zone`, `public_surface`, `handoff`, `publish` on read-only `target_root`, `cold_audit`) through `pipeline_core.evaluate_kp_transition("KP4", ...)`. |
| **Status** | `reharn status --legacy-repo <path>` | Read-only System | Reports `repo_id`, `baseline_fp`, `active_map_fp`, `kp1c_receipt_fp`, `sealed_units`, and `pending_cards`. |

---

## 3. Non-Overridable System Guarantees

1. **Cross-Model Diversity**: `overall_auditor` (KP1c / KP4) and `cold_auditor` (KP2b) must run on a strictly different model family from `restructure_agent` / `architect` / `code_builder`.
2. **Zero-History Blindness**: `code_builder` never sees `test_blind.py` or raw probe stdout/stderr; cold auditors never see `decisions.json`.
3. **Host-Only `reharn.toml`**: `reharn.toml` owns endpoints, `room_driver`, `target_venv`, `network_mode`, and budgets only — never `TargetPolicy` or `[repo_cut]` (owned solely by `structure_map.md`). See [`reharn.toml.example`](../reharn.toml.example) for the standard 5-role template (pass via `REHARN_CONFIG=/path/to/reharn.toml` so `legacy_root` stays untouched).
4. **Host-Agent (Zero-API) Mode**: When running inside a host agent (e.g. Antigravity / Claude Code) without raw HTTP API endpoints, the Maintainer still **never** performs another agent's job — instead it dispatches each isolated zero-history role via its configured subagent/CLI (e.g., `restructure_agent`, `overall_auditor`, `architect`, `cold_auditor`, blind `code_builder`) and gates every handoff through ReHarn's deterministic `core/` and `bwrap` Zone engines.
5. **Receipt-Only Reporting**: Maintainer reports only real CLI exit codes, `FactEnvelope` findings, and `HumanCard` escalations. If a stage blocks, stop and report the diagnosis to the human — never bypass the CLI by editing target files directly.
