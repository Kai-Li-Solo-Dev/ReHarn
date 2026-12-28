# ReHarn Maintainer Runbook (Host-Agent Zero-API Mode, v0.6.0)

> **English** | [繁體中文](maintainer.zh-TW.md)

This runbook is the step-by-step operational SOP for the **Maintainer** operating ReHarn inside a host AI coding agent (Antigravity, Claude Code, Cursor) without raw HTTP API endpoints.  
Read [`docs/agent-playbook.md`](agent-playbook.md) first for the non-negotiable rules.

> **Current CLI Status (v0.6.0)**: All **14 CLI verbs** (6 All-API Porcelain verbs + 8 Host-Agent Zero-LLM Plumbing verbs: `reharn doctor`, `reharn init`, `reharn scan`, `reharn gate kp1|kp3|kp4`, `reharn packet --role ...`, `reharn record-audit`, `reharn export-patch`, `reharn report`) are live! Pass `--json` for machine-readable receipts, `--run-tests` / `--timeout <sec >= 5>` on `scan` (powered by `scan_plan_core` batched execution + compact tracing), and `--run-dir` / `--map` / `--overlay` when working in custom run directories.
>
> **Operator Separation (P9)**: `record-audit` requires explicit `--auditor-family` and an external `0o600` HMAC signing key (`--audit-key` / `REHARN_AUDIT_KEY_FILE`, `>= 32` bytes, strictly outside repo/run-dir/overlay/target/venv). Because HMAC is symmetric and `0o600` + `st_uid == geteuid()` does not isolate same-UID processes, the signing key MUST live under a separate OS UID, separate host, or CI secret store held exclusively by the Human / CI operator. Maintainer runs `gate kp3`/`kp4 --allow-unverified-receipts` (emitting explicit `UncheckedItem` -> exit `1`) for dev feedback; only the Human / CI operator runs signed `record-audit` and green `gate kp3` / `gate kp4 --require-kp4-receipt` (which binds the signed KP4 receipt to the live `kp4.diff` SHA-256). Combining `--audit-key` (or `REHARN_AUDIT_KEY_FILE`) with `--allow-unsandboxed` fails closed (`AUDIT_KEY_UNSANDBOXED_FORBIDDEN`).

---

## 1. Pre-Flight Checklist (Before Starting Any Target Repo)

1. **Confirm the 5-Role Lineup with the Human (Step 0)**:
   - Record who plays: `restructure_agent` (KP1a), `overall_auditor` (KP1c/KP4), `architect` (KP2a), `cold_auditor` (KP2b), `code_builder` (KP3).
   - Confirm cross-family diversity (auditors != builders).
2. **Prepare Clean Workspace Paths** (never modify `legacy_root`!):
   - Read-only baseline: `benchmarks/repos/<repo>` (shallow clone; `git status` must stay clean throughout the entire run).
   - Dedicated venv: `benchmarks/.venvs/<repo>` created with **system Python**:
     ```bash
     uv venv --seed --python /usr/bin/python3 benchmarks/.venvs/<repo>
     ```
     > **Gotcha #1**: Always pass `--seed` (so `pip` is available for KP4 `pip wheel` publish gates; `reharn doctor --venv` verifies `pip` via read-only filesystem inspection) and pin `--python /usr/bin/python3` (never standalone `uv` CPython `~/.local/share/uv/...`, which can fail `execvp` inside `bwrap`).
   - Run directory (gitignored): `benchmarks/.runs/<repo>/` containing:
     - `units/<unit_id>/{design.md, test_blind.py}`
     - `overlay/<relative/file.py>` (**ONLY** reconstructed `.py` files — NO `.pyc`, NO `__pycache__`, NO `.build_manifest.json`!)
     - `metadata/{.build_manifest.json, kp4.diff}` (always **outside** `overlay/`)
     - `target_<repo>/` (fresh KP4 copy of `legacy_root` + applied overlay)

---

## 2. Stage-by-Stage SOP (KP0 -> KP4)

### Stage KP0 — Static Map-to-Env & Baseline Surface
- Run ReHarn's `LanguageAdapter` (`parse_and_map`, `extract_static_env`, `extract_public_surface`) on `legacy_root`.
- Run legacy tests to map `HIT` vs `DARK` spots.
  > **Gotcha #2 (Real-world test quirks)**: Some upstream repos use non-`test_*.py` filenames (e.g. `test/test.py`), write directly to FDs (conflicting with `pytest` capture), or spawn interactive `pexpect` PTYs that time out inside `bwrap --dev /dev` (no `/dev/pts`). Use `unittest` or explicit `-k` exclusions for non-PTY tests and record `PTY_SKIPPED` honestly rather than hiding a timeout.
- Seal KP0 artifacts in `benchmarks/.kp0_<repo>/{surface_baseline.json, public_inventory.json}`.

### Stage KP1a — Zero-History Scanner
- Dispatch zero-history `restructure_agent` with:
  - Read-only `legacy_root` + KP0 `surface_baseline.json` / `public_inventory.json`.
  - Output target: `benchmarks/<repo>_reconstruction_map.md`.
- Remember: `reconstruction_map.md` is a **scan report**, NOT the locked `structure_map.md`.

### Stage KP1a -> KP1b — 3-Viewpoint Human Review (**Human Checkpoint H1**)
- **STOP and do NOT invoke `overall_auditor` yet.**
- Load [`skills/reharn-map-review/SKILL.md`](../skills/reharn-map-review/SKILL.md) and walk the human through:
  1. What the reconstruction map is telling us.
  2. The structural/security root causes.
  3. The real-world outcome effects.
- Confirm with the human:
  - Which files belong in `preserve` (untouched byte-for-byte), `adapt` (minimal glue adjustment), or `reconstruct` (full Clean-Room rebuild).
  - What legitimate capabilities form the **original ability zone** that MUST NOT shrink.
- **After explicit H1 human approval**, Maintainer authors/promotes `benchmarks/<repo>_structure_map.md` (canonical example: [`benchmarks/argcomplete_structure_map.md`](../benchmarks/argcomplete_structure_map.md); KP1a scan example: [`benchmarks/argcomplete_reconstruction_map.md`](../benchmarks/argcomplete_reconstruction_map.md)) and validates it deterministically using **Recipe B** in Section 5 (`0` findings).

### Stage KP1c — Overall Auditor on `structure_map.md`
- Dispatch cross-family `overall_auditor` (e.g. Claude Opus) in **read-only mode**:
  - Give: `benchmarks/<repo>_structure_map.md` + read-only `legacy_root`.
  - Instruct external CLI auditors explicitly: **"Do NOT write or execute any scripts or shell commands; use ONLY read-only file reads."**
  - Require explicit `VERDICT: PASS` before entering KP2.

### Stage KP2a & KP2b — Parallel Unit Design + Cold Audit
- Launch zero-history `architect` subagents (one per unit; independent units can run in parallel).
  - Give: `structure_map.md` + read-only legacy unit file.
  - Output: `benchmarks/.runs/<repo>/units/<unit_id>/{design.md, test_blind.py}`.
- As each unit completes KP2a, launch cross-family `cold_auditor` (e.g. Claude Sonnet, read-only):
  - Give: `structure_map.md`, legacy unit file, `design.md`, `test_blind.py`.
  - Audit for: ability-zone compatibility, security completeness, ReHarn static gate feasibility (`CC <= 6`, `nesting <= 3`, `lines <= 25`, `0 ast.IfExp`, load purity, static env keys), and blind-test quality (no vacuous tests, no core-cutting mocks).
  - If `VERDICT: BLOCK`: bounce findings back to that unit's `architect` and re-audit until `VERDICT: PASS`.
  - If an audit surfaces a genuine **security vs. compatibility trade-off**, pause and present 2–3 explicit options to the human (**Human Checkpoint H2**).

### Stage KP3 — Blind Code Builder & Deterministic Unit Verification
- For each KP2b-`PASS` unit, launch zero-history `code_builder`:
  - **STRICT BLINDNESS**: Give ONLY `structure_map.md`, read-only legacy unit file, and `design.md`. **NEVER** mention, link, or paste `test_blind.py`.
  - Output: `benchmarks/.runs/<repo>/overlay/<unit.file>`.
  - Respect `depends_on` order when probing dependent units.
- Verify each built unit deterministically:
  1. Strip any `__pycache__` under `overlay/` (`find overlay -name __pycache__ -type d -exec rm -rf {} +`) — **Gotcha #3**: `repo_io._validate_overlay_entries` fails closed if any `.pyc` exists inside `overlay/`. Always run Python with `-B`.
  2. Run `adapter.parse_and_map` + `adapter.extract_static_env` + `verify_static_env`: require `0` parse findings, `0` env findings, `0` load events, `0 ast.IfExp`, and all functions within `max_cc / max_nesting / max_lines`.
     > **Gotcha #4**: Avoid bare `if "KEY" in os.environ:` — `py_static.extract_static_env_signals` + `map_to_env_core.verify_static_env` flag bare `os.environ` references as `ENV_DYNAMIC_KEY`. Use `val = os.environ.get("KEY")` + `if val is not None:`.
  3. Run `units/<id>/test_blind.py` against a temporary merged `legacy + sealed overlay` using `benchmarks/.venvs/<repo>/bin/python -B -m pytest`.
  4. On failure: diagnose and bounce to `code_builder` (behavioral/gate symptom only, never leaking `test_blind.py`) or `architect` (broken test). Never edit the file yourself.

### Stage KP4 — Overlay Patch, Deterministic Gates & Final Diff Audit
1. Ensure `overlay/` has **zero** `__pycache__` or metadata files.
2. Apply overlay cleanly onto a fresh target copy via `reharn.units.repo_io.apply_overlay_as_patch(legacy_root, overlay_dir, target_root, cut_plan)`.
3. Save `metadata/.build_manifest.json` and unified diff `metadata/kp4.diff` (`diff -ruN` between `legacy_root` and `target_root`).
4. Verify ALL deterministic KP4 gates:
   - `preserve_verified=True` (all `preserve` files SHA-256 identical).
   - Static/env/load gates `0` findings across all reconstructed units.
   - `PublicSurface` exact match (`0` breaks).
   - All blind suites together using **`pytest -q --import-mode=importlib`** (**Gotcha #5**: required because every unit's test file is named `test_blind.py`).
   - Upstream non-PTY test suite passes on `target_root`.
   - `git -C <legacy_root> status --short` is empty.
5. Dispatch cross-family `overall_auditor` (diff audit, read-only) on `structure_map.md` + `metadata/kp4.diff` + reconstructed files:
   - Require `VERDICT: PASS`. If `BLOCK`, bounce to affected `architect`/`code_builder`, re-run Step 1–4, and re-audit until `VERDICT: PASS`.

---

## 3. Closing & Recording Receipts (**Human Checkpoints H3 & H4**)

1. Copy the signed-off diff to `benchmarks/patches/<repo>_<short_sha>_kp4.diff`.
2. Update `benchmarks/open_repo_targets.md` with status `kp4_pass` and exact receipts (commit SHA, `preserve` count, per-unit `spots/cc/nest/lines`, blind + upstream test counts, Opus KP1c & KP4 verdicts).
3. Run a quick live side-by-side sanity check (`legacy` vs `target`) on both legitimate usage and attack payloads so the human can see the real-world effect.
4. Present delivery options (**H4**: local commit, upstream PR prep, or next target in queue **H3**).

---

## 4. Quick Reference: Human Checkpoints (Never Auto-Decide)

| Checkpoint | Stage | Human Decides |
|---|---|---|
| **H1** | KP1a -> KP1b | `preserve` vs `reconstruct` cut + legitimate ability-zone boundary. |
| **H2** | KP1c / KP2b / KP4 | Genuine security vs. compatibility trade-offs (2–3 explicit options). |
| **H3** | Queue | Which repo and which reachable hotspots to reconstruct next. |
| **H4** | Post-KP4 | Local hardened build vs. upstream PR vs. follow-up polish. |

---

## 5. Copy-Pasteable Deterministic Gate Recipes (Host-Agent Mode)

Run all recipes from `<repo_root>` with `PYTHONPATH=. /usr/bin/python3 -B -c '...'`.

### Recipe A — KP0 Static Scan & Public Surface
```python
from pathlib import Path
from reharn.adapters.registry import get_language_adapter

repo = Path("benchmarks/repos/<repo>")
pkg_dir = repo / "<pkg>"
files = tuple((p.relative_to(repo).as_posix(), p.read_text("utf-8")) for p in sorted(pkg_dir.rglob("*.py")))
adapter = get_language_adapter("python")
surface = adapter.extract_public_surface(files, (repo / "pyproject.toml").read_text("utf-8"))
print("EXPORTS:", len(surface.exports), "SCRIPTS:", surface.cli_scripts)
```

### Recipe B — KP1b Validate Locked `structure_map.md`
```python
from pathlib import Path
from reharn.core.map_core import parse_structure_map, validate_unit_dag

target_policy, tier_policy, cut_plan, constraints, units = parse_structure_map(
    Path("benchmarks/<repo>_structure_map.md").read_text("utf-8")
)
dag_findings = validate_unit_dag(units)
print("UNITS:", [u.unit_id for u in units], "DAG_FINDINGS:", dag_findings)
```

### Recipe C — KP3 Static/Env/Load Gate + Blind Test on Merged Overlay
```python
import os, shutil, subprocess, tempfile
from pathlib import Path
from reharn.adapters.registry import get_language_adapter
from reharn.core.map_core import parse_structure_map
from reharn.core.map_to_env_core import verify_static_env

target_policy, _, _, _, units = parse_structure_map(Path("benchmarks/<repo>_structure_map.md").read_text("utf-8"))
adapter = get_language_adapter("python")
overlay = Path("benchmarks/.runs/<repo>/overlay")

with tempfile.TemporaryDirectory() as td:
    merged = Path(td) / "repo"
    shutil.copytree("benchmarks/repos/<repo>", merged, ignore=shutil.ignore_patterns(".git"))
    for u in units:
        if (overlay / u.file).exists():
            shutil.copy2(overlay / u.file, merged / u.file)
    for u in units:
        if not (overlay / u.file).exists():
            continue
        src = (overlay / u.file).read_text("utf-8")
        spots, metrics, load_events, parse_findings = adapter.parse_and_map(
            ((u.file, src),), ((u.file, u.allowed_meta_imports),), target_policy
        )
        env_findings = verify_static_env((u,), adapter.extract_static_env(((u.file, src),), ((u.file, u.allowed_env),)))
        print(u.unit_id, "parse:", len(parse_findings), "env:", len(env_findings), "load:", len(load_events))
        r = subprocess.run(
            ["benchmarks/.venvs/<repo>/bin/python", "-B", "-m", "pytest", "-q", f"benchmarks/.runs/<repo>/units/{u.unit_id}/test_blind.py"],
            env=dict(os.environ, PYTHONPATH=str(merged)), cwd=td, capture_output=True, text=True,
        )
        print(u.unit_id, "BLIND_RC:", r.returncode, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "")
```

### Recipe D — KP4 Apply Overlay, Verify Preserve & PublicSurface, Run All Blind Suites
```python
import shutil
from pathlib import Path
from reharn.adapters.registry import get_language_adapter
from reharn.core.map_core import parse_structure_map
from reharn.units.repo_io import apply_overlay_as_patch

legacy = Path("benchmarks/repos/<repo>")
overlay = Path("benchmarks/.runs/<repo>/overlay")
target = Path("benchmarks/.runs/<repo>/target_<repo>")
_, _, cut_plan, _, _ = parse_structure_map(Path("benchmarks/<repo>_structure_map.md").read_text("utf-8"))
if target.exists():
    shutil.rmtree(target)
applied = apply_overlay_as_patch(legacy, overlay, target, cut_plan)
print("PRESERVE_VERIFIED:", applied.preserve_verified, "APPLIED:", applied.applied_files)

adapter = get_language_adapter("python")
load = lambda r: tuple((p.relative_to(r).as_posix(), p.read_text("utf-8")) for p in sorted((r / "<pkg>").rglob("*.py")))
print("SURFACE_MATCH:", adapter.extract_public_surface(load(legacy), (legacy / "pyproject.toml").read_text("utf-8"))
      == adapter.extract_public_surface(load(target), (target / "pyproject.toml").read_text("utf-8")))
```
Then run all blind suites together with `pytest -q --import-mode=importlib` and generate `metadata/kp4.diff` via `diff -ruN`.

---

## 6. Role Dispatch Cheat Sheet (Host-Agent Mode)

- **Builder family (`restructure_agent`, `architect`, `code_builder`)**: Launch fresh zero-history subagents (e.g., `invoke_subagent` with dedicated role type/model). Never reuse a KP2a Architect conversation for KP3 Builder.
- **Cross-family auditors (`overall_auditor`, `cold_auditor`)**: Run via external cross-family CLI in stateless mode (e.g., `claude -p --model <opus|sonnet> --no-session-persistence`) with an explicit instruction: *"Do NOT write or execute any scripts or shell commands; use ONLY read-only file reads."*
- **`decisions.json`**: Exists only in All-API mode; in Host-Agent mode, simply never pass conversation history or decision logs to cold auditors.
