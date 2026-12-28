# ReHarn 0.6.0

> **English** | [繁體中文](README.zh-TW.md)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Fail-closed surgical Clean-Room reconstruction harness** powered by **Map-to-Env** and **Zone + pytest/unittest**.

**You own the map and the ability boundary; isolated AI roles rebuild and verify the code.**  
ReHarn scans real open-source Python repositories (`legacy_root` stays 100% read-only), surfaces invisible security and structural hotspots, locks a surgical `preserve` / `adapt` / `reconstruct` cut plan, and drives zero-history cross-model roles through deterministic KP0–KP4 gates.

---

## What It Has Produced

- **ReHarn `0.6.0` Pre-Scan Planner, Compact Zone Tracing, Operator-Separated HMAC Custody & `local_gates` Decomposition Self-Upgrade** — Dogfooded ReHarn on itself (`4b28b69` → `0.6.0`, 29 units: 14 `preserve` units / 21 files SHA-256 identical, 10 `adapt` units + 5 new units: `scan_plan_core`, `local_sandbox`, `local_receipts`, `local_scan`, `local_gate_stages`), decomposing the 2,725-line `local_gates.py` into 5 cohesive `unit`-tier modules (0 breaking changes), adding pure-stdlib `scan_plan_core` pre-scan batching & risky-file isolation for medium/large repositories, co-designing Python 3.11+ `co_qualname` + `first_lineno` spot IDs (`@property`/conditional disambiguation, `@overload` skipping) with compact integer-indexed O(1) `compact_hits` tracing and 4 MiB hit-preserving compaction, moving P7 timeout flush into the Parent Supervisor (`select` deadline + fork-safe lock-free `SIGTERM` `os._exit(124)`), isolating sandbox `HOME` (`/home/sandbox` under `--tmpfs /home` / freshly reset `0o700` `.reharn_home`), enforcing P9 Operator-Separated canonical-JSON HMAC-SHA256 audit receipt custody (external `0o600` key via `O_NOFOLLOW` + `fstat`, mandatory `--auditor-family`, `AUDIT_KEY_UNSANDBOXED_FORBIDDEN`, `live_diff_fp` binding on `gate kp4 --require-kp4-receipt`, recursive overlay/surface_tests symlink blocking), enforcing P10 sandbox-PATH `python3` + `pip` `BLOCKING` checks in `doctor`, enabling Linux `bubblewrap` `real_bwrap` E2E in CI, and achieving **`0` self dark spots across all 29 units (`1,153/1,153` hit)**. **`641` blind tests + `242` subtests PASS**, **`3/3` real `bwrap` E2E PASS**, and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off self-upgrade patch: [`benchmarks/patches/reharn_self_4b28b69_kp4.diff`](benchmarks/patches/reharn_self_4b28b69_kp4.diff)
- **ReHarn `0.5.0` Core vs. Supply 4-Port Architecture & Anti-Forgery Hardening Self-Upgrade** — Dogfooded ReHarn on itself (`c70e12a` → `0.5.0`, 24 units: 10 `preserve` units / 17 files SHA-256 identical, 13 `adapt` units + 1 new `py_toolchain` unit), splitting the overloaded `LanguageAdapter` into 4 language-neutral Supply ports (`LanguageAdapter`, `TestSupply`, `ToolchainSupply`, `SandboxDriver`) ready for multi-language ecosystems (Python, Go, Rust, C, Blood), introducing a two-process Parent Supervisor (`PR_SET_DUMPABLE=0`, parent-held `nonce` + FD-3, deadlock-free framed pipe), unconditional `FORBIDDEN_PROBE_TAMPER` blocking (`sys._getframe`/`settrace`/`monitoring`, `inspect.currentframe`/`stack`, `os.exec*`/`_exit`, dynamic `getattr`), docstring-excluded function line counting + `--doctest-modules` discovery + `verify_test_count_preserved` regression gating, single-file `--noconftest` blind staging, read-only filesystem `pip` check in `doctor --venv`, and fail-closed Host-Agent audit receipt custody (`reharn record-audit` + `LEGACY_ROOT_MUTATED` KP0 hash verification + zero-dark enforcement). **`538` blind tests + `240` subtests PASS**, **`3/3` real `bwrap` E2E tests PASS**, and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off self-upgrade patch: [`benchmarks/patches/reharn_self_c70e12a_kp4.diff`](benchmarks/patches/reharn_self_c70e12a_kp4.diff)
- **ReHarn `0.4.4` Host-Agent Sandbox Custody & Dual-Level Scan Self-Upgrade** — Dogfooded ReHarn on itself (`d3bb949` → `0.4.4`, 23 units: 14 `preserve` units / 21 files SHA-256 identical, 9 `adapt` units: `map_to_env_core`, `pipeline_core`, `py_zone_probe`, `room_driver`, `repo_io`, `model_gateway`, `local_gates`, `host_ops`, `cli`), routing Host-Agent `scan`/`gate kp3`/`gate kp4` through OS `bwrap`/`seatbelt` + Zone FD-3 (fail-closed by default, opt-in `--allow-unsandboxed` with `UncheckedItem` + post-run `legacy_root` SHA-256 verification), adding full Map-to-Env hotspots + targeted `scan --unit <id>` + explicit `--test-runner` (fixing Python 3.12 `setUpClass` exit-code-5 masking), fail-closed `preserve_hashes` completeness, real `bwrap` smoke probe in `doctor`, native Anthropic `/v1/messages` support in `model_gateway`, and `reharn --help`. **`426` blind tests + `89` subtests PASS**, **`3/3` real `bwrap` E2E tests PASS**, and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off self-upgrade patch: [`benchmarks/patches/reharn_self_d3bb949_kp4.diff`](benchmarks/patches/reharn_self_d3bb949_kp4.diff)

- **`lexiforest/curl_cffi` (`0.18.0b1` @ `2002eb0`, Scale 2)** — Surgical 3-unit security reconstruction (`cookies.py`, `cache.py`, `utils.py`; reducing monolithic `set_curl_options()` from `CC=115`, 480 lines to `CC <= 6`, `lines <= 25`) with **25/28 `preserve` files (89.3%) byte-for-byte identical**, `0` PublicSurface breaks, **`129` blind tests PASS**, **`462` upstream pytest PASS** (`296` core + `166` async/impersonate/upload, zero community regressions), and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off patch: [`benchmarks/patches/curl_cffi_2002eb0_kp4.diff`](benchmarks/patches/curl_cffi_2002eb0_kp4.diff)
- **`jaraco/jaraco.context` (`v6.0.1` @ `088151e`, CVE-2026-23949)** — Single-unit security reconstruction (`jaraco/context/__init__.py`) closing Zip Slip path traversal (`foo/../../pwned.txt`, `foo//etc/passwd`, `served/link -> ..` flipped `ALLOWED` -> `BLOCKED`), `CC <= 5`, `nesting <= 3`, `lines <= 16`, `0` load events, **`63` blind tests PASS**, and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off patch: [`benchmarks/patches/jaraco.context_v6.0.1_088151e_kp4.diff`](benchmarks/patches/jaraco.context_v6.0.1_088151e_kp4.diff)
- **ReHarn `0.4.3` Scale-2 Hardening & Zero-Waiver Key Custody Self-Upgrade** — Dogfooded ReHarn on itself (`3fd6c42` → `0.4.3`, 23 units: 14 `preserve` units / 21 files SHA-256 identical, 9 `adapt` units: `map_core`, `map_to_env_core`, `py_static`, `py_zone_probe`, `room_driver`, `repo_io`, `model_gateway`, `local_gates`, `host_ops`), eliminating `room_driver` dynamic env reads (zero `"*"` waivers) + adding host `0o700`/`0o600` key custody in `model_gateway`, fixing >64KB FD-3 pipe deadlock, `src/`-layout `PYTHONPATH`, PEP 263 `.py` decoding, dotted `import os.path` / `os.environ.*` AST bypasses, and conditional `--import-mode=importlib` + `threading.settrace`. **`368` blind tests + `86` subtests PASS**, **`3/3` real `bwrap` E2E tests OK**, live `reharn scan` on `pypa/wheel` `ok: true`, and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off self-upgrade patch: [`benchmarks/patches/reharn_self_3fd6c42_kp4.diff`](benchmarks/patches/reharn_self_3fd6c42_kp4.diff)
- **`pypa/wheel` (latest `main` @ `f5ccd6d`)** — Surgical 4-unit security reconstruction (`wheelfile.py`, `unpack.py`, `pack.py`, `tags.py`) with **11/11 `preserve` files byte-for-byte identical**, `0` export/CLI breaks, all 4 reconstructed units at `CC <= 6`, `nesting <= 3`, `lines <= 25`, `0` load events, **`147` blind tests PASS**, **`75` upstream pytest PASS**, and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off patch: [`benchmarks/patches/wheel_f5ccd6d_kp4.diff`](benchmarks/patches/wheel_f5ccd6d_kp4.diff)
- **`kislyuk/argcomplete` (latest `main` @ `b3d7e03`)** — Surgical 4-unit security reconstruction (`_check_module.py`, `shell_integration.py`, `_check_console_script.py`, `activate_global_python_argcomplete.py`) with **11/11 `preserve` files byte-for-byte identical**, `0` PublicSurface breaks, all 4 reconstructed units at `CC <= 5`, `nesting <= 2`, `lines <= 18`, `0` load events, **`124` blind tests + `149` subtests PASS**, **`79` upstream unittest cases OK**, and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off patch: [`benchmarks/patches/argcomplete_b3d7e03_kp4.diff`](benchmarks/patches/argcomplete_b3d7e03_kp4.diff)
  - Full ledger & metrics: [`benchmarks/open_repo_targets.md`](benchmarks/open_repo_targets.md)
- **ReHarn `0.4.2` Self-Upgrade & Verification** — Dogfooded ReHarn on itself (`b6374d4` → `0.4.2`, 23 units: 18 `preserve` units SHA-256 identical, 3 `adapt` + 2 new Zero-LLM Plumbing units `local_gates` & `host_ops`), shipping all **C1–C6 Host-Agent CLI verbs** (`doctor`, `init`, `scan`, `gate kp1|kp3|kp4`, `packet`, `export-patch`, `report`), **`303` blind tests + `61` subtests PASS**, **`3/3` real `bwrap` E2E tests OK**, and **Claude Opus KP1c & KP4 `VERDICT: PASS`**.
  - Signed-off self-upgrade patch: [`benchmarks/patches/reharn_self_b6374d4_kp4.diff`](benchmarks/patches/reharn_self_b6374d4_kp4.diff)

---

## 2 Ways to Run ReHarn

1. **Host-Agent (Zero-API) Mode** *(Primary workflow inside Antigravity / Claude Code / Cursor)*
   - The Maintainer lives in the main chat with the human, asks the human to confirm the 5-role model lineup, dispatches isolated zero-history subagents/CLIs for each role, and gates every handoff through ReHarn's deterministic `core/` and `bwrap` engines.
   - See [`docs/maintainer.md`](docs/maintainer.md) for the complete operational runbook.
2. **All-API / Automated Mode**
   - Configure endpoints and `room_driver` in a host-only `reharn.toml` (template: [`reharn.toml.example`](reharn.toml.example)) passed via `REHARN_CONFIG=/path/to/reharn.toml` so `legacy_root` is never modified.

---

## Human vs. AI Division of Labor

- **Human owns (H1–H4)**:
  - **H1 (KP1b Map Cut)**: Approving `preserve` vs `reconstruct` and locking what legitimate capabilities must NOT shrink.
  - **H2 (Trade-offs)**: Deciding security vs. compatibility edge cases surfaced by audits.
  - **H3 (Prioritization)**: Choosing which repository and which real-world hotspots to reconstruct next.
  - **H4 (Delivery)**: Deciding whether a signed-off patch stays local or goes upstream as a PR.
- **ReHarn & Isolated Roles own**:
  - Deterministic static/env/load/surface/preserve gates, `bwrap` sandboxing, blind testing (KP3 Code Builder never sees `test_blind.py`), and cross-family cold audits (KP1c / KP2b / KP4).

---

## Quickstart

```bash
# 1. Install from PyPI (or editable from source: pip install -e ".[dev]")
pip install reharn

# 2. Verify installation and sandbox readiness
reharn --help
reharn doctor --json

# 3. Verify ReHarn itself (from source checkout)
pytest -q --import-mode=importlib units/*/test_blind.py

# 4. Configure host-only runtime (API mode) or follow docs/maintainer.md (Host-Agent mode)
reharn init --mode api --output /tmp/reharn.toml
```

---

## Documentation

| Document | Audience | Purpose |
|---|---|---|
| [**AI Agent Playbook**](docs/agent-playbook.md) | **All AI Agents (Read First)** | Non-negotiable role boundaries, blindness rules, KP0–KP4 contract, bounce rules. |
| [**Maintainer Runbook**](docs/maintainer.md) | **Host-Agent Maintainer** | Step-by-step KP0–KP4 operational SOP, human checkpoints H1–H4, real-world gotchas. |
| [**Map Review Skill**](skills/reharn-map-review/SKILL.md) | **Maintainer (KP1a -> KP1b)** | 3-viewpoint triage (what the map tells, root causes, outcome effects) before locking `structure_map.md`. |
| [**Architecture & 29-Unit Contract**](structure_map.md) | **Contributors / Auditors** | ReHarn's own Core / 4-Port Supply Adapters / Porcelain + Plumbing Units structure and invariants. |
| [**Acceptance Criteria**](acceptance.md) | **Auditors** | KP0–KP4 pass/fail acceptance definitions. |
| [**Benchmarks & CLI To-Do**](benchmarks/open_repo_targets.md) | **Human & Maintainer** | Real-world scan ledger, signed-off receipts, and CLI C1–C6 backlog. |

---

## License

- **ReHarn** is licensed under the **[Apache License 2.0](LICENSE)** — open-source for all developers to audit, surgically fix, and harden existing codebases.
- **Companion ecosystem**: For greenfield creation & ongoing project governance, see **[Zhiyi](https://github.com/Kai-Li-Solo-Dev/Zhiyi)**.
