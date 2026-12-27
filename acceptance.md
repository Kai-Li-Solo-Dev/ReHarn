# ReHarn 0.4.0 Acceptance Criteria

1. All 21 units in `structure_map.md` pass Zhiyi deterministic gates (`dag`, `sig`, `handoff`, `map`/0 `IfExp`, `comp` `max_cc<=6`/`max_nesting<=3`/`max_lines<=25`, `reg`, `env`, `load`).
2. `legacy_root` is never modified by any stage; KP4 applies sealed overlay as a clean patch onto a fresh copy of `legacy_root` -> `target_root` and hash-verifies every `preserve` file.
3. KP0 verifies `surface_tests/` pass 100% on `legacy_root` under Zone discovery tracing before sealing; KP4 replays the exact same `surface_tests/` on `target_root` under Zone with `0 DARK` and `0 MOCK_CUT`.
4. `code_builder` stays 100% blind to `test_blind.py` (`filter_role_artifacts`), edits whole units via `submit_unit_source`, and failures/test-bugs automatically bounce a `UnitDiagnosisPackage` back to `architect` -> `cold_auditor` -> fresh blind `code_builder`.
5. `room_driver` scrubs child OS env strictly to `manifest.allowed_env` + minimal `PATH`; `bwrap` real E2E tests pass.
6. Cold zero-history `overall_auditor` returns `VERDICT: PASS` in both `gate_map` (before coding) and `gate_diff` (after build).
