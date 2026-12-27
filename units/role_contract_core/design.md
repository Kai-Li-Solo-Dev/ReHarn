# Unit Design: `role_contract_core`

## Exact Imports (`unit_preamble`)
```python
from __future__ import annotations

import json
import re

from reharn.core.ir_core import RoleSpec, SystemFnSpec
```
Pure stdlib only. Zero I/O, zero `ast.IfExp`.

## Constants & Single Source of Truth
- `FORBIDDEN_AGENT_TOOLS: tuple[str, ...] = ("bash", "shell", "write_file", "edit_file")`
- `VALID_ROLES: tuple[str, ...] = ("restructure_agent", "overall_auditor", "architect", "cold_auditor", "code_builder", "human")`
- `SYSTEM_FN_SPECS: tuple[SystemFnSpec, ...]`:
  - `read_artifact` (`kind="read"`, args: `{"key": "string"}`)
  - `list_repo_tree` (`kind="effect"`, args: `{"rel_dir": "string"}`)
  - `read_repo_file` (`kind="effect"`, args: `{"rel_path": "string"}`)
  - `run_unit_probe` (`kind="effect"`, args: `{}`)
  - `submit_reconstruction_map` (`kind="submit"`, args: `{"reconstruction_map_md": "string"}`)
  - `submit_unit_design` (`kind="submit"`, args: `{"design_md": "string", "test_blind_py": "string"}`)
  - `submit_unit_source` (`kind="submit"`, args: `{"source": "string"}`)
  - `submit_audit_report` (`kind="submit"`, args: `{"report_json": "string"}`)
  - Each `params_schema_json` is valid JSON Schema (`{"type":"object","properties":...,"required":...,"additionalProperties":false}`).
- Role-Stage definitions table:
  - `("restructure_agent", "KP1a")`: `unit_scoped=False`, `allowed_fns=("read_artifact", "list_repo_tree", "read_repo_file", "submit_reconstruction_map")`, `denied=("test_blind.py", "decisions.json")`
  - `("overall_auditor", "KP1c")`: `unit_scoped=False`, `allowed_fns=("read_artifact", "submit_audit_report")`, `denied=("decisions.json",)`
  - `("overall_auditor", "KP4")`: `unit_scoped=False`, `allowed_fns=("read_artifact", "submit_audit_report")`, `denied=("decisions.json",)`
  - `("architect", "KP2a")`: `unit_scoped=True`, `allowed_fns=("read_artifact", "submit_unit_design")`, `denied=("decisions.json",)`
  - `("cold_auditor", "KP2b")`: `unit_scoped=True`, `allowed_fns=("read_artifact", "submit_audit_report")`, `denied=("decisions.json",)`
  - `("code_builder", "KP3")`: `unit_scoped=True`, `allowed_fns=("read_artifact", "submit_unit_source", "run_unit_probe")`, `denied=("test_blind.py", "decisions.json")`
  - `("human", "KP1b")`: `unit_scoped=False`, `allowed_fns=()`, `denied=()`
- Every role prompt is a non-empty descriptive string explaining the role's exact contract.
- Secret redaction patterns (`_SECRET_PATTERNS`): OpenAI-style `sk-[A-Za-z0-9_-]{16,}`, Anthropic-style `sk-ant-[A-Za-z0-9_-]{16,}`, Bearer tokens `Bearer\s+[A-Za-z0-9._-]{12,}`, AWS access keys `AKIA[0-9A-Z]{16}`, and generic `api_key=...` / `token=...` values >= 12 chars.

## Function Specifications

### 1. `get_role_spec(role: str, stage: str, unit_id: str | None) -> RoleSpec`
- Lookup `(role, stage)` in the role-stage table; raise `ValueError` for unknown `(role, stage)` pairs.
- If `unit_scoped` is `True`: require non-empty string `unit_id` (strip whitespace); otherwise raise `ValueError`.
- If `unit_scoped` is `False`: require `unit_id is None`; otherwise raise `ValueError`.
- Return a fresh `RoleSpec` instance with `unit_id=unit_id`.

### 2. `get_fn_spec(fn_name: str) -> SystemFnSpec`
- Reject any `fn_name` in `FORBIDDEN_AGENT_TOOLS` with `ValueError("forbidden agent tool: ...")`.
- Return matching `SystemFnSpec` from `SYSTEM_FN_SPECS`, or raise `ValueError("unknown system fn: ...")`.

### 3. `render_role_fn_schemas(role_spec: RoleSpec) -> tuple[tuple[str, str], ...]`
- For each `fn_name` in `role_spec.allowed_fns`:
  - Call `get_fn_spec(fn_name)`.
  - Build OpenAI-compatible function-tool JSON schema string via `json.dumps({"name": spec.fn_name, "description": spec.description, "parameters": json.loads(spec.params_schema_json)}, sort_keys=True)`.
  - Collect `(spec.fn_name, schema_json)`.
- Return tuple of pairs.

### 4. `filter_role_artifacts(role_spec: RoleSpec, artifact_keys: tuple[str, ...]) -> tuple[str, ...]`
- Enforce fail-closed blindness wall:
  - Normalize basename check (strip directory prefix after `/` or `\`) so `"units/foo/test_blind.py"` matches denied `"test_blind.py"`.
  - Drop any key whose exact value OR basename matches any entry in `role_spec.denied_artifacts`.
  - Also drop any key matching `"test_blind.py"` when `role_spec.role == "code_builder"` (defense in depth).
  - Also drop any key matching `"decisions.json"` when `role_spec.role in ("code_builder", "cold_auditor", "overall_auditor")` (defense in depth).
  - If `role_spec.allowed_read_artifacts` is non-empty and does not contain `"*"`, keep only keys whose exact value or basename is in `allowed_read_artifacts`.
- Return filtered tuple preserving order.

### 5. `verify_cross_model_diversity(builder_family: str, auditor_family: str) -> tuple[bool, str]`
- Normalize both by `.strip().lower()`.
- If either is empty: return `(False, "empty model family")`.
- If equal: return `(False, f"cross-model diversity violated: both use {b_norm}")`.
- Otherwise return `(True, f"distinct families: {b_norm} != {a_norm}")`.

### 6. `sanitize_display_output(raw_text: str) -> tuple[str, tuple[str, ...]]`
- Iterate through `_SECRET_PATTERNS` compiled regexes.
- Replace every match with `"[REDACTED:<label>]"`.
- Collect unique labels of redacted secrets into a tuple.
- Return `(redacted_text, redacted_labels)`.

## Helper Decomposition
- `_basename(key: str) -> str`
- `_is_denied_artifact(role_spec: RoleSpec, key: str) -> bool`
- `_is_allowed_artifact(role_spec: RoleSpec, key: str) -> bool`
- `_apply_redaction(text: str, label: str, pattern: re.Pattern[str]) -> tuple[str, bool]`

Every function stays strictly within `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.
