# Unit Design: `role_contract_core`

## 1. Unit Contract & Boundaries

- **Unit ID**: `role_contract_core` (order `3`, zone `core`, cut_scope `adapt`)
- **Target File**: `reharn/core/role_contract_core.py`
- **Depends On**: `ir_core` (`from reharn.core.ir_core import RoleSpec, SystemFnSpec`)
- **Allowed Env**: `[]` (none)
- **Allowed Meta Imports**: `[]` (zero I/O; pure stdlib only: `json`, `re`)
- **TCB Policy Constraints**:
  - `stdlib_only = true` (`allowed_third_party = []`)
  - `forbid_inline_branch = true` (`0` `ast.IfExp` ternary expressions)
  - `max_cc = 6` per function
  - `max_nesting = 3` per function
  - `max_lines = 25` per function
  - `require_load_purity = true` (`0` module-level load/call events; all module-level tables must be pure literals)

## 2. Public Surface (100% Backward-Compatible)

Preserved module constants:
- `FORBIDDEN_AGENT_TOOLS: tuple[str, ...] = ("bash", "shell", "write_file", "edit_file")`
- `VALID_ROLES: tuple[str, ...] = ("restructure_agent", "overall_auditor", "architect", "cold_auditor", "code_builder", "human")`

All 7 exact public signatures (6 preserved unchanged + 1 added):

```python
def get_role_spec(role: str, stage: str, unit_id: str | None) -> RoleSpec:
def get_fn_spec(fn_name: str) -> SystemFnSpec:
def render_role_fn_schemas(role_spec: RoleSpec) -> tuple[tuple[str, str], ...]:
def filter_role_artifacts(role_spec: RoleSpec, artifact_keys: tuple[str, ...]) -> tuple[str, ...]:
def verify_cross_model_diversity(builder_family: str, auditor_family: str) -> tuple[bool, str]:
def sanitize_display_output(raw_text: str) -> tuple[str, tuple[str, ...]]:
def build_role_packet_contract(role_alias: str, unit_id: str | None, candidate_files: tuple[tuple[str, str], ...]) -> tuple[RoleSpec, tuple[tuple[str, str], ...], tuple[str, ...]]:
```

## 3. Declarative Role & Alias Tables

All existing tables (`_SYSTEM_FN_DEFS`, `_ROLE_DEFS`, `_SECRET_PATTERN_DEFS`) remain intact as pure module-level literals.

Add pure literal alias mapping table:

```python
_ROLE_ALIAS_MAP: dict[str, tuple[str, str]] = {
    "kp1a": ("restructure_agent", "KP1a"),
    "kp1c": ("overall_auditor", "KP1c"),
    "kp2a": ("architect", "KP2a"),
    "kp2b": ("cold_auditor", "KP2b"),
    "kp3": ("code_builder", "KP3"),
    "kp4": ("overall_auditor", "KP4"),
}
```

Role blindness invariants locked in `_ROLE_DEFS` and hard-denied enforcement:
- `code_builder` (`KP3`): `denied_artifacts` always includes `("test_blind.py", "decisions.json")`.
- `restructure_agent` (`KP1a`): `denied_artifacts` includes `("test_blind.py", "decisions.json")`.
- `overall_auditor` (`KP1c`, `KP4`) and `cold_auditor` (`KP2b`): `denied_artifacts` always includes `("decisions.json",)`.
- `architect` (`KP2a`): `denied_artifacts` includes `("decisions.json",)`.
- `cold_auditor` (`KP2b`) is explicitly permitted to read `test_blind.py` (it audits `design.md` and `test_blind.py`).

## 4. Function Specifications

### 4.1 Existing 6 Functions (Preserved Behavior)

1. **`get_role_spec(role, stage, unit_id) -> RoleSpec`**
   - Looks up `(role, stage)` in `_ROLE_DEFS`; raises `ValueError` if unknown.
   - If `unit_scoped` is `True`, requires non-empty `unit_id` (after `.strip()`); raises `ValueError` otherwise, and stores `unit_id.strip()`.
   - If `unit_scoped` is `False`, requires `unit_id is None`; raises `ValueError` otherwise.

2. **`get_fn_spec(fn_name) -> SystemFnSpec`**
   - Raises `ValueError` if `fn_name in FORBIDDEN_AGENT_TOOLS`.
   - Returns matching `SystemFnSpec` from `_SYSTEM_FN_DEFS`; raises `ValueError` if unknown.

3. **`render_role_fn_schemas(role_spec) -> tuple[tuple[str, str], ...]`**
   - For each `fn_name` in `role_spec.allowed_fns`, resolves `get_fn_spec(fn_name)` and emits `(fn_name, json.dumps({"name": ..., "description": ..., "parameters": json.loads(...)}, sort_keys=True))`.

4. **`filter_role_artifacts(role_spec, artifact_keys) -> tuple[str, ...]`**
   - Strips any key matched by the role blindness wall (checking both exact `role_spec.denied_artifacts` and normalized path segments / compiled & backup variants against effective denied names).
   - Retains remaining keys allowed by `role_spec.allowed_read_artifacts` (`"*"` or empty allows all; otherwise matches exact key or normalized basename).

5. **`verify_cross_model_diversity(builder_family, auditor_family) -> tuple[bool, str]`**
   - Normalizes both via `.strip().lower()`.
   - Returns `(False, "empty model family")` if either is empty.
   - Returns `(False, ...)` if equal; `(True, ...)` if distinct.

6. **`sanitize_display_output(raw_text) -> tuple[str, tuple[str, ...]]`**
   - Applies `_SECRET_PATTERN_DEFS` (`anthropic_key`, `openai_key`, `bearer_token`, `aws_key`, `api_key_kv`) sequentially via `re.subn`, replacing hits with `[REDACTED:<label>]`.
   - Returns `(redacted_text, matched_labels)` with unique labels in detection order.

### 4.2 New Function: `build_role_packet_contract`

```python
def build_role_packet_contract(
    role_alias: str,
    unit_id: str | None,
    candidate_files: tuple[tuple[str, str], ...],
) -> tuple[RoleSpec, tuple[tuple[str, str], ...], tuple[str, ...]]:
```

**Step 1 — Alias Resolution & `unit_id` Validation**:
- Normalize `alias_key = role_alias.strip().lower()`.
- Look up `alias_key` in `_ROLE_ALIAS_MAP`. If missing, raise `ValueError(f"unknown role alias: {role_alias}")`.
- Delegate to `role_spec = get_role_spec(role, stage, unit_id)`.
  - Automatically enforces non-empty trimmed `unit_id` for `kp2a`, `kp2b`, `kp3`.
  - Automatically enforces `unit_id is None` for `kp1a`, `kp1c`, `kp4`.

**Step 2 — Dual Key + Path Blindness Wall**:
For each `(artifact_key, file_path)` in `candidate_files`:
- Compute effective denied artifact names for `role_spec`:
  - Start with `role_spec.denied_artifacts`.
  - Hard-enforce `"test_blind.py"` and `"decisions.json"` for `role == "code_builder"`.
  - Hard-enforce `"decisions.json"` for `role in ("cold_auditor", "overall_auditor")`.
- Normalize BOTH `artifact_key` AND `file_path`:
  - Replace `\` with `/`, split on `/`, ignore empty segments.
  - Inspect EVERY segment (directory components as well as final basename).
- Variant matching rule for a segment `seg` against a denied name `denied` (both trimmed and lowercased):
  - Strip leading `.` from `seg` (catches swap/hidden backups like `.test_blind.py.swp` or `.decisions.json.swp`).
  - Match if `candidate.startswith(low_den)`:
    - Matches exact names (`test_blind.py`, `decisions.json`), case variants (`TEST_BLIND.PY`), compiled direct variants (`test_blind.pyc`, `test_blind.pyo`), and backup/temp variants (`test_blind.py.bak`, `test_blind.py~`, `decisions.json.bak`, `decisions.json~`).
  - If `low_den.endswith(".py")`, also match compiled tag variants:
    - Let `prefix = low_den[:-3] + "."`.
    - Match if `candidate.startswith(prefix)` and `candidate.endswith((".pyc", ".pyo"))` (catches `__pycache__/test_blind.cpython-312.pyc`, `test_blind.cpython-311.opt-1.pyc`).
- Also check exact membership of `artifact_key` or `file_path` in `role_spec.denied_artifacts`.
- **Fail-closed behavior on spoofed keys**:
  - If `artifact_key="harmless.txt"` and `file_path="units/u1/test_blind.py"`, the offending path segment `"test_blind.py"` triggers denial. The tuple is stripped (NEVER included in `allowed_files`), and the offending segment/name (`"test_blind.py"`) is recorded in `denied_names`.
  - Similarly, if `artifact_key="units/u1/test_blind.py"` and `file_path="units/u1/safe.txt"`, the offending key segment `"test_blind.py"` triggers denial and is recorded in `denied_names`.
  - If an entry is not denied, check `_is_allowed_artifact(role_spec, artifact_key)` before appending `(artifact_key, file_path)` to `allowed_files`.

**Step 3 — Deterministic Return Value**:
- Return `(role_spec, tuple(allowed), tuple(sorted(denied_set)))`:
  - `role_spec`: canonical `RoleSpec` from `get_role_spec`.
  - `allowed_files`: `tuple[tuple[str, str], ...]` preserving input order of passing `(artifact_key, file_path)` pairs.
  - `denied_names`: `tuple[str, ...]` sorted, deduplicated tuple of stripped offending names/basenames.

## 5. Complexity-Safe Helper Decomposition

To stay strictly within `CC <= 6`, `nesting <= 3`, `lines <= 25`, and `0 ast.IfExp`:
- `_effective_denied_names(role_spec: RoleSpec) -> tuple[str, ...]` (`CC <= 3`)
- `_is_compiled_py_variant(candidate: str, low_den: str) -> bool` (`CC <= 3`)
- `_matches_denied_name(raw_seg: str, low_den: str) -> bool` (`CC <= 4`)
- `_find_denied_segment(raw_ref: str, denied_names: tuple[str, ...]) -> str | None` (`CC <= 4`, calls `_seg_denied_match`)
- `_resolve_denied_label(role_spec: RoleSpec, artifact_key: str, file_path: str) -> str | None` (`CC <= 5`)
- `build_role_packet_contract(...)` (`CC <= 5`, `nesting <= 2`, `<= 18` lines)

All helpers are pure, zero-I/O, zero ternary (`ast.IfExp`), and zero module-level load calls.
