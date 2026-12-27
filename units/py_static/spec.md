# Unit Contract: `py_static`

- **unit_id**: `py_static`
- **order**: `10`
- **file**: `reharn/adapters/lang/python/py_static.py`
- **zone**: `adapter_lang`
- **cut_scope**: `reconstruct`
- **depends_on**: `["ir_core"]`
- **allowed_env**: `[]`
- **allowed_meta_imports**: `[]`
- **complexity ceilings**: `max_cc = 6`, `max_nesting = 3`, `max_lines = 25`
- **spec links**: `SPEC-REHARN-01`, `SPEC-REHARN-02`, `SPEC-REHARN-03`, `SPEC-REHARN-09`

## Responsibility
Python Map-to-Env static adapter: tolerant legacy AST observation, `PublicSurfaceInventory` extraction (exports, signatures/defaults, CLI scripts, env keys), `TargetPolicy`-gated AST checks, `LinkGraph` / `SignatureIR` / static `EnvSignal` extraction, and blind test AST safety validation.

## Invariants
1. `observe_legacy_python` tolerates dynamic/untyped legacy Python and reports unanalyzable files/constructs (e.g., `SyntaxError`) as `UncheckedItem` without raising.
2. `validate_blind_test_ast` rejects FD-3/`sys.settrace` tampering, `eval`/`exec`, undeclared env reads, and internal mocks targeting `internal_modules`.
3. Flags `os.getenv`, `os.environ`, `os.environ.get`, `os.environb`, `os.getenvb`, `os.environ.copy`, aliased `os` imports, and `from os import ...`, marking computed/non-literal keys `is_dynamic=True`.
4. Pure stdlib Python `>=3.11`, zero I/O, zero `ast.IfExp`, every function `max_cc <= 6`, `max_nesting <= 3`, `max_lines <= 25`.

## Public Signatures (verbatim from `structure_map.md`)
```python
def observe_legacy_python(code_files: tuple[tuple[str, str], ...]) -> tuple[SpotTable, tuple[ComplexityMetric, ...], tuple[LoadEvent, ...], tuple[UncheckedItem, ...]]:
def extract_python_public_surface(code_files: tuple[tuple[str, str], ...], pyproject_text: str) -> PublicSurfaceInventory:
def parse_and_map_python(code_files: tuple[tuple[str, str], ...], meta_whitelists: tuple[tuple[str, tuple[str, ...]], ...], target_policy: TargetPolicy) -> tuple[SpotTable, tuple[ComplexityMetric, ...], tuple[LoadEvent, ...], tuple[Finding, ...]]:
def extract_links_and_typed_signatures(code_files: tuple[tuple[str, str], ...]) -> LinkGraph:
def extract_python_signature_ir(unit_id: str, signatures: tuple[str, ...]) -> tuple[SignatureIR, ...]:
def validate_python_signatures(signatures: tuple[str, ...]) -> tuple[Finding, ...]:
def extract_static_env_signals(code_files: tuple[tuple[str, str], ...], env_declarations: tuple[tuple[str, str], ...]) -> tuple[EnvSignal, ...]:
def validate_blind_test_ast(test_source: str, internal_modules: tuple[str, ...], allowed_env: tuple[str, ...]) -> tuple[Finding, ...]:
```
