# jaraco/jaraco.context Reconstruction Map — KP1a Scan Report (ReHarn 0.4.3)

## KP1a Surgical Cut Overview

This KP1a scan report covers `jaraco/jaraco.context` at tag `v6.0.1` (commit `088151eb92eaf8801d027e126d4f7a262e422424`; 1 Python file, 356 LOC total, 23 spots, 10 public exports, 0 CLI scripts, 0 env signals).

We propose a **1-unit surgical cut** reconstructing the entire package module (`jaraco/context/__init__.py`):

- **Reconstruct (`adapter` — 1 unit):**
  1. `context` (`jaraco/context/__init__.py`, 356 LOC, SHA-256 `09e531ed9fb1cc6fe0334cce5cc48ba907cf37ffdc02f3ef947410ab9cf19af3`) — utility context managers and decorators (`pushd`, `tarball`, `strip_first_component`, `remove_readonly`, `robust_remover`, `temp_dir`, `repo_context`, `ExceptionTrap`, `suppress`, `on_interrupt`, plus module-level composed helpers `tarball_cwd` and `robust_temp_dir`).
- **Preserve (0 files):** No other Python source files exist in the package.

## Key Security & Structural Risks Identified (KP1a)

1. **CVE-2026-23949 — Zip Slip / Tar Slip Path Traversal & Filter Bypass (`jaraco/context/__init__.py:42-92`):**
   - `tarball()` calls `tf.extractall(path=target_dir, filter=strip_first_component)` (`jaraco/context/__init__.py:81`).
   - In Python 3.12+ (`tarfile` / `backports.tarfile`), passing a custom callable `filter=` **replaces** rather than composes with `tarfile.data_filter`.
   - `strip_first_component()` (`jaraco/context/__init__.py:87-92`) executes `_, member.name = member.name.split('/', 1)` and returns `member` with **zero path validation**:
     - **Parent-directory traversal (`../`)**: e.g., `foo/../../etc/passwd` strips to `../../etc/passwd` and extracts outside `target_dir`.
     - **Absolute path injection via double slash**: e.g., `foo//etc/passwd` strips to `/etc/passwd` (escaping `target_dir`, and bypassing any filter that only ran *before* stripping).
     - **Symlink / hardlink & special-file escape**: `member.linkname` (`SYMTYPE` / `LNKTYPE`), device nodes (`CHRTYPE` / `BLKTYPE` / `FIFOTYPE`), and setuid/setgid mode bits are never filtered or validated against `target_dir`.
     - **Unhandled `ValueError` on single-component entries**: archive entries without `/` (e.g., top-level directory `served`) crash `member.name.split('/', 1)`.
   - **Remediation invariant**: `strip_first_component()` must strip the leading path component safely, reject empty/absolute/traversal/backslash-escape names, and apply `tarfile.data_filter(member, path)` **after** stripping (plus strict destination containment) so both `tarball()` and direct callers of `strip_first_component` are fail-closed against CVE-2026-23949.

2. **Unsafe Default `target_dir` Derivation & Unclosed Network Stream in `tarball()` (`jaraco/context/__init__.py:75-84`):**
   - When `target_dir is None`, `target_dir = os.path.basename(url).replace('.tar.gz', '').replace('.tgz', '')` (`jaraco/context/__init__.py:75-76`) does not parse the URL path (leaving query strings/fragments) and does not guard against derived names like `""`, `"."`, `".."`, or path separators before `os.mkdir(target_dir)` and `finally: shutil.rmtree(target_dir)`.
   - `req = urllib.request.urlopen(url)` (`jaraco/context/__init__.py:79`) accepts arbitrary schemes (including `file://` and `ftp://`) and does not close `req` in a `with` / `contextlib.closing` block.

3. **VCS Option Injection in `repo_context()` (`jaraco/context/__init__.py:190-195`):**
   - `cmd = [exe, 'clone', url, repo_dir]` and `cmd.extend(['--branch', branch] * bool(branch))` pass untrusted `url` and `branch` directly to `git` / `hg` without rejecting leading `-` option flags (e.g., `--upload-pack=...` command execution in `git clone`) or using `--` argument separation.

4. **Overly Permissive `chmod(0o777)` in `remove_readonly()` (`jaraco/context/__init__.py:138`):**
   - `os.chmod(path, stat.S_IRWXU | stat.S_IRWXG | stat.S_IRWXO)` temporarily grants world-writable permissions before unlinking read-only files; owner-only `stat.S_IRWXU` is sufficient and safer.

5. **KP0 Structural, Load-Purity & Policy Findings (`surface_baseline.json`):**
   - **2 `load_events` (`module_call`)**:
     - `jaraco/context/__init__.py:125`: `tarball_cwd = _compose(pushd, tarball)`
     - `jaraco/context/__init__.py:171`: `robust_temp_dir = functools.partial(temp_dir, remover=robust_remover())` (also invokes `platform.system()` at import time).
     - Replace both with explicit `@contextlib.contextmanager` function definitions to achieve 0 load events while preserving exact call signatures.
   - **3 `INLINE_BRANCH_FORBIDDEN` (`ast.IfExp`, BLOCKING)**:
     - `jaraco/context/__init__.py:147` (`robust_remover`)
     - `jaraco/context/__init__.py:190` (`repo_context`: `exe` selection)
     - `jaraco/context/__init__.py:194` (`repo_context`: `stream` selection)
   - **6 `DISALLOWED_META_IMPORT` (BLOCKING without declaration)**:
     - `os` (line 7), `shutil` (line 9), `subprocess` (line 11), `sys` (line 12), `tempfile` (line 13), `urllib` (line 14).
   - **Line-length hotspots (`default_max_lines = 25`)**:
     - `tarball` (43 lines, CC 2, nesting 2), `_compose` (28 lines, CC 1, nesting 1), `raises` (26 lines, CC 1, nesting 1). All functions already satisfy `CC <= 4` and `nesting <= 2`.

## KP1b Review Trade-offs for Maintainer + Human Decision

- **`tarball(url)` URL scheme restriction (`http`/`https` vs `file://`)**: `urllib.request.urlopen(url)` currently permits `file://` and `ftp://`. KP1a recommends validating schemes to `("http", "https")` in `tarball()` to block SSRF/local-file read vectors, while noting that any downstream caller passing `file://` URLs would be rejected unless explicitly allowed at KP1b.
- **`strip_first_component` single-component archive entries**: When an archive contains a top-level entry with no `/` (e.g., `served` or `README`), KP1a recommends returning `None` (skipping the stripped root directory entry, matching `tar --strip-components=1` and `tarfile` filter semantics) or failing closed cleanly rather than raising raw `ValueError` from `split('/', 1)`.

```toml
[map_meta]
version = "0.4.3"
legacy_fp = "09e531ed9fb1cc6fe0334cce5cc48ba907cf37ffdc02f3ef947410ab9cf19af3"
surface_tests_fp = ""
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = false
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = ["backports"]
require_load_purity = true

[tier_policy]
tiers = ["core", "adapter"]

[tier_policy.allowed_deps]
core = ["core"]
adapter = ["core", "adapter"]

[tier_policy.unit_exceptions]

# --- Repo Cut Plan (all 1 Python file under jaraco/context/) ---

[repo_cut.context]
path = "jaraco/context/__init__.py"
cut_scope = "reconstruct"
subsystem = "context_managers"
compat_verdict = "KEEP_COMPAT"
rationale = "Single-module package containing CVE-2026-23949 Tar Slip path traversal in tarball()/strip_first_component(), VCS option injection in repo_context(), 2 import-time load_events (lines 125, 171), 3 forbidden inline ternary branches (lines 147, 190, 194), and 3 functions exceeding 25 lines."

[repo_cut.preserve_hashes]

# --- Public Surface Coverage (all 10 KP0 public exports) ---

[surface.exception_trap]
surface_id = "ExceptionTrap"
kind = "public_api"
entrypoint = "ExceptionTrap"
description = "Context manager and decorator helper (raises/passes) that traps specified exceptions and exposes type, value, tb, and bool truthiness."
keep_verdict = "KEEP_COMPAT"

[surface.on_interrupt]
surface_id = "on_interrupt"
kind = "public_api"
entrypoint = "on_interrupt"
description = "ContextDecorator converting KeyboardInterrupt into SystemExit(code), suppressing it, or ignoring it."
keep_verdict = "KEEP_COMPAT"

[surface.pushd]
surface_id = "pushd"
kind = "public_api"
entrypoint = "pushd"
description = "Context manager changing working directory to dir and restoring the original cwd on exit."
keep_verdict = "KEEP_COMPAT"

[surface.remove_readonly]
surface_id = "remove_readonly"
kind = "public_api"
entrypoint = "remove_readonly"
description = "shutil.rmtree error callback that clears read-only permissions on EACCES and retries removal."
keep_verdict = "KEEP_COMPAT"

[surface.repo_context]
surface_id = "repo_context"
kind = "public_api"
entrypoint = "repo_context"
description = "Context manager cloning a git or hg repository into a temporary directory and yielding its path."
keep_verdict = "KEEP_COMPAT"

[surface.robust_remover]
surface_id = "robust_remover"
kind = "public_api"
entrypoint = "robust_remover"
description = "Returns a platform-appropriate rmtree callable using remove_readonly on Windows and shutil.rmtree elsewhere."
keep_verdict = "KEEP_COMPAT"

[surface.strip_first_component]
surface_id = "strip_first_component"
kind = "public_api"
entrypoint = "strip_first_component"
description = "Tar extraction filter that strips the first path component and enforces tarfile.data_filter path containment (CVE-2026-23949 fix)."
keep_verdict = "KEEP_COMPAT"

[surface.suppress]
surface_id = "suppress"
kind = "public_api"
entrypoint = "suppress"
description = "Subclass of contextlib.suppress and contextlib.ContextDecorator enabling decorator usage."
keep_verdict = "KEEP_COMPAT"

[surface.tarball]
surface_id = "tarball"
kind = "public_api"
entrypoint = "tarball"
description = "Context manager downloading and streaming-extracting a tarball into target_dir with first-component stripping and cleanup on exit."
keep_verdict = "KEEP_COMPAT"

[surface.temp_dir]
surface_id = "temp_dir"
kind = "public_api"
entrypoint = "temp_dir"
description = "Context manager creating a temporary directory via tempfile.mkdtemp and removing it with remover on exit."
keep_verdict = "KEEP_COMPAT"

# --- Reconstructed Units (1 unit) ---

[unit.context]
unit_id = "context"
order = 1
file = "jaraco/context/__init__.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = ["os", "shutil", "subprocess", "sys", "tempfile", "urllib"]
responsibility = "Provide fail-closed context managers and decorators for directory switching, safe streaming tarball extraction, temporary directories, VCS checkout, and exception/interrupt handling."
invariants = [
  "Close CVE-2026-23949 in strip_first_component(member, path) and tarball(): strip the leading path component without mutating unsafe paths through, reject absolute paths, '..' traversal segments (including nested bypasses like foo/../../etc/passwd and foo//etc/passwd), Windows drive/backslash escapes, and apply tarfile.data_filter(member, path) AFTER stripping so symlinks, hardlinks, device files, and destination escapes are fail-closed.",
  "In tarball(url, target_dir=None), validate derived default target_dir from urllib.parse.urlparse(url).path (rejecting empty, '.', '..', or path separators), restrict urlopen schemes to http/https, close the urlopen stream with contextlib.closing, and always clean up created target_dir in finally.",
  "In repo_context(url, branch=None, quiet=True, dest_ctx=robust_temp_dir), reject leading '-' option injection in url and branch (raise ValueError) while preserving git-vs-hg selection ('git' in url), quiet DEVNULL redirection, and dest_ctx cleanup.",
  "In remove_readonly(func, path, exc_info), chmod with owner-only stat.S_IRWXU instead of 0o777 on EACCES for rmdir/remove/unlink and re-raise otherwise.",
  "Maintain strict load purity (0 KP0 load_events): define tarball_cwd and robust_temp_dir as explicit @contextlib.contextmanager functions rather than module-level _compose(...) and functools.partial(..., remover=robust_remover()) calls.",
  "Eliminate all ast.IfExp inline ternary expressions (robust_remover, repo_context) and decompose helpers so every function satisfies CC <= 6, nesting <= 3, and lines <= 25.",
  "Preserve backward compatibility for all 10 public exports plus tarball_cwd, robust_temp_dir, _compose, and Python < 3.12 backports.tarfile fallback.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def pushd(dir: str | os.PathLike) -> Iterator[str | os.PathLike]:",
  "def tarball(url, target_dir: str | os.PathLike | None = None) -> Iterator[str | os.PathLike]:",
  "def strip_first_component(member: tarfile.TarInfo, path) -> tarfile.TarInfo | None:",
  "def remove_readonly(func, path, exc_info):",
  "def robust_remover():",
  "def temp_dir(remover=shutil.rmtree):",
  "def repo_context(url, branch: str | None = None, quiet: bool = True, dest_ctx=robust_temp_dir):",
  "class ExceptionTrap:",
  "class suppress(contextlib.suppress, contextlib.ContextDecorator):",
  "class on_interrupt(contextlib.ContextDecorator):",
]
```
