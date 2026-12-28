# jaraco/jaraco.context Structure Map — KP1b Locked Cut Plan (ReHarn 0.4.3)

## H1 Human-Approved Surgical Cut & Ability-Zone Boundary

This locked `structure_map.md` covers `jaraco/jaraco.context` at tag `v6.0.1` (commit `088151eb92eaf8801d027e126d4f7a262e422424`; 1 Python file `jaraco/context/__init__.py`, 356 LOC, 23 spots, 10 public exports, 0 CLI scripts, 0 env signals).

**H1 Human Decisions Locked (Minimal Community Change, Fix Real Security Problems):**
1. **1-Unit Cut (`context` → `jaraco/context/__init__.py`):** Single-file package reconstructed cleanly to close CVE-2026-23949 and companion boundary hazards while preserving 100% of existing community APIs and behaviors.
2. **Minimal-Change Community Compatibility:**
   - **Keep `tarball(url)` compatible with `http://`, `https://`, and `file://` URLs** (do not break community/local callers passing `file://` URLs to `urlopen`; still close streams via `contextlib.closing` and sanitize default `target_dir` derived from `urlparse(url).path`).
   - **Close CVE-2026-23949 cleanly:** In `strip_first_component(member, path)`, safely strip the leading component (returning `None` for root-only single-component entries without `/` so `tar --strip-components=1` semantics hold), reject traversal/absolute/backslash escapes (`..`, leading `/`, Windows drive/backslash), and apply `tarfile.data_filter(member, path)` **after** stripping so `foo/../../etc/passwd`, `foo//etc/passwd`, symlink/hardlink escapes, and special device files are fail-closed.
   - **Close companion security bugs with zero breaking change:** Reject leading `-` option injection in `repo_context()` (`url`/`branch`), use owner-only `stat.S_IRWXU` instead of `0o777` in `remove_readonly()`.
   - **ReHarn Structural & Load-Purity Gates:** Replace the 2 module-level `load_events` (`tarball_cwd`, `robust_temp_dir`) with explicit `@contextlib.contextmanager` functions, eliminate 3 `ast.IfExp` inline branches, and keep all functions within `CC <= 6`, `nesting <= 3`, `lines <= 25`.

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
rationale = "Single-module package containing CVE-2026-23949 Tar Slip path traversal in tarball()/strip_first_component(), VCS option injection in repo_context(), 0o777 chmod in remove_readonly(), 2 import-time load_events (lines 125, 171), 3 forbidden inline ternary branches (lines 147, 190, 194), and 3 functions exceeding 25 lines."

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
  "Close CVE-2026-23949 in strip_first_component(member, path) and tarball(): safely strip the first path component (returning None for root-only entries with no '/' or empty remainder after stripping), reject absolute paths, '..' traversal segments (including nested bypasses like foo/../../etc/passwd and foo//etc/passwd), Windows drive/backslash escapes, and apply tarfile.data_filter(member, path) AFTER stripping so symlinks, hardlinks, device files, and destination escapes are fail-closed.",
  "In tarball(url, target_dir=None), keep http://, https://, and file:// URLs working for community compatibility (rejecting other unexpected schemes), validate derived default target_dir from urllib.parse.urlparse(url).path (rejecting empty, '.', '..', or path separators), close the urlopen stream with contextlib.closing, and always clean up created target_dir in finally.",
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
