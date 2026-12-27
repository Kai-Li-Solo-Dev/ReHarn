# pypa/pipx Scale 2 Reconstruction Map — KP1a Proposal (ReHarn)

## Executive Summary

Target: **`pypa/pipx` `1.22.0`** (commit `0804e40`, **62** Python files under `src/pipx/`, **28,207** LOC, **1,072** KP0 spots).

`pipx 1.22.0` is already a relatively modern, security-conscious codebase (featuring `changeable_by_others`, `open_owner_only`, `owner_only_file_lock`, `_private_pip`, and `tarfile` `filter="data"`). A full rewrite would create massive regression blast radius across 24 CLI subcommands, dual `pip`/`uv` backends, Windows launcher shims, and 2,413-LOC `package_specifier.py`.

Instead, this KP1a proposal applies a **surgical Scale 2 cut**:
- **Preserve byte-for-byte (SHA-256 locked):** **58 of 62 files (93.5%)** — `27,253` LOC (`96.6%` of codebase).
- **Reconstruct (`core` + `adapter`):** **4 self-contained security/boundary units (6.5%)** — `954` LOC (`3.4%` of codebase):
  1. `redact` (`src/pipx/redact.py`, 169 LOC, `core`) — zero-dependency URL credential & secret-query redaction engine.
  2. `trash` (`src/pipx/trash.py`, 123 LOC, `adapter`) — directory/file deletion, trash staging, and Windows running-launcher swap boundary.
  3. `replay_provenance` (`src/pipx/replay_provenance.py`, 179 LOC, `adapter`) — post-install `.dist-info/direct_url.json` and `RECORD` provenance rewriter.
  4. `standalone_python` (`src/pipx/standalone_python.py`, 483 LOC, `adapter`) — `python-build-standalone` release index fetcher, resuming downloader, SHA-256 verifier, and tarball extractor.

---

## Real Security & Fail-Closed Risks Discovered in `pipx 1.22.0`

### 1. `src/pipx/redact.py` (169 LOC — `core`)
- **Multi-URL token redaction corruption / bypass (`src/pipx/redact.py:108-137`)**: `_redact_query_urls()` only splits multiple URLs inside a non-whitespace token when preceded by a literal comma (`word[offset - 1] == ","`, line 114). In compact JSON or structured output (e.g. `{"a":"https://public/x","b":"https://private/y?token=secret"}`), `word[offset - 1]` is `"` rather than `,`, so `_redact_query_word()` searches only the first `_URL_START` and treats the second URL as part of the first URL's path/query/fragment, either corrupting surrounding JSON delimiters or swallowing content.
- **Incomplete secret query-key coverage (`src/pipx/redact.py:38-56`)**: `_SECRET_QUERY_KEYS` omits common credential/token parameters (`secret`, `passwd`, `pwd`, `jwt`, `bearer`, `authorization`, `x_api_key`, `x_auth_token`, `x_amz_credential`, `x_goog_credential`, `sas_token`, `session_id`).
- **Policy violations**: 4 inline ternary branches (`lines 81, 101, 123, 126`).

### 2. `src/pipx/trash.py` (123 LOC — `adapter`)
- **Symlink-following `rmdir()` (`src/pipx/trash.py:48-66`)**: Line 48 checks `if not path.is_dir(): return`, which **follows symlinks**. On a symlink to a directory, `shutil.rmtree(path, ignore_errors=True)` (line 53) silently swallows `OSError("Cannot call rmtree on a symbolic link")`, then line 55 `if path.is_dir():` is still `True` and line 60 `path.rename(_get_trash_file(path))` moves the symlink into trash (or warns) instead of failing closed / refusing symlinks cleanly at entry.
- **Non-atomic, predictable trash path & symlinked `CTX.trash` (`src/pipx/trash.py:36-39`)**: `_get_trash_file()` uses `CTX.trash.mkdir(mode=0o755, exist_ok=True)` (instead of `mkdir_managed` + rejecting symlinked `CTX.trash`), generates predictable 8-char `random.choices` names without collision checks, and produces malformed names (`f"{prefix}."`) if `path.name` is empty.
- **Exception masking in `running_launcher_moved_aside()` (`src/pipx/trash.py:113-115`)**: `finally: if not launcher.exists(): aside.rename(launcher)` is unguarded; an `OSError` during restore masks the original exception from the caller's `yield` block.
- **Load-time side effect**: Module-level `logging.getLogger(__name__)` at `src/pipx/trash.py:19`.

### 3. `src/pipx/replay_provenance.py` (179 LOC — `adapter`)
- **Symlink TOCTOU `chmod(0o777)` in `_replace_metadata()` (`src/pipx/replay_provenance.py:160-171`)**: Line 168 runs `temporary.chmod(stat.S_IMODE(path.lstat().st_mode))` without checking `stat.S_ISREG(st.st_mode)`. If `path` is swapped to a symlink between `_read_metadata()` and `_replace_metadata()`, `lstat().st_mode` on Linux is `0o777`, making the newly replaced `RECORD` or `direct_url.json` **world-writable (`0o777`)**.
- **Unvalidated `RECORD` rows & high complexity (`src/pipx/replay_provenance.py:89-133`)**: `_restore_archive_record()` is 45 lines (CC 14) and does not validate that `RECORD` rows conform to PEP 427 (3 columns, no NUL bytes) before rewriting.

### 4. `src/pipx/standalone_python.py` (483 LOC — `adapter`)
- **Unvalidated URL schemes & digests from cached `index.json` (`src/pipx/standalone_python.py:247-271, 321-336`)**: `_load_cached_index()` / `_is_valid_python_index()` only checks that each release entry is a 2-string pair. It does **not** enforce `https://` scheme or `^sha256:[0-9a-fA-F]{64}$` digest format. `_download_resuming()` passes the link straight to `urllib.request.urlopen()` (line 331), which accepts `file://`, `ftp://`, or plaintext `http://` URLs and follows arbitrary redirects (including `https -> http`/`file`).
- **Non-atomic, symlink-following `index.json` write (`src/pipx/standalone_python.py:240-243`)**: `index_file.write_text(...)` follows a pre-existing symlink and writes non-atomically without locking.
- **Unbounded GitHub API JSON read (`src/pipx/standalone_python.py:288-296`)**: `_fetch_release_data()` calls `json.load(response)` with no byte cap and no redirect scheme guard.
- **Symlink hazards in `_staging_dir()` / `_install_atomically()` (`src/pipx/standalone_python.py:303-318, 433-446`)**: `staging_dir.exists()` and `backup_dir.exists()` follow symlinks before `shutil.rmtree()`, and `download_dir / "python"` (line 158) is not verified to be a non-symlink directory inside `download_dir` before atomic replacement.
- **Fail-open fallback extraction (`src/pipx/standalone_python.py:424-427`)**: In `_extract_member()`, if `tar.extractfile(member)` returns `None`, it silently creates an empty 0-byte file instead of raising `PipxError`.
- **Load-time side effect**: Module-level `logging.getLogger(__name__)` at `src/pipx/standalone_python.py:48`.

### Additional Hotspots Audited (Deferred to H1 Options Below)
- **`src/pipx/script.py` (557 LOC)**:
  - `read_script_file()` (`lines 170-183`) reads local files/named pipes with no size cap (unlike `download_script`'s 10 MiB cap).
  - `_reject_http_credentials()` (`lines 237-243`) only checks `parts.username is not None` instead of `has_url_credentials(url)`.
  - `_read_script_response()` (`lines 311-319`) reads up to 10 MiB+1 before checking if `response.length > max_script_bytes`.
  - `_write_wheel()` (`lines 430-491`) interpolates `script.app` into `entry_points.txt` (line 456) and `package_name` into `METADATA` (line 475) without guarding against embedded newlines/control characters.
- **`src/pipx/subprocess_runner.py` (624 LOC)**: Already heavily hardened (`_protect_pip_arguments`, `PYTHONSAFEPATH=1`, `umask go-w`, PTY draining, process-group signaling), but has 22 inline branches and 4 module-level load events (`lines 63, 72-74`). Preserved by default to avoid POSIX/Windows PTY/signal regression blast radius.

---

## KP1b Trade-Off Options for Human Decision (H1)

- **Option A (Recommended Default — 4 Units, 93.5% Preserved / 58 of 62 files)**:
  Reconstruct `redact`, `trash`, `replay_provenance`, and `standalone_python` (`954` LOC). Highest security-per-LOC ratio, zero cross-command regression risk, and every unit has dedicated upstream tests (`tests/test_redact.py`, `tests/test_trash.py`, `tests/test_replay_provenance.py`, `tests/test_standalone_interpreter.py`).
- **Option B (Expanded Script Boundary — 5 Units, 91.9% Preserved / 57 of 62 files)**:
  Option A + `script` (`src/pipx/script.py`, 557 LOC). Additionally closes local script size-cap, `has_url_credentials` fail-closed URL check, pre-read `Content-Length` cap, and `METADATA`/`entry_points.txt` newline injection guard in synthetic script wheels (`tests/test_script.py`).
- **Option C (Full Low-Level Security Core — 6 Units, 90.3% Preserved / 56 of 62 files)**:
  Option B + `subprocess_runner` (`src/pipx/subprocess_runner.py`, 624 LOC). Eliminates all 22 inline branches and load events in the subprocess boundary, at higher Windows/POSIX PTY test-maintenance cost (`tests/test_subprocess_runner.py`).

---

## ReHarn Scale 2 Structure Map (TOML)

```toml
[map_meta]
version = "0.4.2"
legacy_fp = "0804e40"
surface_tests_fp = ""
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = false
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = ["pipx", "argcomplete", "filelock", "packaging", "platformdirs", "userpath"]
require_load_purity = true

[tier_policy]
tiers = ["core", "adapter"]

[tier_policy.allowed_deps]
core = ["core"]
adapter = ["core", "adapter"]

[tier_policy.unit_exceptions]

# --- Repo Cut Plan (all 62 Python files under src/pipx/) ---

[repo_cut.pkg_init]
path = "src/pipx/__init__.py"
cut_scope = "preserve"
subsystem = "facade"
compat_verdict = "KEEP_COMPAT"
rationale = "Package metadata and version exports; zero security boundary."

[repo_cut.pkg_main]
path = "src/pipx/__main__.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "Thin python -m pipx entrypoint."

[repo_cut.env_parsing]
path = "src/pipx/_env_parsing.py"
cut_scope = "preserve"
subsystem = "config"
compat_verdict = "KEEP_COMPAT"
rationale = "45-LOC pure env parser (max CC 6, nesting 1, 9 lines/fn); already fail-closed."

[repo_cut.private_pip]
path = "src/pipx/_private_pip.py"
cut_scope = "preserve"
subsystem = "security_helper"
compat_verdict = "KEEP_COMPAT"
rationale = "49-LOC audit-hook wrapper relying on reconstructed pipx.redact.has_url_credentials."

[repo_cut.animate]
path = "src/pipx/animate.py"
cut_scope = "preserve"
subsystem = "ui"
compat_verdict = "KEEP_COMPAT"
rationale = "Terminal spinner animation utility with no security boundary."

[repo_cut.backends_init]
path = "src/pipx/backends/__init__.py"
cut_scope = "preserve"
subsystem = "backends"
compat_verdict = "KEEP_COMPAT"
rationale = "Backend package re-exports."

[repo_cut.backends_base]
path = "src/pipx/backends/_base.py"
cut_scope = "preserve"
subsystem = "backends"
compat_verdict = "KEEP_COMPAT"
rationale = "Abstract Backend protocol and JSON process output parsers."

[repo_cut.backends_pip]
path = "src/pipx/backends/pip.py"
cut_scope = "preserve"
subsystem = "backends"
compat_verdict = "KEEP_COMPAT"
rationale = "PipBackend implementation; preserved to keep Scale 2 blast radius bounded."

[repo_cut.backends_registry]
path = "src/pipx/backends/registry.py"
cut_scope = "preserve"
subsystem = "backends"
compat_verdict = "KEEP_COMPAT"
rationale = "Thin backend selector and validator (max CC 6)."

[repo_cut.backends_uv]
path = "src/pipx/backends/uv.py"
cut_scope = "preserve"
subsystem = "backends"
compat_verdict = "KEEP_COMPAT"
rationale = "UvBackend implementation; preserved to keep Scale 2 blast radius bounded."

[repo_cut.cache_key]
path = "src/pipx/cache_key.py"
cut_scope = "preserve"
subsystem = "security_helper"
compat_verdict = "KEEP_COMPAT"
rationale = "73-LOC secret reader/creator already using O_NOFOLLOW, O_NONBLOCK, fstat, and mkstemp."

[repo_cut.colors]
path = "src/pipx/colors.py"
cut_scope = "preserve"
subsystem = "ui"
compat_verdict = "KEEP_COMPAT"
rationale = "ANSI color helper."

[repo_cut.commands_init]
path = "src/pipx/commands/__init__.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Commands package re-exports."

[repo_cut.cmd_cache]
path = "src/pipx/commands/cache.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Cache subcommand handler."

[repo_cut.cmd_common]
path = "src/pipx/commands/common.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Shared command helpers and resource exposure orchestration."

[repo_cut.cmd_ensure_path]
path = "src/pipx/commands/ensure_path.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "userpath PATH integration command."

[repo_cut.cmd_environment]
path = "src/pipx/commands/environment.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Read-only environment inspection command."

[repo_cut.cmd_execute]
path = "src/pipx/commands/execute.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Direct app execution command."

[repo_cut.cmd_expose]
path = "src/pipx/commands/expose.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Expose/unexpose subcommands; relies on reconstructed pipx.trash.safe_unlink."

[repo_cut.cmd_health]
path = "src/pipx/commands/health.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Environment health-check subcommand."

[repo_cut.cmd_inject]
path = "src/pipx/commands/inject.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Inject subcommand handler."

[repo_cut.cmd_install]
path = "src/pipx/commands/install.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Install and install-all subcommand handler."

[repo_cut.cmd_interpreter]
path = "src/pipx/commands/interpreter.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Interpreter management subcommands; delegates downloads to reconstructed standalone_python."

[repo_cut.cmd_list_packages]
path = "src/pipx/commands/list_packages.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Read-only package listing and JSON export command."

[repo_cut.cmd_manifest]
path = "src/pipx/commands/manifest.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Tool manifest lock/sync subcommands."

[repo_cut.cmd_outdated]
path = "src/pipx/commands/outdated.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Outdated package inspection command."

[repo_cut.cmd_pin]
path = "src/pipx/commands/pin.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Pin/unpin subcommands."

[repo_cut.cmd_reinstall]
path = "src/pipx/commands/reinstall.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Reinstall and reinstall-all subcommands."

[repo_cut.cmd_reset]
path = "src/pipx/commands/reset.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Reset subcommand."

[repo_cut.cmd_run]
path = "src/pipx/commands/run.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Ephemeral run subcommand."

[repo_cut.cmd_run_pip]
path = "src/pipx/commands/run_pip.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "runpip passthrough subcommand."

[repo_cut.cmd_run_uv]
path = "src/pipx/commands/run_uv.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "runuv passthrough subcommand."

[repo_cut.cmd_transaction]
path = "src/pipx/commands/transaction.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Transactional venv backup/recovery; delegates deletion to reconstructed pipx.trash."

[repo_cut.cmd_uninject]
path = "src/pipx/commands/uninject.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Uninject subcommand."

[repo_cut.cmd_uninstall]
path = "src/pipx/commands/uninstall.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Uninstall and uninstall-all subcommands."

[repo_cut.cmd_upgrade]
path = "src/pipx/commands/upgrade.py"
cut_scope = "preserve"
subsystem = "commands"
compat_verdict = "KEEP_COMPAT"
rationale = "Upgrade, upgrade-all, and upgrade-shared subcommands."

[repo_cut.constants]
path = "src/pipx/constants.py"
cut_scope = "preserve"
subsystem = "core_types"
compat_verdict = "KEEP_COMPAT"
rationale = "Platform constants, exit codes, and enums."

[repo_cut.emojis]
path = "src/pipx/emojis.py"
cut_scope = "preserve"
subsystem = "ui"
compat_verdict = "KEEP_COMPAT"
rationale = "Terminal emoji detection."

[repo_cut.fanout]
path = "src/pipx/fanout.py"
cut_scope = "preserve"
subsystem = "concurrency"
compat_verdict = "KEEP_COMPAT"
rationale = "Concurrent fan-out and signal/process-group coordination."

[repo_cut.interpreter]
path = "src/pipx/interpreter.py"
cut_scope = "preserve"
subsystem = "runtime"
compat_verdict = "KEEP_COMPAT"
rationale = "Python interpreter discovery; delegates standalone downloads to reconstructed standalone_python."

[repo_cut.main]
path = "src/pipx/main.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "2,500-LOC argparse CLI definition and top-level dispatcher."

[repo_cut.options]
path = "src/pipx/options.py"
cut_scope = "preserve"
subsystem = "core_types"
compat_verdict = "KEEP_COMPAT"
rationale = "Immutable option dataclasses."

[repo_cut.package_specifier]
path = "src/pipx/package_specifier.py"
cut_scope = "preserve"
subsystem = "spec_parser"
compat_verdict = "KEEP_COMPAT"
rationale = "2,413-LOC PEP 508/pip/uv option & ownership engine; preserved to keep Scale 2 cut surgical."

[repo_cut.paths]
path = "src/pipx/paths.py"
cut_scope = "preserve"
subsystem = "config"
compat_verdict = "KEEP_COMPAT"
rationale = "Global CTX path context and GitHub Actions home guard."

[repo_cut.pipx_metadata_file]
path = "src/pipx/pipx_metadata_file.py"
cut_scope = "preserve"
subsystem = "metadata"
compat_verdict = "KEEP_COMPAT"
rationale = "pipx_metadata.json schema and checkpoint persistence."

[repo_cut.redact]
path = "src/pipx/redact.py"
cut_scope = "reconstruct"
subsystem = "security_core"
compat_verdict = "KEEP_COMPAT"
rationale = "Zero-dependency URL credential and secret-query redaction engine; fixes multi-URL token redaction corruption and expands fail-closed secret query key coverage."

[repo_cut.replay_constraints]
path = "src/pipx/replay_constraints.py"
cut_scope = "preserve"
subsystem = "replay"
compat_verdict = "KEEP_COMPAT"
rationale = "Replay constraint coordinator; delegates provenance rewriting to reconstructed replay_provenance."

[repo_cut.replay_provenance]
path = "src/pipx/replay_provenance.py"
cut_scope = "reconstruct"
subsystem = "replay_security"
compat_verdict = "KEEP_COMPAT"
rationale = "Post-install direct_url.json and RECORD rewriter; closes symlink lstat chmod(0o777) TOCTOU bug and hardens PEP 427 RECORD validation."

[repo_cut.replay_wheels]
path = "src/pipx/replay_wheels.py"
cut_scope = "preserve"
subsystem = "replay"
compat_verdict = "KEEP_COMPAT"
rationale = "Replay wheel selection and materialization."

[repo_cut.requires_python]
path = "src/pipx/requires_python.py"
cut_scope = "preserve"
subsystem = "runtime"
compat_verdict = "KEEP_COMPAT"
rationale = "Requires-Python constraint parser and interpreter matcher."

[repo_cut.resource_copies]
path = "src/pipx/resource_copies.py"
cut_scope = "preserve"
subsystem = "exposure"
compat_verdict = "KEEP_COMPAT"
rationale = "Copy-mode exposure receipts; already strips setuid/setgid and uses owner-only locks."

[repo_cut.result]
path = "src/pipx/result.py"
cut_scope = "preserve"
subsystem = "ui"
compat_verdict = "KEEP_COMPAT"
rationale = "Structured OperationResult and JSON envelope renderer."

[repo_cut.script]
path = "src/pipx/script.py"
cut_scope = "preserve"
subsystem = "script_runner"
compat_verdict = "KEEP_COMPAT"
rationale = "PEP 723 script downloader and wheel synthesizer (offered as H1 Option B candidate)."

[repo_cut.self_install]
path = "src/pipx/self_install.py"
cut_scope = "preserve"
subsystem = "config"
compat_verdict = "KEEP_COMPAT"
rationale = "Self-managed pipx environment discovery."

[repo_cut.shared_libs]
path = "src/pipx/shared_libs.py"
cut_scope = "preserve"
subsystem = "runtime"
compat_verdict = "KEEP_COMPAT"
rationale = "Shared packaging libraries management."

[repo_cut.standalone_python]
path = "src/pipx/standalone_python.py"
cut_scope = "reconstruct"
subsystem = "network_archive"
compat_verdict = "KEEP_COMPAT"
rationale = "Standalone Python release fetcher, downloader, SHA-256 verifier, and tarball extractor; closes unvalidated index.json URL/digest schemes, redirect downgrade, symlink writes, and fail-open fallback extraction."

[repo_cut.subprocess_runner]
path = "src/pipx/subprocess_runner.py"
cut_scope = "preserve"
subsystem = "runtime"
compat_verdict = "KEEP_COMPAT"
rationale = "Subprocess, PTY, and credential-redacted execution wrapper (offered as H1 Option C candidate)."

[repo_cut.trash]
path = "src/pipx/trash.py"
cut_scope = "reconstruct"
subsystem = "fs_security"
compat_verdict = "KEEP_COMPAT"
rationale = "Filesystem deletion and trash staging boundary; closes symlink-following rmdir(), symlinked CTX.trash, predictable temp names, and exception-masking launcher restore."

[repo_cut.util]
path = "src/pipx/util.py"
cut_scope = "preserve"
subsystem = "core_helpers"
compat_verdict = "KEEP_COMPAT"
rationale = "Shared PipxError, mkdir_managed, owner_only_file_lock, and path helpers."

[repo_cut.venv]
path = "src/pipx/venv.py"
cut_scope = "preserve"
subsystem = "runtime"
compat_verdict = "KEEP_COMPAT"
rationale = "1,600-LOC Venv and VenvContainer lifecycle manager."

[repo_cut.venv_inspect]
path = "src/pipx/venv_inspect.py"
cut_scope = "preserve"
subsystem = "runtime"
compat_verdict = "KEEP_COMPAT"
rationale = "Installed distribution and app/man/completion inspector."

[repo_cut.wrap]
path = "src/pipx/wrap.py"
cut_scope = "preserve"
subsystem = "ui"
compat_verdict = "KEEP_COMPAT"
rationale = "79-LOC terminal text wrapper and control-character escaper."

[repo_cut.preserve_hashes]
"src/pipx/__init__.py" = "5384bfdb2df380b6557cc7a71d16891415bccaa87699406e236f752c6415389f"
"src/pipx/__main__.py" = "9824be206580d112943954b2397d42fb44f17d0f7b49803c545d979f71b88671"
"src/pipx/_env_parsing.py" = "dc220ea40a11e88e4bc8a0f7b42d5a8dd546d09432a7652dfd107c8db815aa63"
"src/pipx/_private_pip.py" = "997f738bf2155ffa2edd674056e14dd46126ab651e253bdc21a36a86c9ecc11f"
"src/pipx/animate.py" = "d07ef289c6bd1b7a03ce625102dc3f4f4acaeca718deef6d346f20557f9b3b97"
"src/pipx/backends/__init__.py" = "2fd54ff8779835600f848580d38ea66f860ba2a6e1bc49838d85dcefe79b9a8d"
"src/pipx/backends/_base.py" = "3e4ba17202d490b795f71a7c84f389d56209ff19f1e3d89cf23f1d2592163c29"
"src/pipx/backends/pip.py" = "f836520af4a3e5ce3f2414918c016d8a799943f60de8ff1a3a4c655e4941d78b"
"src/pipx/backends/registry.py" = "8b307fb6a213d4f834cdcd7b68de0950db9a604084871556c377a1d7dab4e1d1"
"src/pipx/backends/uv.py" = "164608e842e08e071999cefb402d07634fc1cecd6d81be07c25a455eaabe96c4"
"src/pipx/cache_key.py" = "e8cb17596464489af313a88c5ae6a23dc45cc2e504528c7d568082d796d51e2d"
"src/pipx/colors.py" = "3ab4496aedc6cffa322908fbfe702ae21110056ab9b5b681fa9269421474c6b0"
"src/pipx/commands/__init__.py" = "d8bf4e01a24efe26cc72a28ae5cffc805b71284d72061c92beaa318c737bfac0"
"src/pipx/commands/cache.py" = "3806a389bde3751e9254b365564c05bf6538b1d62c5ed50199b6f4405296d9f9"
"src/pipx/commands/common.py" = "636324db9cb2b61193daa09e594e48861f652d49a5d92b779b1023a1415547c0"
"src/pipx/commands/ensure_path.py" = "537ed9ccebe07e407253ec4dfdc5105ef31d82490fca4e0009af19aaa13eb384"
"src/pipx/commands/environment.py" = "e2cfb20ef83d96ac5cd1f23e74aea52119c31deaae77146099df85f3af14bc69"
"src/pipx/commands/execute.py" = "0a78c6dcd0419ab5106e52f83655121109444682777c1b4c625db176c32351e5"
"src/pipx/commands/expose.py" = "f14787213834ac387ec761888ea7ae314f3c200a76005fabd844ee8f1ca9b3b9"
"src/pipx/commands/health.py" = "d08ea56149e372b0cfd287b21c80ebc53bc3eaef3c642c7629519f012d88ea42"
"src/pipx/commands/inject.py" = "e30740ff32654f43b1c60a79b62987c19c16a058766064b59ddc8ed3f96f1352"
"src/pipx/commands/install.py" = "89062e7d59ad53e11c256057368c82db48b7815fcdb7ff677673b5fb849a01a3"
"src/pipx/commands/interpreter.py" = "011bc958cb95cb2084580748d7a283b0c40f667334f83399ee5421ce104cdf7a"
"src/pipx/commands/list_packages.py" = "efdf15661949ef97b281ea73354473a79e65576d001fba6c86d38db33ad72afd"
"src/pipx/commands/manifest.py" = "158c1db137cf8fb123923e54b322c38f71cd13f740a84f6340b084543afa5971"
"src/pipx/commands/outdated.py" = "7491b4b60270d3a20d7e2e82da611927ff22d11a151fe2e6a8661db0bd0d2c76"
"src/pipx/commands/pin.py" = "0b327d5f9ba6f3875bef53c07b898de53eb8c9bed4ff6a1d5e49bc7cddcc6abb"
"src/pipx/commands/reinstall.py" = "46182bfa324384794aa86289a9b471f1764fe43092a4d69a458827f0f60120eb"
"src/pipx/commands/reset.py" = "5958557a8bf049a70bb9b01eda9ed98ba26ff8df285491d9f952c02085aa659a"
"src/pipx/commands/run.py" = "49e37c44a67f86d08eb3ed38b7d8685457c8724c1accb4c032a6604a103422d0"
"src/pipx/commands/run_pip.py" = "6aafedca6753b7fdbf38e617a918b2f4888a22ea14502456fa86e5b6ccced74f"
"src/pipx/commands/run_uv.py" = "00aba0871af7ef4699585bbf4ee98520f3151a467e264cc536e39edf57588a7a"
"src/pipx/commands/transaction.py" = "4f31d9d7e94df10c64611035c8672c32f3b9d53467fee177a9f18f0d2bc7d9c7"
"src/pipx/commands/uninject.py" = "eb217f0ea25fcd742d5a8c3af7475b975988a1fc2f454cf67523cac560bb880d"
"src/pipx/commands/uninstall.py" = "f18f592d6a443cc5e61f7c20b49404e65b92bcbd8ba90181d0392994ed51d706"
"src/pipx/commands/upgrade.py" = "aa6253dba9bc440b587503b46e9853409a6935cd1b9681964bb4bd4afd9659e9"
"src/pipx/constants.py" = "118cda1b02975a9d87a9ebe05b828ee422f743720b99d8ee1d075d538bb3d7f2"
"src/pipx/emojis.py" = "1c06f7ec1b66dca3bb508648c7828e4209535093495b86f9612557ba7d2e8ffc"
"src/pipx/fanout.py" = "7c9d5a7e8f98a4b121e8adb7804cb05f004ddeb45d7d39d1c083137a904ac7b2"
"src/pipx/interpreter.py" = "3e0f2b127fa44a37b087a22c51a92c61da37f3bbc99b9dbd8757673ca738c058"
"src/pipx/main.py" = "2cfb224c306c53e4b46062f198a176da184a89f91848a98f76e4c0c931dc70c1"
"src/pipx/options.py" = "98b798db7b57208dc0a75b8034c47e651e38354fb33f23d2f9ff3ee4fc1a15cd"
"src/pipx/package_specifier.py" = "d097822831093a7be1489aef6b22df410066aaff81b74bbf7df09ce189adbce6"
"src/pipx/paths.py" = "c075ec841613fe7face4749d968087cde1aa6dee871bb2e9d6760a2abaa40f1f"
"src/pipx/pipx_metadata_file.py" = "a09f1f759e4e1ac0cfe5b831d35b90b891cd87409adedb3ec752954de5cb9488"
"src/pipx/replay_constraints.py" = "a41d4f4118c09c79066814d29451474aaeaa04a71aa0ef169c59b00b45911f6c"
"src/pipx/replay_wheels.py" = "2df8b655fd0511bded8009cde60573d57ca1fff3de0a428122451235e8b8e36f"
"src/pipx/requires_python.py" = "c2e6237031d86554750925c6db6f6da96131a68a7c59b8549e194d887f6b85f9"
"src/pipx/resource_copies.py" = "789398008b62cf165441994bcbca480b28160cc32b00932abec8b112a00d4a71"
"src/pipx/result.py" = "a040089bd882ce337b0f97b99c96ba1e60d24d4fdb1202a3f1a8c071923b6f29"
"src/pipx/script.py" = "55127ea17285dc9c7ff344d44b8eb93b23db91dc87adc077314e65eae1ec9357"
"src/pipx/self_install.py" = "4d57ddce841020ae96b5ceb3d27435aae5d2933e2710cac2bf68dc44a8b068af"
"src/pipx/shared_libs.py" = "4525b1152ba75b3332ad1a4ea29fd04c8c77962fdbb9acdea9a92c3772904732"
"src/pipx/subprocess_runner.py" = "665eaf8c804a952151fdfe916b6053156d4fe512940b8ea2e49f435cba541fbc"
"src/pipx/util.py" = "f9f2a8740ff1d9b937081a4fb52a8c637f062b420000eafde469aadbd2cecf8d"
"src/pipx/venv.py" = "8321ab703f41963542b1d83a5b8709c0331c3aeecf8bdefd5d2eea5bd65c6aaa"
"src/pipx/venv_inspect.py" = "93083460be0aabb6e5b818b2c917b05e3f8e076b1fe209471b9182162db9ad4e"
"src/pipx/wrap.py" = "e09c710e4d00ca73784ebe82089c9813fac15ee1895f24d36fdc48b45f1f62f9"

# --- Reconstructed Units (4 surgical security/boundary units) ---

[unit.redact]
unit_id = "redact"
order = 1
file = "src/pipx/redact.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = ["urllib", "pathlib"]
responsibility = "Mask embedded URL userinfo credentials and sensitive query/fragment parameters in text and command lines without leaking secrets."
invariants = [
  "Maintain strict load purity (no module-level I/O or logger calls) and zero internal pipx dependencies so _private_pip.py can import it standalone inside zipapps.",
  "Preserve exact public API and __all__ = ['has_url_credentials', 'redact_command_line', 'redact_url_credentials'] and full compatibility with tests/test_redact.py.",
  "Fix multi-URL token redaction in _redact_query_urls() so multiple URLs inside a single non-whitespace token (including compact JSON with quote/bracket/comma separators) are each redacted independently without corrupting surrounding delimiters or leaving later URLs unredacted.",
  "Expand _SECRET_QUERY_KEYS with common credential keys ('secret', 'passwd', 'pwd', 'jwt', 'bearer', 'authorization', 'x_api_key', 'x_auth_token', 'x_amz_credential', 'x_goog_credential', 'sas_token', 'session_id') while preserving all existing masked keys and case/hyphen/percent-encoding normalization.",
  "Eliminate all inline ternary expressions (ast.IfExp) and keep every function within CC <= 6, nesting <= 3, lines <= 25.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def has_url_credentials(text: str) -> bool:",
  "def redact_url_credentials(text: str) -> str:",
  "def redact_command_line(cmd: Sequence[str | Path]) -> str:",
]

[unit.trash]
unit_id = "trash"
order = 2
file = "src/pipx/trash.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = ["pathlib", "shutil", "sys"]
responsibility = "Safely delete directories and files, stage undeletable entries in CTX.trash, and temporarily move a running Windows launcher aside."
invariants = [
  "Maintain strict load purity: resolve the module logger lazily via a helper instead of module-level logging.getLogger(__name__).",
  "Fail closed on symlinks in rmdir(): check path.is_symlink() BEFORE path.is_dir() and return immediately without calling shutil.rmtree or path.rename, so a symlink to a directory is never traversed or moved into trash.",
  "Harden _get_trash_file(): reject a symlinked CTX.trash (raise OSError), create CTX.trash via mkdir_managed (avoiding group/other write bits on new parents), generate collision-resistant prefixes with secrets.token_hex(6) (retrying on existing path), and guard against empty path.name.",
  "Guard the finally block in running_launcher_moved_aside() against OSError during restore so a cleanup failure never masks the original exception from the enclosed block.",
  "Preserve exact public API and __all__ = ['rmdir', 'rmdir_via_trash', 'running_launcher_moved_aside', 'safe_unlink'] and full compatibility with tests/test_trash.py.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def rmdir_via_trash(path: Path) -> None:",
  "def rmdir(path: Path, *, safe_rm: bool = True) -> None:",
  "def safe_unlink(file: Path) -> None:",
  "def running_launcher_moved_aside(scripts_dir: Path) -> Generator[None]:",
]

[unit.replay_provenance]
unit_id = "replay_provenance"
order = 3
file = "src/pipx/replay_provenance.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["redact"]
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "tempfile", "urllib"]
responsibility = "Rewrite installed .dist-info/direct_url.json and RECORD files safely after replaying private wheels without exposing staging paths or weakening permissions."
invariants = [
  "Close the symlink TOCTOU chmod(0o777) bug in _replace_metadata(): verify stat.S_ISREG(status.st_mode) on path.lstat() before copying mode bits, and mask permissions with '& 0o644' (or strip setuid/setgid/group-write/other-write bits) before replacing.",
  "Validate RECORD content strictly before rewriting: reject NUL bytes and malformed CSV rows (non-empty rows with len != 3) by raising PipxError, while keeping rollback of RECORD on OSError when updating direct_url.json.",
  "Keep strict containment check that every .dist-info directory resolves inside venv.root.resolve() and is not a symlinked leaf.",
  "Decompose _restore_archive_record() into small helpers satisfying CC <= 6, nesting <= 3, lines <= 25 with zero inline ternary expressions.",
  "Preserve exact public API and __all__ = ['restore_replay_provenance'] and full compatibility with tests/test_replay_provenance.py.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def restore_replay_provenance(venv: Venv, name: str, original_spec: str, bound_spec: str) -> bool:",
]

[unit.standalone_python]
unit_id = "standalone_python"
order = 4
file = "src/pipx/standalone_python.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = ["os", "pathlib", "shutil", "urllib"]
responsibility = "Fetch python-build-standalone release indexes, download and SHA-256-verify Python archives, and extract them safely into CTX.standalone_python_cachedir."
invariants = [
  "Maintain strict load purity: resolve the module logger lazily via a helper instead of module-level logging.getLogger(__name__).",
  "Validate every release entry loaded from cache or GitHub API: require https:// scheme (no file://, ftp://, or http://) and exact 'sha256:<64-hex>' digest format BEFORE any download begins, failing closed with PipxError or invalidating poisoned cache.",
  "Enforce HTTPS-only redirects (reject scheme downgrade or non-https redirect targets) and cap GitHub API release-index response size (e.g. 16 MiB) in _fetch_release_data() while keeping mock/monkeypatch compatibility with tests/test_standalone_interpreter.py.",
  "Write index.json atomically via a temporary file + replace (never following a pre-existing symlink at index.json).",
  "Harden _staging_dir() and _install_atomically() against pre-existing symlinks (unlink symlinks instead of calling shutil.rmtree on them), and verify download_dir / 'python' is a non-symlink directory strictly inside download_dir before replacing install_dir.",
  "Fail closed in fallback _extract_member() if tar.extractfile(member) returns None for a regular-file entry instead of silently creating an empty file.",
  "Eliminate all inline ternary expressions and decompose long functions to CC <= 6, nesting <= 3, lines <= 25 while preserving exact public API and __all__.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class NoMatchingPythonError(PipxError):",
  "def download_python_build_standalone(python_version: str, *, override: bool = False) -> str:",
  "def resolve_python_version(requested_version: str) -> tuple[str, tuple[str, str]]:",
  "def list_pythons(*, use_cache: bool = True) -> dict[str, tuple[str, str]]:",
  "def get_or_update_index(*, use_cache: bool = True) -> _PythonIndex:",
  "def get_latest_python_releases() -> list[tuple[str, str]]:",
]
```
