# pypa/wheel Reconstruction Map — KP1a Scan Report (ReHarn 0.4.1)

## KP1a Surgical Cut Overview

This KP1a scan report covers `pypa/wheel` at commit `f5ccd6d` (15 Python files, 2,641 LOC total; KP0 `zone_probe`: 55 HIT / 24 DARK across 79 spots; `pytest_rc = 0`).

We propose a targeted **6-unit surgical cut** (6 of 15 Python files reconstructed; 9 files preserved byte-for-byte with SHA-256 locks):

- **Reconstruct (`core` — 2 units):**
  1. `wheelfile` (`src/wheel/wheelfile.py`, 252 LOC) — foundational PEP 427 `.whl` reader/writer, `WHEEL_INFO_RE` filename validation, `RECORD` CSV hash verification, and deterministic archive writer. KP0 hotspots: `__init__` (CC 12, nesting 4, 68 lines), `open` (CC 10, 33 lines), `write_files` (CC 7, nesting 5), `writestr` (30 lines), plus module-level `log = logging.getLogger("wheel")` load event and unguarded `RECORD` CSV/hash/base64/`SOURCE_DATE_EPOCH` error paths.
  2. `macosx_libfile` (`src/wheel/macosx_libfile.py`, 487 LOC) — `ctypes` Mach-O/FAT binary header parser and macOS deployment target tag calculator. KP0 hotspots: `calculate_macosx_platform_tag` (CC 15, nesting 5, 80 lines), `extract_macosx_min_system_version` (CC 12, nesting 6, 59 lines), `read_mach_header` (CC 6, 48 lines), and the repository's only KP0 `env_signals` (`MACOSX_DEPLOYMENT_TARGET` + 2 dynamic `*` checks). Fixes real binary-parsing hazards: `FAT_CIGAM_64` bug on line 296 (should check `FAT_MAGIC_64` after byte-order normalization), unbounded `nfat_arch` allocation, and missing `cmdsize == 0` loop-termination guard in `read_mach_header`.
- **Reconstruct (`adapter` — 4 units, each depending on `wheelfile`):**
  3. `unpack` (`src/wheel/_commands/unpack.py`, 34 LOC) — `.whl` archive extraction and permission-restoration security boundary (CVE-2026-24049 site). Hardens containment check from `target_path.resolve() == unpack_root` to strict `is_relative_to(unpack_root)` + symlink guard before `chmod()`, while preserving upstream `test_chmod_outside_unpack_tree` and `test_chmod_unpack_tree_root` compatibility.
  4. `pack` (`src/wheel/_commands/pack.py`, 136 LOC) — unpacked wheel directory repacker. KP0 hotspot: `pack` (CC 15, 109 lines). Closes output path traversal (`dest_dir` containment check on `wheel_path`), validates `Tag` triples in `compute_tagline` (failing closed with `WheelError` instead of `IndexError`), and decomposes local-version/build-number mutation logic into small pure-style helpers.
  5. `tags` (`src/wheel/_commands/tags.py`, 165 LOC) — wheel retagging and ZIP64 extra-field rewriter. KP0 hotspot: `tags` (CC 15, nesting 4, 116 lines). Closes output path traversal on `final_wheel_path` before archive writing and `--remove` deletion, adds bounds validation in `_strip_zip64_extra` for truncated extra fields, and decomposes tag validation/rewriting while keeping exact `AssertionError` contracts.
  6. `info` (`src/wheel/_commands/info.py`, 124 LOC) — wheel metadata/file-listing inspector and **highest-complexity hotspot in the entire repo** (`info`: CC 26, nesting 5, 110 lines). Decomposes untrusted `WHEEL` and `METADATA` header inspection and formatting into small helpers (`CC <= 6`, `nesting <= 3`, `lines <= 25`) with exact stdout/stderr compatibility.
- **Preserve (9 files):**
  - `src/wheel/__init__.py` (3-line `__version__` constant).
  - `src/wheel/__main__.py` (25-line `python -m wheel` wrapper; DARK in pytest).
  - `src/wheel/_commands/__init__.py` (thin `argparse` CLI dispatcher; max CC 4, max nesting 2; delegates directly to reconstructed `unpack`, `pack`, `tags`, `info`).
  - `src/wheel/_commands/convert.py` (359-LOC legacy `.egg` / `bdist_wininst` `.exe` converter; already contains `dest_path.parent != Path(dest_dir)` path-traversal check; large 4-class OOP hierarchy with low modern security ROI).
  - `src/wheel/_metadata.py` (184-LOC legacy `PKG-INFO`/`requires.txt` -> Metadata 2.1 helper used by `convert.py` and `_bdist_wheel.py`; moderate max CC 8, low security risk).
  - `src/wheel/metadata.py` (17-line deprecated re-export shim with intentional import-time `DeprecationWarning`).
  - `src/wheel/_bdist_wheel.py` (629-LOC deprecated setuptools command shim; **100% DARK** — 0/21 functions hit in `zone_probe.json` since `bdist_wheel` moved to `setuptools >= 70.1`).
  - `src/wheel/bdist_wheel.py` (26-line deprecated re-export shim with intentional import-time `FutureWarning`).
  - `src/wheel/_setuptools_logging.py` (26-line legacy logging shim; **100% DARK** — 0/2 functions hit).

## Key Security & Structural Risks Identified (KP1a)

1. **Archive Integrity & `RECORD` Parsing (`src/wheel/wheelfile.py`):**
   - `csv.reader` row unpacking (`path, hash_sum, _size = line`) and `hash_sum.split("=")` raise raw `ValueError` instead of `WheelError` on malformed `RECORD` entries.
   - `urlsafe_b64decode` raises raw `binascii.Error` on corrupted base64 digests.
   - `get_zipinfo_datetime` parses `os.environ.get("SOURCE_DATE_EPOCH", ...)` with raw `int(...)` without failing cleanly on invalid env values.
   - `write_files` walks `base_dir` via `os.walk` with CC 7 / nesting 5 and relies on module-level `log = logging.getLogger("wheel")` (load-purity violation).
2. **Zip Slip / Symlink / Permission Boundary (`src/wheel/_commands/unpack.py`):**
   - Only guards `target_path.resolve() == unpack_root` before `target_path.chmod(permissions)`; does not explicitly verify `target_path.resolve().is_relative_to(unpack_root)` or skip/reject symlink targets (`target_path.is_symlink()`) before `chmod()`.
3. **Output Path Traversal & Tag Validation (`src/wheel/_commands/pack.py`, `src/wheel/_commands/tags.py`):**
   - `pack.py` constructs `os.path.join(dest_dir, f"{name_version}-{tagline}.whl")` without verifying the resolved output stays inside `dest_dir`; `compute_tagline` indexes `tag.split("-")[0..2]` without validating 3-part tags.
   - `tags.py` constructs `final_wheel_path = os.path.join(os.path.dirname(f.filename), final_wheel_name)` without rejecting path separators or `..` in user-supplied tag strings (and `--remove` deletes the original wheel); `_strip_zip64_extra` slices `extra[4 + field_size:]` without checking `field_end <= len(extra)`.
4. **Mach-O Binary Parsing & Env Boundary (`src/wheel/macosx_libfile.py`):**
   - Line 296 checks `magic_number in [FAT_MAGIC, FAT_CIGAM_64]` instead of `[FAT_MAGIC, FAT_MAGIC_64]` (dead branch for 64-bit big-endian FAT binaries after `swap32`).
   - Unbounded `range(fat_header.nfat_arch)` and unguarded `cmdsize == 0` in `read_mach_header` allow DoS on crafted `.dylib`/`.so` headers.
   - Direct `os.environ["MACOSX_DEPLOYMENT_TARGET"]` membership/index accesses trigger KP0's only `env_signals`.
5. **Monolithic Complexity (`src/wheel/_commands/info.py`):**
   - Single 110-line function at CC 26, nesting 5 parsing untrusted `WHEEL` and `METADATA` email payloads.

## KP1b Review Trade-offs for Maintainer + Human Decision

- **`macosx_libfile` (`reconstruct` vs `preserve`):** Marked `reconstruct` in KP1a because it is a `ctypes` binary parser with real bugs (`FAT_CIGAM_64`, `cmdsize == 0`, `nfat_arch`) and the only KP0 `env_signals`. However, its docstring marks it as a legacy `setuptools.command.bdist_wheel` compatibility module and `test_macosx_libfile.py` only mocks `extract_macosx_min_system_version`. At KP1b, reviewers may choose to keep it in scope (6 units) or downgrade it to `preserve` (5 units) for tighter focus on the active `wheel` CLI + `WheelFile` core.
- **`convert.py` (`preserve` vs `reconstruct`):** Kept `preserve` in KP1a because `.egg` and `bdist_wininst` `.exe` are obsolete formats and `convert.py` already checks `dest_path.parent != Path(dest_dir)`. Its minor structural debt (nesting 6 in `generate_contents`, module-level `EmailPolicy`, unguarded `filename.split("/", 1)` in `WininstFileSource`) can be pulled into scope at KP1b if desired.

```toml
[map_meta]
version = "0.4.1"
legacy_fp = "375dcf0e8f72cab50eae980e75f6fc89f2a288edea9039a36877020d903d462b"
surface_tests_fp = "9817cb124b3a6b6feb5f18ab7c7a87e8b1239bcc9bb773022af5795fb4af38c8"
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = false
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = ["wheel", "packaging"]
require_load_purity = true

[tier_policy]
tiers = ["core", "adapter"]

[tier_policy.allowed_deps]
core = ["core"]
adapter = ["core", "adapter"]

[tier_policy.unit_exceptions]

# --- Repo Cut Plan (all 15 Python files under src/wheel/) ---

[repo_cut.pkg_init]
path = "src/wheel/__init__.py"
cut_scope = "preserve"
subsystem = "facade"
compat_verdict = "KEEP_COMPAT"
rationale = "3-line package version constant (__version__ = '0.48.0') with zero risk."

[repo_cut.pkg_main]
path = "src/wheel/__main__.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "25-line python -m wheel wrapper delegating directly to wheel._commands:main; DARK in pytest."

[repo_cut.commands_init]
path = "src/wheel/_commands/__init__.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "Thin argparse CLI parser and subcommand dispatcher (max CC 4, nesting 2) delegating to reconstructed command units."

[repo_cut.convert]
path = "src/wheel/_commands/convert.py"
cut_scope = "preserve"
subsystem = "legacy_convert"
compat_verdict = "KEEP_COMPAT"
rationale = "359-LOC legacy .egg/wininst converter already containing dest_path.parent containment check; preserved to avoid high blast radius on obsolete archive formats."

[repo_cut.internal_metadata]
path = "src/wheel/_metadata.py"
cut_scope = "preserve"
subsystem = "metadata"
compat_verdict = "KEEP_COMPAT"
rationale = "184-LOC legacy PKG-INFO/requires.txt converter used by preserved convert.py and _bdist_wheel.py; moderate complexity (max CC 8) and low security risk."

[repo_cut.metadata_shim]
path = "src/wheel/metadata.py"
cut_scope = "preserve"
subsystem = "shim"
compat_verdict = "KEEP_COMPAT"
rationale = "17-line deprecated re-export shim with intentional import-time DeprecationWarning."

[repo_cut.bdist_wheel_impl]
path = "src/wheel/_bdist_wheel.py"
cut_scope = "preserve"
subsystem = "legacy_shim"
compat_verdict = "KEEP_COMPAT"
rationale = "629-LOC deprecated setuptools bdist_wheel command; 100% DARK in KP0 zone_probe (0/21 spots hit) since canonical implementation moved to setuptools >= 70.1."

[repo_cut.bdist_wheel_shim]
path = "src/wheel/bdist_wheel.py"
cut_scope = "preserve"
subsystem = "shim"
compat_verdict = "KEEP_COMPAT"
rationale = "26-line deprecated re-export shim emitting FutureWarning and delegating to setuptools.command.bdist_wheel."

[repo_cut.setuptools_logging]
path = "src/wheel/_setuptools_logging.py"
cut_scope = "preserve"
subsystem = "legacy_shim"
compat_verdict = "KEEP_COMPAT"
rationale = "26-line legacy logging compatibility shim only imported by preserved _bdist_wheel.py; 100% DARK in KP0 zone_probe."

[repo_cut.wheelfile]
path = "src/wheel/wheelfile.py"
cut_scope = "reconstruct"
subsystem = "archive_core"
compat_verdict = "KEEP_COMPAT"
rationale = "Core PEP 427 archive and RECORD SHA-256 verification boundary; KP0 hotspots __init__ (CC 12, 68 lines), open (CC 10), write_files (CC 7, nesting 5), load-time logger side effect, and unguarded RECORD/env parsing."

[repo_cut.macosx_libfile]
path = "src/wheel/macosx_libfile.py"
cut_scope = "reconstruct"
subsystem = "binary_parser"
compat_verdict = "KEEP_COMPAT"
rationale = "Mach-O/FAT ctypes binary parser and MACOSX_DEPLOYMENT_TARGET env boundary (only KP0 env_signals); hotspots calculate_macosx_platform_tag (CC 15, 80 lines) and extract_macosx_min_system_version (CC 12, nesting 6) have FAT_CIGAM_64 bug and unbounded loop risks."

[repo_cut.unpack]
path = "src/wheel/_commands/unpack.py"
cut_scope = "reconstruct"
subsystem = "archive_extract"
compat_verdict = "KEEP_COMPAT"
rationale = "Security-critical wheel extraction and chmod boundary (CVE-2026-24049 site); needs strict is_relative_to(unpack_root) containment and symlink guards before chmod."

[repo_cut.pack]
path = "src/wheel/_commands/pack.py"
cut_scope = "reconstruct"
subsystem = "archive_pack"
compat_verdict = "KEEP_COMPAT"
rationale = "High-complexity wheel repacker (pack: CC 15, 109 lines); lacks dest_dir containment check on output wheel_path and Tag validation in compute_tagline."

[repo_cut.tags]
path = "src/wheel/_commands/tags.py"
cut_scope = "reconstruct"
subsystem = "archive_retag"
compat_verdict = "KEEP_COMPAT"
rationale = "High-complexity wheel retagger and ZIP64 extra-field rewriter (tags: CC 15, nesting 4, 116 lines); lacks output path containment before write/--remove and bounds checks in _strip_zip64_extra."

[repo_cut.info]
path = "src/wheel/_commands/info.py"
cut_scope = "reconstruct"
subsystem = "archive_inspect"
compat_verdict = "KEEP_COMPAT"
rationale = "Highest-complexity hotspot in the repository (info: CC 26, nesting 5, 110 lines); parses untrusted WHEEL and METADATA email headers."

[repo_cut.preserve_hashes]
"src/wheel/__init__.py" = "486f49117612245c2a2d8e9f4b9686a6e8451c5aa8bd0d7a63c9ee6d0e446bd4"
"src/wheel/__main__.py" = "d87fa9659c3ed2e1563d84f8e978c5b7bc148bb789d5a7cf5f0a1c2a40f35d73"
"src/wheel/_bdist_wheel.py" = "ee25ea1e8e67b7708b9280ce9a245fdc9bac34dacc2022bcd76e4dfbb4c4c20e"
"src/wheel/_commands/__init__.py" = "cf40cc746e62ba4f0395e4b86881a59c148ce1962eb8923b6e6f6c27de86b005"
"src/wheel/_commands/convert.py" = "68a267d237f18792102446513f076260092ef52c96f37d833cfd50e5841a1c96"
"src/wheel/_metadata.py" = "04fe630bdb82d61ca2729ee72f8149d8b622c4d169109215fee3036352816418"
"src/wheel/_setuptools_logging.py" = "fb9282fa59ded2294e5162037ce92a6a951618c15986e2980c86af219881e643"
"src/wheel/bdist_wheel.py" = "1ebcd8892ccc921e688400219509d8052d69f2a6ebf395fa179f71ab177d9018"
"src/wheel/metadata.py" = "1a49ce3bb2498993257047bf7e20fb9ea9c34d32ddd2c5fff88822a4ce0bdfee"

# --- Public Surface Coverage (all 51 KP0 exports + 1 CLI script + wheelfile helpers) ---

[surface.cli_wheel]
surface_id = "wheel"
kind = "cli"
entrypoint = "wheel._commands:main"
description = "Primary CLI entrypoint for unpack, pack, convert, tags, info, version, and help subcommands."
keep_verdict = "KEEP_COMPAT"

[surface.convert_source]
surface_id = "ConvertSource"
kind = "public_api"
entrypoint = "ConvertSource"
description = "Preserved abstract base class for legacy archive converters in wheel._commands.convert."
keep_verdict = "KEEP_COMPAT"

[surface.egg_directory_source]
surface_id = "EggDirectorySource"
kind = "public_api"
entrypoint = "EggDirectorySource"
description = "Preserved directory-based .egg converter in wheel._commands.convert."
keep_verdict = "KEEP_COMPAT"

[surface.egg_file_source]
surface_id = "EggFileSource"
kind = "public_api"
entrypoint = "EggFileSource"
description = "Preserved zip-based .egg converter in wheel._commands.convert."
keep_verdict = "KEEP_COMPAT"

[surface.wheel_info_re]
surface_id = "WHEEL_INFO_RE"
kind = "public_api"
entrypoint = "WHEEL_INFO_RE"
description = "Reconstructed compiled regex validating PEP 427 wheel filenames in wheel.wheelfile."
keep_verdict = "KEEP_COMPAT"

[surface.wheel_error]
surface_id = "WheelError"
kind = "public_api"
entrypoint = "WheelError"
description = "Reconstructed base exception class in wheel.wheelfile."
keep_verdict = "KEEP_COMPAT"

[surface.wheel_file]
surface_id = "WheelFile"
kind = "public_api"
entrypoint = "WheelFile"
description = "Reconstructed ZipFile subclass with PEP 427 RECORD verification and generation in wheel.wheelfile."
keep_verdict = "KEEP_COMPAT"

[surface.wininst_file_source]
surface_id = "WininstFileSource"
kind = "public_api"
entrypoint = "WininstFileSource"
description = "Preserved bdist_wininst .exe converter in wheel._commands.convert."
keep_verdict = "KEEP_COMPAT"

[surface.bdist_wheel]
surface_id = "bdist_wheel"
kind = "public_api"
entrypoint = "bdist_wheel"
description = "Preserved deprecated setuptools command class in wheel.bdist_wheel / wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.calculate_macosx_platform_tag]
surface_id = "calculate_macosx_platform_tag"
kind = "public_api"
entrypoint = "calculate_macosx_platform_tag"
description = "Reconstructed macOS platform tag calculator in wheel.macosx_libfile."
keep_verdict = "KEEP_COMPAT"

[surface.compute_tagline]
surface_id = "compute_tagline"
kind = "public_api"
entrypoint = "compute_tagline"
description = "Reconstructed wheel tagline builder in wheel._commands.pack."
keep_verdict = "KEEP_COMPAT"

[surface.configure]
surface_id = "configure"
kind = "public_api"
entrypoint = "configure"
description = "Preserved legacy logging configuration helper in wheel._setuptools_logging."
keep_verdict = "KEEP_COMPAT"

[surface.convert]
surface_id = "convert"
kind = "public_api"
entrypoint = "convert"
description = "Preserved legacy egg/wininst-to-wheel conversion entrypoint in wheel._commands.convert."
keep_verdict = "KEEP_COMPAT"

[surface.convert_f]
surface_id = "convert_f"
kind = "public_api"
entrypoint = "convert_f"
description = "Preserved CLI subcommand handler for convert in wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.convert_pkg_info]
surface_id = "convert_pkg_info"
kind = "public_api"
entrypoint = "convert_pkg_info"
description = "Preserved PKG-INFO converter helper in wheel._commands.convert."
keep_verdict = "KEEP_COMPAT"

[surface.convert_requirements]
surface_id = "convert_requirements"
kind = "public_api"
entrypoint = "convert_requirements"
description = "Preserved requirements string converter in wheel._metadata."
keep_verdict = "KEEP_COMPAT"

[surface.convert_requires]
surface_id = "convert_requires"
kind = "public_api"
entrypoint = "convert_requires"
description = "Preserved requires.txt converter helper in wheel._commands.convert."
keep_verdict = "KEEP_COMPAT"

[surface.extract_macosx_min_system_version]
surface_id = "extract_macosx_min_system_version"
kind = "public_api"
entrypoint = "extract_macosx_min_system_version"
description = "Reconstructed Mach-O/FAT minimum macOS version extractor in wheel.macosx_libfile."
keep_verdict = "KEEP_COMPAT"

[surface.generate_requirements]
surface_id = "generate_requirements"
kind = "public_api"
entrypoint = "generate_requirements"
description = "Preserved Requires-Dist/Provides-Extra generator in wheel._metadata."
keep_verdict = "KEEP_COMPAT"

[surface.get_abi_tag]
surface_id = "get_abi_tag"
kind = "public_api"
entrypoint = "get_abi_tag"
description = "Preserved legacy ABI tag helper in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.get_base_class_and_magic_number]
surface_id = "get_base_class_and_magic_number"
kind = "public_api"
entrypoint = "get_base_class_and_magic_number"
description = "Reconstructed Mach-O endianness and magic number detector in wheel.macosx_libfile."
keep_verdict = "KEEP_COMPAT"

[surface.get_flag]
surface_id = "get_flag"
kind = "public_api"
entrypoint = "get_flag"
description = "Preserved legacy sysconfig flag helper in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.get_platform]
surface_id = "get_platform"
kind = "public_api"
entrypoint = "get_platform"
description = "Preserved legacy platform tag helper in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.get_zipinfo_datetime]
surface_id = "get_zipinfo_datetime"
kind = "public_api"
entrypoint = "get_zipinfo_datetime"
description = "Reconstructed reproducible ZipInfo timestamp helper in wheel.wheelfile."
keep_verdict = "KEEP_COMPAT"

[surface.info]
surface_id = "info"
kind = "public_api"
entrypoint = "info"
description = "Reconstructed wheel metadata and file listing printer in wheel._commands.info."
keep_verdict = "KEEP_COMPAT"

[surface.info_f]
surface_id = "info_f"
kind = "public_api"
entrypoint = "info_f"
description = "Preserved CLI subcommand handler for info in wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.main]
surface_id = "main"
kind = "public_api"
entrypoint = "main"
description = "Preserved CLI main entrypoints in wheel.__main__ and wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.normalize]
surface_id = "normalize"
kind = "public_api"
entrypoint = "normalize"
description = "Preserved distribution name normalizer in wheel._commands.convert."
keep_verdict = "KEEP_COMPAT"

[surface.pack]
surface_id = "pack"
kind = "public_api"
entrypoint = "pack"
description = "Reconstructed wheel directory repacker in wheel._commands.pack."
keep_verdict = "KEEP_COMPAT"

[surface.pack_f]
surface_id = "pack_f"
kind = "public_api"
entrypoint = "pack_f"
description = "Preserved CLI subcommand handler for pack in wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.parse_build_tag]
surface_id = "parse_build_tag"
kind = "public_api"
entrypoint = "parse_build_tag"
description = "Preserved argparse build-tag validator in wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.parse_version]
surface_id = "parse_version"
kind = "public_api"
entrypoint = "parse_version"
description = "Reconstructed Mach-O packed uint32 version decoder in wheel.macosx_libfile."
keep_verdict = "KEEP_COMPAT"

[surface.parser]
surface_id = "parser"
kind = "public_api"
entrypoint = "parser"
description = "Preserved CLI ArgumentParser builder in wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.pkginfo_to_metadata]
surface_id = "pkginfo_to_metadata"
kind = "public_api"
entrypoint = "pkginfo_to_metadata"
description = "Preserved PKG-INFO to Metadata 2.1 converter in wheel._metadata."
keep_verdict = "KEEP_COMPAT"

[surface.python_tag]
surface_id = "python_tag"
kind = "public_api"
entrypoint = "python_tag"
description = "Preserved legacy python tag helper in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.read_data]
surface_id = "read_data"
kind = "public_api"
entrypoint = "read_data"
description = "Reconstructed ctypes struct reader helper in wheel.macosx_libfile."
keep_verdict = "KEEP_COMPAT"

[surface.read_mach_header]
surface_id = "read_mach_header"
kind = "public_api"
entrypoint = "read_mach_header"
description = "Reconstructed Mach-O header and load-command parser in wheel.macosx_libfile."
keep_verdict = "KEEP_COMPAT"

[surface.remove_readonly]
surface_id = "remove_readonly"
kind = "public_api"
entrypoint = "remove_readonly"
description = "Preserved legacy shutil.rmtree error handler in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.remove_readonly_exc]
surface_id = "remove_readonly_exc"
kind = "public_api"
entrypoint = "remove_readonly_exc"
description = "Preserved legacy shutil.rmtree onexc handler in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.requires_to_requires_dist]
surface_id = "requires_to_requires_dist"
kind = "public_api"
entrypoint = "requires_to_requires_dist"
description = "Preserved PEP 345/566 requirement formatter in wheel._metadata."
keep_verdict = "KEEP_COMPAT"

[surface.safe_extra]
surface_id = "safe_extra"
kind = "public_api"
entrypoint = "safe_extra"
description = "Preserved extra name sanitizer in wheel._metadata."
keep_verdict = "KEEP_COMPAT"

[surface.safe_name]
surface_id = "safe_name"
kind = "public_api"
entrypoint = "safe_name"
description = "Preserved distribution name sanitizer in wheel._metadata and wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.safe_version]
surface_id = "safe_version"
kind = "public_api"
entrypoint = "safe_version"
description = "Preserved distribution version sanitizer in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.safer_name]
surface_id = "safer_name"
kind = "public_api"
entrypoint = "safer_name"
description = "Preserved wheel-safe name sanitizer in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.safer_version]
surface_id = "safer_version"
kind = "public_api"
entrypoint = "safer_version"
description = "Preserved wheel-safe version sanitizer in wheel._bdist_wheel."
keep_verdict = "KEEP_COMPAT"

[surface.split_sections]
surface_id = "split_sections"
kind = "public_api"
entrypoint = "split_sections"
description = "Preserved INI-like section splitter in wheel._metadata."
keep_verdict = "KEEP_COMPAT"

[surface.swap32]
surface_id = "swap32"
kind = "public_api"
entrypoint = "swap32"
description = "Reconstructed 32-bit byte-order swap helper in wheel.macosx_libfile."
keep_verdict = "KEEP_COMPAT"

[surface.tags]
surface_id = "tags"
kind = "public_api"
entrypoint = "tags"
description = "Reconstructed wheel retagging entrypoint in wheel._commands.tags."
keep_verdict = "KEEP_COMPAT"

[surface.tags_f]
surface_id = "tags_f"
kind = "public_api"
entrypoint = "tags_f"
description = "Preserved CLI subcommand handler for tags in wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.unpack]
surface_id = "unpack"
kind = "public_api"
entrypoint = "unpack"
description = "Reconstructed wheel archive unpacker in wheel._commands.unpack."
keep_verdict = "KEEP_COMPAT"

[surface.unpack_f]
surface_id = "unpack_f"
kind = "public_api"
entrypoint = "unpack_f"
description = "Preserved CLI subcommand handler for unpack in wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.urlsafe_b64decode]
surface_id = "urlsafe_b64decode"
kind = "public_api"
entrypoint = "urlsafe_b64decode"
description = "Reconstructed unpadded URL-safe base64 decoder in wheel.wheelfile."
keep_verdict = "KEEP_COMPAT"

[surface.urlsafe_b64encode]
surface_id = "urlsafe_b64encode"
kind = "public_api"
entrypoint = "urlsafe_b64encode"
description = "Reconstructed unpadded URL-safe base64 encoder in wheel.wheelfile."
keep_verdict = "KEEP_COMPAT"

[surface.version_f]
surface_id = "version_f"
kind = "public_api"
entrypoint = "version_f"
description = "Preserved CLI subcommand handler for version in wheel._commands."
keep_verdict = "KEEP_COMPAT"

[surface.yield_lines]
surface_id = "yield_lines"
kind = "public_api"
entrypoint = "yield_lines"
description = "Preserved non-blank line iterator in wheel._metadata."
keep_verdict = "KEEP_COMPAT"

# --- Reconstructed Units (6 surgical units) ---

[unit.wheelfile]
unit_id = "wheelfile"
order = 1
file = "src/wheel/wheelfile.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = ["SOURCE_DATE_EPOCH"]
allowed_meta_imports = ["os", "open"]
responsibility = "Validate PEP 427 wheel filenames, verify RECORD SHA-256+ hashes on read, and deterministically write wheel archives with RECORD generation on close."
invariants = [
  "Maintain strict load purity: remove module-level logging.getLogger('wheel') side effect by resolving the 'wheel' logger lazily via a helper function.",
  "Keep exact WHEEL_INFO_RE validation and raise WheelError(f'Bad wheel filename {basename!r}') when basename does not end with '.whl' or fails WHEEL_INFO_RE.",
  "Resolve .dist-info/RECORD case-insensitively on read mode, ignore RECORD / RECORD.jws / RECORD.p7s hashes, and fail closed with WheelError on missing RECORD, malformed CSV rows, malformed alg=digest entries, invalid base64 digests, unsupported hash algorithms, or weak algorithms (md5, sha1).",
  "Verify file hashes on WheelFile.open() in read mode via _update_crc hook; raise WheelError on missing hash or hash mismatch while preserving ZipFile subclass compatibility and testzip() behavior.",
  "Read only SOURCE_DATE_EPOCH from os.environ in get_zipinfo_datetime(), clamp timestamps to MINIMUM_TIMESTAMP (315532800), and fail closed with WheelError on non-integer SOURCE_DATE_EPOCH.",
  "Preserve deterministic sorted os.walk order in write_files (deferring .dist-info files), exact file mode external_attr encoding in write()/writestr(), and RECORD emission on close().",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class WheelError(Exception):",
  "class WheelFile(ZipFile):",
  "def urlsafe_b64encode(data: bytes) -> bytes:",
  "def urlsafe_b64decode(data: bytes) -> bytes:",
  "def get_zipinfo_datetime(timestamp: float | None = None) -> tuple[int, int, int, int, int]:",
]

[unit.macosx_libfile]
unit_id = "macosx_libfile"
order = 2
file = "src/wheel/macosx_libfile.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = ["MACOSX_DEPLOYMENT_TARGET"]
allowed_meta_imports = ["os", "sys", "open"]
responsibility = "Parse Mach-O and FAT universal binary headers with bounds safety and compute the effective macOS platform tag honoring MACOSX_DEPLOYMENT_TARGET."
invariants = [
  "Fix the FAT_CIGAM_64 branch bug in extract_macosx_min_system_version to check [FAT_MAGIC, FAT_MAGIC_64] after get_base_class_and_magic_number normalizes byte order.",
  "Bound FAT architecture counts and Mach-O load-command iteration (reject cmdsize == 0 or negative/out-of-bounds seeks with ValueError caught cleanly as None) so crafted binaries cannot cause infinite loops or OOM.",
  "Read only MACOSX_DEPLOYMENT_TARGET via os.environ.get('MACOSX_DEPLOYMENT_TARGET') (no dynamic env lookup), preserving exact warning wording and single ('this file') vs plural ('these files') stderr formatting.",
  "Call module-level extract_macosx_min_system_version from calculate_macosx_platform_tag so test monkeypatching of wheel.macosx_libfile.extract_macosx_min_system_version continues to work.",
  "Preserve all 7 public function signatures and Mach-O/FAT constant names and ctypes field definitions without load-time side effects.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def swap32(x: int) -> int:",
  "def get_base_class_and_magic_number(lib_file: BufferedIOBase, seek: int | None = None) -> tuple[type[ctypes.Structure], int]:",
  "def read_data(struct_class: type[ctypes.Structure], lib_file: BufferedIOBase):",
  "def extract_macosx_min_system_version(path_to_lib: str):",
  "def read_mach_header(lib_file: BufferedIOBase, seek: int | None = None) -> tuple[int, int, int] | None:",
  "def parse_version(version: int) -> tuple[int, int, int]:",
  "def calculate_macosx_platform_tag(archive_root: StrPath, platform_tag: str) -> str:",
]

[unit.unpack]
unit_id = "unpack"
order = 3
file = "src/wheel/_commands/unpack.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["wheelfile"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Safely unpack a verified wheel archive into {dest}/{name}-{ver} and restore archive file permissions strictly inside the unpack root."
invariants = [
  "Open archives exclusively via WheelFile(path) so filename and RECORD SHA-256 verification always execute before extraction.",
  "Before calling target_path.chmod(permissions), verify resolved target_path is strictly inside unpack_root (resolved != unpack_root and resolved.is_relative_to(unpack_root)) and that target_path is not a symlink.",
  "Preserve upstream compatibility with test_chmod_outside_unpack_tree and test_chmod_unpack_tree_root (do not modify permissions of unpack_root or files outside unpack_root, and preserve stdout 'Unpacking to: {destination}...OK' output).",
  "Keep exact public signature def unpack(path: str, dest: str = '.') -> None:.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def unpack(path: str, dest: str = '.') -> None:",
]

[unit.pack]
unit_id = "pack"
order = 4
file = "src/wheel/_commands/pack.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["wheelfile"]
allowed_env = []
allowed_meta_imports = ["os", "open"]
responsibility = "Repack an unpacked wheel directory into a verified .whl archive, safely updating local version and build number metadata."
invariants = [
  "Validate exactly one matching *.dist-info directory exists under directory and fail closed with WheelError when zero or multiple are found.",
  "Validate local_version with packaging.version.Version and reject hyphens ('-') or path separators before renaming .dist-info or updating METADATA.",
  "Validate every Tag entry in .dist-info/WHEEL has exactly 3 hyphen-separated components in compute_tagline() and raise WheelError on malformed tags.",
  "Verify resolved output wheel_path stays strictly inside resolved dest_dir before opening WheelFile(wheel_path, 'w') to prevent path traversal via .dist-info names or WHEEL Tag headers.",
  "Preserve exact stdout 'Repacking wheel as {wheel_path}...OK' format, compat32 email serialization for METADATA and WHEEL, and public signatures for pack and compute_tagline.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def pack(directory: str, dest_dir: str, build_number: str | None, local_version: str | None = None) -> None:",
  "def compute_tagline(tags: list[str]) -> str:",
]

[unit.tags]
unit_id = "tags"
order = 5
file = "src/wheel/_commands/tags.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["wheelfile"]
allowed_env = []
allowed_meta_imports = ["os"]
responsibility = "Modify interpreter, ABI, platform, and build tags on an existing wheel archive while preserving archive integrity and stripping central-directory ZIP64 extra fields."
invariants = [
  "Preserve exact AssertionError consistency checks between wheel filename tags/build number and internal .dist-info/WHEEL Tag/Build headers.",
  "Validate that final_wheel_name contains no path separators or '..' and that resolved final_wheel_path shares the exact parent directory of original_wheel_path before writing or honoring remove=True.",
  "Harden _strip_zip64_extra() so truncated extra-field headers or field_size exceeding remaining bytes do not corrupt output or slice out of bounds.",
  "Copy archive comment and all non-directory entries (regenerating RECORD via WheelFile and updating WHEEL) and return final_wheel_name with exact legacy public signature.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def tags(wheel: str, python_tags: str | None = None, abi_tags: str | None = None, platform_tags: str | None = None, build_tag: str | None = None, remove: bool = False) -> str:",
]

[unit.info]
unit_id = "info"
order = 6
file = "src/wheel/_commands/info.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["wheelfile"]
allowed_env = []
allowed_meta_imports = ["sys"]
responsibility = "Inspect a wheel archive's filename, WHEEL metadata, package METADATA, and file inventory and print a structured human-readable report."
invariants = [
  "Raise FileNotFoundError(f'Wheel file not found: {path}') when wheel_path does not exist, and open archives via WheelFile(path).",
  "Decompose the legacy CC-26 info() monolith into small helpers (CC <= 6, nesting <= 3, lines <= 25) covering filename summary, WHEEL section, METADATA section (skipping 'UNKNOWN' values, sorting/capping classifiers to first 5 + remainder count, sorting Requires-Dist), and file/verbose listing.",
  "Emit exact stderr warnings when WHEEL or METADATA files are missing (KeyError) and preserve exact stdout formatting for both default and verbose=True modes.",
  "Keep exact public signature def info(path: str, verbose: bool = False) -> None:.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def info(path: str, verbose: bool = False) -> None:",
]
```
