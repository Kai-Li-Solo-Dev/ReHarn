# pypa/wheel Locked Structure Map — KP1b (ReHarn 0.4.2)

## H1 Human-Approved Surgical Cut Overview

This locked structure map applies a **4-unit security & fail-closed surgical cut** to `pypa/wheel` at commit `f5ccd6d` (4 of 15 Python files reconstructed; **11 files preserved byte-for-byte with SHA-256 locks**):

- **Reconstruct (`core` — 1 unit):**
  1. `wheelfile` (`src/wheel/wheelfile.py`, 252 LOC) — foundational PEP 427 `.whl` reader/writer, `WHEEL_INFO_RE` filename validation, `RECORD` SHA-256+ hash verification, and deterministic archive writer. Removes module-level `logging.getLogger("wheel")` load event, fails closed with `WheelError` on malformed `RECORD` CSV rows / `alg=digest` / base64 / invalid `SOURCE_DATE_EPOCH`, and decomposes `__init__` (CC 12, 68 lines), `open` (CC 10), and `write_files` (CC 7, nesting 5) into small pure-style helpers (`CC <= 6`, `nesting <= 3`, `lines <= 25`).
- **Reconstruct (`adapter` — 3 units, each depending on `wheelfile`):**
  2. `unpack` (`src/wheel/_commands/unpack.py`, 34 LOC) — `.whl` archive extraction and permission-restoration security boundary. Adds explicit `resolved.is_relative_to(unpack_root)` containment and `is_symlink()` guard before `chmod()`, while preserving upstream `test_chmod_outside_unpack_tree` and `test_chmod_unpack_tree_root` compatibility.
  3. `pack` (`src/wheel/_commands/pack.py`, 136 LOC) — unpacked wheel directory repacker (`pack`: CC 15, 109 lines). Closes output path traversal (resolved `wheel_path` containment strictly inside resolved `dest_dir`), validates 3-part `Tag` triples in `compute_tagline` (failing closed with `WheelError` instead of `IndexError`), and rejects path separators in `local_version` / `build_number`.
  4. `tags` (`src/wheel/_commands/tags.py`, 165 LOC) — wheel retagger and ZIP64 extra-field rewriter (`tags`: CC 15, nesting 4, 116 lines). Closes output path traversal (rejects path separators / `..` in `final_wheel_name` and verifies `final_wheel_path` stays in `original_wheel_path`'s parent directory BEFORE writing or honoring `--remove`), adds bounds checking in `_strip_zip64_extra` for truncated extra fields, and preserves exact `AssertionError` contracts.
- **Preserve (11 files, SHA-256 locked):**
  - `src/wheel/__init__.py` (3-line `__version__` constant).
  - `src/wheel/__main__.py` (25-line `python -m wheel` wrapper).
  - `src/wheel/_commands/__init__.py` (thin `argparse` CLI dispatcher, max CC 4).
  - `src/wheel/_commands/info.py` (124-line read-only metadata/file printer — H1 decision: no write/chmod/subprocess surface, preserved to avoid formatting regression blast radius).
  - `src/wheel/_commands/convert.py` (359-LOC legacy `.egg`/wininst converter already checking `dest_path.parent != Path(dest_dir)`).
  - `src/wheel/_metadata.py` (184-LOC legacy metadata helper used by preserved `convert.py` and `_bdist_wheel.py`).
  - `src/wheel/macosx_libfile.py` (487-LOC legacy `ctypes` Mach-O/FAT parser — H1 decision: retained for `setuptools.command.bdist_wheel` compatibility, not called by active `wheel` CLI; preserved to keep blast radius focused on active archive surface).
  - `src/wheel/metadata.py`, `src/wheel/bdist_wheel.py` (deprecated re-export shims with intentional import-time warnings).
  - `src/wheel/_bdist_wheel.py` (629 LOC, 100% DARK 0/21 in KP0) and `src/wheel/_setuptools_logging.py` (100% DARK 0/2).

## Original Ability-Zone Guarantees (Must NOT Shrink)

- All 75 upstream `pytest` tests in `tests/` must pass unchanged.
- `WheelFile` remains a `ZipFile` subclass with `__all__ = ["WHEEL_INFO_RE", "WheelError", "WheelFile"]`, `MINIMUM_TIMESTAMP = 315532800`, case-insensitive `.dist-info/RECORD` resolution, `SOURCE_DATE_EPOCH` reproducible timestamps, `testzip()` compatibility, and exact `urlsafe_b64encode` / `urlsafe_b64decode` / `get_zipinfo_datetime` helpers.
- `unpack` keeps exact stdout (`Unpacking to: {destination}...OK`), restores executable bits on extracted files inside `unpack_root`, and passes `test_chmod_outside_unpack_tree` and `test_chmod_unpack_tree_root`.
- `pack` keeps `--local-version` and `--build-number` mutation semantics (compat32 email serialization for `METADATA` and `WHEEL`), exact stdout (`Repacking wheel as {wheel_path}...OK`), and `compute_tagline` public API.
- `tags` keeps exact `AssertionError` consistency checks, ZIP64 extra-field stripping, archive comment preservation, `--remove` deletion only after safe write, and returns `final_wheel_name`.

```toml
[map_meta]
version = "0.4.2"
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
rationale = "25-line python -m wheel wrapper delegating directly to wheel._commands:main."

[repo_cut.commands_init]
path = "src/wheel/_commands/__init__.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "Thin argparse CLI parser and subcommand dispatcher (max CC 4, nesting 2)."

[repo_cut.info]
path = "src/wheel/_commands/info.py"
cut_scope = "preserve"
subsystem = "archive_inspect"
compat_verdict = "KEEP_COMPAT"
rationale = "H1 decision: read-only stdout/stderr metadata printer with zero write/chmod/subprocess surface; relies on reconstructed WheelFile for hash verification."

[repo_cut.convert]
path = "src/wheel/_commands/convert.py"
cut_scope = "preserve"
subsystem = "legacy_convert"
compat_verdict = "KEEP_COMPAT"
rationale = "359-LOC legacy .egg/wininst converter already containing dest_path.parent containment check (GHSA-vgq5-9859-3mmw)."

[repo_cut.internal_metadata]
path = "src/wheel/_metadata.py"
cut_scope = "preserve"
subsystem = "metadata"
compat_verdict = "KEEP_COMPAT"
rationale = "184-LOC legacy PKG-INFO/requires.txt converter used by preserved convert.py and _bdist_wheel.py."

[repo_cut.macosx_libfile]
path = "src/wheel/macosx_libfile.py"
cut_scope = "preserve"
subsystem = "binary_parser"
compat_verdict = "KEEP_COMPAT"
rationale = "H1 decision: 487-LOC legacy ctypes Mach-O parser retained for setuptools.command.bdist_wheel compatibility, not called by active wheel CLI."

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
rationale = "629-LOC deprecated setuptools bdist_wheel command; 100% DARK in KP0 zone_probe (0/21 spots hit)."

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
rationale = "26-line legacy logging compatibility shim only imported by preserved _bdist_wheel.py; 100% DARK."

[repo_cut.wheelfile]
path = "src/wheel/wheelfile.py"
cut_scope = "reconstruct"
subsystem = "archive_core"
compat_verdict = "KEEP_COMPAT"
rationale = "Core PEP 427 archive and RECORD SHA-256 verification boundary; closes unguarded RECORD/base64/SOURCE_DATE_EPOCH parsing and load-time logger side effect."

[repo_cut.unpack]
path = "src/wheel/_commands/unpack.py"
cut_scope = "reconstruct"
subsystem = "archive_extract"
compat_verdict = "KEEP_COMPAT"
rationale = "Security-critical wheel extraction and chmod boundary; adds explicit is_relative_to(unpack_root) containment and symlink guard before chmod."

[repo_cut.pack]
path = "src/wheel/_commands/pack.py"
cut_scope = "reconstruct"
subsystem = "archive_pack"
compat_verdict = "KEEP_COMPAT"
rationale = "Wheel repacker (pack: CC 15, 109 lines); closes dest_dir containment gap on output wheel_path and Tag validation in compute_tagline."

[repo_cut.tags]
path = "src/wheel/_commands/tags.py"
cut_scope = "reconstruct"
subsystem = "archive_retag"
compat_verdict = "KEEP_COMPAT"
rationale = "Wheel retagger and ZIP64 extra-field rewriter (tags: CC 15, nesting 4, 116 lines); closes output path traversal before write/--remove and truncated ZIP64 extra-field bounds."

[repo_cut.preserve_hashes]
"src/wheel/__init__.py" = "486f49117612245c2a2d8e9f4b9686a6e8451c5aa8bd0d7a63c9ee6d0e446bd4"
"src/wheel/__main__.py" = "d87fa9659c3ed2e1563d84f8e978c5b7bc148bb789d5a7cf5f0a1c2a40f35d73"
"src/wheel/_bdist_wheel.py" = "ee25ea1e8e67b7708b9280ce9a245fdc9bac34dacc2022bcd76e4dfbb4c4c20e"
"src/wheel/_commands/__init__.py" = "cf40cc746e62ba4f0395e4b86881a59c148ce1962eb8923b6e6f6c27de86b005"
"src/wheel/_commands/convert.py" = "68a267d237f18792102446513f076260092ef52c96f37d833cfd50e5841a1c96"
"src/wheel/_commands/info.py" = "1b3578875b28bc1dc362c082350e426336af6c0d33d845367757b5aaa8bd987d"
"src/wheel/_metadata.py" = "04fe630bdb82d61ca2729ee72f8149d8b622c4d169109215fee3036352816418"
"src/wheel/_setuptools_logging.py" = "fb9282fa59ded2294e5162037ce92a6a951618c15986e2980c86af219881e643"
"src/wheel/bdist_wheel.py" = "1ebcd8892ccc921e688400219509d8052d69f2a6ebf395fa179f71ab177d9018"
"src/wheel/macosx_libfile.py" = "339592c6b7936f39640d40e79194a06f91f32fbbea36dbf019828206d91106bd"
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
description = "Preserved macOS platform tag calculator in wheel.macosx_libfile."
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
description = "Preserved Mach-O/FAT minimum macOS version extractor in wheel.macosx_libfile."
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
description = "Preserved Mach-O endianness and magic number detector in wheel.macosx_libfile."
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
description = "Preserved wheel metadata and file listing printer in wheel._commands.info."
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
description = "Preserved Mach-O packed uint32 version decoder in wheel.macosx_libfile."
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
description = "Preserved ctypes struct reader helper in wheel.macosx_libfile."
keep_verdict = "KEEP_COMPAT"

[surface.read_mach_header]
surface_id = "read_mach_header"
kind = "public_api"
entrypoint = "read_mach_header"
description = "Preserved Mach-O header and load-command parser in wheel.macosx_libfile."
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
description = "Preserved 32-bit byte-order swap helper in wheel.macosx_libfile."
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

# --- Reconstructed Units (4 surgical units) ---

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
  "Maintain strict load purity: remove module-level logging.getLogger('wheel') side effect by resolving the 'wheel' logger lazily via a helper function, and use explicit 'import os' (never 'import os.path') so static env tracking stays visible.",
  "Keep exact WHEEL_INFO_RE validation, MINIMUM_TIMESTAMP = 315532800, __all__ = ['WHEEL_INFO_RE', 'WheelError', 'WheelFile'], and raise WheelError(f'Bad wheel filename {basename!r}') when basename does not end with '.whl' or fails WHEEL_INFO_RE.",
  "Resolve .dist-info/RECORD case-insensitively on read mode, ignore RECORD / RECORD.jws / RECORD.p7s hashes, and skip rows with empty hash_sum during __init__ (so reading such a file later raises WheelError('No hash found for file ...'), keeping test_mixed_case_dist_info compatible).",
  "Enforce an explicit PEP 427 SHA-256+ hash allowlist {'sha256', 'sha384', 'sha512', 'sha3_256', 'sha3_384', 'sha3_512', 'blake2b', 'blake2s'} (H2 Option 1): raise WheelError('Weak hash algorithm ({algorithm}) is not permitted by PEP 427') for md5/sha1 and WheelError('Unsupported hash algorithm: {algorithm}') for all other unknown or disallowed algorithms (including sha000, sha224, ripemd160, shake_128, shake_256).",
  "Fail closed with WheelError on missing RECORD, non-UTF-8 RECORD bytes, csv.Error, malformed CSV rows (len != 3), malformed alg=digest entries, non-ASCII digest strings, or invalid base64 characters in RECORD digests (validate digest characters strictly outside urlsafe_b64decode so urlsafe_b64decode retains exact legacy behavior).",
  "Verify file hashes on WheelFile.open() in read mode via _update_crc hook; raise WheelError on missing hash or hash mismatch while preserving ZipFile subclass compatibility and testzip() behavior.",
  "Read only SOURCE_DATE_EPOCH via os.environ.get('SOURCE_DATE_EPOCH') in get_zipinfo_datetime(), clamp low timestamps to MINIMUM_TIMESTAMP (315532800), and fail closed with WheelError on non-integer or out-of-ZIP-range (> 4354819199, year 2107) SOURCE_DATE_EPOCH values.",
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

[unit.unpack]
unit_id = "unpack"
order = 2
file = "src/wheel/_commands/unpack.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["wheelfile"]
allowed_env = []
allowed_meta_imports = ["pathlib"]
responsibility = "Safely unpack a pre-verified wheel archive into {dest}/{name}-{ver} and restore archive file permissions strictly inside the unpack root."
invariants = [
  "Open archives via WheelFile(path) and pre-verify every non-directory member's RECORD hash (reading each member to EOF via wf.open) BEFORE extracting any file to disk (H2 Option A), so tampered wheels raise WheelError with zero partial files written.",
  "Before extracting or calling target_path.chmod(permissions), guard against pre-existing symlinks in the destination path and verify resolved target_path is strictly inside unpack_root (resolved != unpack_root and resolved.is_relative_to(unpack_root)) and not a symlink.",
  "Preserve the '& 0o777' permission mask ((zinfo.external_attr >> 16) & 0o777) so setuid/setgid/sticky bits are never restored.",
  "Preserve upstream compatibility with test_chmod_outside_unpack_tree (ZipFile.extract safely strips '..' into unpack_root without touching outside files) and test_chmod_unpack_tree_root (never chmod unpack_root), plus exact stdout 'Unpacking to: {destination}...OK'.",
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
order = 3
file = "src/wheel/_commands/pack.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["wheelfile"]
allowed_env = []
allowed_meta_imports = ["os", "open"]
responsibility = "Repack an unpacked wheel directory into a verified .whl archive, safely updating local version and build number metadata."
invariants = [
  "Use explicit 'import os' (not 'import os.path') and validate ALL inputs (single *.dist-info directory, local_version via packaging.version.Version rejecting '-' and path separators, build_number rejecting path separators, 3-part WHEEL Tag entries, non-symlink METADATA/WHEEL paths, and resolved output wheel_path strictly inside resolved dest_dir) BEFORE renaming .dist-info or mutating METADATA/WHEEL.",
  "Validate every Tag entry in .dist-info/WHEEL has exactly 3 hyphen-separated components in compute_tagline() and raise WheelError on malformed tags instead of IndexError.",
  "Verify resolved output wheel_path shares the exact resolved dest_dir parent (no path separators or '..' escape via .dist-info names, build_number, or WHEEL Tag headers) before opening WheelFile(wheel_path, 'w'), failing closed with WheelError.",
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
order = 4
file = "src/wheel/_commands/tags.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["wheelfile"]
allowed_env = []
allowed_meta_imports = ["os"]
responsibility = "Modify interpreter, ABI, platform, and build tags on an existing wheel archive while preserving archive integrity and stripping central-directory ZIP64 extra fields."
invariants = [
  "Validate every Tag entry in .dist-info/WHEEL has exactly 3 hyphen-separated components (failing closed with WheelError instead of IndexError) and preserve exact AssertionError consistency checks between wheel filename tags/build number and internal WHEEL Tag/Build headers.",
  "Validate that final_wheel_name contains no path separators ('/', '\\\\') or '..' and that os.path.realpath(os.path.dirname(final_wheel_path)) == os.path.realpath(os.path.dirname(original_wheel_path)) (resolving parent directories, not the wheel file itself, so symlinked wheels still work) BEFORE writing or honoring remove=True, failing closed with WheelError on violation.",
  "If an exception occurs while writing final_wheel_path, clean up the partial output file rather than leaving a corrupt wheel with a written RECORD; honor remove=True only after final_wheel_path is cleanly closed.",
  "Harden _strip_zip64_extra() deterministically: if 4 + field_size > len(extra) (truncated extra field), preserve remaining bytes verbatim and terminate the loop cleanly without out-of-bounds slicing.",
  "Copy archive comment and all non-directory entries (regenerating RECORD via WheelFile and updating WHEEL) and return final_wheel_name with exact legacy public signature.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def tags(wheel: str, python_tags: str | None = None, abi_tags: str | None = None, platform_tags: str | None = None, build_tag: str | None = None, remove: bool = False) -> str:",
]
```
