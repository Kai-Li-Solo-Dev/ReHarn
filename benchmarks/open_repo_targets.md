# ReHarn Real-World Open-Source Audit & Reconstruction Log

This ledger tracks open-source Python repositories (installed on this host and external CVE benchmarks) scanned and/or reconstructed with **ReHarn `0.4.2`** (`Map-to-Env` + `Zone + pytest/unittest`).

- **Host Scan Baseline (`py_static`)**: `55` installed Python distributions in `100 - 25,000` LOC (`1` `kp4_pass`, `54` remaining). Below is the prioritized subset most relevant to Zhiyi/ReHarn work (Python packaging supply chain, sandbox/runner/codegen, CLI & env boundaries, HTTP transport).
- **Scale 1**: `100 - 3,000` Python LOC (fast end-to-end verification & localized security backbones)
- **Scale 2**: `3,001 - 25,000` Python LOC (surgical reconstruction: `preserve` ~90%+ untouched, `reconstruct` security core)

---

## Queue — Installed Host Packages (Prioritized from 55 Scanned by `py_static` Map-to-Env)

### Scale 1 (`100 - 3,000` LOC)

| # | Package | Host Ver | LOC | Files | Max CC | Meta Imports | Meta Builtins | Env (Static/Dyn) | Load Events | Priority Track | Status | Result / Notes |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---|---|---|
| 1 | `wheel` | 0.48.0 (`main@f5ccd6d`) | 2,641 | 15 | 26 | 30 | 12 | 1 / 2 | 7 | Supply Chain | `kp4_pass` | Surgical 4-unit reconstruction (`wheelfile`, `unpack`, `pack`, `tags`; 11/11 preserve identical); 147 blind PASS, 75 upstream pytest PASS, Claude Opus KP1c & KP4 `VERDICT: PASS` |
| 2 | `argcomplete` | 3.7.2 | 2,191 | 15 | 74 | 21 | 9 | 16 / 4 | 7 | CLI / Shell | `kp4_pass` | Surgical 4-unit reconstruction (`check_module`, `shell_integration`, `check_console_script`, `activate_global`; 11/11 preserve identical); 124 blind + 149 subtests PASS, 79 upstream tests OK, Claude Opus KP1c & KP4 `VERDICT: PASS` |
| 3 | `fastjsonschema` | 2.21.2 | 1,829 | 10 | 13 | 4 | 2 | 0 / 0 | 0 | Sandbox / Codegen | `pending` | Dynamic JSON Schema -> Python codegen + `exec` boundary |
| 4 | `shtab` | 1.12.1 | 1,754 | 4 | 40 | 7 | 0 | 0 / 0 | 5 | CLI / Shell | `pending` | Shell completion generator |
| 5 | `userpath` | 1.9.2 | 541 | 7 | 9 | 14 | 2 | 3 / 1 | 2 | CLI / Env | `pending` | User shell `PATH` / rcfile writer |
| 6 | `tldr` | 3.4.4 | 843 | 1 | 34 | 10 | 0 | 21 / 1 | 7 | CLI / Env | `pending` | Single-file CLI (network + local cache + 22 env reads) |
| 7 | `jaraco.context` | 6.1.3.dev0 | 422 | 1 | 4 | 9 | 0 | 0 / 0 | 7 | Supply Chain | `pending` | Latest (`tarball()` post-CVE-2026-23949 check) |
| 8 | `nanobind` | 3.1.0 | 1,837 | 4 | 48 | 11 | 3 | 1 / 0 | 8 | Build / Binding | `pending` | C++ binding build helper (lower priority) |

### Scale 2 (`3,001 - 25,000` LOC)

| # | Package | Host Ver | LOC | Files | Max CC | Meta Imports | Meta Builtins | Env (Static/Dyn) | Load Events | Priority Track | Status | Result / Notes |
|---|---|---|---:|---:|---:|---:|---:|---|---:|---|---|---|
| 9 | `pipx` | 1.22.0 (`0804e40`) | 28,207 | 62 | 24 | 643 | - | 35 / 19 | 109 | Supply Chain | `audited_clean` | Scale 2 KP0 + KP1a zero-shell scan PASS (`reharn gate kp1 ok:true`, 58/62 preserve); H1 human triage confirmed healthy codebase (only defense-in-depth / minor log redaction edges, no practical user-facing vulnerability worth reconstructing) |
| 10 | `lit` | 23.1.3.dev0 | 9,756 | 33 | 83 | 142 | 22 | 19 / 5 | 15 | Sandbox / Runner | `pending` | LLVM test runner (`max_cc=83`, subprocess + env heavy) |
| 11 | `Jinja2` | 3.1.6 | 14,425 | 25 | 43 | 46 | 13 | 0 / 0 | 71 | Sandbox / Codegen | `pending` | Template compiler + `sandbox.py` (`eval`/`exec`/`compile`) |
| 12 | `click` | 8.5.0 | 12,674 | 17 | 33 | 87 | 6 | 12 / 13 | 43 | CLI / Env | `pending` | CLI framework (13 dynamic env reads) |
| 13 | `requests` | 2.34.2 | 6,385 | 19 | 23 | 60 | 1 | 3 / 6 | 24 | HTTP Transport | `pending` | Core HTTP client (proxy env + redirect/auth header boundary) |
| 14 | `urllib3` | 2.8.0 | 12,299 | 36 | 37 | 66 | 2 | 1 / 1 | 43 | HTTP Transport | `pending` | Core HTTP pool & redirect/chunk parser |
| 15 | `PyYAML` | 6.0.3 | 5,923 | 18 | 46 | 8 | 2 | 0 / 0 | 60 | Sandbox / Parser | `pending` | Deserialization loader boundary (`SafeLoader` vs `FullLoader`) |
| 16 | `pyxdg` | 0.28 | 4,393 | 13 | 58 | 42 | 12 | 11 / 1 | 23 | CLI / Env | `pending` | Linux `XDG_*` path/config boundary (`max_cc=58`) |
| 17 | `platformdirs` | 4.13.5 | 3,649 | 12 | 8 | 41 | 0 | 8 / 6 | 3 | CLI / Env | `pending` | Cross-platform config/cache path & env boundary |
| 18 | `packaging` | 26.3 | 12,715 | 22 | 48 | 25 | 4 | 0 / 0 | 29 | Supply Chain | `pending` | Version/marker/tag parser core |
| 19 | `poetry-core` | 2.5.0 | 12,110 | 77 | 36 | 435 | 0 | 2 / 0 | 26 | Supply Chain | `pending` | PEP 517 sdist/wheel build backend |
| 20 | `curl_cffi` | 0.16.3 (`0.18.0b1@2002eb0`) | 13,653 | 28 | 115 | 49 | 10 | 8 / 1 | 17 | HTTP Transport | `kp4_pass` | Scale 2 surgical 3-unit reconstruction (`requests_cookies`, `requests_cache`, `requests_utils`; 25/28 = 89.3% preserve identical, `CC=115` -> `<= 6`); 129 blind PASS, 462 upstream pytest PASS (`296` core + `166` async/impersonate/upload), Claude Opus KP1c & KP4 `VERDICT: PASS` |
| 21 | `eventlet` | 0.41.2 | 19,495 | 93 | 54 | 359 | 29 | 4 / 1 | 138 | Concurrency | `pending` | Heavy monkey-patching & load side effects (lower priority) |

---

## Queue — Known-CVE Benchmark Targets (Pinned Vulnerable / Unpatched Releases)

| # | Repo / Tag | Scale | Known CVE(s) | Status | Result / Notes |
|---|---|---|---|---|---|
| B1 | `jaraco/jaraco.context@v6.0.1` | Scale 1 | CVE-2026-23949 (Zip Slip path traversal) | `kp4_pass` | 1-unit reconstruction (`context`: `spots=33`, `CC=5/6`, `nest=3/3`, `lines=16/25`, `0` parse/env/load findings); 63 blind tests PASS, live CVE-2026-23949 PoC (`foo/../../pwned.txt`, `foo//etc/passwd`, `served/link -> ..`) flipped ALLOWED -> BLOCKED; Claude Opus KP1c & KP4 `VERDICT: PASS` |
| B2 | `mpdavis/python-jose@3.5.0` | Scale 1 | CVE-2026-85394 (CVSS 9.3 alg confusion), CVE-2026-120459 (zero-len HMAC) | `abandoned_upstream` | KP0 + KP1a scan PASS (`reharn gate kp1 ok:true`, 6/15 reconstruct); confirmed live DER/alg-confusion, zero-len HMAC, and JWE PKCS#7 padding oracle (`jwe.py:246-248`); human elected not to reconstruct an abandoned library (community/FastAPI migrated to PyJWT/Authlib) |
| B3 | `encode/starlette@1.0.0` | Scale 2 | CVE-2026-48710/54282 (BadHost), CVE-2026-54283 (Form DoS) | `pending` | FastAPI/vLLM core surgical cut |

---

## Run Records

### Record #7 — `lexiforest/curl_cffi` (`main` `0.18.0b1` @ `2002eb0`, Scale 2 — `kp4_pass`)
- **Date**: 2026-12-28
- **Target**: `https://github.com/lexiforest/curl_cffi` (`0.18.0b1` @ `2002eb0`, read-only `legacy_root` `git status` clean; `28` `.py` files under `curl_cffi/`, `13,653` LOC, `max_cc=115` in `set_curl_options()`, `38` env signals; upstream core baseline `296 passed, 2 skipped in 5.29s`).
- **Live Upstream Finding**:
  - `CVE-2026-144579` (`0.0.0.0` and `[::ffff:127.0.0.1]` bypass of `allow_redirects="safe"`) reproduced live on host `0.16.3` (`ALLOWED`), and verified already patched in `0.18.0b1`'s bundled `libcurl-impersonate` (`BLOCKED`).
  - Zero-history KP1a Scanner uncovered **3 unfixed pure-Python High/Critical vulnerabilities** on `0.18.0b1` (`main` @ `2002eb0`): `FileCacheBackend` shared `/tmp` + symlink `.tmp` overwrite + plaintext `Authorization`/`Cookie`/userinfo HAR dump + cross-user `_cache_key()` collision; cross-domain host-only/`__Host-` cookie leakage on cache hits; Netscape `COOKIELIST` `\t/\r/\n/\0` injection & `_eff_request_host()` userinfo/IPv6 bug; missing `PROTOCOLS_STR`/`REDIR_PROTOCOLS_STR` allowlist and header/URL/option CRLF+whitespace gaps.
- **H1/H2 Cut Plan & Community Ability-Zone Boundary**:
  - **H1 Option A**: `25/28` files (`89.3%`) `preserve` byte-for-byte (`session.py`, `curl.py`, `aio.py`, `websockets.py`, `fingerprints.py`, `cli/` untouched) / `3` pure-Python `reconstruct` units (`requests_cookies`, `requests_cache`, `requests_utils`, `1,956` LOC).
  - **H2 Option 1**: `_cache_key()` hashes `Authorization`, `Proxy-Authorization`, `Cookie` headers + `req._cache_auth_digest` (`auth=` and per-request `cookies=`); `Session._cookies` jar excluded to preserve `test_cache.py:18-27` and single-user `Session(cache=...)` workflows.
  - **Community Ability-Zone**: `allow_redirects=True/False` keeps localhost/LAN working; `PROTOCOLS_STR="http,https,ws,wss"` keeps WebSockets working even under `allow_redirects="safe"` with `curl_options` escape hatch; default cache dir prefers `<tmp>/curl_cffi_cache` (`0o700` + owner/non-symlink check) with uid-scoped + `mkdtemp` fail-closed fallbacks.
- **Artifacts**: `benchmarks/curl_cffi_reconstruction_map.md` (KP1a Neon), `benchmarks/curl_cffi_structure_map.md` (KP1b + Claude Opus KP1c `VERDICT: PASS` after closing B1–B5 and N1), `benchmarks/patches/curl_cffi_2002eb0_kp4.diff`.
- **KP2a/KP2b (Neon -> Claude Sonnet Cold Audit)**: All 3 units (`requests_cookies`, `requests_cache`, `requests_utils`) passed **1st-try `VERDICT: PASS` (3/3)**.
- **KP3 (Blind Neon) + KP4 Deterministic Gates**:
  - All 3 units: `CC <= 6`, `nesting <= 3`, `lines <= 25`, `0` `ast.IfExp`, `0` load events, `0` parse/env findings (`set_curl_options()` reduced from `CC=115`, 480 lines to `CC <= 6`, `lines <= 25`).
  - `preserve_verified=True` (`25/28` identical), `PublicSurface` exact match (`0` breaks), `legacy_root` `git status` clean.
  - **Tests**: 3 blind suites **`129 passed`** (`0.29s`, `--import-mode=importlib`); upstream community suites **`296 passed, 2 skipped`** (`5.15s`, core 7 suites) + **`166 passed, 16 skipped`** (`test_async_session`, `test_impersonate`, `test_upload`) = **`462 passed`** (`0` regressions).
- **KP4 Overall Audit (Claude Opus read-only diff audit)**: Caught 1 real blocker **B-1** (schemeless/extra-slash URLs like `user:pass@example.com/x` bypassing `urlsplit().netloc` in `_strip_url_userinfo()`); bounced to `requests_cache` Architect & Builder (also fixed Note 2 forbidden cookie chars), re-verified all gates, and signed off **`VERDICT: PASS`**.

### Record #6 — `jaraco/jaraco.context` (tag `v6.0.1` @ `088151e`, Scale 1 — `kp4_pass`, CVE-2026-23949)
- **Date**: 2026-12-28
- **Target**: `https://github.com/jaraco/jaraco.context` (`v6.0.1` @ `088151eb92eaf8801d027e126d4f7a262e422424`, read-only `legacy_root` `git status` clean; `1` `.py` file `jaraco/context/__init__.py`, `356` LOC, `23` spots, `10` public exports, `2` load events, `0` env signals, `9` KP0 parse findings).
- **H1 Cut Plan & Ability-Zone Boundary**:
  - Single-unit reconstruction (`context` -> `jaraco/context/__init__.py`) following human's minimal-community-change rule: keep `http://`, `https://`, and `file://` URLs working; close CVE-2026-23949 (`strip_first_component` immutable `member.replace(..., deep=False)`, skip root-only entries, reject `..`/`//`/backslash/Windows-drive, strip & validate hardlink `linkname`, run `tarfile.data_filter` *after* stripping); reject `-`-prefixed option injection in `repo_context`; owner-only `stat.S_IRWXU` in `remove_readonly`; eliminate 2 import-time `load_events` (`tarball_cwd`, `robust_temp_dir`) and 3 `ast.IfExp`.
- **Artifacts**: `benchmarks/jaraco.context_reconstruction_map.md` (KP1a Neon, `reharn gate kp1 ok:true`), `benchmarks/jaraco.context_structure_map.md` (KP1b + Claude Opus KP1c `VERDICT: PASS`), `benchmarks/patches/jaraco.context_v6.0.1_088151e_kp4.diff`.
- **KP2a/KP2b (Neon -> Claude Sonnet Cold Audit)**: Initial `BLOCK` caught 3 real blockers (B1 Python 3.8 parenthesized `with` syntax, B2 missing `served/link -> ..` strip-before-`data_filter` ordering test, B3 vacuous `/tmp` `remove_readonly` test); bounced to Architect, fixed all B1–B3 + W1–W4, re-audited **`VERDICT: PASS`**.
- **KP3 (Blind Gemini Helium High) + KP4 Deterministic Gates**:
  - `context`: `spots=33`, `cc=5/6`, `nest=3/3`, `lines=16/25`, `0` parse/env/load findings.
  - `preserve_verified=True`, `0` missing exports (`10/10` original + `robust_temp_dir`, `tarball_cwd` promoted to load-pure functions), `legacy_root` `git status` clean.
  - **Tests**: Blind suite **`63 passed`** (`3.16s`, `--import-mode=importlib`).
  - **Live CVE-2026-23949 Side-by-Side PoC**: `foo/../../pwned.txt`, `foo//etc/passwd`, and `served/link -> ..` all flipped from `ALLOWED` on `v6.0.1` to `BLOCKED` (`ValueError` / `LinkOutsideDestinationError`) on KP4 target.
- **KP4 Overall Audit (Claude Opus read-only diff audit)**: **`VERDICT: PASS`** (`0` blocking findings).

### Record #5 — `jpadilla/pyjwt` (release `2.15.1` @ `6908581`, Scale 1 — `audited_clean`)
- **Date**: 2026-12-28
- **Target**: `https://github.com/jpadilla/pyjwt` (`2.15.1`, `12` `.py` files under `jwt/`, `3,287` LOC, `132` spots, `56` public exports, `7` load events, `2` env signals, `max_cc=28`; upstream pytest `496 passed, 4 skipped in 5.92s`).
- **KP0 + KP1a Findings (`benchmarks/pyjwt_reconstruction_map.md`, `reharn gate kp1 ok:true`, 5/12 proposed reconstruct)**:
  - **No high-severity remote auth-bypass or SSRF vulnerabilities.** Upstream already blocks `alg=none`, empty HMAC keys, PEM/SSH/DER public-key confusion, cross-curve ECDSA, base64url malleability, `crit`/`b64=False` abuses, `file://`/redirect SSRF, and `kid` refresh amplification.
  - Only defense-in-depth / minor edge defects found: unbounded `json.load(response)` in `jwks_client.py:162-176`, missing `key_ops` filtering in `jwks_client.py:251-261`, `bool`/`leeway=NaN` in `api_jwt.py:470-513`, raw `self._jwk_data` in `api_jwk.py` error messages, and missing `.format(...)` at `algorithms.py:918-920`.
- **H1 Human Triage (`audited_clean`)**:
  - Human elected not to reconstruct a healthy market-leading codebase over minor defense-in-depth edges; recorded as `audited_clean`.

### Record #4 — `mpdavis/python-jose` (release `3.5.0` @ `018b310`, Scale 1 — `abandoned_upstream`)
- **Date**: 2026-12-28
- **Target**: `https://github.com/mpdavis/python-jose` (`3.5.0`, `15` `.py` files under `jose/`, `3,099` LOC, `137` spots, `54` public exports, `7` load events, `0` env signals, `max_cc=15`; upstream pytest `457 passed, 12 skipped, 1 failed` due to `cryptography 51` `SECP256R1` class vs instance in `tests/algorithms/test_EC.py:238`).
- **KP0 + KP1a Findings (`benchmarks/python-jose_reconstruction_map.md`, `reharn gate kp1 ok:true`)**:
  - Confirmed live JWE Decrypt-Before-Authenticate PKCS#7 padding oracle + non-constant-time `!=` (`jose/jwe.py:246-248`).
  - Confirmed live zero-length HMAC key acceptance (`CVE-2026-120459`) in `native.py` and `cryptography_backend.py`, plus raw DER public-key bypass (`CVE-2026-85394`), string `algorithms` substring matching (`jws.py:258`), pre-constructed `Key` algorithm bypass, and loose `hasattr` RSA/EC duck-typing.
- **H1/H3 Human Triage (`abandoned_upstream`)**:
  - Upstream `mpdavis/python-jose` is widely considered unmaintained (latest release `3.5.0` from May 2025; FastAPI officially migrated to `PyJWT`). Human elected to record the KP0/KP1a audit and pivot to scanning the most widely used actively maintained Python JWT library in the market.

### Record #3 — `pypa/pipx` (release `1.22.0` @ `0804e40`, Scale 2 — `audited_clean`)
- **Date**: 2026-12-28
- **Target**: `https://github.com/pypa/pipx` (shallow clone `0804e40`, `62` `.py` files under `src/pipx/`, `28,207` LOC, `1,072` spots, `423` public exports, `109` load events, `54` env signals including `19` dynamic).
- **ReHarn `0.4.3` Scale-2 Validation**:
  - KP0 `read_repo_snapshot` + `py_static` handled all 62 files and sealed `file_hashes` into `surface_baseline.json` cleanly.
  - Zero-history KP1a Scanner ran with **0 shell commands** (reading SHA-256 hashes directly from KP0) and produced `benchmarks/pipx_reconstruction_map.md` (`reharn gate --stage kp1 --json`: `ok: true`, `0` findings, `58/62` = 93.5% `preserve`).
  - **Real-world finding**: `pipx` generates `src/pipx/version.py` at build time via `hatch-vcs` (only `version.pyi` is checked into git).
- **H1 Human Triage (`audited_clean`)**:
  - Scanner proposed 4 defense-in-depth units (`redact`, `trash`, `replay_provenance`, `standalone_python`), but H1 review confirmed `trash`/`replay_provenance` require prior local write access to `~/.local/share/pipx`, `standalone_python` is supply-chain defense-in-depth, and `redact.py` already covers standard CI/private-PyPI credentials thoroughly. Human elected not to reconstruct a clean repo.

### Record #1 — `pypa/wheel` (latest `main` @ `f5ccd6d`, Scale 1)
- **Date**: 2026-12-28
- **Target**: `https://github.com/pypa/wheel` (shallow clone `f5ccd6d`, read-only `legacy_root` `git status` clean)
- **Map-to-Env (`py_static`) & Live Probe**:
  - `15` package `.py` files under `src/wheel/` (`2,641` LOC), `79` spots (`55 HIT / 24 DARK`), `51` public exports, `1` CLI script (`wheel = wheel._commands:main`), `7` load events, `3` env signals (`MACOSX_DEPLOYMENT_TARGET` + 2 dynamic `*`; legacy `import os.path` hid `SOURCE_DATE_EPOCH`).
  - Upstream `pytest` (`75 passed in 0.60s`, zero PTY issues).
- **ReHarn Real-World Findings Discovered**:
  1. `reharn scan` sets `PYTHONPATH=<repo_root>` without checking `src/` layout (`src/wheel`), causing `SCAN_TESTS_FAILED` (rc=2) on `src/`-layout repos.
  2. `py_static` env tracking only recognizes explicit `import os` (legacy `import os.path` hid `SOURCE_DATE_EPOCH` until reconstructed).
- **Surgical Reconstruction & KP1–KP4 Sign-Off (`kp4_pass`)**:
  - **H1 Cut Plan**: `11` `preserve` files (byte-for-byte SHA-256 identical, including read-only `info.py` and legacy `macosx_libfile.py`) / `4` `reconstruct` units (`wheelfile`, `unpack`, `pack`, `tags`).
  - **H2 Human Decisions (from Claude Opus KP1c `BLOCK` -> re-audit `VERDICT: PASS`)**:
    - B2 Option 1: Explicit PEP 427 SHA-256+ allowlist (`sha256/384/512`, `sha3_256/384/512`, `blake2b/s`) rejecting `sha224`/`ripemd160`/`shake_*` cleanly with `WheelError`.
    - B3 Option A: Pre-extraction full member hash verification in `unpack` (zero partial files written on tampered wheels).
  - **Artifacts**: `benchmarks/wheel_reconstruction_map.md` (KP1a Neon), `benchmarks/wheel_structure_map.md` (KP1b + Claude Opus KP1c `VERDICT: PASS`), `benchmarks/patches/wheel_f5ccd6d_kp4.diff`.
  - **KP2a/KP2b (Neon -> Claude Sonnet Cold Audit)**: All 4 units passed after real security/gate catches (`unpack` POSIX backslash symlink bypass + `Duplicate name` warning, `wheelfile` `open()` CC=7 + trailing `\n` base64, `pack` pre-mutation `WHEEL_INFO_RE` check, `tags` CPython truncated ZIP64 fixture).
  - **KP3 (Blind Gemini Helium) + KP4 Deterministic Gates**:
    - `wheelfile`: `spots=22`, `cc=6/6`, `nest=3/3`, `lines=24/25`, `0` parse/env/load findings.
    - `unpack`: `spots=6`, `cc=4/6`, `nest=3/3`, `lines=13/25`, `0` parse/env/load findings.
    - `pack`: `spots=17`, `cc=5/6`, `nest=2/3`, `lines=23/25`, `0` parse/env/load findings.
    - `tags`: `spots=12`, `cc=5/6`, `nest=2/3`, `lines=21/25`, `0` parse/env/load findings.
    - `preserve_verified=True` (11/11 identical), `exports` (51/51) & `cli_scripts` 100% exact match (`env_keys` now explicitly surfaces `SOURCE_DATE_EPOCH`).
    - **Tests**: 4 blind suites **`147 passed`** (`0.32s`); upstream `wheel` pytest suite **`75 passed`** (`0.51s`).
  - **KP4 Overall Audit (Claude Opus read-only diff audit)**: **`VERDICT: PASS`** (`0` blocking findings).

### Record #2 — `kislyuk/argcomplete` (latest `main`, host ver `3.7.2`, Scale 1)
- **Date**: 2026-12-27
- **Target**: `https://github.com/kislyuk/argcomplete` (shallow clone, read-only `legacy_root`)
- **Map-to-Env (`py_static`)**:
  - `15` package `.py` files, `79` spots, `36` public exports, `2` CLI scripts (`activate-global-python-argcomplete`, `register-python-argcomplete`), `7` load events, `0` unchecked syntax items.
  - `12` static env keys (`_ARGCOMPLETE*`, `COMP_LINE`, `COMP_POINT`, `SHELL`, `ZDOTDIR`, `BASH_COMPLETION_COMPAT_DIR`) + `4` files with dynamic `os.environ` access (`completers.py`, `finders.py`, `io.py`, `scripts/activate_global_python_argcomplete.py`).
  - `9` controlled `open()` calls (`_check_console_script.py`, `finders.py`, `io.py`, `packages/_shlex.py`, `scripts/activate_global_python_argcomplete.py`).
- **Real `bwrap` Zone Probe (`pytest` + `pexpect` venv)**:
  - Full `test/test.py` hit `rc=124` timeout (90s) inside `bwrap` due to interactive PTY `pexpect.spawn` tests (`--dev /dev` lacks `/dev/pts`).
  - Targeted Python suites (`TestArgcomplete`, `TestSplitLine`, `TestCheckModule`) hit **`33/79` live spots (`37 DARK`)** in real `bwrap` (exited `rc=1` due to `argcomplete` internal `sys.exit`/FD completion behavior).
- **Invisible Risk Hotspots Surfaced (High-CC / Security Surface × `DARK`)**:
  1. `argcomplete/shell_integration.py:shellcode` (`[DARK]`, `CC=15`, `nest=5`, `76` lines) — generates shell code eval'd by user shells (`eval "$(register-python-argcomplete ...)"`).
  2. `argcomplete/scripts/activate_global_python_argcomplete.py:main` (`[DARK]`, `CC=11`, `3` `open()` calls + dynamic env) — writes global/user shell completion files.
  3. `argcomplete/_check_module.py:find` (`[DARK]`, `CC=11`) & `_check_console_script.py` (`2` `open()` calls) — reads arbitrary target files for `PYTHON_ARGCOMPLETE_OK`.
  4. `argcomplete/packages/_shlex.py:read_token` (`[HIT]`, `CC=74`, `nest=14`, `152` lines) & `argcomplete/finders.py:quote_completions` (`[HIT]`, `CC=18`, `nest=5`, `70` lines) — shell quoting/tokenization boundary.
- **ReHarn Real-World Findings Discovered**:
  1. `discover_legacy_tests` missed `test/test.py` (non-`test_*.py` filename) and picked up fixture `test/test_package/test_module.py`.
  2. `bwrap --dev /dev` lacks `/dev/pts` for repos whose tests spawn interactive `pexpect` PTYs.
  3. Repos whose tests invoke `os._exit()` or close/redirect FDs can bypass `pytest`'s `finally` FD-3 writer.
- **Surgical Reconstruction & KP1–KP4 Sign-Off (`kp4_pass`)**:
  - **Baseline Commit**: `b3d7e037537b7428675eb7ab38ad33ed76d324a0` (read-only `legacy_root` `git status` clean).
  - **Cut Plan**: `11` `preserve` files (byte-for-byte SHA-256 identical) / `4` `reconstruct` units (`check_module`, `shell_integration`, `check_console_script`, `activate_global`).
  - **Artifacts**: `benchmarks/argcomplete_reconstruction_map.md` (KP1a Neon), `benchmarks/argcomplete_structure_map.md` (KP1b + Claude Opus KP1c `VERDICT: PASS`), `benchmarks/.runs/argcomplete/metadata/kp4.diff` & `.build_manifest.json`.
  - **KP2a/KP2b (Neon → Claude Sonnet Cold Audit)**: All 4 units passed (`shell_integration` 1st-try PASS; `check_module`, `check_console_script`, `activate_global` caught real vacuous/encoding/idempotency/Python-3.14 edge cases and passed on re-audit).
  - **KP3 (Blind Gemini Helium) + KP4 Deterministic Gates**:
    - `check_module`: `spots=9`, `cc=5/6`, `nest=2/3`, `lines=11/25`, `0` parse/env/load findings.
    - `shell_integration`: `spots=15`, `cc=5/6`, `nest=2/3`, `lines=18/25`, `0` parse/env/load findings.
    - `check_console_script`: `spots=9`, `cc=5/6`, `nest=2/3`, `lines=14/25`, `0` parse/env/load findings.
    - `activate_global`: `spots=25`, `cc=5/6`, `nest=2/3`, `lines=16/25`, `0` parse/env/load findings.
    - `preserve_verified=True` (11/11 identical), `PublicSurface` exact match (`0` breaks).
    - **Tests**: 4 blind suites **`124 passed, 149 subtests passed`** (`0.56s`); upstream `argcomplete` unittest suites **`79 tests OK (expected failures=1)`** (`0.331s`).
  - **KP4 Overall Audit (Claude Opus `--mode diff`)**: Caught 1 real blocker **B1** (`activate_global` legacy `~/.bash_completion` double-quote idempotency for space/non-ASCII paths); fixed via `_is_legacy_bash_safe` (`" $ ` \` only), re-verified all gates, and signed off **`VERDICT: PASS`**.

---

## ReHarn CLI & Host-Agent To-Do List (Post-Benchmark #2)

90% thin System Units (`units/`); Core (`pipeline_core`) only registers command/flag metadata and deterministic receipt schemas.

### CLI Automation To-Do (For Maintainer)

| # | Status | Command / Feature | Owner Tier | Purpose (Derived from Benchmark #2 `argcomplete`) |
|---|---|---|---|---|
| C1 | `[x]` | `reharn gate kp1\|kp3\|kp4 [--unit <id>] [--json]` | `pipeline_core` + `local_gates` + `cli` | One-shot deterministic Host-Agent gates (replaces ad-hoc Python one-liners): runs `parse_structure_map`, `parse_and_map`, `verify_static_env`, `PublicSurface`, `apply_overlay_as_patch`, and `pytest --import-mode=importlib` with `-B` (auto-strips `overlay/__pycache__`), returning a compact receipt JSON. Shipped in ReHarn `0.4.2` (self-upgrade KP4 PASS). |
| C2 | `[x]` | `reharn packet --role <kp1a\|kp1c\|kp2a\|kp2b\|kp3\|kp4> [--unit <id>]` | `pipeline_core` + `role_contract_core` + `host_ops` + `cli` | Deterministically emits the exact read-only file list + blindness contract for each role; physically omits `test_blind.py` (including `.pyc`/`.bak`/`.swp`/symlinks) for `kp3` so Maintainer can never accidentally leak blind tests or omit required audit inputs. Shipped in ReHarn `0.4.2`. |
| C3 | `[x]` | `reharn scan --legacy-repo <path> [--test-cmd ...] [--test-paths ...] [--exclude-tests ...] [--json]` | `pipeline_core` + `local_gates` + `cli` | Zero-LLM standalone KP0 (`Map-to-Env` + isolated temp-copy test runner + metadata `surface_baseline.json` without overwriting Porcelain trust-store baseline); supports custom test runners (`unittest` / `test/test.py` / FD-safe runs) and explicit `PTY_SKIPPED` handling instead of 90s timeout. Shipped in ReHarn `0.4.2`. |
| C4 | `[x]` | `reharn export-patch` & `reharn report --legacy-repo <path>` | `pipeline_core` + `local_gates` + `repo_io` + `cli` | Exports clean unified `kp4.diff` + `.build_manifest.json` strictly outside `overlay/`, and emits a phone-ready Markdown/JSON summary (map units, manifest, diff stats). Shipped in ReHarn `0.4.2`. |
| C5 | `[x]` | `reharn doctor --json` | `pipeline_core` + `host_ops` + `cli` + `room_driver` | Pre-flight check for `bwrap`, `/dev/pts`, system `/usr/bin/python3` venv compatibility (avoids standalone `uv` CPython `execvp` failure in `bwrap`), trust-root permissions, and clean `legacy_root` `git status` (`--no-optional-locks -c core.fsmonitor=false`). Shipped in ReHarn `0.4.2`. |
| C6 | `[x]` | `reharn init [--mode api\|host_agent]` | `pipeline_core` + `host_ops` + `cli` + `repo_io` | Generates a clean host-only `reharn.toml` template (`host_agent` or `api` with `[[harness.endpoints]]` + `http_timeout_sec = 60`, zero `TargetPolicy` keys). Shipped in ReHarn `0.4.2`. |

### Human Judgement Checkpoints (Must Stay with Kai — Never Auto-Decided by CLI/AI)

- `[ ]` **H1 — KP1b Map Cut & Ability-Zone Boundary**: Human approves `preserve` vs `reconstruct` split (e.g., keeping `lexers.py` in `preserve`) and locks what legitimate capabilities must NOT shrink.
- `[ ]` **H2 — Security vs. Compatibility Trade-off Surfacing**: Whenever KP2b/KP4 flags a real edge-case trade-off (e.g., strict `basename == "zsh"` vs `zsh-*`, digit-leading module names, legacy rcfile rewrite vs append), CLI must surface 2–3 explicit options for human sign-off rather than letting models decide silently.
- `[ ]` **H3 — Target & Risk Prioritization**: Human picks which repo from the queue (`wheel`, `jaraco.context`, `python-jose`, `starlette`, etc.) to run next and which hotspots are practically reachable.
- `[ ]` **H4 — Delivery Decision**: Human decides whether a signed-off `kp4.diff` stays as a local hardened build, gets split/submitted as an upstream PR, or gets follow-up polish.


