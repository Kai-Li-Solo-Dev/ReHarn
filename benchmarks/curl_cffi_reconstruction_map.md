# lexiforest/curl_cffi Scale 2 Reconstruction Map — KP1a Proposal (ReHarn)

## Executive Summary

Target: **`lexiforest/curl_cffi` `0.18.0b1`** (commit `2002eb0`, **28** Python files under `curl_cffi/` plus `py.typed`, **13,653** LOC).

### Real Risk Severity Assessment: How Dangerous Is `curl_cffi` Right Now?

- **For server-side applications fetching untrusted/user-supplied URLs** (the exact FastAPI preview pattern recommended in `docs/security.rst`): **HIGH / CRITICAL RISK**.
  - `allow_redirects="safe"` / `CurlFollow.SAFE` is **not** a complete SSRF defense: it passes `CURLFOLLOW_SAFE` straight to libcurl-impersonate without validating the **initial URL** at all (an attacker supplying an internal/metadata URL directly bypasses redirect filtering completely), inherits `CVE-2026-144579` (`0.0.0.0`, IPv4-mapped IPv6 `::ffff:127.0.0.1` / `::ffff:169.254.169.254`, CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`, multicast) and DNS-rebinding exposure with zero Python-layer IP validation, and never sets `CurlOpt.PROTOCOLS_STR` or `CurlOpt.REDIR_PROTOCOLS_STR` (leaving non-HTTP schemes unrestricted).
- **For applications enabling `Session(cache=...)` / `FileCacheBackend`**: **HIGH / CRITICAL RISK**.
  - Default cache storage uses a predictable shared directory (`/tmp/curl_cffi_cache`) without owner-only permissions or symlink rejection, writes via a predictable `.tmp` path that follows symlinks (arbitrary file overwrite on multi-user hosts), persists plaintext `Authorization` / `Proxy-Authorization` / `Cookie` / `Set-Cookie` headers to `/tmp`, omits auth/cookie/`Vary` headers from cache keys (cross-user response leakage), and triggers cross-domain host-only cookie leakage on cache hits.
- **For single-user scraping / CLI scripts on trusted URLs**: **LOW-TO-MODERATE RISK**, with localized bugs in Netscape `COOKIELIST` formatting, WebSocket `trust_env=False` enforcement, `fingerprints.py` API key permissions/scheme validation, and CLI `.http` file inclusion.

Instead of a risky full rewrite across CFFI bindings (`curl.py`, `aio.py`), streaming (`streams.py`), and WebSockets (`websockets.py`), this KP1a proposal applies a **surgical Scale 2 cut**:
- **Preserve byte-for-byte (SHA-256 locked):** **25 of 28 Python files (89.3%)** — `11,697` LOC (`85.7%` of codebase).
- **Reconstruct (`core` + `adapter`):** **3 self-contained high-severity security boundary units (10.7%)** — `1,956` LOC (`14.3%` of codebase):
  1. `requests_cookies` (`curl_cffi/requests/cookies.py`, 410 LOC, `core`) — cookie jar, Netscape `COOKIELIST` serializer, and effective request-host boundary.
  2. `requests_cache` (`curl_cffi/requests/cache.py`, 418 LOC, `adapter`) — HAR response cache backend, cache-key isolation, and atomic/private filesystem boundary.
  3. `requests_utils` (`curl_cffi/requests/utils.py`, 1,128 LOC, `adapter`) — decomposed `set_curl_options()` (`CC=115` -> `<= 6`), Python-layer SSRF/`CurlFollow.SAFE` + protocol allowlist guard, and header/URL/option injection boundary.

---

## Confirmed Security Vulnerabilities & Fail-Closed Bugs

### High / Critical (Confirmed Exploitable)

1. **SSRF & `CurlFollow.SAFE` Incomplete Protection (`CVE-2026-144579` + Unchecked Initial URL + Unrestricted Protocols)**
   - **Locations**: `curl_cffi/requests/utils.py:727-739`, `curl_cffi/requests/utils.py:888-894`, `curl_cffi/const.py:307-308`
   - **Mechanics**:
     - `allow_redirects=CurlFollow.SAFE` / `"safe"` (`utils.py:888-894`) only forwards `CurlOpt.FOLLOWLOCATION = 4` to libcurl-impersonate with zero Python-layer URL, scheme, or IP validation.
     - `CurlFollow.SAFE` only inspects *redirect* targets inside libcurl; the **initial URL** passed to `c.setopt(CurlOpt.URL, url.encode())` (`utils.py:739`) is never checked against private/loopback/link-local ranges, so passing an internal or cloud-metadata URL directly succeeds even with `allow_redirects=CurlFollow.SAFE`.
     - Even on redirects, libcurl-impersonate's `CURLFOLLOW_SAFE` is affected by `CVE-2026-144579` (`0.0.0.0` unspecified address, IPv4-mapped IPv6 `::ffff:127.0.0.1` / `::ffff:169.254.169.254`, plus CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`, multicast/reserved ranges) and has no Python-layer DNS-resolution check or `CURLOPT_RESOLVE` pinning against DNS rebinding.
     - `CurlOpt.PROTOCOLS_STR` and `CurlOpt.REDIR_PROTOCOLS_STR` are defined in `const.py:307-308` but never configured anywhere in `curl_cffi`, leaving non-HTTP protocols (`file://`, `ftp://`, `gopher://`, `dict://`, etc., where compiled into libcurl) reachable on initial requests and redirects.

2. **`FileCacheBackend` Predictable `/tmp` Directory, Symlink-Following Overwrite & Local Cache Poisoning**
   - **Locations**: `curl_cffi/requests/cache.py:345-351`, `curl_cffi/requests/cache.py:368-395`, `curl_cffi/requests/session.py:953-963`
   - **Mechanics**:
     - `_default_path()` (`cache.py:349-351`) defaults to `Path(tempfile.gettempdir()) / "curl_cffi_cache"`, and `__init__` calls `self.path.mkdir(parents=True, exist_ok=True)` without `mode=0o700`, ownership verification, or symlink rejection.
     - `_write_payload()` (`cache.py:389-394`) writes to a deterministic temporary filename (`tmp_path = file_path.with_suffix(".tmp")`) via `tmp_path.open("w")`, which follows pre-existing symlinks — enabling arbitrary file overwrite on shared multi-user systems.
     - `_read_payload()` (`cache.py:368-387`) opens cache files without `O_NOFOLLOW` or a size cap. A local attacker who pre-creates `/tmp/curl_cffi_cache` can poison cached responses (arbitrary body, status, headers, and `Set-Cookie` entries that `session.py:955` merges directly into `self._cookies`).

3. **`FileCacheBackend` Plaintext Credential Exposure & Cross-User Cache-Key Confusion**
   - **Locations**: `curl_cffi/requests/cache.py:148-156`, `curl_cffi/requests/cache.py:194-224`
   - **Mechanics**:
     - `_payload_from_response()` (`cache.py:194-224`) serializes all `response.request.headers` (including `Authorization`, `Proxy-Authorization`, `Cookie`), `response.request.body`, and `response.headers` (`Set-Cookie`) in plaintext HAR JSON inside `/tmp/curl_cffi_cache/<sha256>.json` with default umask (`0o644`, world-readable).
     - `_cache_key()` (`cache.py:148-156`) hashes only `{method, normalized_url, body}` and ignores `Authorization`, `Cookie`, and `Vary` headers. Two requests to the same URL with different credentials (or an unauthenticated caller sharing `/tmp/curl_cffi_cache`) collide on the same cache entry and receive another user's private response.

4. **Cross-Domain Host-Only Cookie Leakage on Cache Hits**
   - **Locations**: `curl_cffi/requests/cache.py:66-81`, `curl_cffi/requests/session.py:953-956`, `curl_cffi/requests/cookies.py:187-188`
   - **Mechanics**:
     - `_response_cookies()` (`cache.py:66-81`) parses `Set-Cookie` headers with `SimpleCookie` and calls `cookies.set(..., domain=morsel.get("domain", ""))`. Host-only cookies (no `Domain=` attribute) are stored with `domain=""`.
     - On a cache hit, `session.py:955` executes `self._cookies.update(cached_response.cookies)`, inserting that `domain=""` cookie into the session jar.
     - On any subsequent request to a **different** domain in the same `Session`, `Cookies.get_cookies_for_curl()` (`cookies.py:187-188`) sees `not morsel.hostname` and rewrites `morsel.hostname = self._eff_request_host(request)`, leaking the host-only cookie from origin A to origin B.

### Medium (Confirmed Real Boundary Bugs)

5. **Netscape `COOKIELIST` Line / Field Injection & `_eff_request_host()` Userinfo/IPv6 Bug**
   - **Locations**: `curl_cffi/requests/cookies.py:72-86`, `curl_cffi/requests/cookies.py:163-176`, `curl_cffi/requests/utils.py:809-817`
   - **Mechanics**:
     - `CurlMorsel.to_curl_format()` (`cookies.py:72-86`) joins `[hostname, subdomains, path, secure, expires, name, value]` with `"\t"` and passes the string straight to `curl.setopt(CurlOpt.COOKIELIST, ...)` with zero rejection of `\t`, `\r`, `\n`, or `\0`. Untrusted cookie names, values, paths, or domains containing tabs or newlines inject arbitrary Netscape cookie records (including `#HttpOnly_` prefixes, `TRUE` subdomain/secure flags, or arbitrary domains).
     - `_eff_request_host()` (`cookies.py:163-176`) reads `urlparse(request.url)[1]` (`netloc`, which retains `user:pass@`) instead of `parsed.hostname`, corrupting cookie host scoping for credentialed URLs and appending `.local` to bracketed IPv6 literals (`[::1]` -> `[::1].local`).

6. **Header Name Whitespace, `quote=False` URL CRLF, Option CRLF/NUL & Fingerprint Header Injection Gaps**
   - **Locations**: `curl_cffi/requests/utils.py:55-77`, `curl_cffi/requests/utils.py:609-641`, `curl_cffi/requests/utils.py:737-739`, `curl_cffi/requests/utils.py:899-955`
   - **Mechanics**:
     - `_validate_header_line()` (`utils.py:55-68`) checks `name[0].isspace()` but permits internal whitespace (`"X-Foo bar"`), violating RFC 9110 and risking HTTP proxy desynchronization.
     - When `quote=False`, `url` bypasses `requote_uri()` and is passed directly to `CurlOpt.URL` (`utils.py:737-739`) with no CRLF/NUL check.
     - `proxy`, `accept_encoding`, `doh_url`, `dns`, `interface`, `auth`, and `proxy_auth` lack CRLF/NUL validation.
     - `_apply_fingerprint()` (`utils.py:609-641`) passes `fingerprint.headers`, `http3_headers`, and `ws_headers` from `fingerprints.json` directly into `CurlOpt.HTTPHEADER` without `_validate_header_line()`.

7. **`trust_env=False` and `proxy_verify` Silently Bypassed in WebSocket Handshakes**
   - **Locations**: `curl_cffi/requests/session.py:806-845`, `curl_cffi/requests/session.py:1577-1614`, `curl_cffi/requests/websockets.py:678-722`
   - **Mechanics**:
     - `AsyncSession.ws_connect()` (`session.py:1577-1614`) and `Session.ws_connect()` -> `WebSocket.connect()` (`websockets.py:678-722`) both call `set_curl_options()` **without** passing `trust_env=self.trust_env`. Because `set_curl_options()` defaults to `trust_env=True`, environment variables (`http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`) are silently honored even on sessions configured with `trust_env=False`.
     - `Session.ws_connect()` / `WebSocket.connect()` also drop `proxy_verify`.

8. **`FingerprintManager` World-Readable API Key, Unvalidated `IMPERSONATE_API_ROOT`, and Unbounded Fetch**
   - **Locations**: `curl_cffi/fingerprints.py:559-696`
   - **Mechanics**:
     - `set_api_key()` (`fingerprints.py:582-601`) writes `api_key` to `config.json` via non-atomic `open(config_file, "w")` with default umask (world-readable) and follows symlinks.
     - `IMPERSONATE_API_ROOT` (`fingerprints.py:559-563`) does not enforce `https://`, allowing `Authorization: Bearer <api_key>` to be sent over plaintext `http://` or non-HTTP schemes.
     - `_fetch_fingerprint_payload()` (`fingerprints.py:604-631`) sets no `TIMEOUT`, no `MAXREDIRS`, no `PROTOCOLS_STR`, no response-size limit, and no CRLF check on `api_key`; `update_fingerprints()` (`fingerprints.py:645-688`) has no page-count bound on its `while True` pagination loop.

9. **CLI Untrusted `.http` Arbitrary Local File Read & Download Filename/Symlink Hazards**
   - **Locations**: `curl_cffi/cli/run.py:109-119`, `curl_cffi/cli/output.py:194-239`
   - **Mechanics**:
     - `_parse_http_block()` (`cli/run.py:109-119`) evaluates `< filepath` directives in `.http` files by reading any local file on disk and embedding it as the HTTP request body without path containment or an explicit opt-in flag.
     - `_sanitize_filename()` (`cli/output.py:194-200`) permits `.`, `..`, and dotfiles (`.env`, `.bashrc`); `handle_download()` (`cli/output.py:209-214`) parses `Content-Disposition` via naive `split("filename=")[1]` (ignoring trailing `;` parameters) and opens with `mode="wb"` on `--overwrite` (following symlinks).

### Defense-in-Depth & Minor Edges

- **`NO_PROXY` env var overrides explicit `proxies` when `trust_env=True` (`curl_cffi/requests/utils.py:908-913`)**: `CurlOpt.NOPROXY` is only cleared when `not trust_env`, so an ambient `NO_PROXY` environment variable can silently bypass an explicitly configured `proxy=`/`proxies=` argument.
- **Folded response header `IndexError` (`curl_cffi/requests/session.py:394-396`)**: A malformed HTTP response whose first header line starts with space or tab hits `header_list[-1] += header_line` on an empty list.
- **Monolithic `set_curl_options()` (`curl_cffi/requests/utils.py:645-1128`)**: 480 lines, `CC=115`, combining URL handling, body setup, header validation, cookie loading, proxy/TLS/verify wiring, redirect policy, and fingerprinting in a single untestable function.
- **WebSocket frame size limits (`curl_cffi/requests/websockets.py:772-788, 1312-1325, 2324-2375`)**: `max_message_size` (default 4 MiB) is properly enforced across sync `recv()`, `run_forever()`, and async `_read_loop()`, though `max_message_size <= 0` is not rejected at construction.

---

## KP1b Trade-Off Options for Human Decision (H1)

- **Option A (Recommended Default — 3 Units, 89.3% Preserved / 25 of 28 `.py` files, `1,956` LOC reconstructed)**:
  Reconstruct `requests_cookies` (`curl_cffi/requests/cookies.py`), `requests_cache` (`curl_cffi/requests/cache.py`), and `requests_utils` (`curl_cffi/requests/utils.py`). Eliminates all **High/Critical** vulnerabilities (`CVE-2026-144579` / initial-URL SSRF / protocol smuggling, `/tmp` cache symlink overwrite + poisoning + credential leak + cross-user key collision + cross-domain host-only cookie leak, Netscape `COOKIELIST` injection, header/URL/option injection) and breaks up the `CC=115` monolith while preserving 25 files (89.3%) byte-for-byte with zero CFFI/WebSocket/CLI regression risk.
- **Option B (Expanded Credential & CLI Boundary — 6 Units, 78.6% Preserved / 22 of 28 `.py` files, `3,248` LOC reconstructed)**:
  Option A + `fingerprints` (`curl_cffi/fingerprints.py`), `cli_output` (`curl_cffi/cli/output.py`), and `cli_run` (`curl_cffi/cli/run.py`). Additionally hardens `config.json` permissions (`0o600` + atomic write), enforces HTTPS-only `IMPERSONATE_API_ROOT` + bounded pagination, guards `.http` `< filepath` reads, and hardens CLI download filename/symlink handling.
- **Option C (Full Session & WebSocket `trust_env` Boundary — 8 Units, 71.4% Preserved / 20 of 28 `.py` files, `8,206` LOC reconstructed)**:
  Option B + `requests_session` (`curl_cffi/requests/session.py`, 2,003 LOC) + `requests_websockets` (`curl_cffi/requests/websockets.py`, 2,955 LOC). Also closes the `ws_connect` `trust_env=False` / `proxy_verify` bypass and `_parse_response` folded-header `IndexError`, at substantially higher reconstruction scope and async/WebSocket test-maintenance cost.

---

## ReHarn Scale 2 Structure Map (TOML)

```toml
[map_meta]
version = "0.4.3"
legacy_fp = "2002eb0"
surface_tests_fp = ""
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = false
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = ["curl_cffi", "cffi", "certifi", "orjson", "rich", "readability", "markdownify", "jsonpath_ng", "typing_extensions"]
require_load_purity = true

[tier_policy]
tiers = ["core", "adapter"]

[tier_policy.allowed_deps]
core = ["core"]
adapter = ["core", "adapter"]

[tier_policy.unit_exceptions]

# --- Repo Cut Plan (all 28 Python files under curl_cffi/) ---

[repo_cut.pkg_init]
path = "curl_cffi/__init__.py"
cut_scope = "preserve"
subsystem = "facade"
compat_verdict = "KEEP_COMPAT"
rationale = "Top-level package re-exports and CFFI _wrapper hook; no security boundary."

[repo_cut.pkg_main]
path = "curl_cffi/__main__.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "3-LOC python -m curl_cffi entrypoint."

[repo_cut.pkg_version]
path = "curl_cffi/__version__.py"
cut_scope = "preserve"
subsystem = "metadata"
compat_verdict = "KEEP_COMPAT"
rationale = "Package version and libcurl version constants."

[repo_cut.asyncio_selector]
path = "curl_cffi/_asyncio_selector.py"
cut_scope = "preserve"
subsystem = "runtime"
compat_verdict = "KEEP_COMPAT"
rationale = "Windows ProactorEventLoop selector thread shim; preserved to avoid platform regressions."

[repo_cut.aio]
path = "curl_cffi/aio.py"
cut_scope = "preserve"
subsystem = "runtime"
compat_verdict = "KEEP_COMPAT"
rationale = "AsyncCurl curl_multi CFFI event loop bridge; preserved to keep Scale 2 blast radius bounded."

[repo_cut.cli_init]
path = "curl_cffi/cli/__init__.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "CLI argument parser and subcommand dispatch."

[repo_cut.cli_doctor]
path = "curl_cffi/cli/doctor.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "Read-only diagnostic printer."

[repo_cut.cli_output]
path = "curl_cffi/cli/output.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "CLI formatting and download handler; deferred to H1 Option B."

[repo_cut.cli_parse]
path = "curl_cffi/cli/parse.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "HTTPie-style CLI item and URL parser."

[repo_cut.cli_pro]
path = "curl_cffi/cli/pro.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "CLI subcommands for Pro fingerprint management."

[repo_cut.cli_request]
path = "curl_cffi/cli/request.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "CLI single-request execution glue."

[repo_cut.cli_run]
path = "curl_cffi/cli/run.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "CLI .http/.har batch runner; deferred to H1 Option B."

[repo_cut.const]
path = "curl_cffi/const.py"
cut_scope = "preserve"
subsystem = "ffi_constants"
compat_verdict = "KEEP_COMPAT"
rationale = "Auto-generated libcurl enum constants (CurlOpt, CurlInfo, CurlECode, CurlFollow)."

[repo_cut.curl]
path = "curl_cffi/curl.py"
cut_scope = "preserve"
subsystem = "ffi_wrapper"
compat_verdict = "KEEP_COMPAT"
rationale = "Low-level CFFI Curl, CurlShare, and CurlMime wrappers; preserved to avoid ABI/callback regressions."

[repo_cut.fingerprints]
path = "curl_cffi/fingerprints.py"
cut_scope = "preserve"
subsystem = "fingerprints"
compat_verdict = "KEEP_COMPAT"
rationale = "Native fingerprint table and FingerprintManager; deferred to H1 Option B."

[repo_cut.requests_init]
path = "curl_cffi/requests/__init__.py"
cut_scope = "preserve"
subsystem = "facade"
compat_verdict = "KEEP_COMPAT"
rationale = "Requests-compatible top-level functional API (get, post, request, etc.)."

[repo_cut.requests_cache]
path = "curl_cffi/requests/cache.py"
cut_scope = "reconstruct"
subsystem = "security_boundary"
compat_verdict = "KEEP_COMPAT"
rationale = "High/Critical: shared /tmp cache dir, symlink-following .tmp overwrite, plaintext auth/cookie storage, cross-user cache-key collision, and host-only cookie domain leak."

[repo_cut.requests_cookies]
path = "curl_cffi/requests/cookies.py"
cut_scope = "reconstruct"
subsystem = "security_boundary"
compat_verdict = "KEEP_COMPAT"
rationale = "Medium/High: Netscape COOKIELIST tab/newline/NUL injection in CurlMorsel.to_curl_format() and _eff_request_host() netloc userinfo/IPv6 domain corruption."

[repo_cut.requests_errors]
path = "curl_cffi/requests/errors.py"
cut_scope = "preserve"
subsystem = "exceptions"
compat_verdict = "KEEP_COMPAT"
rationale = "7-LOC backwards-compatibility alias module for RequestsError/CookieConflict."

[repo_cut.requests_exceptions]
path = "curl_cffi/requests/exceptions.py"
cut_scope = "preserve"
subsystem = "exceptions"
compat_verdict = "KEEP_COMPAT"
rationale = "Requests-compatible exception hierarchy and CurlECode mapping."

[repo_cut.requests_headers]
path = "curl_cffi/requests/headers.py"
cut_scope = "preserve"
subsystem = "http_models"
compat_verdict = "KEEP_COMPAT"
rationale = "httpx-derived case-insensitive Headers multi-dict; header validation lives at the request emission boundary in requests/utils.py."

[repo_cut.requests_impersonate]
path = "curl_cffi/requests/impersonate.py"
cut_scope = "preserve"
subsystem = "fingerprints"
compat_verdict = "KEEP_COMPAT"
rationale = "BrowserType enum, TLS cipher/curve maps, and ExtraFingerprints dataclass."

[repo_cut.requests_models]
path = "curl_cffi/requests/models.py"
cut_scope = "preserve"
subsystem = "http_models"
compat_verdict = "KEEP_COMPAT"
rationale = "Request and Response models, line splitter, and JSON/markdown helpers."

[repo_cut.requests_session]
path = "curl_cffi/requests/session.py"
cut_scope = "preserve"
subsystem = "session"
compat_verdict = "KEEP_COMPAT"
rationale = "2,003-LOC sync/async Session orchestration; preserved in Option A (ws_connect trust_env fix deferred to Option C)."

[repo_cut.requests_streams]
path = "curl_cffi/requests/streams.py"
cut_scope = "preserve"
subsystem = "streaming"
compat_verdict = "KEEP_COMPAT"
rationale = "Sync/async streaming request and response body adapters."

[repo_cut.requests_utils]
path = "curl_cffi/requests/utils.py"
cut_scope = "reconstruct"
subsystem = "security_boundary"
compat_verdict = "KEEP_COMPAT"
rationale = "High/Critical: CVE-2026-144579 & initial-URL SSRF gap in CurlFollow.SAFE, missing PROTOCOLS_STR/REDIR_PROTOCOLS_STR allowlist, header/URL/option CRLF+whitespace gaps, and CC=115 monolithic set_curl_options()."

[repo_cut.requests_websockets]
path = "curl_cffi/requests/websockets.py"
cut_scope = "preserve"
subsystem = "websockets"
compat_verdict = "KEEP_COMPAT"
rationale = "2,955-LOC sync/async WebSocket client with existing max_message_size enforcement; preserved in Option A."

[repo_cut.pkg_utils]
path = "curl_cffi/utils.py"
cut_scope = "preserve"
subsystem = "core_helpers"
compat_verdict = "KEEP_COMPAT"
rationale = "15-LOC CurlCffiWarning and HttpVersionLiteral helper."

[repo_cut.preserve_hashes]
"curl_cffi/__init__.py" = "e463eb2581c86f0022cbeb8dc2f831ad6461c6ba8caa60097d4b694e8bbd8764"
"curl_cffi/__main__.py" = "2f4007fb1c839609ac3ccf874de70f55bd7f855f57df941fd4cc3b87b2559f1d"
"curl_cffi/__version__.py" = "15d3aff5ca472141a41647160383bd82d7b4b2e9f5420248ebdac8833524b30a"
"curl_cffi/_asyncio_selector.py" = "77128e0ba07c9a546edd6622d2dad2ab42fe16c595ea5fe983d4cfdf93a90c8e"
"curl_cffi/aio.py" = "2cd6bae73d62bf959f35de918e231de573ad662ee536da8cf1249db08f7a5165"
"curl_cffi/cli/__init__.py" = "b39f204079db710c1469532b78a11373ec1535a88468016a88ad4dff2bba7fa2"
"curl_cffi/cli/doctor.py" = "5ddbaa279d6ef7dc8e6769e3c80208a694d2a9926777f67c2a7b063975248a9f"
"curl_cffi/cli/output.py" = "796d1e6da5ab128127d3ba0103212ff797530364821d8963f92864661478037a"
"curl_cffi/cli/parse.py" = "8fd71a8e173c7c8edd78090c265ea57ffa3fb37d32f12ace792b60000b7eed8a"
"curl_cffi/cli/pro.py" = "a6eda59d9503f754f4a1ac893203eceb0e9e2d828ce991658472c4fa0ef951a3"
"curl_cffi/cli/request.py" = "90141d6911b16a251696b4eb85a01a7d8bca5463a6b365990190f9ad83c56208"
"curl_cffi/cli/run.py" = "cebc43a4f7d93e6798dc00e18d1d88b76c23de1b0ea6a6b187cf297b5d7e54c5"
"curl_cffi/const.py" = "8e50b4720cbe23599bfbe041b8a00ddb1972e2f34c3145486fa14e5bba408bb7"
"curl_cffi/curl.py" = "ab5f43ddedf6ffe242d1208833a851d79356beb74c77ff2696a4aee4d79c6cf6"
"curl_cffi/fingerprints.py" = "65459a2abb6f26c218261aebb165b6ae2095ddd760c777fe4fc37f8898e40383"
"curl_cffi/requests/__init__.py" = "c04783801697d4978e615d80455c41fdbc88ade86c8deca68f09b38b7a134334"
"curl_cffi/requests/errors.py" = "47a379966393751ba44e190d1948a10c0411bbc1d2876eccf04df37d42495fbe"
"curl_cffi/requests/exceptions.py" = "e25bb7c76271fa9e212f48555dea9eedd8f5d799be9266257b0ac1bf6e920dc8"
"curl_cffi/requests/headers.py" = "de4477196033873e44d3000b97a37fd3eb747dba98f4afcf418aeae4aad54226"
"curl_cffi/requests/impersonate.py" = "4b0e2d21ee114b72ff7c32bb75dd2f314e97f136d745528fe6b0f535667ed3b5"
"curl_cffi/requests/models.py" = "e3bc2406885119c91e2039a5c417a3baeb6e20319169e7736c2321022617d815"
"curl_cffi/requests/session.py" = "22cec4948a82845eaa4bfed9f27fe7e8fd5c12d2b8717e400675a52a17fc57fe"
"curl_cffi/requests/streams.py" = "5eb6a5f38d2b9ecbecbdae07727ddc4f4dcce0b6e088e8f55d11931dd0d7251d"
"curl_cffi/requests/websockets.py" = "8f813602183e05cb8cb7d70d6b3ccb57bf1a374d9b2b7c3db3befb2e434cb2a1"
"curl_cffi/utils.py" = "c62c2c39dfb95b720636f3bac9e0dba0e930f702cf0f6871fd2603f62e12a955"

# --- Reconstructed Units (3 surgical security/boundary units) ---

[unit.requests_cookies]
unit_id = "requests_cookies"
order = 1
file = "curl_cffi/requests/cookies.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = ["http", "re", "threading", "time", "urllib", "warnings"]
responsibility = "HTTP cookie jar, Netscape COOKIELIST serializer/parser, and effective request-host resolution without cookie-line injection or host-scoping bugs."
invariants = [
  "Fail closed on Netscape COOKIELIST injection in CurlMorsel.to_curl_format(): reject any '\\t', '\\r', '\\n', or '\\0' in hostname, path, name, or value by raising RequestsError before emitting a COOKIELIST line.",
  "Fix Cookies._eff_request_host(): extract parsed.hostname (stripping userinfo and port cleanly, preserving IPv6 literals without appending '.local' to IP literals) instead of using raw urlparse(url)[1] netloc.",
  "Validate CurlMorsel.from_curl_format() strictly: require exactly 7 tab-separated fields and reject malformed lines cleanly.",
  "Preserve exact public API (__all__ = ['Cookies'], CookieTypes, CurlMorsel, Cookies, pickle support, __Secure-/__Host- prefix normalization, CookieConflict) and full compatibility with tests/unittest/test_cookies.py.",
  "Eliminate all inline ternary expressions (ast.IfExp) and keep every function within CC <= 6, nesting <= 3, lines <= 25 with strict load purity.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class CurlMorsel:",
  "class Cookies(MutableMapping[str, str]):",
]

[unit.requests_cache]
unit_id = "requests_cache"
order = 2
file = "curl_cffi/requests/cache.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["requests_cookies"]
allowed_env = []
allowed_meta_imports = ["base64", "datetime", "hashlib", "http", "json", "os", "pathlib", "stat", "tempfile", "time", "urllib"]
responsibility = "Fail-closed HAR response cache backend with private owner-only storage, atomic symlink-safe I/O, credential redaction, auth-aware cache keys, and host-scoped cached cookies."
invariants = [
  "Never use a shared world-accessible /tmp/curl_cffi_cache directory: default to a per-user private cache directory (e.g. uid-scoped under temp dir) created with mode 0o700, reject symlinked cache directories, and verify directory ownership on POSIX.",
  "Eliminate symlink-following writes and reads in FileCacheBackend: validate cache keys are strict 64-char lowercase hex, write via mkstemp() in self.path with mode 0o600 + atomic os.replace() (never predictable .tmp paths), open reads with O_NOFOLLOW + regular-file fstat check + bounded size limit.",
  "Prevent cross-user cache-key confusion and plaintext secret disclosure: incorporate sensitive request-scoping headers (Authorization, Proxy-Authorization, Cookie) into _cache_key() (or refuse to cache/redact sensitive headers in HAR payloads) so authenticated responses cannot collide across users or leak Authorization/Proxy-Authorization/Cookie values on disk.",
  "Fix cross-domain host-only cookie leakage on cache hits: pass the response URL's hostname when constructing host-only cookies in _response_cookies() so cached cookies never enter Session._cookies with domain=''.",
  "Preserve exact public API (__all__ = ['CacheBackend', 'CacheSpec', 'FileCacheBackend', 'normalize_cache_backend']) and full compatibility with tests/unittest/test_cache.py.",
  "Eliminate all inline ternary expressions (ast.IfExp) and keep every function within CC <= 6, nesting <= 3, lines <= 25 with strict load purity.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class CacheBackend(ABC):",
  "class FileCacheBackend(CacheBackend):",
  "def normalize_cache_backend(cache: CacheSpec | None) -> CacheBackend | None:",
]

[unit.requests_utils]
unit_id = "requests_utils"
order = 3
file = "curl_cffi/requests/utils.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["requests_cookies"]
allowed_env = []
allowed_meta_imports = ["collections", "io", "ipaddress", "json", "math", "socket", "urllib", "warnings"]
responsibility = "Request option assembly, Python-layer SSRF/CurlFollow.SAFE and protocol allowlist enforcement, strict header/URL/option validation, and browser fingerprint application."
invariants = [
  "Enforce Python-layer SSRF protection whenever allow_redirects is CurlFollow.SAFE or 'safe': validate BOTH the initial request URL AND resolved IP addresses (rejecting non-http/https schemes, 0.0.0.0/8, 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, ::/128, ::1/128, fc00::/7, fe80::/10, multicast/reserved, and IPv4-mapped IPv6 ::ffff:0:0/96 via ip.ipv4_mapped unwrapping to close CVE-2026-144579), and set CurlOpt.REDIR_PROTOCOLS_STR / CurlOpt.PROTOCOLS_STR to 'http,https' (unless overridden explicitly in curl_options).",
  "Restrict default protocols on HTTP requests via CurlOpt.PROTOCOLS_STR and CurlOpt.REDIR_PROTOCOLS_STR (allowing http,https,ws,wss by default, and http,https under CurlFollow.SAFE) so file://, ftp://, gopher://, dict:// cannot be smuggled unless explicitly enabled via curl_options.",
  "Harden header, URL, and option validation: reject any whitespace anywhere in header names (not only leading whitespace), reject CR/LF/NUL in URLs even when quote=False, reject CR/LF/NUL in proxy/accept_encoding/doh_url/dns/interface/auth/proxy_auth, and validate fingerprint-supplied headers before passing to CurlOpt.HTTPHEADER.",
  "Decompose monolithic set_curl_options() (CC=115, 480 lines) into focused helpers satisfying CC <= 6, nesting <= 3, lines <= 25 with zero inline ternary expressions (ast.IfExp) and strict load purity.",
  "Preserve exact public API (__all__ = ['HttpVersionLiteral', 'set_curl_options', 'NOT_SET'] plus helper exports used across curl_cffi and tests/unittest/test_requests.py, test_setopt.py, test_fingerprint_application.py).",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def normalize_http_version(version: Union[CurlHttpVersion, HttpVersionLiteral]) -> CurlHttpVersion:",
  "def is_absolute_url(url: str) -> bool:",
  "def quote_path_and_params(url: str, quote_str: str = '') -> str:",
  "def update_url_params(url: str, params: Union[dict, list, tuple]) -> str:",
  "def unquote_unreserved(uri: str) -> str:",
  "def requote_uri(uri: str) -> str:",
  "def update_header_line(header_lines: list[str], key: str, value: str, replace: bool = False) -> None:",
  "def set_ja3_options(curl: Curl, ja3: str, permute: bool = False) -> None:",
  "def set_akamai_options(curl: Curl, akamai: str) -> None:",
  "def set_perk_options(curl: Curl, perk: str) -> None:",
  "def set_extra_fp(curl: Curl, fp: ExtraFingerprints) -> None:",
  "def set_curl_options(curl: Curl, method: HttpMethod, url: str, **kwargs: Any) -> tuple[Request, Optional[BytesIO], BytesIO]:",
]
```
