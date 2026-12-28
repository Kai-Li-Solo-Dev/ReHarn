# lexiforest/curl_cffi Scale 2 Structure Map — KP1b Locked (ReHarn 0.4.3)

## Executive Summary & Human Checkpoints H1 / H2 Sign-Off

Target: **`lexiforest/curl_cffi` `0.18.0b1`** (commit `2002eb0`, **28** Python files under `curl_cffi/` plus `py.typed`, **13,653** LOC).
Upstream Community Test Baseline (`0.18.0b1` untouched): **`296 passed, 2 skipped in 5.29s`** across `test_cookies.py`, `test_cache.py`, `test_requests.py`, `test_setopt.py`, `test_headers.py`, `test_response.py`, `test_fingerprint_application.py`.

**H1 Cut Plan (Option A — Approved by Human):**
- **Preserve byte-for-byte (SHA-256 locked):** **25 of 28 Python files (89.3%)** — `11,697` LOC (`85.7%` of codebase), including `session.py`, `curl.py`, `aio.py`, `websockets.py`, `fingerprints.py`, and `cli/`.
- **Reconstruct (`core` + `adapter`):** **3 pure-Python security boundary units (10.7%)** — `1,956` LOC (`14.3%` of codebase):
  1. `requests_cookies` (`curl_cffi/requests/cookies.py`, 410 LOC, `core`) — cookie jar, Netscape `COOKIELIST` serializer/parser, and effective request-host boundary.
  2. `requests_cache` (`curl_cffi/requests/cache.py`, 418 LOC, `adapter`) — HAR response cache backend, private owner-only storage, atomic symlink-safe I/O, credential redaction/key isolation, and host-scoped cached cookies.
  3. `requests_utils` (`curl_cffi/requests/utils.py`, 1,128 LOC, `adapter`) — decomposed `set_curl_options()` (`CC=115` -> `<= 6`), protocol allowlist guard (`PROTOCOLS_STR`/`REDIR_PROTOCOLS_STR`), and header/URL/option injection boundary.

**H2 Decision (B2 Session Cookie Jar Trade-Off — Option 1 Approved by Human):**
- `_cache_key()` incorporates `Authorization`, `Proxy-Authorization`, and `Cookie` request headers PLUS a deterministic digest of `auth=` and per-request `cookies=` attached to `Request` by `set_curl_options()` (`req._cache_auth_digest`).
- `Session._cookies` jar is intentionally **not** folded into `_cache_key()` so `test_cache.py:18-27` and standard single-user `Session(cache=...)` workflows remain 100% compatible (distinct users MUST NOT share the same cache `path` if they rely on session-jar cookies for auth isolation).

## Community Ability-Zone Boundary (Must NOT Shrink)

To ensure the reconstructed build remains 100% useful to the wider community (local users, AI agent users, and server workloads alike):
1. **Default requests (`allow_redirects=True` / `False`) MUST still allow localhost, LAN, and internal IPs** (`127.0.0.1`, `localhost`, `10.x`, `192.168.x`, local test servers). Internal-IP redirect blocking applies strictly to `allow_redirects="safe"` / `CurlFollow.SAFE` (which `0.18.0b1`'s bundled `libcurl-impersonate` already enforces for `127.0.0.1`, `0.0.0.0`, and `[::ffff:127.0.0.1]` with `CurlECode.COULDNT_CONNECT`). Do NOT reject initial URLs so callers testing or proxying through local servers with `allow_redirects="safe"` (including upstream `test_requests.py`) remain 100% compatible.
2. **Protocol allowlists MUST preserve WebSockets and explicit caller override**: set `CurlOpt.PROTOCOLS_STR = "http,https,ws,wss"` (always including `ws,wss` even under `allow_redirects="safe"` so `Session(allow_redirects="safe").ws_connect("wss://...")` never breaks) and `CurlOpt.REDIR_PROTOCOLS_STR = "http,https"` by default **only when the caller has not explicitly supplied those options in `curl_options`**.
3. **Preserve `quote=False` and default quoting behavior**: check raw `\r`, `\n`, `\x00` on URLs **after** quoting (so default quoting still percent-encodes `\n` -> `%0A`, while `quote=False` rejects raw CR/LF/NUL and preserves legitimate pre-encoded URLs).
4. **Preserve `FileCacheBackend` public API & HAR format**: default `GET` caching, `FileCacheBackend(path=...)`, default `<tmp>/curl_cffi_cache` path when owned by self (falling back to uid-scoped only on foreign ownership or symlink), and `tests/unittest/test_cache.py` MUST continue working identically; same-domain host-only cookies continue working on cache hits while cross-domain leakage is eliminated.
5. **Preserve 100% of the `296` passing upstream community unit tests** and exact `PublicSurface` exports across all 28 package files.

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
rationale = "CLI formatting and download handler; deferred out of Option A."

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
rationale = "CLI .http/.har batch runner; deferred out of Option A."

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
rationale = "Native fingerprint table and FingerprintManager; deferred out of Option A."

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
rationale = "2,003-LOC sync/async Session orchestration; preserved in Option A (0.18.0b1 bundled libcurl-impersonate already blocks 0.0.0.0 and ::ffff: redirects under CurlFollow.SAFE)."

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
rationale = "High/Critical: missing PROTOCOLS_STR/REDIR_PROTOCOLS_STR allowlist, header/URL/option CRLF+whitespace gaps, and CC=115 monolithic set_curl_options()."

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
allowed_meta_imports = ["http", "ipaddress", "re", "threading", "time", "urllib", "warnings"]
responsibility = "HTTP cookie jar, Netscape COOKIELIST serializer/parser, and effective request-host resolution without cookie-line injection or host-scoping bugs."
invariants = [
  "Fail closed on Netscape COOKIELIST injection in CurlMorsel.to_curl_format(): reject any '\\t', '\\r', '\\n', or '\\0' in hostname, path, name, or value by raising RequestsError before emitting a COOKIELIST line.",
  "Fix Cookies._eff_request_host(): extract parsed.hostname (stripping userinfo and port cleanly; do NOT append '.local' to IPv4/IPv6 literals via ipaddress check; preserve existing '.local' behavior for non-IP dotless hostnames only as required by http.cookiejar compatibility) instead of using raw urlparse(url)[1] netloc.",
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
allowed_meta_imports = ["base64", "datetime", "hashlib", "http", "ipaddress", "json", "os", "pathlib", "stat", "tempfile", "time", "urllib"]
responsibility = "Fail-closed HAR response cache backend with private owner-only default storage, atomic symlink-safe I/O, credential redaction, auth-aware cache keys, and host-scoped cached cookies."
invariants = [
  "Harden default cache directory while preserving test_cache.py:126: prefer Path(tempfile.gettempdir()) / 'curl_cffi_cache' created with mode 0o700; on POSIX, verify non-symlink and owner == os.getuid() (tightening permissions to 0o700 if owned by self with wider mode). If the default path is a symlink or owned by another user, try uid-scoped curl_cffi_cache_<uid> with the EXACT same non-symlink, owner == os.getuid(), and 0o700 verification; if that also fails, fail closed by creating a fresh private directory via tempfile.mkdtemp(prefix='curl_cffi_cache_') (0o700). Allow explicit caller-supplied FileCacheBackend(path=...) without breaking legitimate mounted volumes, while still writing atomically.",
  "Eliminate symlink-following writes and reads in FileCacheBackend: validate cache keys are strict 64-char lowercase hex, write via mkstemp() in self.path with mode 0o600 + atomic os.replace() (never predictable .tmp paths), enforce a consistent max payload size limit on both write and read (skipping oversized entries cleanly), and open reads with O_NOFOLLOW (when available on POSIX) + regular-file fstat check.",
  "Prevent cross-user cache-key confusion and plaintext secret disclosure (H2 Option 1): incorporate Authorization, Proxy-Authorization, and Cookie request headers PLUS getattr(request, '_cache_auth_digest', '') (set by requests_utils.set_curl_options for auth= and per-request cookies=) into _cache_key() via hash; keep Session._cookies jar excluded from _cache_key() to preserve test_cache.py:18-27. Redact Authorization, Proxy-Authorization, Cookie request headers and strip URL userinfo (user:pass@) before persisting HAR JSON.",
  "Fix cross-domain host-only and __Host- cookie leakage on cache hits (B3 + W7 + N5): in _response_cookies(), construct cookies via CurlMorsel(hostname=..., subdomains=..., path=(morsel['path'] or '/'), secure=..., expires=..., name=..., value=morsel.coded_value).to_cookiejar_cookie() + jar.set_cookie() directly (bypassing Cookies.set() so host-only cookies keep subdomains=False and __Host- cookies retain the exact response host rather than ''; empty SimpleCookie path defaults to '/'). Validate explicit Domain attributes against the response host (rejecting cross-domain Set-Cookie such as evil.com setting Domain=bank.com).",
  "Preserve exact public API (__all__ = ['CacheBackend', 'CacheSpec', 'FileCacheBackend', 'normalize_cache_backend'], FileCacheBackend(path=...), default GET caching) and full compatibility with tests/unittest/test_cache.py.",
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
allowed_meta_imports = ["collections", "hashlib", "io", "ipaddress", "json", "math", "socket", "urllib", "warnings"]
responsibility = "Request option assembly, default protocol allowlist enforcement, strict header/URL/option validation, cache auth-digest tagging, and browser fingerprint application."
invariants = [
  "Preserve Community Ability-Zone for allow_redirects and WebSockets (B4): keep allow_redirects=True/False working against localhost/LAN/internal IPs; forward allow_redirects='safe' / CurlFollow.SAFE to CurlOpt.FOLLOWLOCATION = int(CurlFollow.SAFE) without rejecting initial URLs. Always set CurlOpt.PROTOCOLS_STR = 'http,https,ws,wss' (so Session(allow_redirects='safe').ws_connect('wss://...') continues working) and CurlOpt.REDIR_PROTOCOLS_STR = 'http,https' ONLY when not explicitly overridden in curl_options.",
  "Cross-unit cache isolation contract (B2): in set_curl_options(), attach req._cache_auth_digest (deterministic SHA-256 digest of auth= and per-request cookies= from cookies_list[1], or '' when neither is supplied) onto the returned Request object so requests_cache._cache_key() isolates auth=/per-request-cookies without exposing secrets.",
  "Harden header, URL, and option validation (W10 + W11): reject any whitespace anywhere in header names; check CR/LF/NUL on URLs AFTER quoting (so default quoting still percent-encodes '\\n' -> '%0A', while quote=False rejects raw CR/LF/NUL and preserves legitimate pre-encoded URLs); reject CR/LF/NUL in proxy, proxies dict values (base and per-request), accept_encoding, doh_url, dns, interface, auth, and proxy_auth; validate fingerprint-supplied headers including HTTPHEADER, HTTP3_HTTPHEADER, and WS_HTTPHEADER.",
  "Maintain strict load purity (W1 + N3) and monkeypatch compatibility (W3): NOT_SET MUST remain an instance of NotSetType (isinstance(NOT_SET, NotSetType) is True, required by session.py:1104, session.py:1920, websockets.py:235) without a module-level call expression (e.g. class NotSetType(Enum): NOT_SET = 'NOT_SET'; NOT_SET = NotSetType.NOT_SET), build NATIVE_TARGET_NAMES without module-level .update() mutation, and call set_ja3_options / set_akamai_options / set_perk_options / set_extra_fp via module globals at call time (never cached in a load-time dispatch table) so test_setopt.py monkeypatches keep working.",
  "Decompose monolithic set_curl_options() (CC=115, 480 lines) into focused helpers satisfying CC <= 6, nesting <= 3, lines <= 25 with zero inline ternary expressions (ast.IfExp). Format set_curl_options() signature compactly and delegate immediately so its total function line count stays <= 25 while preserving the exact legacy parameter names, defaults, and absence of return annotations.",
  "Preserve exact public API and test-used helpers: __all__ = ['HttpVersionLiteral', 'set_curl_options', 'NOT_SET'], NotSetType, _load_named_fingerprint, _is_native_impersonate_target, _apply_fingerprint, and full compatibility with tests/unittest/test_requests.py, test_setopt.py, and test_fingerprint_application.py.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class NotSetType:",
  "def normalize_http_version(version: Union[CurlHttpVersion, HttpVersionLiteral]) -> CurlHttpVersion:",
  "def is_absolute_url(url: str) -> bool:",
  "def quote_path_and_params(url: str, quote_str: str=''):",
  "def update_url_params(url: str, params: Union[dict, list, tuple]) -> str:",
  "def unquote_unreserved(uri: str) -> str:",
  "def requote_uri(uri: str) -> str:",
  "def update_header_line(header_lines: list[str], key: str, value: str, replace: bool=False):",
  "def set_ja3_options(curl: Curl, ja3: str, permute: bool=False):",
  "def set_akamai_options(curl: Curl, akamai: str):",
  "def set_perk_options(curl: Curl, perk: str):",
  "def set_extra_fp(curl: Curl, fp: ExtraFingerprints):",
  "def _load_named_fingerprint(target: str) -> Optional[Fingerprint]:",
  "def _is_native_impersonate_target(target: str) -> bool:",
  "def _apply_fingerprint(curl: Curl, fingerprint: Fingerprint, existing_header_names: set[str], default_headers: bool) -> None:",
  "def set_curl_options(curl: Curl, method: HttpMethod, url: str, *, params_list: list[Union[dict[str, object], list[object], tuple[object, ...], None]]=[], base_url: Optional[str]=None, data: Optional[RequestData]=None, content: Optional[RequestContent]=None, json: Optional[dict[object, object] | list[object]]=None, headers_list: list[Optional[HeaderTypes]]=[], cookies_list: list[Optional[CookieTypes]]=[], files: Optional[dict[object, object]]=None, auth: Optional[tuple[str, str]]=None, timeout: Optional[Union[float, tuple[float, float], object]]=NOT_SET, allow_redirects: Optional[Union[bool, CurlFollow, str]]=True, max_redirects: Optional[int]=30, proxies_list: list[Optional[ProxySpec]]=[], proxy: Optional[str]=None, proxy_auth: Optional[tuple[str, str]]=None, trust_env: bool=True, verify_list: list[Union[bool, str, None]]=[], proxy_verify_list: list[Union[bool, str, None]]=[], referer: Optional[str]=None, accept_encoding: Optional[str]='gzip, deflate, br, zstd', content_callback: Optional[Callable[..., object]]=None, impersonate: Optional[Union[BrowserTypeLiteral, str, Fingerprint]]=None, ja3: Optional[str]=None, akamai: Optional[str]=None, perk: Optional[str]=None, extra_fp: Optional[Union[ExtraFingerprints, ExtraFpDict]]=None, default_headers: bool=True, quote: Union[str, Literal[False]]='', http_version: Optional[Union[CurlHttpVersion, HttpVersionLiteral]]=None, interface: Optional[str]=None, dns: Optional[Union[str, list[str]]]=None, doh_url: Optional[str]=None, cert: Optional[Union[str, tuple[str, str]]]=None, stream: Optional[bool]=None, max_recv_speed: int=0, multipart: Optional[CurlMime]=None, stream_writer: Optional[Callable[[bytes], int]]=None, curl_options: Optional[dict[CurlOpt, Any]]=None):",
]
```
