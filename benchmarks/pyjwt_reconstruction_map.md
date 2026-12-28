# jpadilla/pyjwt Reconstruction Map — KP1a Scan Report (ReHarn 0.4.3)

## KP1a Surgical Cut Overview

This KP1a scan report covers `jpadilla/pyjwt` `v2.15.1` at commit `690858164defad7b191b9ed8d760cbca445c6df8` (12 Python files under `jwt/`, 3,287 LOC total, 132 spots, 56 public exports, 7 KP0 load events, 2 KP0 env signals, 19 KP0 parse findings).

### Honest Security Audit Verdict

**No standalone, high-severity remote authentication-bypass or SSRF exploits were found in `PyJWT 2.15.1`.** Upstream has already closed all classic JWT vulnerability classes:
- `alg=none` bypass (`algorithms` required when `verify_signature=True`, and `NoneAlgorithm.verify()` unconditionally returns `False`).
- Algorithm confusion (`HMACAlgorithm.prepare_key` rejects empty keys, PEM keys/certs, SSH keys, DER public keys, DER X.509 certificates, and JWK JSON including deeply nested JSON triggering `RecursionError`; `PyJWK` pins `key.algorithm_name` during `_verify_signature`).
- Cross-curve ECDSA & cross-family key confusion (`ECAlgorithm._validate_curve` and `Algorithm.check_crypto_key_type`).
- Base64url padding/alphabet malleability (`_decode_base64url_segment` enforces strict alphabet, padding rules, and canonical round-trip re-encoding — GHSA-hxm8-2xgr-2p9m).
- `crit` / `b64=False` detached payload handling (`_validate_crit` rejects unknown critical extensions; `b64=False` requires `"b64"` in `crit`, empty compact payload segment, and explicit `detached_payload`).
- JWKS `file://` / redirect SSRF (`PyJWKClient.__init__` enforces `http`/`https` scheme; `fetch_data` installs `_NoRedirectHandler`) and unknown-`kid` refresh amplification (`cooldown_duration=30`, no cache wipe on transient error).
- HMAC timing leaks (`hmac.compare_digest`).

However, the audit identified **concrete defense-in-depth / DoS / type-validation bugs** and **severe structural complexity hotspots** (`CC` up to 28, `nesting` up to 6, `lines` up to 112) concentrated in 5 files.

### Proposed 5-Unit Surgical Cut

We propose a targeted **5-unit surgical cut** (5 of 12 Python files reconstructed — 2,757 LOC / 83.9%, covering 100% of `CC > 6`, `nesting > 3`, and security-boundary hotspots; 7 files preserved byte-for-byte with SHA-256 locks):

- **Reconstruct (`core` — 3 units):**
  1. `algorithms` (`jwt/algorithms.py`, 1,148 LOC) — cryptographic algorithm implementations and key/JWK parsers. **Highest CC in repo**: `HMACAlgorithm.prepare_key` (CC 28, nesting 5, 95 lines), `ECAlgorithm.from_jwk` (CC 17, nesting 5, 72 lines), `RSAAlgorithm.from_jwk` (CC 14, 70 lines), `OKPAlgorithm.from_jwk` (CC 13, 43 lines), `OKPAlgorithm.prepare_key` (CC 9, nesting 4, 30 lines), `ECAlgorithm.to_jwk` (CC 9, nesting 4, 42 lines), `ECAlgorithm.prepare_key` (CC 8, 43 lines), `OKPAlgorithm.to_jwk` (CC 7, 45 lines), plus 9 `INLINE_BRANCH_FORBIDDEN` findings, 2 load events, and `SPHINX_BUILD` env signal. Fixes `ECAlgorithm.from_jwk` formatting bug (`jwt/algorithms.py:918-920`) and hardens `_is_der_key` (also reject DER private keys).
  2. `api_jwk` (`jwt/api_jwk.py`, 196 LOC) — JWK and JWKSet parser. **Deepest nesting in repo**: `PyJWK.__init__` (CC 20, nesting 6, 68 lines) and `PyJWKSet.__init__` (CC 8, nesting 3, 25 lines). Hardens non-dict input handling (`AttributeError` -> `InvalidKeyError` / `PyJWKSetError`), redacts raw JWK key material (`d`/`k`) from exception messages (`jwt/api_jwk.py:35,77`), and validates `kty`/`alg` cleanly.
  3. `api_jws` (`jwt/api_jws.py`, 485 LOC) — JWS compact serialization, base64url strictness, `crit`/`b64` enforcement, and signature verification. Hotspots: `encode` (CC 19, 98 lines), `decode_complete` (CC 14, 70 lines), `_verify_signature` (CC 14, 50 lines), `_decode_base64url_segment` (CC 9, 28 lines), `_load` (CC 8, 40 lines), `_validate_crit` (CC 7, 13 lines), plus 2 `INLINE_BRANCH_FORBIDDEN` and 2 load events.
- **Reconstruct (`adapter` — 2 units):**
  4. `api_jwt` (`jwt/api_jwt.py`, 595 LOC) — JWT claim encoding and validation (`exp`, `nbf`, `iat`, `aud`, `iss`, `sub`, `jti`, `require`). Hotspots: `_validate_aud` (CC 15, 49 lines), `_validate_claims` (CC 14, 41 lines), `_validate_iss` (CC 8, nesting 3, 24 lines), `decode_complete` (112 lines), `decode` (78 lines), `encode` (65 lines), plus 2 load events and `SPHINX_BUILD` env signal. Hardens `bool` rejection in `exp`/`nbf`/`iat` (`jwt/api_jwt.py:477,492,506`) and rejects non-finite `leeway` (`NaN`/`Inf`).
  5. `jwks_client` (`jwt/jwks_client.py`, 333 LOC) — HTTP/HTTPS JWKS fetcher and caching client. Hotspots: `__init__` (CC 8, 111 lines), `get_jwk_set` (CC 7, 36 lines), `fetch_data` (42 lines), `get_signing_key` (36 lines). Fixes **unbounded response read OOM DoS** and uncaught `json.JSONDecodeError`/`RecursionError`/`UnicodeDecodeError` in `fetch_data` (`jwt/jwks_client.py:169`), adds `math.isfinite` validation on `lifespan` and `timeout`, filters RFC 7517 §4.3 `key_ops` (reject encryption-only keys), short-circuits missing/empty `kid` before triggering cooldown refreshes, and synchronizes cache updates under `_client_lock`.
- **Preserve (7 files — 530 LOC, byte-for-byte SHA-256 locked):**
  - `jwt/__init__.py` (78 LOC — public re-export facade and package metadata).
  - `jwt/exceptions.py` (113 LOC — flat exception hierarchy; max CC 1, max 2 lines).
  - `jwt/help.py` (66 LOC — diagnostic bug-report CLI utility; max CC 5, nesting 3; non-security path).
  - `jwt/jwk_set_cache.py` (47 LOC — clean TTL cache wrapper; max CC 4, nesting 2, 21 lines, 0 parse findings).
  - `jwt/types.py` (69 LOC — `TypedDict` definitions only; 0 executable functions).
  - `jwt/utils.py` (146 LOC — clean crypto/base64/PEM/SSH helpers; max CC 5, max 11 lines, 0 parse findings).
  - `jwt/warnings.py` (11 LOC — 2 warning subclasses).

## Detailed Security & Structural Audit Findings (KP1a)

### A. Real Defense-in-Depth / Reliability / DoS Defects (Actionable in Reconstruction)

1. **Unbounded HTTP Response Read & Uncaught JSON Errors (`jwt/jwks_client.py:162-176`):**
   - `json.load(response)` reads an arbitrary-sized HTTP body into memory without a byte cap, enabling OOM DoS from a malicious/compromised JWKS endpoint or `http://` MITM.
   - `except (URLError, TimeoutError, http.client.HTTPException)` does not catch `json.JSONDecodeError`, `UnicodeDecodeError`, or `RecursionError`, allowing raw stdlib exceptions to escape instead of `PyJWKClientError`.
2. **Missing RFC 7517 §4.3 `key_ops` Filtering (`jwt/jwks_client.py:251-261`):**
   - `_get_signing_keys_from_jwk_set` checks `public_key_use in ["sig", None]` and `key_id`, but ignores `key_ops`. A JWK omitting `use` with `key_ops=["encrypt"]` or `["wrapKey"]` is accepted as a signing/verification key.
3. **Boolean Coercion in NumericDate Claims & Non-Finite `leeway` (`jwt/api_jwt.py:470-513`):**
   - `_validate_iat`, `_validate_nbf`, and `_validate_exp` coerce claims via `int(payload[claim])`. Because `isinstance(True, int)` is `True` in Python, `{"iat": true}` (`1`) and `{"nbf": false}` (`0`) silently pass validation instead of raising `InvalidIssuedAtError` / `DecodeError`.
   - Non-finite `leeway` (`float("nan")`) silently bypasses `exp <= (now - leeway)` and `nbf/iat > (now + leeway)` because all ordered comparisons with `NaN` return `False`.
4. **Non-Finite `lifespan` Disables Cache Expiry & Empty `kid` Cooldown Waste (`jwt/jwks_client.py:132,263-298`, `jwt/jwk_set_cache.py:44`):**
   - `PyJWKClient.__init__` validates `math.isfinite(cooldown_duration)` but not `lifespan` or `timeout`. Passing `lifespan=float("nan")` passes `lifespan <= 0` (`False`) and makes `JWKSetCache.is_expired()` permanently return `False` (`nan > -1` is `False`).
   - `get_signing_key(kid)` does not short-circuit when `not kid` (e.g., token without `kid` header passed via `get_signing_key_from_jwt`), triggering an unnecessary network refresh and consuming the 30s cooldown window even though `_get_signing_keys_from_jwk_set` guarantees no key has a falsy `kid`.
   - `get_jwk_set()` and `fetch_data()` mutate `self.jwk_set_cache` and `self._last_successful_fetch` without holding `self._client_lock`.
5. **Sensitive Key Material in JWK Exception Messages & Non-Dict `AttributeError` (`jwt/api_jwk.py:33-35,77,168-175`):**
   - `PyJWK.__init__` interpolates raw `self._jwk_data` into `InvalidKeyError` / `PyJWKError` messages, risking private/symmetric key (`d`, `k`, `p`, `q`) disclosure in logs.
   - Passing non-dict JSON (e.g., `"[]"`) to `PyJWK.from_json` or `PyJWKSet.from_json` raises raw `AttributeError` on `.get(...)`.
6. **Bug in `ECAlgorithm.from_jwk` Error Formatting (`jwt/algorithms.py:918-920`):**
   - `raise InvalidKeyError("D should be {} bytes for curve {}", len(x), curve)` omits `.format(...)` / f-string interpolation, passing 3 positional args to `InvalidKeyError`.
7. **DER Private Key & FIDO SSH Prefix Gaps in HMAC Confusion Guard (`jwt/algorithms.py:333-349`, `jwt/utils.py:135-146`):**
   - `_is_der_key` checks `load_der_public_key` and `x509.load_der_x509_certificate` but not `load_der_private_key`.

### B. Documented Design Footguns (Preserve Default Compat Unless Changed at KP1b)

- **`subject` claim omitted when `subject=...` is passed (`jwt/api_jwt.py:446-454`):** Unlike `audience=` and `issuer=` (which raise `MissingRequiredClaimError`), `_validate_sub` returns silently when `"sub" not in payload` unless `options={"require": ["sub"]}` is also set. Explicitly documented in `jwt/types.py:24,44`; keep compatible by default.
- **`cache_keys=True` LRU cache has no TTL (`jwt/jwks_client.py:139-144`):** Documented as non-expiring and disabled by default (`cache_keys=False`).
- **Duplicate JSON keys (`jwt/api_jws.py:368`, `jwt/api_jwt.py:298`):** Python `json.loads` uses last-key-wins semantics; strict duplicate-key rejection is an optional defense-in-depth hardening point.

### C. File Inventory & KP0 SHA-256 Verification (All 12 Files)

| File | LOC | Cut Scope | SHA-256 (KP0 Sealed) |
|---|---:|---|---|
| `jwt/__init__.py` | 78 | `preserve` | `d3a4446591308befe70cbc989428dbfa0dfe7ec7eee5d35a57a22043451c253c` |
| `jwt/algorithms.py` | 1148 | `reconstruct` | `82e62a1703648e2326f8afe1dacf3040a9e1c646fa0d9021be5f5caaa614f953` |
| `jwt/api_jwk.py` | 196 | `reconstruct` | `ed5a1f0f48e3a56b92fc94707af7772bc932fb90181440cea1c6c6c4d51e6c47` |
| `jwt/api_jws.py` | 485 | `reconstruct` | `80e83b3a4089f6a19692bb5b2f56784edc3bd65bf74043bad7a230f9c5bdcf12` |
| `jwt/api_jwt.py` | 595 | `reconstruct` | `a2af9f3593c8cf9133163cb0b5b08223281b8292d5db5665309bc23c212cac76` |
| `jwt/exceptions.py` | 113 | `preserve` | `3540f48760343221d5e94f933edfc0af4a6b9c01f1c892748ba2c7216cddf154` |
| `jwt/help.py` | 66 | `preserve` | `1c1dd9b2b2557254745d8fac0c7f8bbe5e4aeda7b9422746894e96c93027621b` |
| `jwt/jwk_set_cache.py` | 47 | `preserve` | `64868576dc64be9b4411f9b9d485c123b4f9f68f136ea4a6055d935fec2a18f4` |
| `jwt/jwks_client.py` | 333 | `reconstruct` | `f67fdc9d770d0686d807fddff7da0ac8ca18ca4446a12053ce4e164881b12a57` |
| `jwt/types.py` | 69 | `preserve` | `478e81927a35574f1faaec6756bef502f5bab843e2947265aa4817e8e6d9167c` |
| `jwt/utils.py` | 146 | `preserve` | `b9d89ca2f37984f3779d6a85029b9acd535fa2a776444ffc32d2211b83853aaf` |
| `jwt/warnings.py` | 11 | `preserve` | `8904ef3fe34f0d003eb6e84f86389f124611a8c520b5ef7d88e3cc25cfc32c99` |

## KP1b Review Trade-offs for Maintainer + Human Decision

- **`jwt/utils.py` (`preserve` vs `reconstruct`):** Preserved in KP1a because all 12 functions already meet `CC <= 5`, `nesting <= 3`, `lines <= 11`, and have 0 parse findings. If strict load purity (removing module-level `_PEM_MARKER_RE = re.compile(...)`) or adding FIDO SSH key prefixes (`sk-ssh-ed25519@openssh.com`) is desired, pull `utils.py` into `core` at KP1b.
- **`jwt/api_jwt.py` `_validate_sub` missing-claim behavior:** Kept `KEEP_COMPAT` in KP1a because omitting `"sub"` with `subject=...` is documented in `jwt/types.py`. Reviewers may decide at KP1b whether to keep legacy behavior or add a strict option.

```toml
[map_meta]
version = "0.4.3"
legacy_fp = "690858164defad7b191b9ed8d760cbca445c6df8"
surface_tests_fp = ""
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = false
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = ["jwt", "cryptography", "typing_extensions"]
require_load_purity = true

[tier_policy]
tiers = ["core", "adapter"]

[tier_policy.allowed_deps]
core = ["core"]
adapter = ["core", "adapter"]

[tier_policy.unit_exceptions]

# --- Repo Cut Plan (all 12 Python files under jwt/) ---

[repo_cut.pkg_init]
path = "jwt/__init__.py"
cut_scope = "preserve"
subsystem = "facade"
compat_verdict = "KEEP_COMPAT"
rationale = "78-LOC package facade re-exporting public symbols and metadata constants; zero complexity or security risk."

[repo_cut.exceptions]
path = "jwt/exceptions.py"
cut_scope = "preserve"
subsystem = "exceptions"
compat_verdict = "KEEP_COMPAT"
rationale = "113-LOC flat exception hierarchy (max CC 1, max 2 lines); zero complexity or security risk."

[repo_cut.help]
path = "jwt/help.py"
cut_scope = "preserve"
subsystem = "diagnostics"
compat_verdict = "KEEP_COMPAT"
rationale = "66-LOC diagnostic bug-report utility (max CC 5, nesting 3); non-security path."

[repo_cut.jwk_set_cache]
path = "jwt/jwk_set_cache.py"
cut_scope = "preserve"
subsystem = "cache"
compat_verdict = "KEEP_COMPAT"
rationale = "47-LOC TTL cache helper already clean under policy (max CC 4, nesting 2, 21 lines, 0 parse findings); lifespan finiteness validated in reconstructed jwks_client."

[repo_cut.types]
path = "jwt/types.py"
cut_scope = "preserve"
subsystem = "types"
compat_verdict = "KEEP_COMPAT"
rationale = "69-LOC TypedDict and TypeAlias definitions only; zero executable functions."

[repo_cut.utils]
path = "jwt/utils.py"
cut_scope = "preserve"
subsystem = "crypto_utils"
compat_verdict = "KEEP_COMPAT"
rationale = "146-LOC base64url/int/DER/PEM/SSH helper module already within policy thresholds (max CC 5, nesting 3, max 11 lines, 0 parse findings)."

[repo_cut.warnings]
path = "jwt/warnings.py"
cut_scope = "preserve"
subsystem = "warnings"
compat_verdict = "KEEP_COMPAT"
rationale = "11-LOC warning subclass definitions; zero risk."

[repo_cut.algorithms]
path = "jwt/algorithms.py"
cut_scope = "reconstruct"
subsystem = "crypto_core"
compat_verdict = "KEEP_COMPAT"
rationale = "1,148-LOC cryptographic algorithm engine and highest-CC hotspot (HMACAlgorithm.prepare_key CC 28 / nesting 5 / 95 lines; ECAlgorithm.from_jwk CC 17 / nesting 5; RSAAlgorithm.from_jwk CC 14; OKPAlgorithm.from_jwk CC 13; 9 inline branches; EC from_jwk error formatting bug; DER private key check gap)."

[repo_cut.api_jwk]
path = "jwt/api_jwk.py"
cut_scope = "reconstruct"
subsystem = "jwk_parser"
compat_verdict = "KEEP_COMPAT"
rationale = "196-LOC JWK/JWKSet parser and deepest-nesting hotspot (PyJWK.__init__ CC 20 / nesting 6 / 68 lines; PyJWKSet.__init__ CC 8); hardens non-dict AttributeError and redacts raw JWK key material from exception messages."

[repo_cut.api_jws]
path = "jwt/api_jws.py"
cut_scope = "reconstruct"
subsystem = "jws_engine"
compat_verdict = "KEEP_COMPAT"
rationale = "485-LOC JWS compact serialization, base64url strictness, crit/b64 enforcement, and signature verifier (encode CC 19 / 98 lines; decode_complete CC 14; _verify_signature CC 14; _decode_base64url_segment CC 9; _load CC 8; _validate_crit CC 7; 2 inline branches)."

[repo_cut.api_jwt]
path = "jwt/api_jwt.py"
cut_scope = "reconstruct"
subsystem = "jwt_claims"
compat_verdict = "KEEP_COMPAT"
rationale = "595-LOC JWT claims encoder and validator (_validate_aud CC 15 / 49 lines; _validate_claims CC 14 / 41 lines; _validate_iss CC 8 / nesting 3); hardens bool rejection in exp/nbf/iat and non-finite leeway validation."

[repo_cut.jwks_client]
path = "jwt/jwks_client.py"
cut_scope = "reconstruct"
subsystem = "jwks_network"
compat_verdict = "KEEP_COMPAT"
rationale = "333-LOC HTTP/HTTPS JWKS network boundary (__init__ CC 8 / 111 lines; get_jwk_set CC 7); fixes unbounded response read OOM DoS, uncaught JSON/Unicode/RecursionError in fetch_data, RFC 7517 key_ops filtering, non-finite lifespan/timeout, empty-kid cooldown waste, and lock coverage."

[repo_cut.preserve_hashes]
"jwt/__init__.py" = "d3a4446591308befe70cbc989428dbfa0dfe7ec7eee5d35a57a22043451c253c"
"jwt/exceptions.py" = "3540f48760343221d5e94f933edfc0af4a6b9c01f1c892748ba2c7216cddf154"
"jwt/help.py" = "1c1dd9b2b2557254745d8fac0c7f8bbe5e4aeda7b9422746894e96c93027621b"
"jwt/jwk_set_cache.py" = "64868576dc64be9b4411f9b9d485c123b4f9f68f136ea4a6055d935fec2a18f4"
"jwt/types.py" = "478e81927a35574f1faaec6756bef502f5bab843e2947265aa4817e8e6d9167c"
"jwt/utils.py" = "b9d89ca2f37984f3779d6a85029b9acd535fa2a776444ffc32d2211b83853aaf"
"jwt/warnings.py" = "8904ef3fe34f0d003eb6e84f86389f124611a8c520b5ef7d88e3cc25cfc32c99"

# --- Public Surface Coverage (all 56 KP0 exports) ---

[surface.algorithm]
surface_id = "Algorithm"
kind = "public_api"
entrypoint = "Algorithm"
description = "Reconstructed abstract base class for signing and verification algorithms in jwt.algorithms."
keep_verdict = "KEEP_COMPAT"

[surface.decode_error]
surface_id = "DecodeError"
kind = "public_api"
entrypoint = "DecodeError"
description = "Preserved token decode validation exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.expired_signature_error]
surface_id = "ExpiredSignatureError"
kind = "public_api"
entrypoint = "ExpiredSignatureError"
description = "Preserved expired exp claim exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.full_options]
surface_id = "FullOptions"
kind = "public_api"
entrypoint = "FullOptions"
description = "Preserved complete JWT decode options TypedDict in jwt.types."
keep_verdict = "KEEP_COMPAT"

[surface.hmac_algorithm]
surface_id = "HMACAlgorithm"
kind = "public_api"
entrypoint = "HMACAlgorithm"
description = "Reconstructed HMAC-SHA256/384/512 algorithm implementation in jwt.algorithms."
keep_verdict = "KEEP_COMPAT"

[surface.immature_signature_error]
surface_id = "ImmatureSignatureError"
kind = "public_api"
entrypoint = "ImmatureSignatureError"
description = "Preserved future nbf/iat claim exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.insecure_key_length_warning]
surface_id = "InsecureKeyLengthWarning"
kind = "public_api"
entrypoint = "InsecureKeyLengthWarning"
description = "Preserved weak key length warning in jwt.warnings."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_algorithm_error]
surface_id = "InvalidAlgorithmError"
kind = "public_api"
entrypoint = "InvalidAlgorithmError"
description = "Preserved disallowed/unsupported algorithm exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_audience_error]
surface_id = "InvalidAudienceError"
kind = "public_api"
entrypoint = "InvalidAudienceError"
description = "Preserved audience mismatch exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_issued_at_error]
surface_id = "InvalidIssuedAtError"
kind = "public_api"
entrypoint = "InvalidIssuedAtError"
description = "Preserved invalid iat claim exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_issuer_error]
surface_id = "InvalidIssuerError"
kind = "public_api"
entrypoint = "InvalidIssuerError"
description = "Preserved issuer mismatch exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_jti_error]
surface_id = "InvalidJTIError"
kind = "public_api"
entrypoint = "InvalidJTIError"
description = "Preserved non-string jti claim exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_key_error]
surface_id = "InvalidKeyError"
kind = "public_api"
entrypoint = "InvalidKeyError"
description = "Preserved invalid cryptographic key exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_signature_error]
surface_id = "InvalidSignatureError"
kind = "public_api"
entrypoint = "InvalidSignatureError"
description = "Preserved signature verification failure exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_subject_error]
surface_id = "InvalidSubjectError"
kind = "public_api"
entrypoint = "InvalidSubjectError"
description = "Preserved subject mismatch/type exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.invalid_token_error]
surface_id = "InvalidTokenError"
kind = "public_api"
entrypoint = "InvalidTokenError"
description = "Preserved base token validation exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jwk_set_cache]
surface_id = "JWKSetCache"
kind = "public_api"
entrypoint = "JWKSetCache"
description = "Preserved TTL cache wrapper for parsed PyJWKSet in jwt.jwk_set_cache."
keep_verdict = "KEEP_COMPAT"

[surface.missing_cryptography_error]
surface_id = "MissingCryptographyError"
kind = "public_api"
entrypoint = "MissingCryptographyError"
description = "Preserved missing cryptography dependency exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.missing_required_claim_error]
surface_id = "MissingRequiredClaimError"
kind = "public_api"
entrypoint = "MissingRequiredClaimError"
description = "Preserved missing required claim exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.none_algorithm]
surface_id = "NoneAlgorithm"
kind = "public_api"
entrypoint = "NoneAlgorithm"
description = "Reconstructed fail-closed unsigned placeholder algorithm in jwt.algorithms."
keep_verdict = "KEEP_COMPAT"

[surface.options]
surface_id = "Options"
kind = "public_api"
entrypoint = "Options"
description = "Preserved partial JWT decode options TypedDict in jwt.types."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwk]
surface_id = "PyJWK"
kind = "public_api"
entrypoint = "PyJWK"
description = "Reconstructed single JSON Web Key wrapper in jwt.api_jwk."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwk_client]
surface_id = "PyJWKClient"
kind = "public_api"
entrypoint = "PyJWKClient"
description = "Reconstructed HTTP/HTTPS JWKS client with two-tier caching in jwt.jwks_client."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwk_client_connection_error]
surface_id = "PyJWKClientConnectionError"
kind = "public_api"
entrypoint = "PyJWKClientConnectionError"
description = "Preserved JWKS HTTP connection exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwk_client_error]
surface_id = "PyJWKClientError"
kind = "public_api"
entrypoint = "PyJWKClientError"
description = "Preserved base JWKS client exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwk_error]
surface_id = "PyJWKError"
kind = "public_api"
entrypoint = "PyJWKError"
description = "Preserved JWK parsing exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwk_set]
surface_id = "PyJWKSet"
kind = "public_api"
entrypoint = "PyJWKSet"
description = "Reconstructed JSON Web Key Set container in jwt.api_jwk."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwk_set_error]
surface_id = "PyJWKSetError"
kind = "public_api"
entrypoint = "PyJWKSetError"
description = "Preserved JWK Set parsing exception in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.pyjws]
surface_id = "PyJWS"
kind = "public_api"
entrypoint = "PyJWS"
description = "Reconstructed JWS compact serialization and verification engine in jwt.api_jws."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwt]
surface_id = "PyJWT"
kind = "public_api"
entrypoint = "PyJWT"
description = "Reconstructed JWT claims encoding and verification engine in jwt.api_jwt."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwt_error]
surface_id = "PyJWTError"
kind = "public_api"
entrypoint = "PyJWTError"
description = "Preserved base PyJWT exception class in jwt.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.pyjwt_set_with_timestamp]
surface_id = "PyJWTSetWithTimestamp"
kind = "public_api"
entrypoint = "PyJWTSetWithTimestamp"
description = "Reconstructed timestamped JWKSet holder in jwt.api_jwk."
keep_verdict = "KEEP_COMPAT"

[surface.removed_in_pyjwt3_warning]
surface_id = "RemovedInPyjwt3Warning"
kind = "public_api"
entrypoint = "RemovedInPyjwt3Warning"
description = "Preserved PyJWT 3.0 deprecation warning in jwt.warnings."
keep_verdict = "KEEP_COMPAT"

[surface.sig_options]
surface_id = "SigOptions"
kind = "public_api"
entrypoint = "SigOptions"
description = "Preserved JWS signature options TypedDict in jwt.types."
keep_verdict = "KEEP_COMPAT"

[surface.base64url_decode]
surface_id = "base64url_decode"
kind = "public_api"
entrypoint = "base64url_decode"
description = "Preserved unpadded base64url decoder in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.base64url_encode]
surface_id = "base64url_encode"
kind = "public_api"
entrypoint = "base64url_encode"
description = "Preserved unpadded base64url encoder in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.bytes_from_int]
surface_id = "bytes_from_int"
kind = "public_api"
entrypoint = "bytes_from_int"
description = "Preserved big-endian unsigned integer serializer in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.bytes_to_number]
surface_id = "bytes_to_number"
kind = "public_api"
entrypoint = "bytes_to_number"
description = "Preserved big-endian bytes-to-int decoder in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.decode]
surface_id = "decode"
kind = "public_api"
entrypoint = "decode"
description = "Reconstructed module-level JWT/JWS decode entrypoint in jwt.api_jwt and jwt.api_jws."
keep_verdict = "KEEP_COMPAT"

[surface.decode_complete]
surface_id = "decode_complete"
kind = "public_api"
entrypoint = "decode_complete"
description = "Reconstructed module-level complete decode entrypoint in jwt.api_jwt and jwt.api_jws."
keep_verdict = "KEEP_COMPAT"

[surface.der_to_raw_signature]
surface_id = "der_to_raw_signature"
kind = "public_api"
entrypoint = "der_to_raw_signature"
description = "Preserved ECDSA DER-to-raw signature converter in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.encode]
surface_id = "encode"
kind = "public_api"
entrypoint = "encode"
description = "Reconstructed module-level JWT/JWS encode entrypoint in jwt.api_jwt and jwt.api_jws."
keep_verdict = "KEEP_COMPAT"

[surface.force_bytes]
surface_id = "force_bytes"
kind = "public_api"
entrypoint = "force_bytes"
description = "Preserved str/bytes coercion helper in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.from_base64url_uint]
surface_id = "from_base64url_uint"
kind = "public_api"
entrypoint = "from_base64url_uint"
description = "Preserved base64url uint decoder in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.get_algorithm_by_name]
surface_id = "get_algorithm_by_name"
kind = "public_api"
entrypoint = "get_algorithm_by_name"
description = "Reconstructed module-level algorithm lookup helper in jwt.api_jws."
keep_verdict = "KEEP_COMPAT"

[surface.get_default_algorithms]
surface_id = "get_default_algorithms"
kind = "public_api"
entrypoint = "get_default_algorithms"
description = "Reconstructed default algorithm registry factory in jwt.algorithms."
keep_verdict = "KEEP_COMPAT"

[surface.get_unverified_header]
surface_id = "get_unverified_header"
kind = "public_api"
entrypoint = "get_unverified_header"
description = "Reconstructed unverified JOSE header parser in jwt.api_jws."
keep_verdict = "KEEP_COMPAT"

[surface.info]
surface_id = "info"
kind = "public_api"
entrypoint = "info"
description = "Preserved diagnostic environment info helper in jwt.help."
keep_verdict = "KEEP_COMPAT"

[surface.is_pem_format]
surface_id = "is_pem_format"
kind = "public_api"
entrypoint = "is_pem_format"
description = "Preserved PEM asymmetric key marker detector in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.is_ssh_key]
surface_id = "is_ssh_key"
kind = "public_api"
entrypoint = "is_ssh_key"
description = "Preserved OpenSSH public key prefix detector in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.main]
surface_id = "main"
kind = "public_api"
entrypoint = "main"
description = "Preserved diagnostic JSON printer entrypoint in jwt.help."
keep_verdict = "KEEP_COMPAT"

[surface.number_to_bytes]
surface_id = "number_to_bytes"
kind = "public_api"
entrypoint = "number_to_bytes"
description = "Preserved fixed-width big-endian integer encoder in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.raw_to_der_signature]
surface_id = "raw_to_der_signature"
kind = "public_api"
entrypoint = "raw_to_der_signature"
description = "Preserved ECDSA raw-to-DER signature converter in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.register_algorithm]
surface_id = "register_algorithm"
kind = "public_api"
entrypoint = "register_algorithm"
description = "Reconstructed global algorithm registration helper in jwt.api_jws."
keep_verdict = "KEEP_COMPAT"

[surface.to_base64url_uint]
surface_id = "to_base64url_uint"
kind = "public_api"
entrypoint = "to_base64url_uint"
description = "Preserved base64url uint encoder in jwt.utils."
keep_verdict = "KEEP_COMPAT"

[surface.unregister_algorithm]
surface_id = "unregister_algorithm"
kind = "public_api"
entrypoint = "unregister_algorithm"
description = "Reconstructed global algorithm unregistration helper in jwt.api_jws."
keep_verdict = "KEEP_COMPAT"

# --- Reconstructed Units (5 surgical units) ---

[unit.algorithms]
unit_id = "algorithms"
order = 1
file = "jwt/algorithms.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = ["SPHINX_BUILD"]
allowed_meta_imports = ["os", "sys"]
responsibility = "Implement JWS cryptographic algorithms (none, HMAC, RSA, RSAPSS, EC, OKP), key/JWK serialization, curve/type validation, and anti-key-confusion guards."
invariants = [
  "Decompose HMACAlgorithm.prepare_key (CC 28), ECAlgorithm.from_jwk (CC 17), RSAAlgorithm.from_jwk (CC 14), OKPAlgorithm.from_jwk (CC 13), and all prepare_key/to_jwk helpers to CC <= 6, nesting <= 3, lines <= 25 with zero inline ternary expressions (ast.IfExp).",
  "Keep HMACAlgorithm.prepare_key anti-confusion defenses intact (reject empty keys, PEM, SSH, DER public keys, DER X.509 certs, DER private keys, and JWK JSON including deeply nested JSON triggering RecursionError) and use hmac.compare_digest in verify().",
  "Keep NoneAlgorithm.verify() unconditionally returning False and preserve check_crypto_key_type and ECAlgorithm._validate_curve across all asymmetric algorithms.",
  "Fix the ECAlgorithm.from_jwk formatting bug on private coordinate 'd' length mismatch so InvalidKeyError receives a single formatted message string.",
  "Preserve has_crypto, requires_cryptography, get_default_algorithms(), and conditional cryptography class definitions (RSAAlgorithm, ECAlgorithm, RSAPSSAlgorithm, OKPAlgorithm) and type aliases.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def get_default_algorithms() -> dict[str, Algorithm]:",
  "class Algorithm(ABC):",
  "class NoneAlgorithm(Algorithm):",
  "class HMACAlgorithm(Algorithm):",
]

[unit.api_jwk]
unit_id = "api_jwk"
order = 2
file = "jwt/api_jwk.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["algorithms"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Parse and validate JSON Web Keys (PyJWK) and JSON Web Key Sets (PyJWKSet) with safe algorithm resolution and timestamped caching wrappers."
invariants = [
  "Decompose PyJWK.__init__ (CC 20, nesting 6) and PyJWKSet.__init__ (CC 8) into small helpers (CC <= 6, nesting <= 3, lines <= 25) with zero inline ternary expressions.",
  "Validate that jwk_data is a dict before accessing keys so non-dict JSON raises InvalidKeyError/PyJWKSetError instead of AttributeError.",
  "Do not interpolate raw jwk_data dicts (which may contain private/symmetric key parameters d, k, p, q) into exception messages; report only safe metadata (kty, alg, kid, crv).",
  "Preserve exact kty/crv/alg resolution semantics, MissingCryptographyError propagation in PyJWKSet, and PyJWK/PyJWKSet/PyJWTSetWithTimestamp public APIs.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class PyJWK:",
  "class PyJWKSet:",
  "class PyJWTSetWithTimestamp:",
]

[unit.api_jws]
unit_id = "api_jws"
order = 3
file = "jwt/api_jws.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["algorithms", "api_jwk"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Encode, parse, validate headers (kid, crit, b64), enforce algorithm allow-lists, and verify JWS compact-serialization signatures."
invariants = [
  "Decompose encode (CC 19), decode_complete (CC 14), _verify_signature (CC 14), _decode_base64url_segment (CC 9), _load (CC 8), and _validate_crit (CC 7) to CC <= 6, nesting <= 3, lines <= 25 with zero inline ternary expressions.",
  "Preserve strict base64url segment validation (alphabet, padding rules, canonical re-encode round-trip) and exact 3-segment compact JWS enforcement.",
  "Enforce RFC 7515 crit header validation and RFC 7797 b64=False detached payload rules (empty compact payload segment, 'b64' in crit, explicit detached_payload required).",
  "Enforce algorithms allow-list when verify_signature=True and pin PyJWK.algorithm_name in _verify_signature.",
  "Preserve module-level encode, decode, decode_complete, register_algorithm, unregister_algorithm, get_algorithm_by_name, and get_unverified_header bindings.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class PyJWS:",
  "def encode(payload: bytes, key: AllowedPrivateKeys | PyJWK | str | bytes, algorithm: str | None = _ALGORITHM_UNSET, headers: dict[str, Any] | None = None, json_encoder: type[json.JSONEncoder] | None = None, is_payload_detached: bool = False, sort_headers: bool = True) -> str:",
  "def decode_complete(jwt: str | bytes, key: AllowedPublicKeys | PyJWK | str | bytes = '', algorithms: Sequence[str] | None = None, options: SigOptions | None = None, detached_payload: bytes | None = None, **kwargs: dict[str, Any]) -> dict[str, Any]:",
  "def decode(jwt: str | bytes, key: AllowedPublicKeys | PyJWK | str | bytes = '', algorithms: Sequence[str] | None = None, options: SigOptions | None = None, detached_payload: bytes | None = None, **kwargs: dict[str, Any]) -> Any:",
  "def register_algorithm(alg_id: str, alg_obj: Algorithm) -> None:",
  "def unregister_algorithm(alg_id: str) -> None:",
  "def get_algorithm_by_name(alg_name: str) -> Algorithm:",
  "def get_unverified_header(jwt: str | bytes) -> dict[str, Any]:",
]

[unit.api_jwt]
unit_id = "api_jwt"
order = 4
file = "jwt/api_jwt.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["api_jws"]
allowed_env = ["SPHINX_BUILD"]
allowed_meta_imports = ["os", "sys"]
responsibility = "Encode and decode JWT JSON claim sets and validate standard registered claims (exp, nbf, iat, aud, iss, sub, jti, require) with leeway and options."
invariants = [
  "Decompose _validate_aud (CC 15), _validate_claims (CC 14), _validate_iss (CC 8), encode, decode_complete, and decode to CC <= 6, nesting <= 3, lines <= 25 with zero inline ternary expressions.",
  "Reject boolean values (isinstance(val, bool)) in exp, nbf, and iat claims (raising DecodeError / InvalidIssuedAtError) so True/False are never coerced to timestamps 1/0.",
  "Reject non-finite leeway values (NaN/Inf) before time-claim comparisons so NaN cannot silently bypass exp/nbf/iat checks.",
  "Preserve documented verify_signature=False option merging, strict_aud semantics, iss/aud/sub/jti validation, and module-level encode/decode/decode_complete bindings.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class PyJWT:",
  "def encode(payload: dict[str, Any], key: AllowedPrivateKeyTypes, algorithm: str | None = _ALGORITHM_UNSET, headers: dict[str, Any] | None = None, json_encoder: type[json.JSONEncoder] | None = None, sort_headers: bool = True) -> str:",
  "def decode_complete(jwt: str | bytes, key: AllowedPublicKeyTypes = '', algorithms: Sequence[str] | None = None, options: Options | None = None, verify: bool | None = None, detached_payload: bytes | None = None, audience: str | Iterable[str] | None = None, issuer: str | Container[str] | None = None, subject: str | None = None, leeway: float | timedelta = 0, **kwargs: Any) -> dict[str, Any]:",
  "def decode(jwt: str | bytes, key: AllowedPublicKeys | PyJWK | str | bytes = '', algorithms: Sequence[str] | None = None, options: Options | None = None, verify: bool | None = None, detached_payload: bytes | None = None, audience: str | Iterable[str] | None = None, subject: str | None = None, issuer: str | Container[str] | None = None, leeway: float | timedelta = 0, **kwargs: Any) -> dict[str, Any]:",
]

[unit.jwks_client]
unit_id = "jwks_client"
order = 5
file = "jwt/jwks_client.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["api_jwk", "api_jwt"]
allowed_env = []
allowed_meta_imports = ["urllib"]
responsibility = "Fetch, validate, cache, and look up signing keys from HTTP/HTTPS JWKS endpoints with SSRF, DoS, cooldown, and concurrency protections."
invariants = [
  "Decompose __init__ (CC 8, 111 lines), get_jwk_set (CC 7), fetch_data, and get_signing_key to CC <= 6, nesting <= 3, lines <= 25 with zero inline ternary expressions.",
  "Preserve http/https URI scheme enforcement and _NoRedirectHandler (no HTTP redirects), and add a bounded response read limit in fetch_data() so oversized JWKS bodies fail closed with PyJWKClientError instead of OOM.",
  "Catch json.JSONDecodeError, UnicodeDecodeError, and RecursionError in fetch_data() and raise PyJWKClientError cleanly without wiping previously cached JWKS.",
  "Validate lifespan and timeout with math.isfinite (matching cooldown_duration) so NaN cannot permanently disable cache expiration.",
  "Filter signing keys by both RFC 7517 use ('sig' or None) and key_ops (reject keys whose key_ops excludes 'verify' when key_ops is specified), short-circuit falsy kid before triggering cooldown refresh, and synchronize cache/timestamp mutations under self._client_lock.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class PyJWKClient:",
]
```
