# mpdavis/python-jose Reconstruction Map — KP1a Scan Report (ReHarn 0.4.3)

## KP1a Surgical Cut Overview

This KP1a scan report covers `mpdavis/python-jose` at tag `3.5.0`, commit `018b310ddb8b50dcfd09a0c152117835a21dd656` (15 Python files under `jose/`, 3,099 LOC total, 137 spots, 54 public exports, 0 `env_signals`, 7 module-level `load_events`, 2 BLOCKING KP0 `parse_findings`).

We propose a targeted **6-unit surgical cut** (6 of 15 Python files reconstructed — 2,133 LOC covering the active cryptographic, key-construction, JWS/JWT verification, and JWE encryption/decryption security backbone; 9 low-risk, constant, glue, and legacy-fallback files preserved byte-for-byte with SHA-256 locks):

- **Reconstruct (`core` — 3 units):**
  1. `native` (`jose/backends/native.py`, 69 LOC) — provides `get_random_bytes` (used by `cryptography_backend` and `jwe`) and stdlib `HMACKey`. KP0 findings: `DISALLOWED_META_IMPORT` (`os` at line 3) and `HMACKey.__init__` (CC 8). Hardens JWK `"k"` validation (raises `JWKError` instead of `AttributeError`/`binascii.Error`), preserves PEM/SSH asymmetric-key confusion guards, and declares `allowed_meta_imports = ["os"]`.
  2. `cryptography_backend` (`jose/backends/cryptography_backend.py`, 586 LOC) — primary production backend (`CryptographyECKey`, `CryptographyRSAKey`, `CryptographyAESKey`, `CryptographyHMACKey`). KP0 hotspots: `CryptographyAESKey.__init__` (CC 13, nesting 5), `CryptographyRSAKey.__init__` (CC 11, 46 lines), `CryptographyECKey.__init__` (CC 10, 44 lines), `CryptographyHMACKey.__init__` (CC 8), `CryptographyRSAKey._process_jwk` (40 lines), `to_dict` (30/26 lines), `decrypt` (26 lines). Fixes real key-construction bugs: strict `isinstance` key-type checks instead of loose `hasattr` duck-typing (which cannot distinguish RSA vs EC key objects), EC JWK `crv` vs `algorithm` validation (raising `JWKError` instead of `KeyError`), RSA JWK `e` default bug (`jwk_dict.get("e", 256)` producing 256 zero bytes), HMAC JWK `"k"` validation, and AES-GCM IV/tag length checks.
  3. `jwk` (`jose/jwk.py`, 79 LOC) — central JWK factory (`get_key`, `register_key`, `construct`). KP0 hotspot: `get_key` (CC 7, nesting 6). Replaces deep `elif` chain with table dispatch, enforces JWK `"alg"` consistency when both `key_data["alg"]` and `algorithm` are supplied, and ensures `alg="none"` is never constructed unless explicitly registered.
- **Reconstruct (`adapter` — 3 units):**
  4. `jws` (`jose/jws.py`, 268 LOC) — JWS compact signing, deserialization, and signature verification (`sign`, `verify`, `get_unverified_header`, `get_unverified_headers`, `get_unverified_claims`). KP0 hotspots: `_get_keys` (CC 10, nesting 4, 30 lines), `_load` (CC 8, 31 lines), `_verify_signature` (CC 7), `sign` (34 lines), `verify` (28 lines). Hardens compact JWS parsing to require exactly 3 dot-separated segments, normalizes string `algorithms` to a single-element collection (preventing substring matching via `alg not in algorithms`), validates pre-constructed `Key` algorithm alignment, wraps `JWKError` cleanly as `JWSError`, and handles heterogeneous JWKS sets without aborting on the first incompatible `kty`.
  5. `jwt` (`jose/jwt.py`, 512 LOC) — JWT encoding, decoding, and RFC 7519 claims validation (`encode`, `decode`, `get_unverified_header`, `get_unverified_headers`, `get_unverified_claims`). KP0 hotspots: `_validate_claims` (CC 15, 38 lines), `decode` (119 lines), `encode` (40 lines), `_validate_aud` (34 lines), `_validate_at_hash` (33 lines), `_validate_nbf` (28 lines), `_validate_exp` (28 lines). Eliminates in-place mutation of caller `claims` and `options` dicts, catches `TypeError` and rejects `bool` in numeric date claims (`iat`/`nbf`/`exp`), uses `hmac.compare_digest` for `at_hash`, and guards missing `"alg"` when `verify_signature=False` and unknown `ALGORITHMS.HASHES` lookups.
  6. `jwe` (`jose/jwe.py`, 619 LOC) — JWE compact encryption and decryption (`encrypt`, `decrypt`, `get_unverified_header`). KP0 hotspots: `decrypt` (CC 12, 137 lines), `_jwe_compact_deserialize` (CC 9, 72 lines), `_get_random_cek_bytes_for_enc` (CC 6, nesting 5), `encrypt` (44 lines), `_decrypt_and_auth` (36 lines), `_encrypt_and_auth` (35 lines), `_jwe_compact_serialize` (30 lines), plus KP0 `INLINE_BRANCH_FORBIDDEN` (`ast.IfExp`) at line 196. **Fixes critical Encrypt-then-MAC / PKCS#7 padding oracle vulnerability** in `_decrypt_and_auth` by verifying `auth_tag` with `hmac.compare_digest` *before* calling `encryption_key.decrypt(...)`, enforces strict 5-segment compact JWE parsing, wraps `zlib.error` in `_decompress` as `JWEError`, and preserves the 250 KiB `JWE_SIZE_LIMIT` CVE-2024-33664 guard.
- **Preserve (9 files):**
  - `jose/__init__.py` (10 LOC) — version metadata and 4 exception re-exports.
  - `jose/exceptions.py` (59 LOC) — pure exception hierarchy, 0 functions, 0 risk.
  - `jose/constants.py` (100 LOC) — `Algorithms`, `ALGORITHMS`, `Zips`, `ZIPS`, `JWE_SIZE_LIMIT`; preserved to avoid global constant drift across preserved fallback backends.
  - `jose/utils.py` (165 LOC) — clean metrics (max CC 4, max nesting 2, max lines 21); preserved to keep `base64url_decode` / `long_to_bytes` compatibility intact while reconstructed callers enforce strict segment/input validation.
  - `jose/backends/__init__.py` (26 LOC) — thin backend-selection fallback shim (`cryptography` -> `rsa`/`ecdsa`/`native`).
  - `jose/backends/base.py` (89 LOC) — abstract `Key` interface and `DIRKey` (max CC 1, nesting 0).
  - `jose/backends/_asn1.py` (84 LOC) — pyasn1 PKCS#1/PKCS#8 DER helpers used only by legacy `rsa_backend.py` (max CC 2, nesting 1).
  - `jose/backends/ecdsa_backend.py` (150 LOC) — legacy pure-Python `ecdsa` fallback backend (unused when `cryptography` is installed).
  - `jose/backends/rsa_backend.py` (283 LOC) — legacy pure-Python `rsa` fallback backend (unused when `cryptography` is installed; contains intentional import-time `ALGORITHMS.SUPPORTED.remove(ALGORITHMS.RSA_OAEP)` compatibility behavior).

## Key Security & Structural Risks Identified (KP1a)

1. **JWE Decrypt-Before-Authenticate PKCS#7 Padding Oracle & Timing Side-Channel (`jose/jwe.py:237-249`):**
   - For AES-CBC-HMAC (`A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`), `_decrypt_and_auth` invokes `encryption_key.decrypt(cipher_text, iv, aad, auth_tag)` (line 246) *before* checking `auth_tag != auth_tag_check` (line 247). Invalid PKCS#7 padding raises `JWEError(ValueError("Invalid padding bytes."))` from `CryptographyAESKey.decrypt` (`jose/backends/cryptography_backend.py:495-498`) instead of `JWEError("Invalid JWE Auth Tag")`, exposing a classic padding oracle.
   - Line 247 compares `auth_tag != auth_tag_check` using non-constant-time inequality instead of `hmac.compare_digest`.
2. **JWS/JWT Algorithm Confusion & `algorithms` Enforcement Weaknesses (`jose/jws.py:209-268`, `jose/jwt.py:66,158,163`):**
   - `jwt.decode` defaults `algorithms=None` (`jose/jwt.py:66`), and `jws._verify_signature` skips allowlist enforcement whenever `algorithms is None` (`jose/jws.py:258`), trusting the unverified header's `alg`.
   - When callers pass a single algorithm string (e.g. `algorithms="HS256"`, as documented in `jose/jwt.py:127` and `jose/jws.py:69`), `alg not in algorithms` performs a substring check rather than exact set membership.
   - Pre-constructed `Key` instances passed to `_sig_matches_keys` (`jose/jws.py:211-214`) bypass `jwk.construct(key, alg)` without verifying that the key's algorithm matches the token header `alg`.
   - `_sig_matches_keys` (`jose/jws.py:211-212`) calls `jwk.construct(key, alg)` outside the `try/except`, so a heterogeneous JWKS (e.g., mixed RSA/EC keys) aborts on the first mismatched `kty` and leaks `JWKError` uncaught past `except JWSError` in `jwt.decode` (`jose/jwt.py:159`).
   - `jws._load` (`jose/jws.py:180-181`) uses `rsplit(b".", 1)` + `split(b".", 1)` and `jwe._jwe_compact_deserialize` (`jose/jwe.py:279-281`) uses `split(b".", 4)`, failing to reject tokens with extra dot-separated segments (which `base64.urlsafe_b64decode` silently ignores).
3. **Key-Construction Type Confusion & Missing Validation (`jose/backends/cryptography_backend.py`, `jose/backends/native.py`, `jose/jwk.py`):**
   - `CryptographyECKey.__init__` (`cryptography_backend.py:51`) and `CryptographyRSAKey.__init__` (`cryptography_backend.py:232`) use loose `hasattr(key, "public_bytes")` / `hasattr(key, "public_numbers")` checks that do not distinguish RSA key objects from EC key objects.
   - `CryptographyECKey._process_jwk` (`cryptography_backend.py:90-97`) accepts any `crv` regardless of `algorithm` (`ES256`/`ES384`/`ES512`) and raises raw `KeyError` on unknown `crv`.
   - `CryptographyRSAKey._process_jwk` (`cryptography_backend.py:263-264`) uses `jwk_dict.get("e", 256)` — when `"e"` is missing, `base64_to_long(256)` decodes `bytes(256)` (256 null bytes) to `0`, and missing `"n"` raises `TypeError`.
   - `HMACKey._process_jwk` (`native.py:51-55`) and `CryptographyHMACKey._process_jwk` (`cryptography_backend.py:555-559`) raise raw `AttributeError` when `"k"` is missing and raw `binascii.Error` on malformed base64; neither guards against empty/zero-length HMAC keys (`""` / `b""`).
   - `jwk.construct` (`jose/jwk.py:70-71`) ignores `key_data["alg"]` whenever `algorithm` is explicitly passed, permitting JWK/header algorithm mismatches.
4. **JWT Claims & Error-Handling Bugs (`jose/jwt.py`):**
   - `_validate_iat` (`jwt.py:269`), `_validate_nbf` (`jwt.py:293`), and `_validate_exp` (`jwt.py:323`) call `int(claims[...])` catching only `ValueError` — JSON `null`/`list`/`dict` raise uncaught `TypeError`, and JSON booleans (`True`/`False`) silently pass as `1`/`0`.
   - `jwt.encode` (`jwt.py:55-61`) mutates the caller's `claims` dict in-place; `_validate_claims` (`jwt.py:485`) mutates `options` in-place.
   - `_validate_at_hash` (`jwt.py:471`) uses non-constant-time `!=` instead of `hmac.compare_digest`, and `ALGORITHMS.HASHES[algorithm]` (`jwt.py:61,466`) raises raw `KeyError` on unknown algorithms.
   - `jwt.decode` (`jwt.py:163`) indexes `jws.get_unverified_header(token)["alg"]` directly, raising uncaught `KeyError` if `verify_signature=False` and `"alg"` is absent.
5. **Preserved Legacy Backend Findings (Noted for KP1b):**
   - `jose/backends/rsa_backend.py:210`: `pyrsa.verify(msg, sig, self._prepared_key)` returns the hash algorithm name used in the signature, but `RSAKey.verify` never checks that it matches `self.hash_alg` (hash-downgrade risk when `cryptography` is not installed).
   - `jose/backends/ecdsa_backend.py:76-96`: `_process_jwk` checks `"crv"` is present but ignores its value, using `self.curve` from `algorithm` instead.

## KP1b Review Trade-offs for Maintainer + Human Decision

- **Legacy fallback backends (`rsa_backend.py`, `ecdsa_backend.py` — `preserve` vs `reconstruct`):** Preserved in KP1a because `cryptography_backend` is the default active backend whenever `cryptography` is installed, and `rsa_backend.py` has intentional module-level side effects (`ALGORITHMS.SUPPORTED.remove(ALGORITHMS.RSA_OAEP)`) plus external `rsa`/`pyasn1` dependencies. Reviewers at KP1b may pull `rsa_backend.py` into scope if pure-Python fallback deployments require fixing the `pyrsa.verify` hash-algorithm check (line 210) and `RSAKey.__init__` complexity (CC 13, nesting 6).
- **Backward compatibility of `jwt.decode(..., algorithms=None)` and empty HMAC keys:** Existing `python-jose` callers and upstream tests may invoke `jwt.decode(token, key)` with `algorithms=None` or test short/empty HMAC secrets. In KP1a, `jws` and `jwt` preserve upstream `algorithms=None` compatibility when `verify=False` or when explicitly tested, while normalizing string `algorithms` to exact single-element sets and failing closed on malformed/conflicting inputs; KP1b should confirm whether strict non-empty `algorithms` enforcement or minimum HMAC key length should be opt-in or mandatory against the KP0 surface test suite.

```toml
[map_meta]
version = "0.4.3"
legacy_fp = ""
surface_tests_fp = ""
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = false
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = ["jose", "cryptography"]
require_load_purity = true

[tier_policy]
tiers = ["core", "adapter"]

[tier_policy.allowed_deps]
core = ["core"]
adapter = ["core", "adapter"]

[tier_policy.unit_exceptions]

# --- Repo Cut Plan (all 15 Python files under jose/) ---

[repo_cut.pkg_init]
path = "jose/__init__.py"
cut_scope = "preserve"
subsystem = "facade"
compat_verdict = "KEEP_COMPAT"
rationale = "10-line package metadata and exception re-export facade with zero logic or risk."

[repo_cut.constants]
path = "jose/constants.py"
cut_scope = "preserve"
subsystem = "constants"
compat_verdict = "KEEP_COMPAT"
rationale = "100-line algorithm/zip constant tables and JWE_SIZE_LIMIT shared by all backends; preserved to avoid cross-backend constant drift."

[repo_cut.exceptions]
path = "jose/exceptions.py"
cut_scope = "preserve"
subsystem = "exceptions"
compat_verdict = "KEEP_COMPAT"
rationale = "59-line pure exception class hierarchy with 0 functions and 0 risk."

[repo_cut.utils]
path = "jose/utils.py"
cut_scope = "preserve"
subsystem = "utils"
compat_verdict = "KEEP_COMPAT"
rationale = "165-line encoding/PEM/SSH helper module with clean metrics (max CC 4, nesting 2, 21 lines); preserved for full backward compatibility."

[repo_cut.backends_init]
path = "jose/backends/__init__.py"
cut_scope = "preserve"
subsystem = "backend_dispatch"
compat_verdict = "KEEP_COMPAT"
rationale = "26-line backend selection fallback shim selecting cryptography_backend over rsa/ecdsa/native."

[repo_cut.backends_base]
path = "jose/backends/base.py"
cut_scope = "preserve"
subsystem = "backend_interface"
compat_verdict = "KEEP_COMPAT"
rationale = "89-line abstract Key interface and trivial DIRKey implementation (max CC 1, nesting 0)."

[repo_cut.backends_asn1]
path = "jose/backends/_asn1.py"
cut_scope = "preserve"
subsystem = "legacy_backend"
compat_verdict = "KEEP_COMPAT"
rationale = "84-line pyasn1 PKCS1/PKCS8 conversion helper used only by preserved legacy rsa_backend.py (max CC 2, nesting 1)."

[repo_cut.backends_ecdsa]
path = "jose/backends/ecdsa_backend.py"
cut_scope = "preserve"
subsystem = "legacy_backend"
compat_verdict = "KEEP_COMPAT"
rationale = "150-line legacy pure-Python ecdsa fallback backend; inactive when cryptography_backend is installed."

[repo_cut.backends_rsa]
path = "jose/backends/rsa_backend.py"
cut_scope = "preserve"
subsystem = "legacy_backend"
compat_verdict = "KEEP_COMPAT"
rationale = "283-line legacy pure-Python rsa fallback backend with intentional import-time ALGORITHMS.SUPPORTED mutation; inactive when cryptography_backend is installed."

[repo_cut.native]
path = "jose/backends/native.py"
cut_scope = "reconstruct"
subsystem = "crypto_core"
compat_verdict = "KEEP_COMPAT"
rationale = "Always-imported get_random_bytes provider and stdlib HMACKey; KP0 DISALLOWED_META_IMPORT ('os') and HMACKey.__init__ CC 8 hotspot plus unguarded JWK 'k' decoding."

[repo_cut.cryptography_backend]
path = "jose/backends/cryptography_backend.py"
cut_scope = "reconstruct"
subsystem = "crypto_core"
compat_verdict = "KEEP_COMPAT"
rationale = "Primary production crypto backend with 4 major complexity hotspots (CC 13/11/10/8, nesting 5) and key-construction bugs (RSA/EC hasattr confusion, EC crv mismatch, RSA JWK default e=256 bug, HMAC JWK 'k' crash)."

[repo_cut.jwk]
path = "jose/jwk.py"
cut_scope = "reconstruct"
subsystem = "key_factory"
compat_verdict = "KEEP_COMPAT"
rationale = "Central key factory boundary with get_key complexity hotspot (CC 7, nesting 6) and missing JWK 'alg' consistency enforcement."

[repo_cut.jws]
path = "jose/jws.py"
cut_scope = "reconstruct"
subsystem = "jws_protocol"
compat_verdict = "KEEP_COMPAT"
rationale = "Core JWS signing and verification boundary; hotspots _get_keys (CC 10, nesting 4), _load (CC 8), _verify_signature (CC 7), substring algorithms matching, loose 4+ segment acceptance, and Key/JWKS error handling."

[repo_cut.jwt]
path = "jose/jwt.py"
cut_scope = "reconstruct"
subsystem = "jwt_protocol"
compat_verdict = "KEEP_COMPAT"
rationale = "Primary JWT decode/claims validation boundary; hotspots _validate_claims (CC 15) and decode (119 lines), in-place dict mutation, uncaught TypeError/bool acceptance in numeric date claims, and non-constant-time at_hash check."

[repo_cut.jwe]
path = "jose/jwe.py"
cut_scope = "reconstruct"
subsystem = "jwe_protocol"
compat_verdict = "KEEP_COMPAT"
rationale = "JWE encryption/decryption boundary with decrypt-before-authenticate PKCS#7 padding oracle and non-constant-time tag check in _decrypt_and_auth, KP0 INLINE_BRANCH_FORBIDDEN at line 196, and hotspots decrypt (CC 12, 137 lines) and _jwe_compact_deserialize (CC 9, 72 lines)."

[repo_cut.preserve_hashes]
"jose/__init__.py" = "c7cbd607476b06a89fc589edfa5a209dbad1b8a6fa5f7a91c40779974e77803c"
"jose/backends/__init__.py" = "91a0ec3795e4b657c0f05ff7d3ad0f79775a2f804d76fa144f33cb0233ffbffb"
"jose/backends/_asn1.py" = "d82aa7441ecba234eb354e1dd470bd040d96909bf38e33a8329fa07eb55c249"
"jose/backends/base.py" = "d24ba9a2c29f8b1011d96dde9cab9876a119a551b9e8e0ce40311d82afe99afb"
"jose/backends/ecdsa_backend.py" = "3913917a9229212f43e2ce95b668658b919957d923dc2263dbf32fd0044a1aa1"
"jose/backends/rsa_backend.py" = "fad89017f1b6bf5e9ae4f2c22e3115c12a1869e072de1f938fa28a9ad62502e6"
"jose/constants.py" = "b4f64ba3aa08f267acc455ce0a2ba513ef86700356d55dfbc243b47f5bd5bea6"
"jose/exceptions.py" = "2bfb9e141b264f0432484d02534f6232d84e01d3da4d0fc7bf3473f65613d65b"
"jose/utils.py" = "dd1e8456210fc1cd8dade3b59e352c69bf6b1ca9dce9fcdf449996a3d7f863dd"

# --- Public Surface Coverage (all 54 KP0 exports from public_inventory.json) ---

[surface.algorithms]
surface_id = "Algorithms"
kind = "public_api"
entrypoint = "Algorithms"
description = "Preserved algorithm constant container class in jose.constants."
keep_verdict = "KEEP_COMPAT"

[surface.cryptography_aes_key]
surface_id = "CryptographyAESKey"
kind = "public_api"
entrypoint = "CryptographyAESKey"
description = "Reconstructed AES-GCM/CBC/KW key class in jose.backends.cryptography_backend."
keep_verdict = "KEEP_COMPAT"

[surface.cryptography_ec_key]
surface_id = "CryptographyECKey"
kind = "public_api"
entrypoint = "CryptographyECKey"
description = "Reconstructed ECDSA key class in jose.backends.cryptography_backend."
keep_verdict = "KEEP_COMPAT"

[surface.cryptography_hmac_key]
surface_id = "CryptographyHMACKey"
kind = "public_api"
entrypoint = "CryptographyHMACKey"
description = "Reconstructed HMAC key class in jose.backends.cryptography_backend."
keep_verdict = "KEEP_COMPAT"

[surface.cryptography_rsa_key]
surface_id = "CryptographyRSAKey"
kind = "public_api"
entrypoint = "CryptographyRSAKey"
description = "Reconstructed RSA signing/wrapping key class in jose.backends.cryptography_backend."
keep_verdict = "KEEP_COMPAT"

[surface.dir_key]
surface_id = "DIRKey"
kind = "public_api"
entrypoint = "DIRKey"
description = "Preserved direct-encryption key wrapper in jose.backends.base."
keep_verdict = "KEEP_COMPAT"

[surface.ecdsa_ec_key]
surface_id = "ECDSAECKey"
kind = "public_api"
entrypoint = "ECDSAECKey"
description = "Preserved pure-Python ecdsa key class in jose.backends.ecdsa_backend."
keep_verdict = "KEEP_COMPAT"

[surface.expired_signature_error]
surface_id = "ExpiredSignatureError"
kind = "public_api"
entrypoint = "ExpiredSignatureError"
description = "Preserved expired-token exception class in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.hmac_key]
surface_id = "HMACKey"
kind = "public_api"
entrypoint = "HMACKey"
description = "Reconstructed stdlib HMAC key class in jose.backends.native."
keep_verdict = "KEEP_COMPAT"

[surface.jose_error]
surface_id = "JOSEError"
kind = "public_api"
entrypoint = "JOSEError"
description = "Preserved base exception class in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jwe_algorithm_unsupported_error]
surface_id = "JWEAlgorithmUnsupportedError"
kind = "public_api"
entrypoint = "JWEAlgorithmUnsupportedError"
description = "Preserved unsupported-JWE-algorithm exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jwe_error]
surface_id = "JWEError"
kind = "public_api"
entrypoint = "JWEError"
description = "Preserved base JWE exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jwe_invalid_auth]
surface_id = "JWEInvalidAuth"
kind = "public_api"
entrypoint = "JWEInvalidAuth"
description = "Preserved JWE auth-tag failure exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jwe_parse_error]
surface_id = "JWEParseError"
kind = "public_api"
entrypoint = "JWEParseError"
description = "Preserved JWE parse failure exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jwk_error]
surface_id = "JWKError"
kind = "public_api"
entrypoint = "JWKError"
description = "Preserved JWK exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jws_algorithm_error]
surface_id = "JWSAlgorithmError"
kind = "public_api"
entrypoint = "JWSAlgorithmError"
description = "Preserved JWS algorithm exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jws_error]
surface_id = "JWSError"
kind = "public_api"
entrypoint = "JWSError"
description = "Preserved base JWS exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jws_signature_error]
surface_id = "JWSSignatureError"
kind = "public_api"
entrypoint = "JWSSignatureError"
description = "Preserved JWS signature failure exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jwt_claims_error]
surface_id = "JWTClaimsError"
kind = "public_api"
entrypoint = "JWTClaimsError"
description = "Preserved JWT claims validation exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.jwt_error]
surface_id = "JWTError"
kind = "public_api"
entrypoint = "JWTError"
description = "Preserved base JWT exception in jose.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.key]
surface_id = "Key"
kind = "public_api"
entrypoint = "Key"
description = "Preserved abstract Key base class in jose.backends.base."
keep_verdict = "KEEP_COMPAT"

[surface.pkcs8_private_key]
surface_id = "PKCS8PrivateKey"
kind = "public_api"
entrypoint = "PKCS8PrivateKey"
description = "Preserved pyasn1 PKCS#8 private key structure in jose.backends._asn1."
keep_verdict = "KEEP_COMPAT"

[surface.public_key_info]
surface_id = "PublicKeyInfo"
kind = "public_api"
entrypoint = "PublicKeyInfo"
description = "Preserved pyasn1 SubjectPublicKeyInfo structure in jose.backends._asn1."
keep_verdict = "KEEP_COMPAT"

[surface.rsa_key]
surface_id = "RSAKey"
kind = "public_api"
entrypoint = "RSAKey"
description = "Preserved pure-Python RSA key class in jose.backends.rsa_backend."
keep_verdict = "KEEP_COMPAT"

[surface.rsa_algorithm_identifier]
surface_id = "RsaAlgorithmIdentifier"
kind = "public_api"
entrypoint = "RsaAlgorithmIdentifier"
description = "Preserved pyasn1 RSA algorithm identifier structure in jose.backends._asn1."
keep_verdict = "KEEP_COMPAT"

[surface.zips]
surface_id = "Zips"
kind = "public_api"
entrypoint = "Zips"
description = "Preserved compression algorithm constants in jose.constants."
keep_verdict = "KEEP_COMPAT"

[surface.base64_to_long]
surface_id = "base64_to_long"
kind = "public_api"
entrypoint = "base64_to_long"
description = "Preserved base64url-to-int decoder in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.base64url_decode]
surface_id = "base64url_decode"
kind = "public_api"
entrypoint = "base64url_decode"
description = "Preserved base64url decoder in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.base64url_encode]
surface_id = "base64url_encode"
kind = "public_api"
entrypoint = "base64url_encode"
description = "Preserved base64url encoder in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.calculate_at_hash]
surface_id = "calculate_at_hash"
kind = "public_api"
entrypoint = "calculate_at_hash"
description = "Preserved OIDC at_hash helper in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.construct]
surface_id = "construct"
kind = "public_api"
entrypoint = "construct"
description = "Reconstructed JWK/key constructor entrypoint in jose.jwk."
keep_verdict = "KEEP_COMPAT"

[surface.decode]
surface_id = "decode"
kind = "public_api"
entrypoint = "decode"
description = "Reconstructed JWT verification and claims validation entrypoint in jose.jwt."
keep_verdict = "KEEP_COMPAT"

[surface.decrypt]
surface_id = "decrypt"
kind = "public_api"
entrypoint = "decrypt"
description = "Reconstructed JWE compact decryption entrypoint in jose.jwe."
keep_verdict = "KEEP_COMPAT"

[surface.encode]
surface_id = "encode"
kind = "public_api"
entrypoint = "encode"
description = "Reconstructed JWT signing entrypoint in jose.jwt."
keep_verdict = "KEEP_COMPAT"

[surface.encrypt]
surface_id = "encrypt"
kind = "public_api"
entrypoint = "encrypt"
description = "Reconstructed JWE compact encryption entrypoint in jose.jwe."
keep_verdict = "KEEP_COMPAT"

[surface.ensure_binary]
surface_id = "ensure_binary"
kind = "public_api"
entrypoint = "ensure_binary"
description = "Preserved str/bytes coercion helper in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.get_key]
surface_id = "get_key"
kind = "public_api"
entrypoint = "get_key"
description = "Reconstructed algorithm-to-Key-class resolver in jose.jwk."
keep_verdict = "KEEP_COMPAT"

[surface.get_random_bytes]
surface_id = "get_random_bytes"
kind = "public_api"
entrypoint = "get_random_bytes"
description = "Reconstructed CSPRNG byte generator in jose.backends.native."
keep_verdict = "KEEP_COMPAT"

[surface.get_unverified_claims]
surface_id = "get_unverified_claims"
kind = "public_api"
entrypoint = "get_unverified_claims"
description = "Reconstructed unverified claims extractors in jose.jws and jose.jwt."
keep_verdict = "KEEP_COMPAT"

[surface.get_unverified_header]
surface_id = "get_unverified_header"
kind = "public_api"
entrypoint = "get_unverified_header"
description = "Reconstructed unverified header extractors in jose.jws, jose.jwt, and jose.jwe."
keep_verdict = "KEEP_COMPAT"

[surface.get_unverified_headers]
surface_id = "get_unverified_headers"
kind = "public_api"
entrypoint = "get_unverified_headers"
description = "Reconstructed unverified headers aliases in jose.jws and jose.jwt."
keep_verdict = "KEEP_COMPAT"

[surface.int_arr_to_long]
surface_id = "int_arr_to_long"
kind = "public_api"
entrypoint = "int_arr_to_long"
description = "Preserved byte-array-to-int helper in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.is_pem_format]
surface_id = "is_pem_format"
kind = "public_api"
entrypoint = "is_pem_format"
description = "Preserved PEM header detector in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.is_ssh_key]
surface_id = "is_ssh_key"
kind = "public_api"
entrypoint = "is_ssh_key"
description = "Preserved OpenSSH key detector in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.long_to_base64]
surface_id = "long_to_base64"
kind = "public_api"
entrypoint = "long_to_base64"
description = "Preserved int-to-base64url encoder in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.pem_to_spki]
surface_id = "pem_to_spki"
kind = "public_api"
entrypoint = "pem_to_spki"
description = "Preserved RSA PEM-to-SPKI helper in jose.backends.rsa_backend."
keep_verdict = "KEEP_COMPAT"

[surface.register_key]
surface_id = "register_key"
kind = "public_api"
entrypoint = "register_key"
description = "Reconstructed custom Key-class registration helper in jose.jwk."
keep_verdict = "KEEP_COMPAT"

[surface.rsa_private_key_pkcs1_to_pkcs8]
surface_id = "rsa_private_key_pkcs1_to_pkcs8"
kind = "public_api"
entrypoint = "rsa_private_key_pkcs1_to_pkcs8"
description = "Preserved PKCS#1-to-PKCS#8 RSA private key converter in jose.backends._asn1."
keep_verdict = "KEEP_COMPAT"

[surface.rsa_private_key_pkcs8_to_pkcs1]
surface_id = "rsa_private_key_pkcs8_to_pkcs1"
kind = "public_api"
entrypoint = "rsa_private_key_pkcs8_to_pkcs1"
description = "Preserved PKCS#8-to-PKCS#1 RSA private key converter in jose.backends._asn1."
keep_verdict = "KEEP_COMPAT"

[surface.rsa_public_key_pkcs1_to_pkcs8]
surface_id = "rsa_public_key_pkcs1_to_pkcs8"
kind = "public_api"
entrypoint = "rsa_public_key_pkcs1_to_pkcs8"
description = "Preserved PKCS#1-to-PKCS#8 RSA public key converter in jose.backends._asn1."
keep_verdict = "KEEP_COMPAT"

[surface.rsa_public_key_pkcs8_to_pkcs1]
surface_id = "rsa_public_key_pkcs8_to_pkcs1"
kind = "public_api"
entrypoint = "rsa_public_key_pkcs8_to_pkcs1"
description = "Preserved PKCS#8-to-PKCS#1 RSA public key converter in jose.backends._asn1."
keep_verdict = "KEEP_COMPAT"

[surface.sign]
surface_id = "sign"
kind = "public_api"
entrypoint = "sign"
description = "Reconstructed JWS signing entrypoint in jose.jws."
keep_verdict = "KEEP_COMPAT"

[surface.timedelta_total_seconds]
surface_id = "timedelta_total_seconds"
kind = "public_api"
entrypoint = "timedelta_total_seconds"
description = "Preserved timedelta-to-seconds helper in jose.utils."
keep_verdict = "KEEP_COMPAT"

[surface.verify]
surface_id = "verify"
kind = "public_api"
entrypoint = "verify"
description = "Reconstructed JWS verification entrypoint in jose.jws."
keep_verdict = "KEEP_COMPAT"

# --- Reconstructed Units (6 surgical units) ---

[unit.native]
unit_id = "native"
order = 1
file = "jose/backends/native.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = ["os"]
responsibility = "Provide CSPRNG byte generation via os.urandom and stdlib HMAC signing/verification with strict key-type and asymmetric-key confusion guards."
invariants = [
  "Keep get_random_bytes(num_bytes) delegating to os.urandom(num_bytes) and returning bytes.",
  "Reject algorithms not in ALGORITHMS.HMAC with JWKError, and reject non-dict/str/bytes keys with JWKError.",
  "Reject PEM-formatted and SSH-formatted asymmetric keys in HMACKey.__init__ with JWKError to prevent HMAC/asymmetric algorithm confusion (CVE-2024-33663).",
  "In HMACKey._process_jwk, validate kty == 'oct', require 'k' to be a str or bytes, and catch base64/decoding errors as JWKError instead of leaking AttributeError or binascii.Error.",
  "Use hmac.compare_digest in HMACKey.verify and keep exact HMACKey.to_dict() output schema.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def get_random_bytes(num_bytes):",
  "class HMACKey(Key):",
]

[unit.cryptography_backend]
unit_id = "cryptography_backend"
order = 2
file = "jose/backends/cryptography_backend.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["native"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Implement cryptography-backed EC, RSA, AES, and HMAC Key classes with strict key-type validation, curve/algorithm alignment, and safe JWK/PEM parsing."
invariants = [
  "Decompose all four Key __init__ methods and _process_jwk/to_dict/decrypt helpers to meet CC <= 6, nesting <= 3, lines <= 25 with strict load purity.",
  "In CryptographyECKey.__init__ and CryptographyRSAKey.__init__, verify pre-loaded cryptography key objects with isinstance checks (ec.EllipticCurvePublicKey/PrivateKey vs rsa.RSAPublicKey/PrivateKey) rather than ambiguous hasattr duck-typing.",
  "In CryptographyECKey._process_jwk, validate 'crv' is a supported curve and raise JWKError (not raw KeyError) on unknown curves or curve/algorithm mismatches.",
  "In CryptographyRSAKey._process_jwk, require 'n' and 'e' to be present valid base64url strings (removing the buggy jwk_dict.get('e', 256) fallback) and raise JWKError on missing or malformed JWK parameters.",
  "In CryptographyAESKey.decrypt, require non-None 16-byte authentication tag for GCM mode and raise JWEError('Invalid JWE Auth Tag') on InvalidTag.",
  "In CryptographyHMACKey, reject PEM/SSH asymmetric keys with JWKError and validate JWK 'kty' == 'oct' and string/bytes 'k' (raising JWKError instead of AttributeError or binascii.Error).",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class CryptographyECKey(Key):",
  "class CryptographyRSAKey(Key):",
  "class CryptographyAESKey(Key):",
  "class CryptographyHMACKey(Key):",
]

[unit.jwk]
unit_id = "jwk"
order = 3
file = "jose/jwk.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["native", "cryptography_backend"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Resolve algorithm names to Key classes, register custom Key implementations, and construct validated Key instances from raw keys or JWK dicts."
invariants = [
  "Replace the 6-deep elif chain in get_key() with clean lookup helpers (CC <= 6, nesting <= 3) while preserving dynamic backend resolution for HMAC, RSA, EC, AES, DIR, and custom ALGORITHMS.KEYS entries.",
  "Never return a Key class for algorithm == 'none' unless explicitly registered in ALGORITHMS.KEYS.",
  "In register_key(), reject non-Key subclasses with TypeError and register into both ALGORITHMS.KEYS and ALGORITHMS.SUPPORTED.",
  "In construct(), pull 'alg' from dict key_data when algorithm is omitted, reject missing/unknown algorithms with JWKError, and reject dict key_data whose explicit 'alg' contradicts the requested algorithm.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def get_key(algorithm):",
  "def register_key(algorithm, key_class):",
  "def construct(key_data, algorithm=None):",
]

[unit.jws]
unit_id = "jws"
order = 4
file = "jose/jws.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["jwk"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Encode, sign, parse, and verify JWS compact serialization tokens with strict segment validation, algorithm allowlist enforcement, and safe JWKS key matching."
invariants = [
  "Enforce exact 3-segment compact JWS parsing in _load() (split on b'.' must yield exactly 3 segments) and raise JWSError on malformed segment counts, invalid base64 padding, or non-object JSON headers.",
  "Normalize a string algorithms argument in _verify_signature() into a single-element tuple so 'alg not in algorithms' never performs unsafe substring matching.",
  "In _sig_matches_keys(), when a pre-constructed Key instance is supplied, verify its configured algorithm is compatible with the token header alg; when iterating a JWKS or key sequence, skip keys that fail jwk.construct with JWKError instead of aborting before checking remaining keys.",
  "Catch JWKError in _verify_signature() and convert to JWSError so invalid/unsupported algorithms (including 'none') never leak uncaught JWKError past jws.verify().",
  "Preserve all 5 public JWS function signatures and exact exception types (JWSError, JWSSignatureError).",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def sign(payload, key, headers=None, algorithm=ALGORITHMS.HS256):",
  "def verify(token, key, algorithms, verify=True):",
  "def get_unverified_header(token):",
  "def get_unverified_headers(token):",
  "def get_unverified_claims(token):",
]

[unit.jwt]
unit_id = "jwt"
order = 5
file = "jose/jwt.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["jws"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Encode and decode JWTs over JWS and validate RFC 7519 registered claims (iat, nbf, exp, aud, iss, sub, jti, at_hash) without mutating caller inputs."
invariants = [
  "Decompose encode(), decode(), and _validate_claims() into small helpers (CC <= 6, nesting <= 3, lines <= 25) without mutating caller-supplied claims or options dicts in place.",
  "In _validate_iat, _validate_nbf, and _validate_exp, reject bool values and catch both ValueError and TypeError to raise JWTClaimsError instead of leaking TypeError.",
  "In _validate_at_hash, compare expected and actual at_hash with hmac.compare_digest and raise JWTClaimsError (not raw KeyError) if algorithm is absent from ALGORITHMS.HASHES.",
  "In decode(), safely read header.get('alg') so verify_signature=False does not raise uncaught KeyError when 'alg' is absent from the header.",
  "Preserve all 5 public JWT function signatures, default options dict keys, and exception contracts (JWTError, ExpiredSignatureError, JWTClaimsError).",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def encode(claims, key, algorithm=ALGORITHMS.HS256, headers=None, access_token=None):",
  "def decode(token, key, algorithms=None, options=None, audience=None, issuer=None, subject=None, access_token=None):",
  "def get_unverified_header(token):",
  "def get_unverified_headers(token):",
  "def get_unverified_claims(token):",
]

[unit.jwe]
unit_id = "jwe"
order = 6
file = "jose/jwe.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["native", "jwk"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Encrypt and decrypt JWE compact serialization tokens with Encrypt-then-MAC verification, constant-time auth-tag comparison, and bounded decompression."
invariants = [
  "Fix the Decrypt-Before-Authenticate PKCS#7 padding oracle in _decrypt_and_auth(): for ALGORITHMS.HMAC_AUTH_TAG, compute expected auth_tag and verify with hmac.compare_digest BEFORE calling encryption_key.decrypt(), raising JWEError('Invalid JWE Auth Tag') immediately on mismatch.",
  "Enforce exact 5-segment compact JWE deserialization in _jwe_compact_deserialize() (split on b'.' must yield exactly 5 segments) and raise JWEParseError on malformed segments or non-object JSON headers.",
  "Eliminate the forbidden inline ternary expression (ast.IfExp) in decrypt() while preserving the JWE_SIZE_LIMIT (250 KiB) input and decompression bounds (CVE-2024-33664).",
  "Wrap zlib.error in _decompress() as JWEError and decompose decrypt(), _jwe_compact_deserialize(), encrypt(), and _get_random_cek_bytes_for_enc() to CC <= 6, nesting <= 3, lines <= 25.",
  "Preserve RFC 3218 timing-attack mitigation (random CEK substitution on key-unwrap failure) and all 3 public JWE function signatures.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def encrypt(plaintext, key, encryption=ALGORITHMS.A256GCM, algorithm=ALGORITHMS.DIR, zip=None, cty=None, kid=None):",
  "def decrypt(jwe_str, key):",
  "def get_unverified_header(jwe_str):",
]
```
