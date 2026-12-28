from __future__ import annotations

import json
import os
import tempfile
import unittest

from reharn.core import ir_core, map_core, verify_core
from reharn.units import local_receipts

_MINIMAL_MAP = """# Demo Map

```toml
[map_meta]
version = "0.6.0"
baseline_commit = "abc1234"
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = true
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = []
require_load_purity = true

[tier_policy]
tiers = ["core"]

[tier_policy.allowed_deps]
core = ["core"]

[tier_policy.unit_exceptions]

[ir_schema]
DemoRecord = "value:str"

[repo_cut.demo_unit]
path = "demo/demo_unit.py"
cut_scope = "reconstruct"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Demo unit."

[surface.demo_api]
surface_id = "demo_api"
kind = "public_api"
entrypoint = "demo.demo_unit"
description = "Demo API surface"
keep_verdict = "KEEP_COMPAT"

[unit.demo_unit]
unit_id = "demo_unit"
order = 1
file = "demo/demo_unit.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = []
responsibility = "Demo responsibility."
invariants = ["Pure stdlib."]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = ["def demo_fn(x: str) -> str:"]
```
"""

_DESIGN_MD = "# Demo Unit\n\ndef demo_fn(x: str) -> str:\n    return x\n"
_TEST_BLIND_PY = "import unittest\n\nclass TestDemo(unittest.TestCase):\n    pass\n"
_KP4_DIFF = "--- a/demo/demo_unit.py\n+++ b/demo/demo_unit.py\n+def demo_fn(x: str) -> str:\n+    return x\n"
_BASELINE_JSON = '{"lang": "python", "py_file_count": 1}\n'


def _write_file(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


def _write_key(path: str, key_bytes: bytes, mode: int = 0o600) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(key_bytes)
    os.chmod(path, mode)
    return path


def _make_report_json(
    scope: str,
    target_fps: list[list[str]],
    citations: list[list[str]],
    verdict: str = "PASS",
    auditor_family: str = "anthropic",
) -> str:
    return json.dumps(
        {
            "scope": scope,
            "verdict": verdict,
            "auditor_family": auditor_family,
            "target_fingerprints": target_fps,
            "findings": [],
            "citations": citations,
        },
        sort_keys=True,
    )


def _build_signed_entry(
    key_bytes: bytes,
    stage: str,
    scope_id: str,
    scope: str,
    raw_report: str,
    target_fps: list[list[str]],
    builder_family: str = "openai",
    auditor_family: str = "anthropic",
) -> dict[str, object]:
    expected_fp = ir_core.compute_fingerprint(raw_report.encode("utf-8"))
    sig = verify_core.compute_receipt_hmac(
        key_bytes,
        stage,
        scope_id,
        expected_fp,
        builder_family,
        auditor_family,
    )
    return {
        "auditor_family": auditor_family,
        "builder_family": builder_family,
        "custody_scheme": "hmac-sha256-v1",
        "expected_fp": expected_fp,
        "hmac_sha256": sig,
        "receipt_file": f"{stage}_{scope_id}.json",
        "scope": scope,
        "scope_id": scope_id,
        "stage": stage,
        "target_fingerprints": target_fps,
    }


def _setup_workspace(
    tmp_root: str,
    key_bytes: bytes,
    include_kp4: bool = True,
) -> dict[str, object]:
    legacy_root = os.path.join(tmp_root, "legacy")
    run_dir = os.path.join(tmp_root, "run")
    metadata_dir = os.path.join(run_dir, "metadata")
    receipts_dir = os.path.join(metadata_dir, "receipts")
    units_dir = os.path.join(run_dir, "units")
    map_path = os.path.join(run_dir, "structure_map.md")
    key_path = _write_key(os.path.join(tmp_root, "host_keys", "audit.key"), key_bytes)

    os.makedirs(legacy_root, exist_ok=True)
    _write_file(map_path, _MINIMAL_MAP)
    _write_file(os.path.join(metadata_dir, "surface_baseline.json"), _BASELINE_JSON)
    _write_file(os.path.join(units_dir, "demo_unit", "design.md"), _DESIGN_MD)
    _write_file(os.path.join(units_dir, "demo_unit", "test_blind.py"), _TEST_BLIND_PY)
    _write_file(os.path.join(metadata_dir, "kp4.diff"), _KP4_DIFF)

    _tp, _tier, _cut, surfaces, units = map_core.parse_structure_map(_MINIMAL_MAP)
    ir_defs = map_core.parse_ir_definitions(_MINIMAL_MAP)
    unit_slice = map_core.slice_unit_order(units, "demo_unit", ir_defs, surfaces)

    map_fp = ir_core.compute_fingerprint(_MINIMAL_MAP.encode("utf-8"))
    base_fp = ir_core.compute_fingerprint(_BASELINE_JSON.encode("utf-8"))
    design_fp = ir_core.compute_fingerprint(_DESIGN_MD.encode("utf-8"))
    test_fp = ir_core.compute_fingerprint(_TEST_BLIND_PY.encode("utf-8"))
    diff_fp = ir_core.compute_fingerprint(_KP4_DIFF.encode("utf-8"))

    kp1c_fps = [["structure_map.md", map_fp], ["surface_baseline.json", base_fp]]
    kp1c_raw = _make_report_json("KP1c_map", kp1c_fps, [["structure_map.md", "[unit.demo_unit]"]])
    _write_file(os.path.join(receipts_dir, "kp1c_map.json"), kp1c_raw)

    kp2b_fps = [["slice_fp", unit_slice.slice_fp], ["design_fp", design_fp], ["test_fp", test_fp]]
    kp2b_raw = _make_report_json("KP2b_unit", kp2b_fps, [["design.md", "def demo_fn"]])
    _write_file(os.path.join(receipts_dir, "kp2b_demo_unit.json"), kp2b_raw)

    index: dict[str, object] = {
        "kp1c:map": _build_signed_entry(key_bytes, "kp1c", "map", "KP1c_map", kp1c_raw, kp1c_fps),
        "kp2b:demo_unit": _build_signed_entry(
            key_bytes, "kp2b", "demo_unit", "KP2b_unit", kp2b_raw, kp2b_fps
        ),
    }

    if include_kp4:
        kp4_fps = [["structure_map.md", map_fp], ["kp4.diff", diff_fp]]
        kp4_raw = _make_report_json(
            "KP4_patch_security",
            kp4_fps,
            [["kp4.diff", "+def demo_fn(x: str) -> str:"]],
        )
        _write_file(os.path.join(receipts_dir, "kp4_kp4.json"), kp4_raw)
        index["kp4:kp4"] = _build_signed_entry(
            key_bytes, "kp4", "kp4", "KP4_patch_security", kp4_raw, kp4_fps
        )

    index_path = os.path.join(receipts_dir, "index.json")
    _write_file(index_path, json.dumps(index, indent=2, sort_keys=True) + "\n")

    return {
        "legacy_root": legacy_root,
        "run_dir": run_dir,
        "metadata_dir": metadata_dir,
        "receipts_dir": receipts_dir,
        "units_dir": units_dir,
        "map_path": map_path,
        "key_path": key_path,
        "index_path": index_path,
        "units": units,
        "surfaces": surfaces,
        "diff_fp": diff_fp,
    }


def _invoke(
    ws: dict[str, object],
    opts: tuple[tuple[str, str], ...],
    require_kp4: bool = False,
    live_diff_fp: str | None = None,
) -> tuple[tuple[ir_core.UncheckedItem, ...], tuple[ir_core.Finding, ...]]:
    return local_receipts.verify_stage_audit_receipts(
        legacy_root=str(ws["legacy_root"]),
        metadata_dir=str(ws["metadata_dir"]),
        map_path=str(ws["map_path"]),
        units_dir=str(ws["units_dir"]),
        opts=opts,
        units=ws["units"],  # type: ignore[arg-type]
        surfaces=ws["surfaces"],  # type: ignore[arg-type]
        required_units=ws["units"],  # type: ignore[arg-type]
        require_kp4=require_kp4,
        live_diff_fp=live_diff_fp,
    )


class TestLocalReceipts(unittest.TestCase):
    def test_valid_signed_kp1c_kp2b_and_kp4_receipts_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"A" * 40, include_kp4=True)
            opts = (("--audit-key", str(ws["key_path"])),)
            unchecked_kp3, findings_kp3 = _invoke(ws, opts, require_kp4=False)
            self.assertEqual(unchecked_kp3, ())
            self.assertEqual(findings_kp3, ())

            unchecked_kp4, findings_kp4 = _invoke(
                ws, opts, require_kp4=True, live_diff_fp=str(ws["diff_fp"])
            )
            self.assertEqual(unchecked_kp4, ())
            self.assertEqual(findings_kp4, ())

    def test_unsigned_receipt_rejected_missing_scheme_or_hmac(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"B" * 40, include_kp4=False)
            index_path = str(ws["index_path"])
            with open(index_path, "r", encoding="utf-8") as handle:
                index = json.loads(handle.read())
            index["kp1c:map"].pop("custody_scheme", None)
            index["kp2b:demo_unit"]["hmac_sha256"] = ""
            _write_file(index_path, json.dumps(index, indent=2, sort_keys=True) + "\n")

            opts = (("--audit-key", str(ws["key_path"])),)
            unchecked, findings = _invoke(ws, opts)
            self.assertEqual(unchecked, ())
            codes = [f.code for f in findings]
            self.assertEqual(codes, ["AUDIT_RECEIPT_UNSIGNED", "AUDIT_RECEIPT_UNSIGNED"])
            for item in findings:
                self.assertEqual(item.severity, "BLOCKING")

    def test_tampered_hmac_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"C" * 40, include_kp4=False)
            index_path = str(ws["index_path"])
            with open(index_path, "r", encoding="utf-8") as handle:
                index = json.loads(handle.read())
            index["kp2b:demo_unit"]["hmac_sha256"] = "0" * 64
            _write_file(index_path, json.dumps(index, indent=2, sort_keys=True) + "\n")

            opts = (("--audit-key", str(ws["key_path"])),)
            unchecked, findings = _invoke(ws, opts)
            self.assertEqual(unchecked, ())
            codes = {f.code for f in findings}
            self.assertIn("AUDIT_RECEIPT_SIGNATURE_INVALID", codes)

    def test_wrong_signing_key_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"D" * 40, include_kp4=False)
            other_key = _write_key(os.path.join(tmp, "host_keys", "other.key"), b"Z" * 40)
            opts = (("--audit-key", other_key),)
            unchecked, findings = _invoke(ws, opts)
            self.assertEqual(unchecked, ())
            codes = [f.code for f in findings]
            self.assertEqual(
                codes, ["AUDIT_RECEIPT_SIGNATURE_INVALID", "AUDIT_RECEIPT_SIGNATURE_INVALID"]
            )

    def test_tampered_receipt_bytes_rejected_as_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"E" * 40, include_kp4=False)
            receipt_file = os.path.join(str(ws["receipts_dir"]), "kp1c_map.json")
            _write_file(receipt_file, '{"tampered": true}\n')
            opts = (("--audit-key", str(ws["key_path"])),)
            unchecked, findings = _invoke(ws, opts)
            self.assertEqual(unchecked, ())
            codes = {f.code for f in findings}
            self.assertIn("AUDIT_RECEIPT_INVALID", codes)

    def test_post_audit_overlay_tampering_triggers_stale_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"F" * 40, include_kp4=True)
            opts = (("--audit-key", str(ws["key_path"])),)
            tampered_diff_fp = ir_core.compute_fingerprint(b"post-audit overlay edit")
            unchecked, findings = _invoke(
                ws, opts, require_kp4=True, live_diff_fp=tampered_diff_fp
            )
            self.assertEqual(unchecked, ())
            codes = {f.code for f in findings}
            self.assertIn("AUDIT_RECEIPT_STALE_DIFF", codes)
            for item in findings:
                if item.code == "AUDIT_RECEIPT_STALE_DIFF":
                    self.assertEqual(item.severity, "BLOCKING")

    def test_require_kp4_with_none_or_blank_live_diff_fp_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"G" * 40, include_kp4=True)
            opts = (("--audit-key", str(ws["key_path"])),)
            for bad_fp in (None, "", "   "):
                unchecked, findings = _invoke(
                    ws, opts, require_kp4=True, live_diff_fp=bad_fp
                )
                self.assertEqual(unchecked, ())
                codes = {f.code for f in findings}
                self.assertIn("AUDIT_RECEIPT_STALE_DIFF", codes)

    def test_audit_key_with_allow_unsandboxed_forbidden_even_with_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"H" * 40, include_kp4=False)
            opts_only = (
                ("--audit-key", str(ws["key_path"])),
                ("--allow-unsandboxed", "true"),
            )
            unchecked_a, findings_a = _invoke(ws, opts_only)
            self.assertEqual(unchecked_a, ())
            self.assertEqual(len(findings_a), 1)
            self.assertEqual(findings_a[0].code, "AUDIT_KEY_UNSANDBOXED_FORBIDDEN")
            self.assertEqual(findings_a[0].severity, "BLOCKING")

            opts_with_bypass = (
                ("--audit-key", str(ws["key_path"])),
                ("--allow-unsandboxed", "true"),
                ("--allow-unverified-receipts", "true"),
            )
            unchecked_b, findings_b = _invoke(ws, opts_with_bypass)
            self.assertEqual(unchecked_b, ())
            self.assertEqual(len(findings_b), 1)
            self.assertEqual(findings_b[0].code, "AUDIT_KEY_UNSANDBOXED_FORBIDDEN")
            self.assertEqual(findings_b[0].severity, "BLOCKING")

    def test_allow_unverified_receipts_returns_unchecked_item(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"I" * 40, include_kp4=False)
            opts = (("--allow-unverified-receipts", "true"),)
            unchecked, findings = _invoke(ws, opts)
            self.assertEqual(findings, ())
            self.assertEqual(len(unchecked), 1)
            self.assertEqual(unchecked[0].item, "audit_receipt_custody")
            self.assertEqual(
                unchecked[0].reason,
                "explicitly bypassed via --allow-unverified-receipts",
            )

    def test_missing_or_insecure_signing_key_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"J" * 40, include_kp4=False)
            missing_key = os.path.join(tmp, "host_keys", "does_not_exist.key")
            _, findings_missing = _invoke(ws, (("--audit-key", missing_key),))
            self.assertEqual(len(findings_missing), 1)
            self.assertEqual(findings_missing[0].code, "AUDIT_KEY_UNAVAILABLE")

            bad_perm_key = _write_key(
                os.path.join(tmp, "host_keys", "open.key"), b"J" * 40, mode=0o644
            )
            _, findings_perm = _invoke(ws, (("--audit-key", bad_perm_key),))
            self.assertEqual(len(findings_perm), 1)
            self.assertEqual(findings_perm[0].code, "AUDIT_KEY_INSECURE")

            overlay_dir = os.path.join(tmp, "custom_overlay")
            in_overlay_key = _write_key(os.path.join(overlay_dir, "k.key"), b"J" * 40)
            _, findings_root = _invoke(
                ws,
                (("--audit-key", in_overlay_key), ("--overlay", overlay_dir)),
            )
            self.assertEqual(len(findings_root), 1)
            self.assertEqual(findings_root[0].code, "AUDIT_KEY_INSECURE")

    def test_missing_index_or_missing_receipt_entry_or_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"K" * 40, include_kp4=False)
            opts = (("--audit-key", str(ws["key_path"])),)

            os.unlink(os.path.join(str(ws["receipts_dir"]), "kp2b_demo_unit.json"))
            _, findings_file = _invoke(ws, opts)
            self.assertIn("AUDIT_RECEIPT_MISSING", {f.code for f in findings_file})

            index_path = str(ws["index_path"])
            _write_file(index_path, "{not valid json")
            _, findings_bad_idx = _invoke(ws, opts)
            self.assertEqual(len(findings_bad_idx), 1)
            self.assertEqual(findings_bad_idx[0].code, "AUDIT_RECEIPT_INVALID")

            os.unlink(index_path)
            _, findings_no_idx = _invoke(ws, opts)
            self.assertEqual(len(findings_no_idx), 1)
            self.assertEqual(findings_no_idx[0].code, "AUDIT_RECEIPT_MISSING")

    def test_live_artifact_drift_after_signing_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _setup_workspace(tmp, b"L" * 40, include_kp4=False)
            opts = (("--audit-key", str(ws["key_path"])),)
            design_path = os.path.join(str(ws["units_dir"]), "demo_unit", "design.md")
            _write_file(design_path, _DESIGN_MD + "\n# drifted after signing\n")

            unchecked, findings = _invoke(ws, opts)
            self.assertEqual(unchecked, ())
            self.assertIn("AUDIT_RECEIPT_INVALID", {f.code for f in findings})


if __name__ == "__main__":
    unittest.main()
