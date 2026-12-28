"""End-to-End real open-source repo capability test for ReHarn 0.4.1.

Exercises KP0 -> KP1a -> KP1b -> KP1c -> KP2a -> KP2b -> KP3 (with 1 real
bounce-back to architect) -> KP4 (all 7 required gates) against a src/-layout
Python repo, strict OpenAI tool-schema validating mock LLM, and real bwrap.
"""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock

from reharn.core import ir_core, pipeline_core, room_core
from reharn.units import cli, trust_store_io


_INIT_SRC = (
    "from minilib.core import add_one\nfrom minilib.keep import keep_val\nfrom minilib.service import compute_total\n"
    '__all__ = ["add_one", "keep_val", "compute_total"]\n'
)


def _build_legacy_repo(
    legacy_dir: pathlib.Path, port: int, driver: str, target_venv: str | None = None
) -> str:
    (legacy_dir / "src" / "minilib").mkdir(parents=True)
    (legacy_dir / "tests").mkdir(parents=True)
    (legacy_dir / ".venv" / "bin").mkdir(parents=True)
    (legacy_dir / "__pycache__").mkdir(parents=True)
    (legacy_dir / "__pycache__" / "junk.pyc").write_bytes(b"\x00\x01")
    (legacy_dir / ".venv" / "bin" / "python").symlink_to(sys.executable)

    (legacy_dir / "_mini_backend.py").write_text(
        "import os, zipfile\n"
        "def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):\n"
        "    whl = 'minilib-0.1.0-py3-none-any.whl'\n"
        "    with zipfile.ZipFile(os.path.join(wheel_directory, whl), 'w') as zf:\n"
        "        for fn in ('__init__.py', 'keep.py', 'core.py', 'service.py'):\n"
        "            zf.write(os.path.join('src', 'minilib', fn), f'minilib/{fn}')\n"
        "        zf.writestr('minilib-0.1.0.dist-info/METADATA', 'Metadata-Version: 2.1\\nName: minilib\\nVersion: 0.1.0\\n')\n"
        "        zf.writestr('minilib-0.1.0.dist-info/WHEEL', 'Wheel-Version: 1.0\\nGenerator: mini\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n')\n"
        "        zf.writestr('minilib-0.1.0.dist-info/top_level.txt', 'minilib\\n')\n"
        "    return whl\n",
        encoding="utf-8",
    )
    pyproject = (
        '[build-system]\nrequires = []\nbuild-backend = "_mini_backend"\nbackend-path = ["."]\n\n'
        '[project]\nname = "minilib"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n'
    )
    (legacy_dir / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    (legacy_dir / "src" / "minilib" / "__init__.py").write_text(_INIT_SRC, encoding="utf-8")
    keep_src = "def keep_val(x: int) -> int:\n    return x * 2\n"
    (legacy_dir / "src" / "minilib" / "keep.py").write_text(keep_src, encoding="utf-8")
    (legacy_dir / "src" / "minilib" / "core.py").write_text(
        "def add_one(x: int) -> int:\n    return x + 1\n",
        encoding="utf-8",
    )
    (legacy_dir / "src" / "minilib" / "service.py").write_text(
        "from minilib.core import add_one\nfrom minilib.keep import keep_val\n\n"
        "def compute_total(x: int) -> int:\n    return add_one(keep_val(x))\n",
        encoding="utf-8",
    )
    if target_venv:
        test_src = (
            "from minilib.core import add_one\nfrom minilib.keep import keep_val\nfrom minilib.service import compute_total\n\n"
            "def test_add_one() -> None:\n    assert add_one(4) == 5\n\n"
            "def test_keep_val() -> None:\n    assert keep_val(3) == 6\n\n"
            "def test_compute_total() -> None:\n    assert compute_total(3) == 7\n"
        )
    else:
        test_src = (
            "import unittest\nfrom minilib.core import add_one\nfrom minilib.keep import keep_val\nfrom minilib.service import compute_total\n\n"
            "class TestMiniLib(unittest.TestCase):\n"
            "    def test_add_one(self) -> None:\n"
            "        self.assertEqual(add_one(4), 5)\n"
            "    def test_keep_val(self) -> None:\n"
            "        self.assertEqual(keep_val(3), 6)\n"
            "    def test_compute_total(self) -> None:\n"
            "        self.assertEqual(compute_total(3), 7)\n"
        )
    (legacy_dir / "tests" / "test_minilib.py").write_text(test_src, encoding="utf-8")
    url = f"http://127.0.0.1:{port}/v1/chat/completions"
    net_mode = "offline" if driver == "bwrap" else "online"
    venv_line = f'target_venv = "{target_venv}"\n' if target_venv else ""
    cfg = (
        "[harness]\n"
        f'room_driver = "{driver}"\n'
        f'network_mode = "{net_mode}"\n'
        f"{venv_line}"
        "max_audit_attempts = 2\n"
        "max_unit_roundtrips = 2\n"
        "max_seam_roundtrips = 1\n"
        "max_room_steps = 6\n"
        "http_timeout_sec = 30\n\n"
        f'[[endpoints]]\nrole = "restructure_agent"\nfamily = "google"\nendpoint = "{url}"\nmodel = "neon"\napi_key_env = "REHARN_BUILDER_API_KEY"\n\n'
        f'[[endpoints]]\nrole = "overall_auditor"\nfamily = "anthropic"\nendpoint = "{url}"\nmodel = "opus"\napi_key_env = "REHARN_AUDITOR_API_KEY"\n\n'
        f'[[endpoints]]\nrole = "architect"\nfamily = "google"\nendpoint = "{url}"\nmodel = "neon"\napi_key_env = "REHARN_BUILDER_API_KEY"\n\n'
        f'[[endpoints]]\nrole = "cold_auditor"\nfamily = "anthropic"\nendpoint = "{url}"\nmodel = "sonnet"\napi_key_env = "REHARN_AUDITOR_API_KEY"\n\n'
        f'[[endpoints]]\nrole = "code_builder"\nfamily = "google"\nendpoint = "{url}"\nmodel = "helium"\napi_key_env = "REHARN_BUILDER_API_KEY"\n'
    )
    (legacy_dir / "reharn.toml").write_text(cfg, encoding="utf-8")
    return ir_core.compute_fingerprint(keep_src.encode("utf-8"))


def _make_map_md(keep_hash: str, init_hash: str | None = None) -> str:
    resolved_init_hash = init_hash or ir_core.compute_fingerprint(_INIT_SRC.encode("utf-8"))
    return f"""# MiniLib Reconstruction Map

```toml
[map_meta]
version = "0.4.1"
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = true
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = ["minilib"]
require_load_purity = true

[tier_policy]
tiers = ["core"]

[tier_policy.allowed_deps]
core = ["core"]

[tier_policy.unit_exceptions]

[repo_cut.init]
path = "src/minilib/__init__.py"
cut_scope = "preserve"
subsystem = "pkg"
compat_verdict = "KEEP_COMPAT"
rationale = "Preserve package exports"

[repo_cut.keep]
path = "src/minilib/keep.py"
cut_scope = "preserve"
subsystem = "pkg"
compat_verdict = "KEEP_COMPAT"
rationale = "Preserve untouched helper"

[repo_cut.core]
path = "src/minilib/core.py"
cut_scope = "reconstruct"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Reconstruct core"

[repo_cut.service]
path = "src/minilib/service.py"
cut_scope = "reconstruct"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Reconstruct dependent service"

[repo_cut.preserve_hashes]
"src/minilib/__init__.py" = "{resolved_init_hash}"
"src/minilib/keep.py" = "{keep_hash}"

[surface.keep_val]
surface_id = "keep_val"
kind = "public_api"
entrypoint = "keep_val"
description = "Preserved helper export"
keep_verdict = "KEEP_COMPAT"

[surface.build_wheel]
surface_id = "build_wheel"
kind = "public_api"
entrypoint = "build_wheel"
description = "In-tree build backend"
keep_verdict = "KEEP_COMPAT"

[unit.mini_core]
unit_id = "mini_core"
order = 1
file = "src/minilib/core.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = []
responsibility = "Core arithmetic helper"
invariants = ["Pure stdlib"]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def add_one(x: int) -> int:",
]

[unit.mini_service]
unit_id = "mini_service"
order = 2
file = "src/minilib/service.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = ["mini_core"]
allowed_env = []
allowed_meta_imports = []
responsibility = "Dependent service combining sealed mini_core and preserved keep"
invariants = ["Pure stdlib"]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def compute_total(x: int) -> int:",
]
```
"""


_DESIGN_MD = """# Design: mini_core

```python
def add_one(x: int) -> int:
```
Return `x + 1`.
"""

_BLIND_TEST_PY = """import unittest
from minilib.core import add_one


class TestMiniCoreBlind(unittest.TestCase):
    def test_add_one(self) -> None:
        self.assertEqual(add_one(10), 11)
"""

_BAD_SOURCE_PY = """from __future__ import annotations


def add_one(x: int) -> int:
    return x + 2
"""

_GOOD_SOURCE_PY = """from __future__ import annotations


def add_one(x: int) -> int:
    return x + 1
"""

_SERVICE_DESIGN_MD = """# Design: mini_service

```python
def compute_total(x: int) -> int:
```
Return `add_one(keep_val(x))`.
"""

_SERVICE_BLIND_TEST_PY = """import unittest
from minilib.service import compute_total


class TestMiniServiceBlind(unittest.TestCase):
    def test_compute_total(self) -> None:
        self.assertEqual(compute_total(5), 11)
"""

_SERVICE_SOURCE_PY = """from __future__ import annotations

from minilib.core import add_one
from minilib.keep import keep_val


def compute_total(x: int) -> int:
    return add_one(keep_val(x))
"""


class _StrictOpenAIMockState:
    def __init__(self, map_md: str) -> None:
        self.map_md = map_md
        self.schema_errors: list[str] = []
        self.builder_sessions = 0
        self.architect_saw_diagnosis = False
        self.audit_cache: dict[str, dict[str, str]] = {}


def _make_handler(state: _StrictOpenAIMockState):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def _validate_tools(self, tools: list[dict[str, object]]) -> None:
            for tool in tools:
                fn = tool.get("function", {})
                if not isinstance(fn, dict):
                    state.schema_errors.append("missing function dict")
                    continue
                params = fn.get("parameters")
                if not isinstance(params, dict) or params.get("type") != "object":
                    state.schema_errors.append(f"invalid parameters schema: {fn.get('name')}")
                if isinstance(params, dict) and "parameters" in params:
                    state.schema_errors.append(f"double-nested parameters: {fn.get('name')}")

        def _respond(self, msg: dict[str, object]) -> None:
            body = json.dumps({"choices": [{"message": msg}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _tool_msg(self, cid: str, name: str, args: dict[str, object]) -> dict[str, object]:
            return {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
                ],
            }

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            self._validate_tools(req.get("tools", []))
            msgs = req.get("messages", [])
            sys_prompt = str(msgs[0].get("content", "")) if msgs else ""
            user_prompt = str(msgs[1].get("content", "")) if len(msgs) > 1 else ""
            tool_msgs = [m for m in msgs if m.get("role") == "tool"]

            # KP1a restructure_agent
            if "reconstruction_map.md" in sys_prompt:
                if not tool_msgs:
                    self._respond(self._tool_msg("c1", "submit_reconstruction_map", {"reconstruction_map_md": state.map_md}))
                else:
                    self._respond({"role": "assistant", "content": "map submitted", "tool_calls": []})
                return

            # KP1c overall_auditor
            if "structure_map.md against SurfaceBaseline" in sys_prompt:
                if not tool_msgs:
                    self._respond(self._tool_msg("c1", "read_artifact", {"key": "structure_map.md"}))
                elif len(tool_msgs) == 1:
                    self._respond(self._tool_msg("c2", "read_artifact", {"key": "surface_baseline.json"}))
                elif len(tool_msgs) == 2:
                    map_text = str(tool_msgs[0]["content"])
                    base_text = str(tool_msgs[1]["content"])
                    map_fp = ir_core.compute_fingerprint(map_text.encode("utf-8"))
                    base_fp = ir_core.compute_fingerprint(base_text.encode("utf-8"))
                    first_line = map_text.splitlines()[0]
                    rep = {
                        "scope": "KP1c_map",
                        "verdict": "PASS",
                        "auditor_family": "anthropic",
                        "target_fingerprints": [
                            ["structure_map.md", map_fp],
                            ["surface_baseline.json", base_fp],
                        ],
                        "findings": [],
                        "citations": [["structure_map.md", first_line]],
                    }
                    self._respond(self._tool_msg("c3", "submit_audit_report", {"report_json": json.dumps(rep)}))
                else:
                    self._respond({"role": "assistant", "content": "kp1c pass", "tool_calls": []})
                return

            # KP2a architect
            if "Design the unit contract" in sys_prompt:
                if "diagnosis.json" in user_prompt:
                    state.architect_saw_diagnosis = True
                if not tool_msgs:
                    self._respond(self._tool_msg("c0", "read_artifact", {"key": "unit_slice.json"}))
                elif len(tool_msgs) == 1:
                    is_svc = "mini_service" in str(tool_msgs[0]["content"])
                    d_md = _SERVICE_DESIGN_MD if is_svc else _DESIGN_MD
                    t_py = _SERVICE_BLIND_TEST_PY if is_svc else _BLIND_TEST_PY
                    self._respond(
                        self._tool_msg("c1", "submit_unit_design", {"design_md": d_md, "test_blind_py": t_py})
                    )
                else:
                    self._respond({"role": "assistant", "content": "design submitted", "tool_calls": []})
                return

            # KP2b cold_auditor
            if "Cold-audit unit design.md" in sys_prompt:
                if not tool_msgs:
                    self._respond(self._tool_msg("c1", "read_artifact", {"key": "design.md"}))
                elif len(tool_msgs) == 1:
                    self._respond(self._tool_msg("c2", "read_artifact", {"key": "test_blind.py"}))
                elif len(tool_msgs) == 2:
                    self._respond(self._tool_msg("c3", "read_artifact", {"key": "unit_slice.json"}))
                elif len(tool_msgs) == 3:
                    d_txt = str(tool_msgs[0]["content"])
                    t_txt = str(tool_msgs[1]["content"])
                    s_obj = json.loads(str(tool_msgs[2]["content"]))
                    rep = {
                        "scope": "KP2b_unit",
                        "verdict": "PASS",
                        "auditor_family": "anthropic",
                        "target_fingerprints": [
                            ["slice_fp", s_obj["slice_fp"]],
                            ["design_fp", ir_core.compute_fingerprint(d_txt.encode("utf-8"))],
                            ["test_fp", ir_core.compute_fingerprint(t_txt.encode("utf-8"))],
                        ],
                        "findings": [],
                        "citations": [["design.md", d_txt.splitlines()[0]]],
                    }
                    self._respond(self._tool_msg("c4", "submit_audit_report", {"report_json": json.dumps(rep)}))
                else:
                    self._respond({"role": "assistant", "content": "kp2b pass", "tool_calls": []})
                return

            # KP3 code_builder (session 1 submits buggy code to trigger bounce-back; session 2 submits good code; mini_service submits dependent code)
            if "Implement the whole unit blindly" in sys_prompt:
                if not tool_msgs:
                    self._respond(self._tool_msg("c0", "read_artifact", {"key": "builder_projection.json"}))
                elif len(tool_msgs) == 1:
                    proj_obj = json.loads(str(tool_msgs[0]["content"]))
                    if proj_obj.get("unit_id") == "mini_service":
                        src = _SERVICE_SOURCE_PY
                    else:
                        state.builder_sessions += 1
                        src = _BAD_SOURCE_PY if state.builder_sessions == 1 else _GOOD_SOURCE_PY
                    self._respond(self._tool_msg("c1", "submit_unit_source", {"source": src}))
                elif len(tool_msgs) == 2:
                    self._respond(self._tool_msg("c2", "run_unit_probe", {}))
                else:
                    self._respond({"role": "assistant", "content": "done", "tool_calls": []})
                return

            # KP4 overall_auditor
            if "Cold-audit the KP4 patch diff" in sys_prompt:
                if not tool_msgs:
                    self._respond(self._tool_msg("c1", "read_artifact", {"key": "patch_diff.txt"}))
                elif len(tool_msgs) == 1:
                    self._respond(self._tool_msg("c2", "read_artifact", {"key": "system_gate_summary.json"}))
                elif len(tool_msgs) == 2:
                    diff_txt = str(tool_msgs[0]["content"])
                    sum_txt = str(tool_msgs[1]["content"])
                    diff_fp = ir_core.compute_fingerprint(diff_txt.encode("utf-8"))
                    sum_fp = ir_core.compute_fingerprint(sum_txt.encode("utf-8"))
                    cite = sum_txt.splitlines()[0]
                    rep = {
                        "scope": "KP4_patch_security",
                        "verdict": "PASS",
                        "auditor_family": "anthropic",
                        "target_fingerprints": [["patch_diff", diff_fp], ["system_gate_summary", sum_fp]],
                        "findings": [],
                        "citations": [["system_gate_summary.json", cite]],
                    }
                    self._respond(self._tool_msg("c3", "submit_audit_report", {"report_json": json.dumps(rep)}))
                else:
                    self._respond({"role": "assistant", "content": "kp4 pass", "tool_calls": []})
                return

            self._respond({"role": "assistant", "content": "fallback", "tool_calls": []})

        def log_message(self, format: str, *args: object) -> None:
            return

    return _Handler


class TestE2EOpenRepo(unittest.TestCase):
    def test_full_kp0_to_kp4_lifecycle_with_bounce_and_real_bwrap(self) -> None:
        if not shutil.which("bwrap"):
            self.skipTest("bwrap not installed")
        driver = "bwrap"
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            legacy_dir = base / "legacy_minilib"
            target_dir = base / "target_minilib"
            xdg_state = base / "xdg_state"
            xdg_state.mkdir()

            state = _StrictOpenAIMockState("")
            server = http.server.HTTPServer(("127.0.0.1", 0), _make_handler(state))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                venv_path = os.environ.get("REHARN_TEST_VENV", "")
                target_venv = venv_path if venv_path and os.path.isdir(venv_path) else None
                keep_hash = _build_legacy_repo(legacy_dir, port, driver, target_venv=target_venv)
                state.map_md = _make_map_md(keep_hash)
                before_core = (legacy_dir / "src" / "minilib" / "core.py").read_bytes()

                env_patch = {
                    "XDG_STATE_HOME": str(xdg_state),
                    "REHARN_BUILDER_API_KEY": "builder-test-key",
                    "REHARN_AUDITOR_API_KEY": "auditor-test-key",
                }
                with mock.patch.dict(os.environ, env_patch, clear=False):
                    # KP0 + KP1a
                    rc, out = cli.run_cli(("scan-reconstruct", "--legacy-repo", str(legacy_dir), "--lang", "python"))
                    self.assertEqual(rc, 0, f"KP0+KP1a failed: {out}")

                    # KP1b + KP1c
                    with mock.patch.object(trust_store_io, "verify_human_attestation", return_value=(True, "approved")):
                        rc, out = cli.run_cli(("approve-audit-map", "--legacy-repo", str(legacy_dir)))
                    self.assertEqual(rc, 0, f"KP1b+KP1c failed: {out}")

                    # KP2a + KP2b
                    rc, out = cli.run_cli(("prepare-unit", "--legacy-repo", str(legacy_dir), "--unit", "mini_core"))
                    self.assertEqual(rc, 0, f"KP2 failed: {out}")

                    # KP3 unit 1 (session 1 fails -> bounces to architect with diagnosis.json -> session 2 passes!)
                    rc, out = cli.run_cli(("build-unit", "--legacy-repo", str(legacy_dir), "--unit", "mini_core"))
                    self.assertEqual(rc, 0, f"KP3 mini_core failed: {out}")
                    self.assertGreaterEqual(state.builder_sessions, 2)
                    self.assertTrue(state.architect_saw_diagnosis)

                    # KP2 + KP3 unit 2 (depends_on=["mini_core"], imports sealed mini_core + preserved keep in real bwrap!)
                    rc, out = cli.run_cli(("prepare-unit", "--legacy-repo", str(legacy_dir), "--unit", "mini_service"))
                    self.assertEqual(rc, 0, f"KP2 mini_service failed: {out}")
                    rc, out = cli.run_cli(("build-unit", "--legacy-repo", str(legacy_dir), "--unit", "mini_service"))
                    self.assertEqual(rc, 0, f"KP3 mini_service failed: {out}")

                    # Verify .build_manifest.json is OUTSIDE overlay/
                    trust_root, repo_id = trust_store_io.resolve_trust_root(str(legacy_dir))
                    layout = dict(pipeline_core.resolve_workspace_layout(trust_root, repo_id, "mini_core"))
                    self.assertTrue(pathlib.Path(layout["build_manifest"]).is_file())
                    self.assertFalse((pathlib.Path(layout["overlay_dir"]) / ".build_manifest.json").exists())

                    # KP4 (all 7 required gates!)
                    rc, out = cli.run_cli(("verify", "--legacy-repo", str(legacy_dir), "--target-repo", str(target_dir)))
                    self.assertEqual(rc, 0, f"KP4 failed: {out}")

                    # Status
                    rc, out = cli.run_cli(("status", "--legacy-repo", str(legacy_dir)))
                    self.assertEqual(rc, 0, f"status failed: {out}")

                # Verify strict OpenAI tool schemas had 0 errors
                self.assertEqual(state.schema_errors, [])
                # Verify legacy_root untouched
                self.assertEqual((legacy_dir / "src" / "minilib" / "core.py").read_bytes(), before_core)
                # Verify target_root clean, skipped dirs excluded, and no .reharn_wheels pollution (B7)
                self.assertTrue((target_dir / "src" / "minilib" / "core.py").is_file())
                self.assertFalse((target_dir / ".venv").exists())
                self.assertFalse((target_dir / "__pycache__" / "junk.pyc").exists())
                self.assertFalse((target_dir / ".reharn_wheels").exists())
            finally:
                server.shutdown()
                server.server_close()

    def test_b1_b2_b3_b4_b5_b6_b7_and_kp4_unchecked_negative_guards(self) -> None:
        from reharn.adapters.registry import get_test_supply
        from reharn.units import room_runner, stage_baseline_map, stage_unit_verify

        # B4: src/-layout module stripping for MOCK_CUT
        self.assertEqual(stage_unit_verify._module_from_file("src/minilib/core.py"), "minilib.core")

        # B5: unittest runner fails closed when 0 tests collected
        test_supply = get_test_supply("python")
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = pathlib.Path(tmp) / "empty"
            empty_dir.mkdir()
            (empty_dir / "test_empty.py").write_text("x = 1\n", encoding="utf-8")
            argv, stdin_b = test_supply.build_zone_probe_invocation(
                str(empty_dir),
                ir_core.TestDiscoveryPlan(("test_empty.py",), (), "auto", (), ()),
                ir_core.SpotTable(()),
                (),
                "n1",
                None,
            )
            r_fd, w_fd = os.pipe()
            if r_fd == 3:
                nr = os.dup(r_fd)
                os.close(r_fd)
                r_fd = nr
            saved = None
            try:
                try:
                    saved = os.dup(3)
                except OSError:
                    saved = None
                os.dup2(w_fd, 3)
                os.close(w_fd)
                os.set_inheritable(3, True)
                import subprocess as _sp
                proc = _sp.run(list(argv), input=stdin_b, capture_output=True, pass_fds=(3,), timeout=15)
            finally:
                os.close(3)
                if saved is not None:
                    os.dup2(saved, 3)
                    os.close(saved)
            fd3 = b""
            while True:
                chunk = os.read(r_fd, 4096)
                if not chunk:
                    break
                fd3 += chunk
            os.close(r_fd)
            trace = test_supply.parse_fd_trace(fd3, "n1", proc.returncode)
            self.assertEqual(trace.fault_origin, "environment_error")
            self.assertEqual(trace.cases_passed, 0)

        # B1: unprobed submit clears stale trace
        fake_trace = ir_core.ProbeTrace("n", 0, 1, 0, (), "none", (), (), False)
        call_sub = ir_core.SystemFnCall("c2", "submit_unit_source", "KP3", "code_builder", "u1", "{}")
        res_ok = ir_core.SystemFnResult("c2", "submit_unit_source", True, "def f(): pass", ())
        next_t, next_s = room_runner._next_probe_state(call_sub, res_ok, None, "", fake_trace, "old ok")
        self.assertIsNone(next_t)
        self.assertEqual(next_s, "")

        # B2: unsealed unit fails KP4 manifest check
        u_dummy = ir_core.UnitContract("u_unsealed", 1, "src/x.py", "core", "reconstruct", (), (), (), "", (), 6, 3, 25, ())
        st_empty = ir_core.PipelineState("r1", "/tmp/leg", None, None, None, None, (), (), (), 0, None, (), ())
        f_unsealed = stage_unit_verify._check_unsealed_units((u_dummy,), st_empty)
        self.assertIn("KP4_UNSEALED_UNIT", {f.code for f in f_unsealed})

        # B3: missing KP1c receipt OR stale v1 PASS receipt on v2 map blocks KP2/KP3/KP4
        with tempfile.TemporaryDirectory() as tmp:
            xdg = pathlib.Path(tmp) / "xdg"
            xdg.mkdir()
            kp1c_err = stage_unit_verify._verify_kp1c_gate(str(xdg), "r1", st_empty, "v1fp")
            self.assertIsNotNone(kp1c_err)
            assert kp1c_err is not None
            self.assertIn("KP1C_RECEIPT_MISSING_OR_INVALID", {f.code for f in kp1c_err.findings})
            rfp_v1 = trust_store_io.write_audit_receipt(
                str(xdg), "r1", "KP1c", "map",
                json.dumps({"scope": "KP1c_map", "verdict": "PASS", "auditor_family": "anthropic", "target_fingerprints": [["structure_map.md", "v1fp"]], "findings": [], "citations": []}),
            )
            st_stale = ir_core.PipelineState("r1", "/tmp/leg", None, None, "v2fp", rfp_v1, (), (), (), 0, None, (), ())
            stale_err = stage_unit_verify._verify_kp1c_gate(str(xdg), "r1", st_stale, "v2fp")
            self.assertIsNotNone(stale_err)
            assert stale_err is not None
            self.assertIn("KP1C_RECEIPT_MISSING_OR_INVALID", {f.code for f in stale_err.findings})

        # B6: KP1b prints unchecked_scope disclosure BEFORE verify_human_attestation
        order: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            lay = dict(pipeline_core.resolve_workspace_layout(tmp, "r1", None))
            with mock.patch("builtins.print", side_effect=lambda *a, **k: order.append("print")), mock.patch.object(
                trust_store_io, "verify_human_attestation", side_effect=lambda _d: (order.append("attest") or True, "ok")
            ):
                stage_baseline_map._run_kp1b_attestation(tmp, lay, "# map\n", "unchecked_scope: a.py")
        self.assertEqual(order[:2], ["print", "attest"])

        # KP4_UNCHECKED_CUT_PATH negative check
        cut_plan = ir_core.RepoCutPlan(
            entries=(ir_core.RepoCutEntry("src/minilib/core.py", "reconstruct", "core", "KEEP_COMPAT", ""),),
            preserve_hashes=(),
        )
        unchecked = (ir_core.UncheckedItem("src/minilib/core.py", "SyntaxError"),)
        f_uc = stage_unit_verify._check_unchecked_cut_paths(unchecked, cut_plan, ())
        self.assertIn("KP4_UNCHECKED_CUT_PATH", {f.code for f in f_uc})

    def test_negative_missing_kp0_artifacts_and_unchecked_cut_path(self) -> None:
        cfg, errs = room_core.parse_harness_config(
            '[harness]\nroom_driver = "bwrap"\nnetwork_mode = "offline"\n'
        )
        self.assertEqual(errs, ())
        manifest, mf = room_core.build_room_manifest("KP1a", "restructure_agent", None, "/tmp", cfg, (), (), False)
        self.assertEqual(mf, ())
        assert manifest is not None
        role_spec = room_core.role_contract_core.get_role_spec("restructure_agent", "KP1a", None)
        ctx = ir_core.DispatchContext(None, None, "", False, 0)
        map_md = _make_map_md("a" * 64)
        call = ir_core.SystemFnCall(
            "neg1", "submit_reconstruction_map", "KP1a", "restructure_agent", None,
            json.dumps({"reconstruction_map_md": map_md}),
        )
        res, _ = room_core.dispatch_system_fn(call, manifest, role_spec, (), None, ctx)
        assert res is not None
        self.assertFalse(res.ok)
        codes = {f.code for f in res.findings}
        self.assertIn("MAP_MISSING_PUBLIC_INVENTORY", codes)
        self.assertIn("MAP_MISSING_SURFACE_BASELINE", codes)

        inv_json = json.dumps({"exports": ["add_one", "keep_val"], "cli_scripts": []})
        base_json = json.dumps({"unchecked_scope": [{"item": "src/minilib/core.py", "reason": "SyntaxError"}]})
        res2, _ = room_core.dispatch_system_fn(
            call, manifest, role_spec, (("public_inventory.json", inv_json), ("surface_baseline.json", base_json)), None, ctx
        )
        assert res2 is not None
        self.assertFalse(res2.ok)
        self.assertIn("MAP_UNCHECKED_CUT_PATH", {f.code for f in res2.findings})


if __name__ == "__main__":
    unittest.main()
