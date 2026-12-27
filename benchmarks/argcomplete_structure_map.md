# argcomplete Structure Map (ReHarn 0.4.1)

## Surgical Cut Overview (Refined via 3-Viewpoint Review)

This structure map refines the KP1a Scanner draft into a minimal **4-unit surgical cut** (4 of 15 live Python files reconstructed; 11 files preserved byte-for-byte with SHA-256 locks):

- **Two Security Roots Targeted (without shrinking original ability zone):**
  - **Root A — Unescaped Shell Codegen & RC/Subprocess Boundary**: `shell_integration` (`argcomplete/shell_integration.py`) + `activate_global` (`argcomplete/scripts/activate_global_python_argcomplete.py`).
  - **Root B — Unvalidated Trust Gate (Tab-Press Execution Check)**: `check_module` (`argcomplete/_check_module.py`) + `check_console_script` (`argcomplete/_check_console_script.py`, `depends_on = ["check_module"]`).
- **Refinement from KP1a**: Moved `argcomplete/lexers.py` back to **`preserve`** (hash-locked) because it is an input tokenizer tightly coupled to `finders.py` via an internal 6-tuple handoff, not a primary security root.
- **Ability-Zone Preservation Rule**: All valid community usages (paths with spaces or tilde `~`, valid `complete_arguments` such as `-o filenames`, all 5 shells `bash`/`zsh`/`tcsh`/`fish`/`powershell`, valid dotted & namespace packages, and `--user`/`--dest=-` activation) MUST continue working identically—hardening quotes/escapes and validates boundaries without rejecting valid inputs.
- **Preserve (11 files):** `argcomplete/__init__.py`, `argcomplete/exceptions.py`, `argcomplete/io.py`, `argcomplete/lexers.py`, `argcomplete/completers.py`, `argcomplete/finders.py` (705-LOC core engine & subclass API), `argcomplete/packages/__init__.py`, `argcomplete/packages/_argparse.py`, `argcomplete/packages/_shlex.py`, `argcomplete/scripts/__init__.py`, and `argcomplete/scripts/register_python_argcomplete.py`.

```toml
[map_meta]
version = "0.4.1"
legacy_fp = "2580871611cdb1d28cc07d911da2ab958302d097b492f2305c13995cc52ed185"
surface_tests_fp = "ae070fbd66c55f7bf108994c0a42ffe69eee7319b5bf0f47bef0fcdbd8b496b3"
scenarios_sha256 = ""

[target_policy]
lang = "python"
stdlib_only = true
forbid_inline_branch = true
default_max_cc = 6
default_max_nesting = 3
default_max_lines = 25
allowed_third_party = ["argcomplete"]
require_load_purity = true

[tier_policy]
tiers = ["core", "adapter"]

[tier_policy.allowed_deps]
core = ["core"]
adapter = ["core", "adapter"]

[tier_policy.unit_exceptions]

# --- Repo Cut Plan (all 15 live Python files) ---

[repo_cut.pkg_init]
path = "argcomplete/__init__.py"
cut_scope = "preserve"
subsystem = "facade"
compat_verdict = "KEEP_COMPAT"
rationale = "Public package facade re-exporting symbols and exposing module-level autocomplete singleton."

[repo_cut.exceptions]
path = "argcomplete/exceptions.py"
cut_scope = "preserve"
subsystem = "core"
compat_verdict = "KEEP_COMPAT"
rationale = "Minimal 5-line ArgcompleteException definition with zero security risk."

[repo_cut.io]
path = "argcomplete/io.py"
cut_scope = "preserve"
subsystem = "io"
compat_verdict = "KEEP_COMPAT"
rationale = "Small stderr/stdout debug and muting helpers with low risk and module-level _DEBUG flag."

[repo_cut.completers]
path = "argcomplete/completers.py"
cut_scope = "preserve"
subsystem = "completers"
compat_verdict = "KEEP_COMPAT"
rationale = "Preserved to keep EnvironCompleter module singleton compatibility with preserved __init__.py and load-purity policy."

[repo_cut.finders]
path = "argcomplete/finders.py"
cut_scope = "preserve"
subsystem = "engine"
compat_verdict = "KEEP_COMPAT"
rationale = "Large 705-LOC completion engine with extensive subclassing hooks and argparse monkey-patching tested by upstream surface suite."

[repo_cut.packages_init]
path = "argcomplete/packages/__init__.py"
cut_scope = "preserve"
subsystem = "vendored"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.vendored_argparse]
path = "argcomplete/packages/_argparse.py"
cut_scope = "preserve"
subsystem = "vendored"
compat_verdict = "KEEP_COMPAT"
rationale = "Vendored CPython ArgumentParser introspection parser with high compatibility blast radius and in-memory-only scope."

[repo_cut.vendored_shlex]
path = "argcomplete/packages/_shlex.py"
cut_scope = "preserve"
subsystem = "vendored"
compat_verdict = "KEEP_COMPAT"
rationale = "Vendored CPython shlex lexical analyzer with subtle bash/zsh quoting compatibility hooks."

[repo_cut.scripts_init]
path = "argcomplete/scripts/__init__.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "Empty package marker."

[repo_cut.register_script]
path = "argcomplete/scripts/register_python_argcomplete.py"
cut_scope = "preserve"
subsystem = "cli"
compat_verdict = "KEEP_COMPAT"
rationale = "Thin CLI wrapper delegating directly to reconstructed argcomplete.shellcode."

[repo_cut.check_module]
path = "argcomplete/_check_module.py"
cut_scope = "reconstruct"
subsystem = "trust_gate"
compat_verdict = "KEEP_COMPAT"
rationale = "Security-critical module discovery and PYTHON_ARGCOMPLETE_OK trust gate; KP0 hotspot find (CC 11) lacks module-segment validation and root containment checks."

[repo_cut.check_console_script]
path = "argcomplete/_check_console_script.py"
cut_scope = "reconstruct"
subsystem = "trust_gate"
compat_verdict = "KEEP_COMPAT"
rationale = "Security-critical console_script trust gate reading arbitrary script paths and delegating marker verification to _check_module."

[repo_cut.shell_integration]
path = "argcomplete/shell_integration.py"
cut_scope = "reconstruct"
subsystem = "shellcode"
compat_verdict = "KEEP_COMPAT"
rationale = "Security-critical executable shellcode generator across 5 shells; KP0 hotspot shellcode (CC 15, nesting 5, 76 lines) interpolates untrusted script/function tokens unsafely."

[repo_cut.lexers]
path = "argcomplete/lexers.py"
cut_scope = "preserve"
subsystem = "parser"
compat_verdict = "KEEP_COMPAT"
rationale = "Preserved after 3-viewpoint review: input tokenizer tightly coupled to preserved finders.py (6-tuple internal handoff), not a primary security root."

[repo_cut.activate_global]
path = "argcomplete/scripts/activate_global_python_argcomplete.py"
cut_scope = "reconstruct"
subsystem = "installer"
compat_verdict = "KEEP_COMPAT"
rationale = "Security-critical rcfile writer and subprocess installer; KP0 hotspot main (CC 11, nesting 4) has load-time parser side effects, unquoted rcfile path interpolation, and loose SHELL subprocess checks."

[repo_cut.preserve_hashes]
"argcomplete/__init__.py" = "f9f82b185b18c333555dcf2aa7d30fd0fe57fdb0fdf99e90ea13d5a015c40d0f"
"argcomplete/completers.py" = "a483b2f9bfcfa834efbd51109e0b2fd658eebe68f9920805d2cee22f1aad3714"
"argcomplete/exceptions.py" = "06055b033d1627b81c4a274e54927f0761593812e8371a5f8bd206be94848c21"
"argcomplete/finders.py" = "c87fede15a9a0fb3aefb5d403e79d53cfb6fa5a64df124e2564f35f91a6102f7"
"argcomplete/io.py" = "524dbc6599b36c3856bfa59e55e2dc5bdc9a4c265a7bcff3d53b4941954e7772"
"argcomplete/lexers.py" = "9c714a978d0db0aae6539c4b923c606f72f0e2d2c786163c98c76ce920c7dfe8"
"argcomplete/packages/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"argcomplete/packages/_argparse.py" = "a800845b1be549231525cc64d23137105d5b441964a7ed5af05c60bf61981af4"
"argcomplete/packages/_shlex.py" = "4247fab7f632e1fb6b993cc344d599c0b0b1dbe37f8bd1bec7cd88efb8a3a105"
"argcomplete/scripts/__init__.py" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"argcomplete/scripts/register_python_argcomplete.py" = "98036e08cb468d9614deb334527de995374d4393286893a9d2d19390dafa263d"

# --- Public Surface Coverage (all 36 bare exports + 2 CLI scripts) ---

[surface.cli_activate_global]
surface_id = "activate-global-python-argcomplete"
kind = "cli"
entrypoint = "argcomplete.scripts.activate_global_python_argcomplete:main"
description = "CLI script for installing global shell completion and linking user rcfiles."
keep_verdict = "KEEP_COMPAT"

[surface.cli_register_python]
surface_id = "register-python-argcomplete"
kind = "cli"
entrypoint = "argcomplete.scripts.register_python_argcomplete:main"
description = "CLI script emitting shell registration code for target executables."
keep_verdict = "KEEP_COMPAT"

[surface.argcomplete_exception]
surface_id = "ArgcompleteException"
kind = "public_api"
entrypoint = "ArgcompleteException"
description = "Preserved base exception class in argcomplete.exceptions."
keep_verdict = "KEEP_COMPAT"

[surface.argcomplete_marker_not_found]
surface_id = "ArgcompleteMarkerNotFound"
kind = "public_api"
entrypoint = "ArgcompleteMarkerNotFound"
description = "Reconstructed marker-check exception in argcomplete._check_module."
keep_verdict = "KEEP_COMPAT"

[surface.base_completer]
surface_id = "BaseCompleter"
kind = "public_api"
entrypoint = "BaseCompleter"
description = "Preserved base completer class in argcomplete.completers."
keep_verdict = "KEEP_COMPAT"

[surface.choices_completer]
surface_id = "ChoicesCompleter"
kind = "public_api"
entrypoint = "ChoicesCompleter"
description = "Preserved choices completer class in argcomplete.completers."
keep_verdict = "KEEP_COMPAT"

[surface.completion_finder]
surface_id = "CompletionFinder"
kind = "public_api"
entrypoint = "CompletionFinder"
description = "Preserved completion engine class in argcomplete.finders."
keep_verdict = "KEEP_COMPAT"

[surface.directories_completer]
surface_id = "DirectoriesCompleter"
kind = "public_api"
entrypoint = "DirectoriesCompleter"
description = "Preserved directories completer class in argcomplete.completers."
keep_verdict = "KEEP_COMPAT"

[surface.exclusive_completion_finder]
surface_id = "ExclusiveCompletionFinder"
kind = "public_api"
entrypoint = "ExclusiveCompletionFinder"
description = "Preserved exclusive completion engine subclass in argcomplete.finders."
keep_verdict = "KEEP_COMPAT"

[surface.files_completer]
surface_id = "FilesCompleter"
kind = "public_api"
entrypoint = "FilesCompleter"
description = "Preserved files completer class in argcomplete.completers."
keep_verdict = "KEEP_COMPAT"

[surface.introspective_argument_parser]
surface_id = "IntrospectiveArgumentParser"
kind = "public_api"
entrypoint = "IntrospectiveArgumentParser"
description = "Preserved introspective ArgumentParser subclass in argcomplete.packages._argparse."
keep_verdict = "KEEP_COMPAT"

[surface.suppress_completer]
surface_id = "SuppressCompleter"
kind = "public_api"
entrypoint = "SuppressCompleter"
description = "Preserved suppress completer class in argcomplete.completers."
keep_verdict = "KEEP_COMPAT"

[surface.action_is_greedy]
surface_id = "action_is_greedy"
kind = "public_api"
entrypoint = "action_is_greedy"
description = "Preserved parser action predicate in argcomplete.packages._argparse."
keep_verdict = "KEEP_COMPAT"

[surface.action_is_open]
surface_id = "action_is_open"
kind = "public_api"
entrypoint = "action_is_open"
description = "Preserved parser action predicate in argcomplete.packages._argparse."
keep_verdict = "KEEP_COMPAT"

[surface.action_is_satisfied]
surface_id = "action_is_satisfied"
kind = "public_api"
entrypoint = "action_is_satisfied"
description = "Preserved parser action predicate in argcomplete.packages._argparse."
keep_verdict = "KEEP_COMPAT"

[surface.add_zsh_system_dir_to_fpath_for_user]
surface_id = "add_zsh_system_dir_to_fpath_for_user"
kind = "public_api"
entrypoint = "add_zsh_system_dir_to_fpath_for_user"
description = "Reconstructed zsh fpath helper in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.append_to_config_file]
surface_id = "append_to_config_file"
kind = "public_api"
entrypoint = "append_to_config_file"
description = "Reconstructed rcfile append helper in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.debug]
surface_id = "debug"
kind = "public_api"
entrypoint = "debug"
description = "Preserved debug printer in argcomplete.io."
keep_verdict = "KEEP_COMPAT"

[surface.default_validator]
surface_id = "default_validator"
kind = "public_api"
entrypoint = "default_validator"
description = "Preserved completion prefix validator in argcomplete.finders."
keep_verdict = "KEEP_COMPAT"

[surface.find]
surface_id = "find"
kind = "public_api"
entrypoint = "find"
description = "Reconstructed module path finder in argcomplete._check_module."
keep_verdict = "KEEP_COMPAT"

[surface.get_activator_dir]
surface_id = "get_activator_dir"
kind = "public_api"
entrypoint = "get_activator_dir"
description = "Reconstructed activator directory locator in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.get_activator_path]
surface_id = "get_activator_path"
kind = "public_api"
entrypoint = "get_activator_path"
description = "Reconstructed activator script path locator in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.get_bash_system_dir]
surface_id = "get_bash_system_dir"
kind = "public_api"
entrypoint = "get_bash_system_dir"
description = "Reconstructed bash completion system directory resolver in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.get_consent]
surface_id = "get_consent"
kind = "public_api"
entrypoint = "get_consent"
description = "Reconstructed interactive consent prompt in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.get_local_dir]
surface_id = "get_local_dir"
kind = "public_api"
entrypoint = "get_local_dir"
description = "Reconstructed local prefix resolver in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.get_num_consumed_args]
surface_id = "get_num_consumed_args"
kind = "public_api"
entrypoint = "get_num_consumed_args"
description = "Preserved consumed-argument counter in argcomplete.packages._argparse."
keep_verdict = "KEEP_COMPAT"

[surface.get_zsh_system_dir]
surface_id = "get_zsh_system_dir"
kind = "public_api"
entrypoint = "get_zsh_system_dir"
description = "Reconstructed zsh site-functions system directory resolver in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.install_to_destination]
surface_id = "install_to_destination"
kind = "public_api"
entrypoint = "install_to_destination"
description = "Reconstructed activator installer in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.link_bash_user_rcfile]
surface_id = "link_bash_user_rcfile"
kind = "public_api"
entrypoint = "link_bash_user_rcfile"
description = "Reconstructed bash user rcfile linker in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.link_user_rcfiles]
surface_id = "link_user_rcfiles"
kind = "public_api"
entrypoint = "link_user_rcfiles"
description = "Reconstructed user rcfile linker orchestrator in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.link_zsh_user_rcfile]
surface_id = "link_zsh_user_rcfile"
kind = "public_api"
entrypoint = "link_zsh_user_rcfile"
description = "Reconstructed zsh user rcfile linker in argcomplete.scripts.activate_global_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.main]
surface_id = "main"
kind = "public_api"
entrypoint = "main"
description = "CLI entrypoint function across _check_module, _check_console_script, activate_global_python_argcomplete, and preserved register_python_argcomplete."
keep_verdict = "KEEP_COMPAT"

[surface.mute_stderr]
surface_id = "mute_stderr"
kind = "public_api"
entrypoint = "mute_stderr"
description = "Preserved stderr muting context manager in argcomplete.io."
keep_verdict = "KEEP_COMPAT"

[surface.mute_stdout]
surface_id = "mute_stdout"
kind = "public_api"
entrypoint = "mute_stdout"
description = "Preserved stdout muting context manager in argcomplete.io."
keep_verdict = "KEEP_COMPAT"

[surface.shellcode]
surface_id = "shellcode"
kind = "public_api"
entrypoint = "shellcode"
description = "Reconstructed shell registration code generator in argcomplete.shell_integration."
keep_verdict = "KEEP_COMPAT"

[surface.shlex]
surface_id = "shlex"
kind = "public_api"
entrypoint = "shlex"
description = "Preserved vendored shlex class in argcomplete.packages._shlex."
keep_verdict = "KEEP_COMPAT"

[surface.split_line]
surface_id = "split_line"
kind = "public_api"
entrypoint = "split_line"
description = "Preserved command-line splitting entrypoint in argcomplete.lexers."
keep_verdict = "KEEP_COMPAT"

[surface.warn]
surface_id = "warn"
kind = "public_api"
entrypoint = "warn"
description = "Preserved warning printer in argcomplete.io."
keep_verdict = "KEEP_COMPAT"

# --- Reconstructed Units (4 surgical units) ---

[unit.check_module]
unit_id = "check_module"
order = 1
file = "argcomplete/_check_module.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = ["os", "sys", "importlib"]
responsibility = "Locate a Python module or package entrypoint without importing it and verify the first 1024 characters contain the PYTHON_ARGCOMPLETE_OK marker."
invariants = [
  "Validate every dotted segment of name is a non-empty valid Python identifier or hyphenated module segment without path separators; reject path separators ('/', '\\\\'), '.', '..', NUL bytes, or empty names with ArgcompleteMarkerNotFound.",
  "Never import target modules; locate files strictly via importlib.util.find_spec and catch ValueError or ModuleNotFoundError as ArgcompleteMarkerNotFound.",
  "Ensure joined submodule paths stay lexically contained within spec.submodule_search_locations[0] (via os.path.normpath + os.path.commonpath) so traversal is impossible while preserving symlinked editable/uv installs.",
  "Keep exact legacy public signatures def find(name, return_package=False): and def main(): and class ArgcompleteMarkerNotFound(RuntimeError): for zero-diff KP4 compatibility.",
  "Read at most 1024 characters via tokenize.open and fail closed with ArgcompleteMarkerNotFound on OSError, SyntaxError, UnicodeDecodeError, or missing PYTHON_ARGCOMPLETE_OK marker.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "class ArgcompleteMarkerNotFound(RuntimeError):",
  "def find(name, return_package=False):",
  "def main():",
]

[unit.shell_integration]
unit_id = "shell_integration"
order = 2
file = "argcomplete/shell_integration.py"
zone = "core"
cut_scope = "reconstruct"
depends_on = []
allowed_env = []
allowed_meta_imports = ["importlib"]
responsibility = "Generate shell registration scripts for bash, zsh, tcsh, fish, and powershell with safe quoting and identifier sanitization."
invariants = [
  "Load shared bash/zsh helper snippet via importlib.resources.files('argcomplete') / 'bash_completion.d' / '_python-argcomplete' split on '\\n# ARGCOMPLETE_SHARED\\n'.",
  "Sanitize bash/zsh function_suffix and fish function_name strictly to ASCII [A-Za-z0-9_], appending a short deterministic hash suffix when characters are sanitized to prevent collisions between distinct names (e.g. foo-bar vs foo_bar).",
  "Shell-specific quoting without shrinking normal ability zone (rejecting NUL and newline '\\r'/'\\n' in all inputs): (1) bash/zsh: shlex.quote for executables, safe double-quote escaping for argcomplete_script preserving leading '~/' expansion; (2) fish: escape '\\\\' and \"'\" inside single quotes while keeping leading '~/' unquoted for tilde expansion; (3) tcsh: do NOT use backslash-escaping inside double quotes—reject \"'\", '\"', '@', '$', '`', '!', and '\\\\' in tcsh executable/argcomplete_script while preserving spaces and normal paths; (4) PowerShell: quote executables and defaulted script (when argcomplete_script is None or empty '') as single-quoted literals doubling ALL 5 PowerShell single-quote characters (ASCII \"'\", U+2018, U+2019, U+201A, U+201B) and invoke via '&', while preserving explicitly supplied non-empty PowerShell invocation expressions (e.g. '& $env:...' or 'pwsh -NoProfile ...') with NUL/newline rejection; blind tests MUST assert exact output strings and rejection/escaping behavior for tcsh, fish, and PowerShell without relying on those shells being installed.",
  "Quote every token in complete_arguments with shlex.quote (which leaves safe flags like '-o' and 'filenames' unchanged so '-o filenames' output stays identical) while neutralizing shell metacharacters (';', '$()', backticks) and rejecting NUL or newline characters.",
  "Preserve bash -n syntax validity, valid paths with spaces or tilde (e.g. ~/.bash_completion.d/prog.py), valid complete_arguments (e.g. -o filenames), PowerShell invocation expressions, and returning empty string for unknown shells without shrinking original ability zone.",
  "Keep exact legacy public signature for shellcode and preserve template constants bashcode, tcshcode, fishcode, powershell_code, and shell_codes.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def shellcode(executables: Iterable[str], use_defaults: bool=True, shell: str='bash', complete_arguments: Iterable[str] | None=None, argcomplete_script: str | None=None) -> str:",
]

[unit.check_console_script]
unit_id = "check_console_script"
order = 3
file = "argcomplete/_check_console_script.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = ["check_module"]
allowed_env = []
allowed_meta_imports = ["os", "sys", "importlib", "open"]
responsibility = "Verify a setuptools console_script matches an installed entry point and that its backing module or package contains the PYTHON_ARGCOMPLETE_OK marker."
invariants = [
  "Fail closed with ArgcompleteMarkerNotFound on missing sys.argv[1], unreadable script files, missing console_scripts entry point, or malformed entry_point module/attr.",
  "Bound script file read size strictly to 65536 bytes (failing closed with ArgcompleteMarkerNotFound if the script exceeds 65536 bytes) while checking 'from {module_name} import {import_name}' and 'sys.exit({function_name}())'.",
  "Resolve target module path strictly via check_module.find(module_name, return_package=True) and inspect at most 1024 characters via tokenize.open catching OSError, SyntaxError, and UnicodeDecodeError.",
  "Keep exact legacy signature def main(): and exit with ArgcompleteMarkerNotFound message under __main__ guard.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def main():",
]

[unit.activate_global]
unit_id = "activate_global"
order = 4
file = "argcomplete/scripts/activate_global_python_argcomplete.py"
zone = "adapter"
cut_scope = "reconstruct"
depends_on = []
allowed_env = ["BASH_COMPLETION_COMPAT_DIR", "ZDOTDIR", "SHELL"]
allowed_meta_imports = ["os", "sys", "shutil", "subprocess", "open", "site"]
responsibility = "Install the global _python-argcomplete activator script to system or explicit destinations and safely append activation snippets to user bash/zsh rcfiles."
invariants = [
  "Maintain strict load purity while preserving self-completion: keep '# PYTHON_ARGCOMPLETE_OK' in the file header, construct ArgumentParser lazily inside a helper, and invoke argcomplete.autocomplete(parser) inside main() before parse_args() rather than at module import time.",
  "Quote zsh_fpath and activator paths with shlex.quote when generating shellcode for ~/.zshenv and ~/.bash_completion and reject control characters or newlines in target paths.",
  "Before spawning a subprocess to inspect zsh fpath, verify os.path.basename(shell) == 'zsh' and the executable exists rather than relying on loose substring matching.",
  "Preserve all 13 public function signatures, --yes/--dest/--user CLI flags, stdout output for --dest=-, and tilde/relative directory support for --dest.",
]
max_cc = 6
max_nesting = 3
max_lines = 25
public_signatures = [
  "def get_local_dir() -> str:",
  "def get_zsh_system_dir() -> str:",
  "def get_bash_system_dir() -> str:",
  "def get_activator_dir() -> str:",
  "def get_activator_path() -> str:",
  "def install_to_destination(dest: str) -> None:",
  "def get_consent() -> bool:",
  "def append_to_config_file(path: str | os.PathLike[str], shellcode: str) -> None:",
  "def link_zsh_user_rcfile(zsh_fpath: str | None=None) -> None:",
  "def link_bash_user_rcfile() -> None:",
  "def link_user_rcfiles() -> None:",
  "def add_zsh_system_dir_to_fpath_for_user() -> None:",
  "def main() -> None:",
]
```
