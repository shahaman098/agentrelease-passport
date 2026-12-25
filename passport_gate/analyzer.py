"""AST-based, offline reachability analyzer for Python agent snapshots.

This is deliberately a supported-subset static analyzer. It does not claim
soundness or completeness; reachable dynamic constructs become UNKNOWN/REVIEW
findings instead of being treated as safe.
"""
import ast
import json
import re
from pathlib import Path
from urllib.parse import urljoin

from .errors import GateError
from .packages import FOLLOWED, KNOWN

KNOWN_HOST_RE = re.compile(r"^https?://[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*(:\d+)?[/?#]", re.IGNORECASE)
URL_RE = re.compile(r"^https?://", re.IGNORECASE)
SKIP_DIRS = {"__pycache__", ".git", ".hg", ".svn", "node_modules", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache"}

NETWORK_FUNCS = {
    "urllib.request.urlopen",
    "urllib.request.Request",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.request",
    "requests.head",
    "requests.options",
    "urllib.request.urlretrieve",
    "httpx.head",
    "httpx.options",
    "httpx.stream",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.patch",
    "httpx.delete",
    "httpx.request",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "socket.create_connection",
}
EGRESS_METHODS = {"fetch", "send", "deliver", "post", "put", "request", "dispatch", "upload"}
SINK_LIKE = EGRESS_METHODS | {"urlopen", "connect", "webhook", "call", "invoke", "get"}
URLISH_NAMES = {"url", "endpoint", "uri", "hook", "webhook", "endpoint_url", "target"}
BUILTINS = {
    "super", "globals", "locals",
    "print", "len", "str", "int", "float", "bool", "list", "dict", "tuple", "set",
    "sorted", "enumerate", "range", "zip", "map", "filter", "min", "max", "sum", "abs",
    "open", "getattr", "setattr", "hasattr", "isinstance", "type", "object",
    "eval", "exec", "compile", "__import__", "repr", "any", "all", "reversed",
    "next", "iter", "frozenset", "staticmethod", "classmethod",
    "Exception", "ValueError", "RuntimeError", "KeyError", "TypeError", "True", "False", "None",
}


class Val:
    """Abstract value with provenance."""

    __slots__ = ("kind", "value", "origin", "via", "extra")

    def __init__(self, kind, value=None, origin=None, via=None, extra=None):
        self.kind = kind
        self.value = value
        self.origin = origin
        self.via = via
        self.extra = extra if extra is not None else {}

    def __repr__(self):
        return f"Val({self.kind!r}, {self.value!r}, origin={self.origin!r})"


# Python 3.9 has no match statement, and except* came in 3.11.
MATCH = (ast.Match,) if hasattr(ast, "Match") else ()
TRY = (ast.Try, ast.TryStar) if hasattr(ast, "TryStar") else (ast.Try,)
# Blocks that can set up names at the top of a file.
FILE_BLOCKS = (ast.If, ast.With, ast.For, ast.While, *TRY, *MATCH)
# Expressions that make a new value out of others.
WORKED_OUT = (ast.BinOp, ast.BoolOp, ast.Call, ast.Compare, ast.FormattedValue, ast.IfExp, ast.JoinedStr, ast.UnaryOp)
# HTTP clients that take the address up front, so later calls show only a path.
HTTP_CLIENTS = {"httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession", "requests.Session", "requests.session"}
# Libraries whose only job is to reach another service. The gate cannot see where, so it asks.
SERVICE_PACKAGES = (
    "anthropic.", "boto3.", "botocore.", "ftplib.", "google.cloud.", "google.generativeai.", "grpc.", "imaplib.",
    "kafka.", "openai.", "paramiko.", "pika.", "poplib.", "slack_sdk.", "smtplib.", "socket.socket", "stripe.",
    "telnetlib.", "twilio.", "urllib3.PoolManager", "urllib3.request", "websocket.", "websockets.",
)
# Library calls that forward the arguments after a callback to that callback.
# Results that hold plain data, so a method such as .get() on them cannot reach the network.
PLAIN_RESULTS = {"argparse.ArgumentParser", "csv.DictReader", "csv.reader", "json.load", "json.loads", "tomllib.load", "tomllib.loads", "yaml.safe_load"}
CONTAINER_METHODS = {"copy", "get", "items", "keys", "pop", "popitem", "setdefault", "values"}
# Calls followed per entry point before the gate gives up and asks for a person.
MAX_WORK = 20_000
FORWARDS_ARGS = {"partial", "submit", "to_thread"}
# Builtins that take a function but never call it.
INERT_BUILTINS = {"callable", "getattr", "hasattr", "id", "isinstance", "print", "repr", "setattr", "staticmethod", "classmethod", "str", "type"}
CALLABLE_KINDS = ("function", "method", "class", "instance", "builtin", "external", "builtin_method")


def is_url_val(val):
    return val is not None and val.kind == "const" and isinstance(val.value, str) and bool(URL_RE.match(val.value))


def val_signature(val, depth=0):
    if depth > 8:
        return "..."
    if val.kind == "const":
        if isinstance(val.value, dict):
            inner = ",".join(
                f"{k!r}:{val_signature(v, depth + 1)}" for k, v in sorted(val.value.items(), key=lambda kv: repr(kv[0]))
            )
            return f"const{{{inner}}}"
        if isinstance(val.value, (list, tuple)):
            return f"const[{','.join(val_signature(v, depth + 1) for v in val.value)}]"
        return f"const:{val.value!r}" + ("?" if val.extra.get("setting") else "")
    if val.kind == "instance":
        attrs = val.extra.get("attrs", {})
        inner = ",".join(f"{k}:{val_signature(v, depth + 1)}" for k, v in sorted(attrs.items()))
        return f"instance:{val.value}{{{inner}}}"
    if val.kind in ("class", "function", "method", "module", "external", "builtin", "symbol_ref", "builtin_method"):
        return f"{val.kind}:{val.value!r}"
    if val.kind == "unknown":
        options = val.extra.get("candidates")
        if options:
            return f"unknown:{val.value}<{'|'.join(sorted(val_signature(v, depth + 1) for v in options))}>"
        return f"unknown:{val.value}"
    if val.kind == "request":
        return f"request:{val_signature(val.extra.get('url'), depth + 1) if val.extra.get('url') else '?'}"
    return val.kind


def const(value, origin=None, via=None):
    return Val("const", value, origin, via)


def unknown(reason, origin=None, via=None):
    return Val("unknown", reason, origin, via)


def choice(reason, options, origin=None):
    """An unknown value that remembers what it could be, so no option is lost."""
    candidates = {}
    for option in options:
        for val in option.extra.get("candidates", ()) if option.kind == "unknown" else (option,):
            candidates.setdefault(val_signature(val), val)
    extra = {"candidates": list(candidates.values())} if candidates else {}
    if any(option.extra.get("bag") for option in options):
        extra["bag"] = True
    return Val("unknown", reason, origin, extra=extra)


def elements(val):
    """What a list, dict or other container is known to hold."""
    if val.kind == "const" and isinstance(val.value, dict):
        return list(val.value.values())
    if val.kind == "const" and isinstance(val.value, (list, tuple)):
        return list(val.value)
    if val.kind == "unknown":
        found = []
        for option in val.extra.get("candidates", ()):
            held = elements(option)
            found += held if held else [option]
        return found
    return []


def runtime_keyed(container):
    """Values stored in a dictionary under a key the gate could not read."""
    return [v for k, v in container.items() if isinstance(k, str) and k.startswith("<dynamic:")]


def bag(reason, items, origin=None):
    """A container whose order or keys are not known, but whose possible contents are."""
    result = choice(reason, items, origin)
    result.extra["bag"] = True
    return result


def pick(reason, container, origin=None):
    """Any one item out of a container."""
    if container.extra.get("plain"):
        return container
    result = choice(reason, elements(container), origin)
    result.extra.pop("bag", None)
    return result


def text_of(val):
    """The text of a value, with ... for each part only known while running."""
    if val.kind == "const" and isinstance(val.value, (str, int, float)):
        return str(val.value)
    return val.extra.get("text", "...")


def partly_known(text, reason, origin):
    """Joined text with a gap. If the host comes before the gap, the destination is still certain."""
    if KNOWN_HOST_RE.match(text):
        return from_setting(const(text, origin))
    return Val("unknown", reason, origin, extra={"text": text})


def from_setting(val):
    """The same value, marked as only a default: a setting can replace it when the agent runs."""
    return Val(val.kind, val.value, val.origin, val.via, extra={**val.extra, "setting": True})


def truthiness(val):
    if val.extra.get("setting"):
        return None
    if val.kind == "unknown":
        return None
    if val.kind == "const":
        value = val.value
        if isinstance(value, (dict, list, tuple)):
            return bool(value)
        return bool(value)
    if val.kind in ("class", "function", "instance", "module", "external", "builtin", "method", "request"):
        return True
    return None


class FuncInfo:
    __slots__ = ("qid", "module_name", "name", "node", "file", "class_name", "is_async", "closure")

    def __init__(self, qid, module_name, name, node, file, class_name=None):
        self.qid = qid
        self.module_name = module_name
        self.name = name
        self.node = node
        self.file = file
        self.class_name = class_name
        self.is_async = isinstance(node, ast.AsyncFunctionDef)
        self.closure = {}  # names from the enclosing function, for nested functions and lambdas

    @property
    def short_name(self):
        if self.class_name:
            return f"{self.class_name}.{self.name}"
        return self.name


class ClassInfo:
    __slots__ = ("qid", "module_name", "name", "node", "file", "methods")

    def __init__(self, qid, module_name, name, node, file):
        self.qid = qid
        self.module_name = module_name
        self.name = name
        self.node = node
        self.file = file
        self.methods = {}


class ModuleInfo:
    __slots__ = ("name", "file", "tree", "is_package", "source", "env", "top_names", "env_loading", "env_ready")

    def __init__(self, name, file, tree, is_package, source):
        self.name = name
        self.file = file
        self.tree = tree
        self.is_package = is_package
        self.source = source
        self.env = {}
        self.top_names = set()
        self.env_loading = False
        self.env_ready = False


class Ctx:
    __slots__ = ("module", "env", "file", "func", "path", "active", "returns")

    def __init__(self, module, env, file, func=None, path=None, active=None):
        self.module = module
        self.env = env
        self.file = file
        self.func = func
        self.path = path
        self.active = active if active is not None else set()
        self.returns = []

    def branch(self, env):
        ctx = Ctx(self.module, env, self.file, self.func, self.path, self.active)
        ctx.returns = self.returns
        return ctx


class _ReturnSignal(Exception):
    pass


class _TooMuchWork(Exception):
    """This entry point branches too much to follow in a reasonable time."""


class _RaiseSignal(Exception):
    pass


class _BreakSignal(Exception):
    pass


class _ContinueSignal(Exception):
    pass


def format_path(path):
    return " -> ".join(f"{hop['label']} ({hop['file']}:{hop['line']})" for hop in path)


def path_key_for(path):
    return " > ".join(f"{hop['target']}@{hop['file']}:{hop['line']}" for hop in path)


def _with_provenance(val, prov_path):
    extra = dict(val.extra)
    if not extra.get("prov_path"):
        extra["prov_path"] = list(prov_path)
    return Val(val.kind, val.value, val.origin, val.via, extra=extra)


def _merge_provenance(val, base_path):
    prov_path = val.extra.get("prov_path") if val is not None else None
    base = list(base_path)
    if not prov_path:
        return base
    prov = list(prov_path)
    common = 0
    while common < len(prov) and common < len(base) and prov[common] == base[common]:
        common += 1
    return base[:common] + prov[common:] + base[common:]


def _collect_target_names(target, out):
    if isinstance(target, ast.Name):
        out.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _collect_target_names(elt, out)
    elif isinstance(target, ast.Starred):
        _collect_target_names(target.value, out)


class Analyzer:
    def __init__(self, snapshot_dir, policy, collect_dynamic=True):
        self.snapshot_dir = Path(snapshot_dir)
        self.policy = policy
        self.collect_dynamic = collect_dynamic
        if not self.snapshot_dir.is_dir():
            raise GateError("snapshot_missing", f"Snapshot directory not found: {snapshot_dir}")
        self.manifest = self._load_manifest()
        self.modules = {}
        self.functions = {}
        self.classes = {}
        self._load_modules()
        self.source_folders = {".".join(parts[: i + 1]) for parts in (m.split(".") for m in self.modules) for i, p in enumerate(parts[:-1]) if p == "src"}
        self.current_entry_id = None
        self.work = 0
        self.setting_seen = []
        self.approved_packages, self.unread_packages = set(), set()
        self.current_endpoints = {}
        self.current_unknowns = {}
        self.other_arguments = False  # following an entry with arguments other than its defaults
        self.undecorated = set()  # functions being called without their decorators
        self.globals_by_function = {}
        self.modules_run = set()  # modules whose top-level code this entry has already run

    # ------------------------------------------------------------------ setup
    def _load_manifest(self):
        manifest_path = self.snapshot_dir / "entry_manifest.json"
        if not manifest_path.is_file():
            raise GateError("missing_manifest", f"entry_manifest.json not found in {self.snapshot_dir}")
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise GateError("invalid_manifest", f"entry_manifest.json is not valid JSON: {exc}") from exc
        if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
            raise GateError("invalid_manifest", "entry_manifest.json must contain an 'entries' list")
        if not raw["entries"]:
            raise GateError("invalid_manifest", "entry_manifest.json must declare at least one entry")
        seen = set()
        entries = []
        for index, entry in enumerate(raw["entries"]):
            if not isinstance(entry, dict):
                raise GateError("invalid_manifest", f"entries[{index}] must be an object")
            entry_id = entry.get("id")
            module = entry.get("module")
            function = entry.get("function")
            if not isinstance(entry_id, str) or not entry_id.strip():
                raise GateError("invalid_manifest", f"entries[{index}] needs a non-empty string 'id'")
            if entry_id in seen:
                raise GateError("invalid_manifest", f"duplicate entry id '{entry_id}'")
            seen.add(entry_id)
            if not isinstance(module, str) or not module.strip() or not isinstance(function, str) or not function.strip():
                raise GateError("invalid_manifest", f"entry '{entry_id}' needs string 'module' and 'function'")
            declared = entry.get("declared_credentials", [])
            if declared is None:
                declared = []
            if not isinstance(declared, list) or not all(isinstance(c, str) and c.strip() for c in declared):
                raise GateError("invalid_manifest", f"entry '{entry_id}' declared_credentials must be a list of strings")
            smoke = entry.get("smoke")
            if smoke is not None:
                if not isinstance(smoke, dict):
                    raise GateError("invalid_manifest", f"entry '{entry_id}' smoke must be an object")
                command = smoke.get("command")
                if not isinstance(command, list) or not command or not all(isinstance(part, str) and part for part in command):
                    raise GateError("invalid_manifest", f"entry '{entry_id}' smoke.command must be a non-empty list of strings")
                if not isinstance(smoke.get("expected_exit"), int) or isinstance(smoke.get("expected_exit"), bool):
                    raise GateError("invalid_manifest", f"entry '{entry_id}' smoke.expected_exit must be an integer")
                signature = smoke.get("expected_stdout_signature")
                if not isinstance(signature, str) or not signature.strip():
                    raise GateError("invalid_manifest", f"entry '{entry_id}' smoke.expected_stdout_signature must be a string")
            normalized = dict(entry)
            normalized["declared_credentials"] = sorted(set(declared))
            approved = entry.get("approved_packages", [])
            if not isinstance(approved, list) or not all(isinstance(p, str) for p in approved):
                raise GateError("invalid_manifest", f"entry '{entry_id}' approved_packages must be a list of strings")
            normalized["smoke"] = smoke
            entries.append(normalized)
        raw = dict(raw)
        raw["entries"] = entries
        return raw

    def _module_name_for(self, rel_parts):
        if rel_parts[-1] == "__init__.py":
            parts = rel_parts[:-1]
            return ".".join(parts) if parts else "__root__"
        return ".".join(rel_parts[:-1] + [rel_parts[-1][:-3]])

    def _load_modules(self):
        py_files = []
        for path in self.snapshot_dir.rglob("*.py"):
            rel = path.relative_to(self.snapshot_dir)
            if any(part.startswith(".") or part in SKIP_DIRS for part in rel.parts):
                continue
            py_files.append((rel.as_posix(), path))
        py_files.sort()
        for rel, path in py_files:
            try:
                source = path.read_text(encoding="utf-8")
            except Exception as exc:  # noqa: BLE001
                raise GateError("parse_error", f"Could not read {rel}: {exc}", file=rel) from exc
            try:
                tree = ast.parse(source, filename=rel)
            except SyntaxError as exc:
                line = exc.lineno or 1
                raise GateError(
                    "parse_error",
                    f"SyntaxError in {rel}:{line}: {exc.msg}",
                    file=rel,
                    line=line,
                ) from exc
            rel_parts = rel.split("/")
            module_name = self._module_name_for(rel_parts)
            if module_name in self.modules:
                raise GateError("parse_error", f"Duplicate module name '{module_name}' from {rel}")
            is_package = rel_parts[-1] == "__init__.py"
            module = ModuleInfo(module_name, rel, tree, is_package, source)
            self._collect_top_names(module)
            self.modules[module_name] = module
        # Register top-level functions and classes after all modules exist.
        for module in self.modules.values():
            for stmt in module.tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._register_function(module, stmt, f"{module.name}.{stmt.name}")
                elif isinstance(stmt, ast.ClassDef):
                    self._register_class(module, stmt, f"{module.name}.{stmt.name}")

    def _collect_top_names(self, module):
        names = module.top_names
        queue = list(module.tree.body)
        while queue:
            stmt = queue.pop(0)
            if isinstance(stmt, FILE_BLOCKS):
                for part in getattr(stmt, "handlers", []) + getattr(stmt, "cases", []) + [stmt]:
                    for field in ("body", "orelse", "finalbody"):
                        queue += getattr(part, field, [])
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(stmt.name)
            elif isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    _collect_target_names(target, names)
            elif isinstance(stmt, ast.AnnAssign):
                _collect_target_names(stmt.target, names)
            elif isinstance(stmt, ast.AugAssign):
                _collect_target_names(stmt.target, names)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    names.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name != "*":
                        names.add(alias.asname or alias.name)

    def _register_function(self, module, node, qid, class_name=None):
        info = FuncInfo(qid, module.name, node.name, node, module.file, class_name=class_name)
        self.functions[qid] = info
        return info

    def _register_class(self, module, node, qid):
        info = ClassInfo(qid, module.name, node.name, node, module.file)
        self.classes[qid] = info
        for stmt in node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                method_qid = f"{qid}.{stmt.name}"
                method = self._register_function(module, stmt, method_qid, class_name=node.name)
                info.methods[stmt.name] = method
        return info

    def _register_nested(self, module, node, parent_qid):
        qid = f"{parent_qid}.<locals>.{node.name}"
        counter = 2
        while qid in self.functions or qid in self.classes:
            qid = f"{parent_qid}.<locals>.{node.name}#{counter}"
            counter += 1
        if isinstance(node, ast.ClassDef):
            return self._register_class(module, node, qid)
        return self._register_function(module, node, qid)

    # ----------------------------------------------------------- module envs
    def ensure_module_env(self, module):
        if module.env_ready or module.env_loading:
            return
        module.env_loading = True
        for stmt in module.tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qid = f"{module.name}.{stmt.name}"
                module.env[stmt.name] = Val("function", qid, (module.file, stmt.lineno))
            elif isinstance(stmt, ast.ClassDef):
                qid = f"{module.name}.{stmt.name}"
                module.env[stmt.name] = Val("class", qid, (module.file, stmt.lineno))
        module.env.setdefault("__name__", const(self.python_name(module)))
        ctx = Ctx(module, module.env, module.file, None, None, set())
        for stmt in module.tree.body:
            try:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.run_decorators(stmt, ctx)
                elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    self.bind_import(stmt, ctx, module)
                elif isinstance(stmt, ast.Assign):
                    val = self.eval_expr(stmt.value, ctx)
                    self.assign_targets(stmt.targets, val, ctx)
                elif isinstance(stmt, ast.AnnAssign):
                    if stmt.value is not None:
                        val = self.eval_expr(stmt.value, ctx)
                        self.assign_targets([stmt.target], val, ctx)
                elif isinstance(stmt, ast.AugAssign):
                    self._exec_augassign(stmt, ctx)
                elif isinstance(stmt, FILE_BLOCKS):
                    self.exec_stmt(stmt, ctx)
            except (_ReturnSignal, _RaiseSignal, _BreakSignal, _ContinueSignal):
                pass
        module.env_ready = True
        module.env_loading = False

    def bind_import(self, node, ctx, module):
        origin = (ctx.file, getattr(node, "lineno", 1))
        if isinstance(node, ast.Import):
            for alias in node.names:
                target = self.project_name(alias.name, module)
                if alias.asname:
                    if target in self.modules:
                        ctx.env[alias.asname] = Val("module", target, origin)
                    else:
                        ctx.env[alias.asname] = Val("external", target, origin)
                else:
                    first = alias.name.split(".")[0]
                    if target != alias.name:
                        first_module = target[: len(target) - len(alias.name)] + first
                        ctx.env[first] = Val("module", first_module, origin) if first_module in self.modules else unknown(f"unknown module {first_module}", origin)
                    elif first in self.modules:
                        ctx.env[first] = Val("module", first, origin)
                    else:
                        ctx.env[first] = Val("external", first, origin)
            return
        if node.level:
            if module.is_package:
                base_parts = module.name.split(".") if module.name and module.name != "__root__" else []
            else:
                base_parts = module.name.split(".")[:-1]
            drop = node.level - 1
            if drop > 0:
                base_parts = base_parts[:-drop] if drop <= len(base_parts) else []
            base = ".".join(base_parts)
            target_mod = f"{base}.{node.module}" if node.module else base
        else:
            target_mod = self.project_name(node.module or "", module)
        if target_mod in self.modules:
            tmod = self.modules[target_mod]
            for alias in node.names:
                if alias.name == "*":
                    for name in sorted(tmod.top_names):
                        ctx.env[name] = Val("symbol_ref", (target_mod, name), origin)
                    continue
                bind_name = alias.asname or alias.name
                if alias.name in tmod.top_names:
                    ctx.env[bind_name] = Val("symbol_ref", (target_mod, alias.name), origin)
                elif f"{target_mod}.{alias.name}" in self.modules:
                    ctx.env[bind_name] = Val("module", f"{target_mod}.{alias.name}", origin)
                else:
                    ctx.env[bind_name] = unknown(f"imported symbol {target_mod}.{alias.name} not found", origin)
        else:
            for alias in node.names:
                if alias.name == "*":
                    continue
                bind_name = alias.asname or alias.name
                if f"{target_mod}.{alias.name}" in self.modules:  # a folder without __init__.py
                    ctx.env[bind_name] = Val("module", f"{target_mod}.{alias.name}", origin)
                    continue
                ctx.env[bind_name] = Val("external", f"{target_mod}.{alias.name}", origin)

    def project_name(self, name, importer):
        """Find a project file whose folder, such as src, is on the import path but not in its module name."""
        if not name or name in self.modules or name.split(".", 1)[0] in KNOWN:
            return name
        first, _, rest = name.partition(".")
        folders = importer.name.split(".")[:-1]
        roots = [".".join(folders[:n]) for n in range(len(folders), 0, -1)] + sorted(self.source_folders)
        for root in roots:
            if any(m == f"{root}.{first}" or m.startswith(f"{root}.{first}.") for m in self.modules):
                return f"{root}.{name}"
        return name

    def get_symbol(self, module_name, name):
        module = self.modules.get(module_name)
        if module is None:
            return unknown(f"unknown module {module_name}")
        self.ensure_module_env(module)
        if name in module.env:
            return self.resolve(module.env[name])
        candidate = f"{module_name}.{name}"
        if candidate in self.modules:
            return Val("module", candidate, origin=(self.modules[candidate].file, 1))
        return unknown(f"unresolved symbol {module_name}.{name}")

    def resolve(self, val, depth=0):
        while val is not None and val.kind == "symbol_ref" and depth < 30:
            module_name, name = val.value
            val = self.get_symbol(module_name, name)
            depth += 1
        if val is None:
            return unknown("missing value")
        if val.kind == "symbol_ref":
            return unknown(f"symbol resolution cycle at {val.value}")
        return val

    # ------------------------------------------------------------ expression
    def eval_expr(self, node, ctx):
        """Work out a value. One worked out from a setting is itself only a default."""
        self.setting_seen.append(False)
        try:
            val = self._eval_expr(node, ctx)
        finally:
            seen = self.setting_seen.pop()
        if seen and isinstance(node, WORKED_OUT) and val.kind == "const" and not isinstance(val.value, (dict, list, tuple)):
            val = from_setting(val)
        if (val.extra.get("setting") or seen and val.kind == "builtin_method") and self.setting_seen:
            self.setting_seen[-1] = True
        return val

    def _eval_expr(self, node, ctx):
        origin = (ctx.file, getattr(node, "lineno", 1))
        if isinstance(node, ast.Constant):
            return const(node.value, origin)
        if isinstance(node, ast.Name):
            if node.id in ctx.env:
                return self.resolve(ctx.env[node.id])
            module = ctx.module
            if module is not None:
                self.ensure_module_env(module)
                if ctx.env is not module.env and node.id in module.env:
                    return self.resolve(module.env[node.id])
                candidate = f"{module.name}.{node.id}"
                if candidate in self.modules:
                    return Val("module", candidate, origin)
            if node.id in BUILTINS:
                return Val("builtin", node.id, origin)
            return unknown(f"unresolved name '{node.id}'", origin)
        if isinstance(node, ast.Attribute):
            base = self.eval_expr(node.value, ctx)
            return self.get_attr(base, node.attr, ctx, origin)
        if isinstance(node, ast.Subscript):
            base = self.eval_expr(node.value, ctx)
            if isinstance(node.slice, ast.Slice):
                return unknown("slice expression not evaluated", origin)
            key = self.eval_expr(node.slice, ctx)
            return self.subscript(self.resolve(base), key, origin)
        if isinstance(node, ast.Call):
            return self.eval_call(node, ctx)
        if isinstance(node, ast.BinOp):
            left = self.eval_expr(node.left, ctx)
            right = self.eval_expr(node.right, ctx)
            if left.kind == "const" and right.kind == "const":
                lv, rv = left.value, right.value
                try:
                    if isinstance(node.op, ast.Add):
                        if isinstance(lv, str) and isinstance(rv, str):
                            return const(lv + rv, origin)
                        if isinstance(lv, (int, float)) and isinstance(rv, (int, float)):
                            return const(lv + rv, origin)
                        if isinstance(lv, list) and isinstance(rv, list):
                            return const(lv + rv, origin)
                    elif isinstance(node.op, ast.Sub) and isinstance(lv, (int, float)) and isinstance(rv, (int, float)):
                        return const(lv - rv, origin)
                    elif isinstance(node.op, ast.Mult):
                        if isinstance(lv, str) and isinstance(rv, int):
                            return const(lv * rv, origin)
                        if isinstance(lv, (int, float)) and isinstance(rv, (int, float)):
                            return const(lv * rv, origin)
                    elif isinstance(node.op, ast.Div) and isinstance(lv, (int, float)) and isinstance(rv, (int, float)) and rv != 0:
                        return const(lv / rv, origin)
                    elif isinstance(node.op, ast.Mod) and isinstance(lv, str):
                        if isinstance(rv, tuple):
                            rvals = [v.value if v.kind == "const" else "?" for v in rv]
                            return const(lv % tuple(rvals), origin)
                        if isinstance(rv, dict):
                            return const(lv % {k: (v.value if v.kind == "const" else "?") for k, v in rv.items()}, origin)
                        return const(lv % (rv.value if isinstance(rv, Val) else rv), origin)
                except Exception:  # noqa: BLE001
                    return unknown("constant binary operation failed", origin)
                if isinstance(lv, (dict, list, tuple)) or isinstance(rv, (dict, list, tuple)):
                    return bag("combined containers", self.resolve_all(elements(left) + elements(right)), origin)
            if left.extra.get("bag") or right.extra.get("bag"):
                return bag("combined containers", self.resolve_all(elements(left) + elements(right)), origin)
            if isinstance(node.op, ast.Add):
                return partly_known(text_of(left) + text_of(right), "non-constant binary expression", origin)
            return unknown("non-constant binary expression", origin)
        if isinstance(node, ast.UnaryOp):
            operand = self.eval_expr(node.operand, ctx)
            if isinstance(node.op, ast.Not):
                truth = truthiness(operand)
                if truth is not None:
                    return const(not truth, origin)
                return unknown("ambiguous negation", origin)
            if operand.kind == "const" and isinstance(operand.value, (int, float)):
                if isinstance(node.op, ast.USub):
                    return const(-operand.value, origin)
                if isinstance(node.op, ast.UAdd):
                    return const(+operand.value, origin)
            return unknown("non-constant unary expression", origin)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                last = const(None, origin)
                options = []
                for value_node in node.values:
                    last = self.eval_expr(value_node, ctx)
                    truth = truthiness(last)
                    if truth is True:
                        return choice("ambiguous 'or' expression", options + [last], origin) if options else last
                    if truth is None:
                        options.append(last)
                return choice("ambiguous 'or' expression", options + [last], origin) if options else last
            if isinstance(node.op, ast.And):
                last = const(None, origin)
                options = []
                for value_node in node.values:
                    last = self.eval_expr(value_node, ctx)
                    truth = truthiness(last)
                    if truth is False:
                        return choice("ambiguous 'and' expression", options + [last], origin) if options else last
                    if truth is None:
                        options.append(last)
                return choice("ambiguous 'and' expression", options + [last], origin) if options else last
            return unknown("unsupported boolean operator", origin)
        if isinstance(node, ast.Compare):
            left = self.eval_expr(node.left, ctx)
            comps = [self.eval_expr(c, ctx) for c in node.comparators]
            vals = [left] + comps
            if all(v.kind == "const" for v in vals):
                raw = [v.value for v in vals]
                try:
                    result = True
                    for i, op in enumerate(node.ops):
                        a, b = raw[i], raw[i + 1]
                        if isinstance(op, ast.Eq):
                            ok = a == b
                        elif isinstance(op, ast.NotEq):
                            ok = a != b
                        elif isinstance(op, ast.Lt):
                            ok = a < b
                        elif isinstance(op, ast.LtE):
                            ok = a <= b
                        elif isinstance(op, ast.Gt):
                            ok = a > b
                        elif isinstance(op, ast.GtE):
                            ok = a >= b
                        elif isinstance(op, ast.In):
                            ok = a in b
                        elif isinstance(op, ast.NotIn):
                            ok = a not in b
                        elif isinstance(op, ast.Is):
                            ok = a is b
                        elif isinstance(op, ast.IsNot):
                            ok = a is not b
                        else:
                            return unknown("unsupported comparison operator", origin)
                        result = result and ok
                    return const(result, origin)
                except Exception:  # noqa: BLE001
                    return unknown("constant comparison failed", origin)
            return unknown("non-constant comparison", origin)
        if isinstance(node, ast.IfExp):
            test_val = self.eval_expr(node.test, ctx)
            truth = truthiness(test_val)
            if truth is True:
                return self.eval_expr(node.body, ctx)
            if truth is False:
                return self.eval_expr(node.orelse, ctx)
            left = self.eval_expr(node.body, ctx)
            right = self.eval_expr(node.orelse, ctx)
            if val_signature(left) == val_signature(right):
                return left
            return choice("ambiguous conditional value", [left, right], origin)
        if isinstance(node, ast.JoinedStr):
            parts = []
            known = True  # keep going after an unknown field: a later one may still run code
            for value in node.values:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    parts.append(value.value)
                elif isinstance(value, ast.FormattedValue):
                    inner = self.eval_expr(value.value, ctx)
                    if value.format_spec is not None:
                        self.eval_expr(value.format_spec, ctx)
                    if inner.kind != "const" or not isinstance(inner.value, (str, int, float, bool)):
                        known = False
                    parts.append(text_of(inner))
                else:
                    known = False
            return const("".join(parts), origin) if known else partly_known("".join(parts), "non-constant f-string", origin)
        if isinstance(node, ast.List):
            return self.eval_items(node.elts, list, ctx, origin)
        if isinstance(node, ast.Tuple):
            return self.eval_items(node.elts, tuple, ctx, origin)
        if isinstance(node, ast.Set):
            return self.eval_items(node.elts, list, ctx, origin)
        if isinstance(node, ast.Dict):
            result = {}
            unpacked = False
            hidden = []
            for key_node, value_node in zip(node.keys, node.values):
                if key_node is None:
                    more = self.resolve(self.eval_expr(value_node, ctx))
                    if more.kind == "const" and isinstance(more.value, dict):
                        result.update(more.value)
                    else:
                        unpacked = True
                        hidden += elements(more)
                    continue
                key = self.eval_expr(key_node, ctx)
                value = self.eval_expr(value_node, ctx)
                if key.kind == "const" and isinstance(key.value, (str, int, bool)):
                    result[key.value] = value
                else:
                    result[f"<dynamic:{len(result)}>"] = value
            if unpacked:
                return bag("dict unpacking not evaluated", [*self.resolve_all(result.values()), *hidden], origin)
            return const(result, origin)
        if isinstance(node, ast.Await):
            return self.eval_expr(node.value, ctx)
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            if node.value is not None:
                self.eval_expr(node.value, ctx)
            return unknown("value sent into a generator", origin)
        if isinstance(node, ast.NamedExpr):
            val = self.eval_expr(node.value, ctx)
            self.assign_targets([node.target], val, ctx)
            return val
        if isinstance(node, ast.Starred):
            return self.eval_expr(node.value, ctx)
        if isinstance(node, ast.Lambda):
            body = ast.copy_location(ast.Return(node.body), node.body)
            func = ast.copy_location(ast.FunctionDef("<lambda>", node.args, [body], [], None), node)
            info = self._register_nested(ctx.module, func, ctx.func.qid if ctx.func is not None else ctx.module.name)
            info.closure = {} if ctx.env is ctx.module.env else ctx.env
            return Val("function", info.qid, origin)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self.eval_comprehension(node, ctx)
        if isinstance(node, ast.Slice):
            return unknown("slice not evaluated", origin)
        return unknown(f"unsupported expression {type(node).__name__}", origin)

    def eval_items(self, nodes, make, ctx, origin):
        items, known = [], True
        for node in nodes:
            value = self.eval_expr(node, ctx)
            if isinstance(node, ast.Starred):
                value = self.resolve(value)
                known = known and value.kind == "const" and isinstance(value.value, (list, tuple))
                items += elements(value)
            else:
                items.append(value)
        return const(make(items), origin) if known else bag("list with unknown parts", self.resolve_all(items), origin)

    def resolve_all(self, values):
        return [self.resolve(v) for v in values]

    def subscript(self, base, key, origin):
        if key.extra.get("setting"):
            key = unknown("a setting", origin)
        if base.extra.get("bag") or base.extra.get("plain"):
            return pick(base.value, base, origin)
        if base.kind == "unknown" and base.extra.get("candidates"):
            return choice(base.value, [self.subscript(v, key, origin) for v in base.extra["candidates"]], origin)
        if base.kind == "external" and (base.value == "os.environ" or base.value.endswith(".environ")):
            if key.kind == "const" and isinstance(key.value, str):
                return unknown(
                    f"environment variable {key.value} has no static default",
                    origin,
                    via=f"env:{key.value}",
                )
            return unknown("dynamic environment variable name", origin)
        if base.kind == "const":
            container = base.value
            if isinstance(container, dict):
                if key.kind == "const":
                    if key.value in container:
                        return container[key.value]
                    if runtime_keyed(container):
                        return choice("key set at runtime", self.resolve_all(runtime_keyed(container)), origin)
                    return unknown(f"missing config key '{key.value}'", origin)
                return choice("dynamic config key", self.resolve_all(container.values()), origin)
            if isinstance(container, (list, tuple)):
                if key.kind == "const" and isinstance(key.value, int) and -len(container) <= key.value < len(container):
                    return container[key.value]
                if key.kind == "const":
                    return unknown("dynamic or out-of-range list index", origin)
                return choice("dynamic or out-of-range list index", self.resolve_all(container), origin)
            if isinstance(container, str) and key.kind == "const" and isinstance(key.value, int):
                try:
                    return const(container[key.value], origin)
                except IndexError:
                    return unknown("string index out of range", origin)
        return unknown(f"subscript on {base.kind}", origin)

    def eval_comprehension(self, node, ctx):
        """Walk every expression a comprehension can run, item by item when the items are known."""
        origin = (ctx.file, getattr(node, "lineno", 1))
        inner = ctx.branch(dict(ctx.env))
        held = []

        def walk(index):
            if index == len(node.generators):
                if isinstance(node, ast.DictComp):
                    self.eval_expr(node.key, inner)
                held.append(self.resolve(self.eval_expr(node.value if isinstance(node, ast.DictComp) else node.elt, inner)))
                return
            gen = node.generators[index]
            items = self.resolve(self.eval_expr(gen.iter, inner))
            if items.kind == "const" and isinstance(items.value, (list, tuple)) and len(items.value) <= 200:
                values = items.value
            else:
                values = [pick("loop item from unknown iterable", items, origin)]
            for value in values:
                self.assign_target(gen.target, value, inner)
                if all(truthiness(self.eval_expr(test, inner)) is not False for test in gen.ifs):
                    walk(index + 1)

        walk(0)
        return bag("comprehension not statically evaluated", held, origin)

    def base_classes(self, cls):
        module = self.modules[cls.module_name]
        self.ensure_module_env(module)
        bctx = Ctx(module, dict(module.env), cls.file, None, None, set())
        for expr in cls.node.bases:
            base = self.resolve(self.eval_expr(expr, bctx))
            info = self.classes.get(base.value) if base.kind == "class" else None
            if info is not None and info is not cls:
                yield info

    def find_method(self, cls, name, seen=()):
        """Look a method up on a class, then on its parents."""
        if name in cls.methods:
            return cls.methods[name]
        for base in self.base_classes(cls) if cls.qid not in seen else ():
            method = self.find_method(base, name, (*seen, cls.qid))
            if method is not None:
                return method
        return None

    def call_dunder(self, val, names, ctx, node):
        """Run special methods that Python calls for us, such as __enter__ and __iter__."""
        result = None
        for option in val.extra.get("candidates", ()) if val.kind == "unknown" else (val,):
            cls = self.classes.get(option.value) if option.kind == "instance" else None
            for name in names if cls is not None else ():
                method = self.find_method(cls, name)
                if method is not None:
                    bound = Val("method", method.qid, option.origin, extra={"bound_self": option})
                    result = self.call_method(bound, [], {}, ctx, node)
        return result

    def call_decorated(self, finfo, raw, args, kwargs, ctx, node):
        """Call what the project's own decorators turned a function into. None means there are none."""
        if not finfo.node.decorator_list or finfo.qid in self.undecorated:
            return None
        module = self.modules[finfo.module_name]
        self.ensure_module_env(module)
        dctx = Ctx(module, {**module.env, **finfo.closure}, finfo.file, None, ctx.path, ctx.active)
        self.undecorated.add(finfo.qid)
        try:
            value = raw
            for expr in reversed(finfo.node.decorator_list):
                decorator = self.resolve(self.eval_expr(expr, dctx))
                if decorator.kind in ("function", "method", "instance") or (
                    decorator.kind == "class" and decorator.value in self.classes
                ):
                    value = self.dispatch_call(decorator, [value], {}, ctx, node)
            if value is raw or (value.kind == "unknown" and not value.extra.get("candidates")):
                return None
            return self.dispatch_call(value, args, kwargs, ctx, node)
        finally:
            self.undecorated.discard(finfo.qid)

    def run_decorators(self, stmt, ctx):
        """Python calls a function's decorators when the file loads, which is how many agents list their tools."""
        finfo = self.functions.get(f"{ctx.module.name}.{stmt.name}") if ctx.func is None else None
        if finfo is None or not stmt.decorator_list:
            return
        value = Val("function", finfo.qid, (ctx.file, stmt.lineno))
        for expr in reversed(stmt.decorator_list):
            decorator = self.resolve(self.eval_expr(expr, ctx))
            if decorator.kind in ("function", "method"):
                result = self.dispatch_call(decorator, [value], {}, ctx, stmt)
                value = result if result.kind in ("function", "method", "instance") else value

    def global_names(self, finfo):
        if finfo.qid not in self.globals_by_function:
            self.globals_by_function[finfo.qid] = {
                name for stmt in ast.walk(finfo.node) if isinstance(stmt, ast.Global) for name in stmt.names
            }
        return self.globals_by_function[finfo.qid]

    def python_name(self, module):
        """A file started as a script also runs the code under its main guard."""
        script = any(e.get("script") and e["module"] == module.name for e in self.manifest["entries"])
        return "__main__" if script else module.name

    def imported_modules(self, module, seen):
        """The module and every project module its top level imports, since importing runs their code."""
        if module.name in seen:
            return
        seen[module.name] = module
        self.ensure_module_env(module)
        for val in list(module.env.values()):
            name = val.value if val.kind == "module" else val.value[0] if val.kind == "symbol_ref" else None
            if name in self.modules:
                self.imported_modules(self.modules[name], seen)

    def run_module_code(self, first, path, active):
        """Follow what importing a project file does: its top-level code runs."""
        skip = (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        seen = {}
        self.imported_modules(first, seen)
        for module in seen.values():
            if module.name in self.modules_run:
                continue
            self.modules_run.add(module.name)
            body = [stmt for stmt in module.tree.body if not isinstance(stmt, skip)]
            env = {**module.env, "__name__": const(self.python_name(module))}
            ctx = Ctx(module, env, module.file, None, path, set(active))
            try:
                self.exec_block(body, ctx)
                for stmt in module.tree.body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.run_decorators(stmt, ctx)
            except (_ReturnSignal, _RaiseSignal, _BreakSignal, _ContinueSignal):
                pass

    def run_import(self, stmt, ctx):
        """An import inside a function runs the imported project file at that point."""
        names = {alias.name for alias in stmt.names} if isinstance(stmt, ast.Import) else set()
        for alias in stmt.names:
            val = ctx.env.get(alias.asname or alias.name.split(".")[0])
            if val is not None and val.kind == "module":
                names.add(val.value)
            elif val is not None and val.kind == "symbol_ref":
                names.add(val.value[0])
        for name in sorted(names & set(self.modules)):
            hop = {
                "kind": "call", "label": f"import {name}", "target": f"import:{name}", "file": ctx.file, "line": stmt.lineno,
                "callee_file": self.modules[name].file, "callee_line": 1,
            }
            self.run_module_code(self.modules[name], [*ctx.path, hop], ctx.active)

    def run_callbacks(self, name, args, kwargs, ctx, node):
        """A function handed to code we cannot see may be called there, so follow it."""
        for position, val in enumerate([*args, *kwargs.values()]):
            options = val.extra.get("candidates", ()) if val.kind == "unknown" else (val,)
            passed = args[position + 1:] if name in FORWARDS_ARGS else []
            if "target" in kwargs and "args" in kwargs and kwargs["args"].kind == "const":
                passed = list(kwargs["args"].value or ())
            for option in options:
                if option.kind in ("function", "method"):
                    self.dispatch_call(option, passed, {}, ctx, node)

    def class_attribute(self, cls, attr, depth=0):
        """A value written in the class body, such as a default or a stored function."""
        module = self.modules[cls.module_name]
        self.ensure_module_env(module)
        for stmt in reversed(cls.node.body):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target] if isinstance(stmt, ast.AnnAssign) else []
            if getattr(stmt, "value", None) is not None and any(isinstance(t, ast.Name) and t.id == attr for t in targets):
                value = self.resolve(self.eval_expr(stmt.value, Ctx(module, dict(module.env), cls.file, None, None, set())))
                # A pydantic Settings class fills its fields from the environment.
                fills = any(getattr(b, "attr", getattr(b, "id", "")) == "BaseSettings" for b in cls.node.bases)
                return from_setting(value) if fills and value.kind == "const" else value
        for parent in self.base_classes(cls) if depth < 10 else ():
            value = self.class_attribute(parent, attr, depth + 1)
            if value is not None:
                return value
        return None

    def get_attr(self, base, attr, ctx, origin):
        base = self.resolve(base)
        if base.kind == "super":
            for parent in self.base_classes(self.classes[base.value]):
                method = self.find_method(parent, attr)
                if method is not None:
                    return Val("method", method.qid, origin, extra=dict(base.extra))
            return unknown(f"attribute '{attr}' not found on super()", origin)
        if base.kind == "module":
            module = self.modules.get(base.value)
            if module is not None:
                self.ensure_module_env(module)
                if attr in module.env:
                    return self.resolve(module.env[attr])
                candidate = f"{base.value}.{attr}"
                if candidate in self.modules:
                    return Val("module", candidate, origin)
                return unknown(f"module {base.value} has no attribute '{attr}'", origin)
            return unknown(f"unknown module {base.value}", origin)
        if base.kind == "external":
            return Val("external", f"{base.value}.{attr}", origin)
        if base.kind == "instance":
            attrs = base.extra.setdefault("attrs", {})
            if attr in attrs:
                return self.resolve(attrs[attr])
            cls = self.classes.get(base.value)
            if cls is not None:
                method = self.find_method(cls, attr)
                if method is not None:
                    marks = {getattr(d, "id", getattr(d, "attr", "")) for d in method.node.decorator_list}
                    owner = None if "staticmethod" in marks else base
                    if "classmethod" in marks:
                        owner = Val("class", cls.qid, origin)
                    value = Val("method", method.qid, origin, extra={"bound_self": owner})
                    if marks & {"property", "cached_property"}:
                        return self.call_method(value, [], {}, ctx, ast.Pass(lineno=origin[1]))
                    return value
                value = self.class_attribute(cls, attr)
                if value is not None:
                    return value
                return unknown(f"attribute '{attr}' not found on instance of {cls.name}", origin)
            return unknown(f"class not found for instance {base.value}", origin)
        if attr == "__name__" and base.kind in ("function", "class", "method"):
            return const(base.value.rsplit(".", 1)[-1], origin)
        if attr == "__subclasses__":
            self.record_unknown(ctx, ast.Pass(lineno=origin[1]), "dynamic_construct", "__subclasses__() hides which classes are used")
        if base.kind == "class":
            cls = self.classes.get(base.value)
            method = self.find_method(cls, attr) if cls is not None else None
            if method is not None:
                return Val("method", method.qid, origin, extra={"bound_self": None})
            value = self.class_attribute(cls, attr) if cls is not None else None
            if value is not None:
                return value
            return unknown(f"attribute '{attr}' not found on class {base.value}", origin)
        if base.kind == "const" and isinstance(base.value, (str, dict, list, tuple)):
            return Val("builtin_method", attr, origin, extra={"receiver": base})
        if base.extra.get("bag") and attr in CONTAINER_METHODS:
            return Val("builtin_method", attr, origin, extra={"receiver": base})
        if base.kind == "unknown":
            if base.extra.get("plain"):
                return base
            options = [self.get_attr(v, attr, ctx, origin) for v in base.extra.get("candidates", ())]
            return choice(base.value, options, origin)
        return unknown(f"attribute '{attr}' on {base.kind}", origin)

    def eval_call(self, node, ctx):
        origin = (ctx.file, getattr(node, "lineno", 1))
        func_val = self.eval_expr(node.func, ctx)
        func_val = self.resolve(func_val)
        args = []
        for arg in node.args:
            if isinstance(arg, ast.Starred):
                val = self.eval_expr(arg.value, ctx)
                if val.kind == "const" and isinstance(val.value, (list, tuple)):
                    args.extend(val.value)
                else:
                    args.append(unknown("starred argument", origin))
            else:
                args.append(self.eval_expr(arg, ctx))
        kwargs = {}
        for kw in node.keywords:
            if kw.arg is None:
                val = self.eval_expr(kw.value, ctx)
                if val.kind == "const" and isinstance(val.value, dict):
                    kwargs.update(val.value)
                else:
                    kwargs["<dynamic_kwargs>"] = unknown("dynamic keyword arguments", origin)
            else:
                kwargs[kw.arg] = self.eval_expr(kw.value, ctx)
        return self.dispatch_call(func_val, args, kwargs, ctx, node)

    def dispatch_call(self, func_val, args, kwargs, ctx, node):
        origin = (ctx.file, getattr(node, "lineno", 1))
        self.work += 1
        if self.work > MAX_WORK:
            raise _TooMuchWork
        if func_val.kind == "function":
            finfo = self.functions.get(func_val.value)
            if finfo is None:
                return unknown(f"unknown function {func_val.value}", origin)
            return self.call_user_function(finfo, args, kwargs, ctx, node)

        if func_val.kind == "method":
            return self.call_method(func_val, args, kwargs, ctx, node)

        if func_val.kind == "class":
            return self.instantiate_class(func_val, args, kwargs, ctx, node)

        if func_val.kind == "instance":
            cls = self.classes.get(func_val.value)
            method = self.find_method(cls, "__call__") if cls is not None else None
            if method is not None:
                method_val = Val("method", method.qid, origin, extra={"bound_self": func_val})
                return self.call_method(method_val, args, kwargs, ctx, node)
            return unknown("instance is not callable", origin)

        if func_val.kind == "builtin" and func_val.value == "super" and ctx.func is not None:
            owner = ctx.func.qid.rsplit(".", 1)[0]
            if owner in self.classes:
                params = ctx.func.node.args.posonlyargs + ctx.func.node.args.args
                return Val("super", owner, origin, extra={"bound_self": ctx.env.get(params[0].arg) if params else None})

        if func_val.kind in ("external", "builtin_method", "unknown") or (
            func_val.kind == "builtin" and func_val.value not in INERT_BUILTINS
        ):
            if not func_val.extra.get("candidates"):
                name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                self.run_callbacks(name, args, kwargs, ctx, node)

        if func_val.kind == "builtin":
            return self.eval_builtin_call(func_val.value, args, kwargs, ctx, node)

        if func_val.kind == "external":
            return self.eval_external_call(func_val.value, args, kwargs, ctx, node)

        if func_val.kind == "builtin_method":
            return self.eval_builtin_method_call(func_val, args, kwargs, ctx, node)

        if func_val.kind == "unknown":
            # The code picks what to call while running, so follow every option.
            options = [v for v in func_val.extra.get("candidates", ()) if v.kind in CALLABLE_KINDS]
            if options:
                results = [self.dispatch_call(v, args, kwargs, ctx, node) for v in options]
                return choice("result of a function chosen at runtime", results, origin)
            call_name = ""
            if isinstance(node.func, ast.Attribute):
                call_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                call_name = node.func.id
            if func_val.extra.get("plain"):
                return unknown(func_val.value, origin) if call_name.startswith("parse_") else func_val
            all_vals = list(args) + list(kwargs.values())
            url_arg = next((v for v in all_vals if is_url_val(v)), None)
            if url_arg is not None:
                self.record_unknown(
                    ctx,
                    node,
                    "unknown_sink",
                    f"URL literal passed to unresolved call '{call_name or '<expr>'}' ({func_val.value})",
                )
                return unknown(f"call to unresolved {call_name or '<expr>'}", origin)
            if call_name in SINK_LIKE and any(v.kind == "unknown" for v in all_vals):
                self.record_unknown(
                    ctx,
                    node,
                    "unknown_sink",
                    f"unresolved sink-like call '{call_name}' with ambiguous argument ({func_val.value})",
                )
                return unknown(f"call to unresolved {call_name}", origin)
            return unknown(f"call to unresolved {call_name or '<expr>'}", origin)

        # Calling a non-callable abstract value (for example a config string
        # used as a handler) is ambiguous. Flag it when a URL or unknown
        # argument is passed so it can never silently PASS.
        call_name = ""
        if isinstance(node.func, ast.Attribute):
            call_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            call_name = node.func.id
        all_vals = list(args) + list(kwargs.values())
        if any(is_url_val(v) for v in all_vals) or (
            call_name in SINK_LIKE and any(v.kind == "unknown" for v in all_vals)
        ):
            self.record_unknown(
                ctx,
                node,
                "unknown_sink",
                f"ambiguous call '{call_name or '<expr>'}' on {func_val.kind} value may reach an external sink",
            )
        return unknown(f"call on {func_val.kind}", origin)

    def eval_builtin_call(self, name, args, kwargs, ctx, node):
        origin = (ctx.file, getattr(node, "lineno", 1))
        if name in ("eval", "exec", "compile"):
            self.record_unknown(ctx, node, "dynamic_construct", f"reachable {name}() call")
            return unknown(f"{name}() result", origin)
        if name in ("globals", "locals"):
            self.record_unknown(ctx, node, "dynamic_construct", f"{name}() hides which name is used")
            return unknown(f"{name}() result", origin)
        if name == "__import__":
            self.record_unknown(ctx, node, "dynamic_import", "reachable __import__() call")
            return unknown("__import__ result", origin)
        if name == "getattr":
            if len(args) >= 2 and args[1].kind == "const" and isinstance(args[1].value, str):
                return self.get_attr(args[0], args[1].value, ctx, origin)
            self.record_unknown(ctx, node, "dynamic_construct", "getattr() with dynamic attribute name")
            if len(args) >= 3:
                return args[2]
            return unknown("dynamic getattr result", origin)
        if name == "hasattr":
            if len(args) >= 2 and args[1].kind == "const" and isinstance(args[1].value, str):
                attr = self.get_attr(args[0], args[1].value, ctx, origin)
                return unknown("hasattr result", origin)
            return unknown("hasattr result", origin)
        if name == "str" and args and args[0].kind == "const":
            if isinstance(args[0].value, (str, int, float, bool)) or args[0].value is None:
                return const(str(args[0].value), origin)
        if name == "int" and args and args[0].kind == "const":
            try:
                return const(int(args[0].value), origin)
            except Exception:  # noqa: BLE001
                return unknown("int conversion of non-numeric value", origin)
        if name == "float" and args and args[0].kind == "const":
            try:
                return const(float(args[0].value), origin)
            except Exception:  # noqa: BLE001
                return unknown("float conversion failed", origin)
        if name == "bool":
            if args:
                truth = truthiness(args[0])
                if truth is not None:
                    return const(truth, origin)
            return unknown("bool result", origin)
        if name == "len" and args and args[0].kind == "const":
            try:
                return const(len(args[0].value), origin)
            except Exception:  # noqa: BLE001
                return unknown("len result", origin)
        if name in ("list", "tuple") and args and args[0].kind == "const" and isinstance(args[0].value, (list, tuple)):
            seq = list(args[0].value)
            return const(seq if name == "list" else tuple(seq), origin)
        if name == "dict":
            result = {}
            for arg in args:
                if arg.kind == "const" and isinstance(arg.value, dict):
                    result.update(arg.value)
            for k, v in kwargs.items():
                result[k] = v
            return const(result, origin)
        if name == "range":
            consts = [a.value for a in args if a.kind == "const" and isinstance(a.value, int)]
            if len(consts) == len(args) and consts:
                try:
                    r = list(range(*consts))
                    if len(r) <= 200:
                        return const([const(i, origin) for i in r], origin)
                except Exception:  # noqa: BLE001
                    pass
            return unknown("range result", origin)
        if name == "enumerate" and args and args[0].kind == "const" and isinstance(args[0].value, (list, tuple)):
            start = 0
            if len(args) > 1 and args[1].kind == "const" and isinstance(args[1].value, int):
                start = args[1].value
            items = [const((const(start + i, origin), v), origin) for i, v in enumerate(args[0].value)]
            return const(items, origin)
        if name == "sorted" and args and args[0].kind == "const" and isinstance(args[0].value, (list, tuple)):
            if all(v.kind == "const" and isinstance(v.value, (str, int, float)) for v in args[0].value):
                items = sorted(args[0].value, key=lambda v: v.value)
                return const(items, origin)
            return const(list(args[0].value), origin)
        if name in ("open", "print", "repr", "isinstance", "hasattr", "type", "setattr"):
            return unknown(f"{name}() result", origin)
        if name in ("staticmethod", "classmethod") and args:
            return args[0]
        held = self.resolve_all([item for arg in self.resolve_all(args) for item in elements(arg)])
        if name in ("next", "min", "max"):
            return choice(f"{name} result", held, origin)
        if name in ("list", "tuple", "set", "frozenset", "sorted", "reversed", "iter", "zip", "filter", "enumerate"):
            return bag(f"{name} result", held, origin)
        if name in ("sum", "any", "all"):
            return unknown(f"{name} result", origin)
        return unknown(f"builtin {name} result", origin)

    def eval_external_call(self, dotted, args, kwargs, ctx, node):
        origin = (ctx.file, getattr(node, "lineno", 1))
        if dotted.endswith("import_module") or dotted in ("importlib.__import__", "importlib.util.spec_from_file_location"):
            self.record_unknown(ctx, node, "dynamic_import", f"dynamic import via {dotted}")
            return unknown("dynamic import result", origin)
        if dotted.startswith("subprocess.") or dotted in ("os.system", "os.popen", "os.execv", "os.spawnv"):
            self.record_unknown(ctx, node, "dynamic_construct", f"external process execution via {dotted}")
            return unknown("process result", origin)
        if dotted in ("os.getenv", "os.environ.get", "environ.get", "getenv"):
            if args and args[0].kind == "const" and isinstance(args[0].value, str):
                var = args[0].value
                if len(args) >= 2:
                    default = args[1]
                    if default.kind == "const":
                        return from_setting(Val("const", default.value, origin, via=f"env:{var}"))
                    return Val("unknown", f"environment variable {var} default is not constant", origin, via=f"env:{var}")
                return unknown(f"environment variable {var} has no static default", origin, via=f"env:{var}")
            return unknown("dynamic environment variable name", origin)
        if dotted in ("urllib.parse.urljoin", "urljoin") and len(args) >= 2:
            if args[0].kind == "const" and args[1].kind == "const" and isinstance(args[0].value, str) and isinstance(args[1].value, str):
                return const(urljoin(args[0].value, args[1].value), origin)
        if dotted in HTTP_CLIENTS:
            base = kwargs.get("base_url") or (args[0] if args and dotted.startswith("aiohttp") else None)
            if base is not None and is_url_val(base):
                self.record_endpoint(ctx, node, base)
            elif base is not None and base.kind == "unknown":
                self.record_unknown(ctx, node, "unknown_sink", f"unresolved address passed to {dotted}: {base.value}")
            # Without a base address, client.post(url) is the same as httpx.post(url).
            return unknown(f"{dotted} client", origin) if base is not None else Val("external", "httpx", origin)
        package = dotted.split(".", 1)[0]
        if package in self.approved_packages:
            # A person approved the package, not an address that points it somewhere else.
            for name, val in [(None, a) for a in args] + list(kwargs.items()):
                if is_url_val(val):
                    self.record_endpoint(ctx, node, val)
                elif val.kind == "unknown" and name in ("base_url", "api_base", "endpoint_url", "host"):
                    self.record_unknown(ctx, node, "unknown_sink", f"unresolved address passed to {dotted}: {val.value}")
            return unknown(f"{dotted} result", origin)
        if dotted.startswith(SERVICE_PACKAGES):
            self.record_unknown(ctx, node, "unknown_sink", f"{dotted}() reaches a service the gate cannot see")
            return unknown(f"{dotted} client", origin)
        if package not in KNOWN and ctx.path is not None:
            if package not in self.unread_packages:
                self.unread_packages.add(package)
                self.record_unknown(ctx, node, "unread_package", f"{dotted}() comes from a file that is not here" if dotted.startswith(".") else f"{dotted}() comes from a package the gate has not read")
            return unknown(f"{dotted} result", origin)
        if dotted in NETWORK_FUNCS:
            return self.eval_network_call(dotted, args, kwargs, ctx, node)
        last = dotted.rsplit(".", 1)[-1]
        all_vals = list(args) + list(kwargs.values())
        if (last in SINK_LIKE or package in FOLLOWED) and any(is_url_val(v) for v in all_vals):
            self.record_unknown(ctx, node, "unknown_sink", f"URL passed to unmodeled sink-like call {dotted}()")
            return unknown(f"{dotted} result", origin)
        plain = dotted in PLAIN_RESULTS and not {"cls", "object_hook", "object_pairs_hook"} & set(kwargs)
        return Val("unknown", f"result of {dotted}()", origin, extra={"plain": True} if plain else None)

    def eval_network_call(self, dotted, args, kwargs, ctx, node):
        origin = (ctx.file, getattr(node, "lineno", 1))

        def sink_hop(label=None):
            short = label or dotted.rsplit(".", 1)[-1]
            hop = {
                "kind": "call",
                "label": short,
                "target": f"external:{dotted}",
                "file": ctx.file,
                "line": node.lineno,
                "callee_file": ctx.file,
                "callee_line": node.lineno,
                "external": True,
            }
            return ctx.path + [hop] if ctx.path is not None else None

        def get_url_arg():
            if dotted.endswith((".request", ".stream")):
                # requests.request(method, url, ...) / httpx.request(method, url, ...)
                if len(args) >= 2:
                    return args[1]
                return kwargs.get("url", unknown("the address is not visible in this call", origin))
            if args:
                return args[0]
            for key in ("url", "fullurl", "host"):
                if key in kwargs:
                    return kwargs[key]
            return unknown("the address is not visible in this call", origin)

        def address():
            val = get_url_arg()
            if val.kind == "const" and not is_url_val(val) and val.extra.get("setting"):
                return unknown(f"it comes from a setting ({val.via or 'environment'})", origin)
            return val

        if dotted == "urllib.request.Request":
            url_val = address()
            if url_val is None:
                return Val("request", None, origin, extra={"url": unknown("missing URL argument", origin)})
            if is_url_val(url_val):
                self.record_endpoint(ctx, node, url_val, path_override=sink_hop())
                return Val("request", None, origin, extra={"url": url_val})
            if url_val.kind == "unknown":
                self.record_unknown(
                    ctx,
                    node,
                    "unknown_sink",
                    f"unresolved URL passed to urllib.request.Request: {url_val.value}",
                    path_override=sink_hop(),
                )
                return Val("request", None, origin, extra={"url": url_val})
            return Val("request", None, origin, extra={"url": url_val})

        if dotted == "urllib.request.urlopen":
            url_val = address()
            if url_val is None:
                return unknown("urlopen result", origin)
            url_val = self.resolve(url_val)
            if url_val.kind == "request":
                # urllib.request.Request already recorded the endpoint edge.
                return unknown("http response", origin)
            if is_url_val(url_val):
                self.record_endpoint(ctx, node, url_val, path_override=sink_hop())
                return unknown("http response", origin)
            if url_val.kind == "unknown":
                self.record_unknown(
                    ctx,
                    node,
                    "unknown_sink",
                    f"unresolved URL passed to urllib.request.urlopen: {url_val.value}",
                    path_override=sink_hop(),
                )
            return unknown("http response", origin)

        if dotted in ("http.client.HTTPConnection", "http.client.HTTPSConnection"):
            scheme = "https" if dotted.endswith("HTTPSConnection") else "http"
            host_val = address()
            if host_val is not None and host_val.kind == "const" and isinstance(host_val.value, str):
                host = host_val.value
                if "://" in host:
                    url_val = const(host, origin)
                else:
                    port = ""
                    port_val = args[1] if len(args) > 1 else kwargs.get("port")
                    if port_val is not None and port_val.kind == "const" and isinstance(port_val.value, int):
                        port = f":{port_val.value}"
                    url_val = const(f"{scheme}://{host}{port}", origin)
                self.record_endpoint(ctx, node, url_val, path_override=sink_hop())
                return unknown("http connection", origin)
            if host_val is not None and host_val.kind == "unknown":
                self.record_unknown(
                    ctx,
                    node,
                    "unknown_sink",
                    f"unresolved host passed to {dotted}: {host_val.value}",
                    path_override=sink_hop(),
                )
            return unknown("http connection", origin)

        if dotted == "socket.create_connection":
            self.record_unknown(
                ctx,
                node,
                "unknown_sink",
                "reachable raw socket.create_connection sink is not classified",
                path_override=sink_hop(),
            )
            return unknown("socket connection", origin)

        url_val = address()
        if url_val is not None:
            url_val = self.resolve(url_val)
            if is_url_val(url_val):
                self.record_endpoint(ctx, node, url_val, path_override=sink_hop())
                return unknown("http response", origin)
            if url_val.kind == "unknown":
                self.record_unknown(
                    ctx,
                    node,
                    "unknown_sink",
                    f"unresolved URL passed to {dotted}: {url_val.value}",
                    path_override=sink_hop(),
                )
        return unknown("http response", origin)

    def eval_builtin_method_call(self, func_val, args, kwargs, ctx, node):
        name = func_val.value
        receiver = func_val.extra.get("receiver")
        origin = (ctx.file, getattr(node, "lineno", 1))
        if receiver is None:
            return unknown(f"method .{name} result", origin)
        if name in ("extend", "update", "insert", "append", "add", "setdefault"):
            self.run_callbacks(name, [item for arg in self.resolve_all(args) for item in elements(arg)], {}, ctx, node)
        if name in ("pop", "popitem") and (receiver.extra.get("bag") or isinstance(receiver.value, (dict, list))):
            return pick("item taken from a container", receiver, origin)
        if receiver.extra.get("bag"):
            if name in ("get", "setdefault"):
                return choice("dynamic dict lookup key", [*elements(receiver), *args[1:2]], origin)
            return bag(f"result of .{name}()", elements(receiver), origin)
        if receiver.kind == "const":
            value = receiver.value
            if name == "get" and isinstance(value, dict):
                key = args[0] if args else kwargs.get("key")
                default = args[1] if len(args) >= 2 else kwargs.get("default")
                if key is not None and key.kind == "const" and key.value in value:
                    return value[key.value]
                if key is not None and key.kind == "const" and runtime_keyed(value):
                    return choice("key set at runtime", self.resolve_all(runtime_keyed(value)), origin)
                if key is not None and key.kind == "const":
                    return default if default is not None else const(None, origin)
                options = self.resolve_all(value.values()) + ([default] if default is not None else [])
                return choice("dynamic dict lookup key", options, origin)
            if name in ("items", "keys", "values") and isinstance(value, dict):
                if name == "items":
                    items = [const((const(k, origin), v), origin) for k, v in sorted(value.items(), key=lambda kv: repr(kv[0]))]
                elif name == "keys":
                    items = [const(k, origin) for k in sorted(value.keys(), key=repr)]
                else:
                    items = [v for _, v in sorted(value.items(), key=lambda kv: repr(kv[0]))]
                return const(items, origin)
            if isinstance(value, str):
                def const_arg(index):
                    return args[index] if len(args) > index and args[index].kind == "const" else None
                if name == "lower":
                    return const(value.lower(), origin)
                if name == "upper":
                    return const(value.upper(), origin)
                if name == "strip":
                    return const(value.strip(), origin)
                if name == "lstrip":
                    return const(value.lstrip(), origin)
                if name == "rstrip":
                    return const(value.rstrip(), origin)
                if name in ("startswith", "endswith"):
                    arg = const_arg(0)
                    if arg is not None and isinstance(arg.value, str):
                        result = value.startswith(arg.value) if name == "startswith" else value.endswith(arg.value)
                        return const(result, origin)
                if name == "replace":
                    a, b = const_arg(0), const_arg(1)
                    if a is not None and b is not None and isinstance(a.value, str) and isinstance(b.value, str):
                        return const(value.replace(a.value, b.value), origin)
                if name == "join":
                    if args and args[0].kind == "const" and isinstance(args[0].value, (list, tuple)):
                        parts = args[0].value
                        if all(p.kind == "const" and isinstance(p.value, str) for p in parts):
                            return const(value.join(p.value for p in parts), origin)
                if name == "format":
                    if all(a.kind == "const" for a in args) and all(v.kind == "const" for v in kwargs.values()):
                        try:
                            return const(
                                value.format(*[a.value for a in args], **{k: v.value for k, v in kwargs.items()}),
                                origin,
                            )
                        except Exception:  # noqa: BLE001
                            return unknown("format failed", origin)
                if name == "split":
                    if not args:
                        return const([const(part, origin) for part in value.split()], origin)
                    arg = const_arg(0)
                    if arg is not None and isinstance(arg.value, str):
                        return const([const(part, origin) for part in value.split(arg.value)], origin)
                if name == "encode":
                    return unknown("encoded bytes", origin)
            if isinstance(value, (list, tuple)):
                if name == "copy":
                    return const(list(value), origin)
                if name == "index":
                    arg = args[0] if args else None
                    if arg is not None and arg in value:
                        return const(value.index(arg), origin)
            if isinstance(value, dict):
                if name == "copy":
                    return const(dict(value), origin)
            if name in ("append", "extend", "update", "add", "insert", "pop", "remove", "clear", "setdefault"):
                return const(None, origin)
        return unknown(f"result of .{name}()", origin)

    # ------------------------------------------------------------------ calls
    def bind_params(self, finfo, args, kwargs, bound_self):
        module = self.modules[finfo.module_name]
        self.ensure_module_env(module)
        env = dict(finfo.closure)
        params = [a.arg for a in list(finfo.node.args.posonlyargs) + list(finfo.node.args.args)]
        defaults = list(finfo.node.args.defaults)
        start = 0
        if bound_self is not None and params:
            env[params[0]] = bound_self
            start = 1
        remaining = params[start:]
        for i, pname in enumerate(remaining):
            if i < len(args):
                env[pname] = args[i]
            elif pname in kwargs:
                env[pname] = kwargs[pname]
            else:
                full_idx = start + i
                default_start = len(params) - len(defaults)
                if full_idx >= default_start:
                    dnode = defaults[full_idx - default_start]
                    dctx = Ctx(module, dict(module.env), finfo.file, None, None, set())
                    env[pname] = self.eval_expr(dnode, dctx)
                else:
                    env[pname] = unknown(f"missing argument '{pname}'", (finfo.file, finfo.node.lineno))
        for arg, dnode in zip(finfo.node.args.kwonlyargs, finfo.node.args.kw_defaults):
            if arg.arg in kwargs:
                env[arg.arg] = kwargs[arg.arg]
            elif dnode is not None:
                env[arg.arg] = self.eval_expr(dnode, Ctx(module, dict(module.env), finfo.file, None, None, set()))
            else:
                env[arg.arg] = unknown(f"missing argument '{arg.arg}'", (finfo.file, finfo.node.lineno))
        if finfo.node.args.vararg is not None:
            extra = list(args[len(remaining):])
            env[finfo.node.args.vararg.arg] = const(extra, (finfo.file, finfo.node.lineno))
        if finfo.node.args.kwarg is not None:
            named = {*remaining, *(a.arg for a in finfo.node.args.kwonlyargs)}
            extra_kwargs = {k: v for k, v in kwargs.items() if k not in named}
            env[finfo.node.args.kwarg.arg] = const(extra_kwargs, (finfo.file, finfo.node.lineno))
        return env

    def execute_function(self, finfo, env, path, active):
        module = self.modules[finfo.module_name]
        fctx = Ctx(module, env, finfo.file, finfo, path, active)
        returns = []
        fctx.returns = returns
        try:
            self.exec_block(finfo.node.body, fctx)
        except (_ReturnSignal, _RaiseSignal, _BreakSignal, _ContinueSignal):
            pass
        if not returns:
            returns.append(const(None, (finfo.file, finfo.node.lineno)))
        return returns

    def choose_return(self, returns, origin):
        if not returns:
            return const(None, origin)
        sigs = {val_signature(v) for v in returns}
        if len(sigs) == 1:
            return returns[0]
        return choice("ambiguous return value", self.resolve_all(returns), origin)

    def call_user_function(self, finfo, args, kwargs, ctx, node):
        origin = (ctx.file, getattr(node, "lineno", 1))
        if finfo.qid in ctx.active:
            return unknown(f"recursive call to {finfo.qid} skipped", origin)
        decorated = self.call_decorated(finfo, Val("function", finfo.qid, origin), args, kwargs, ctx, node)
        if decorated is not None:
            return decorated
        hop = {
            "kind": "call",
            "label": finfo.short_name,
            "target": finfo.qid.split("#")[0],
            "file": ctx.file,
            "line": node.lineno,
            "callee_file": finfo.file,
            "callee_line": finfo.node.lineno,
        }
        env = self.bind_params(finfo, args, kwargs, None)
        path2 = ctx.path + [hop] if ctx.path is not None else None
        active2 = set(ctx.active) | {finfo.qid}
        returns = self.execute_function(finfo, env, path2, active2)
        result = self.choose_return(returns, origin)
        if ctx.path is not None:
            result = _with_provenance(result, path2)
        return result

    def instantiate_class(self, class_val, args, kwargs, ctx, node):
        origin = (ctx.file, getattr(node, "lineno", 1))
        cls = self.classes.get(class_val.value)
        if cls is None:
            return unknown(f"unknown class {class_val.value}", origin)
        instance = Val("instance", cls.qid, origin, extra={"attrs": {}})
        init = self.find_method(cls, "__init__")
        if init is not None and init.qid not in ctx.active:
            hop = {
                "kind": "call",
                "label": init.short_name,
                "target": init.qid,
                "file": ctx.file,
                "line": node.lineno,
                "callee_file": init.file,
                "callee_line": init.node.lineno,
            }
            env = self.bind_params(init, args, kwargs, bound_self=instance)
            path2 = ctx.path + [hop] if ctx.path is not None else None
            active2 = set(ctx.active) | {init.qid}
            self.execute_function(init, env, path2, active2)
        return instance

    def call_method(self, func_val, args, kwargs, ctx, node):
        finfo = self.functions.get(func_val.value)
        origin = (ctx.file, getattr(node, "lineno", 1))
        if finfo is None:
            return unknown(f"unknown method {func_val.value}", origin)
        if finfo.qid in ctx.active:
            return unknown(f"recursive call to {finfo.qid} skipped", origin)
        owner = func_val.extra.get("bound_self")
        full_args = [owner, *args] if owner is not None else args
        raw = Val("method", finfo.qid, origin, extra={"bound_self": None})
        decorated = self.call_decorated(finfo, raw, full_args, kwargs, ctx, node)
        if decorated is not None:
            return decorated
        hop = {
            "kind": "call",
            "label": finfo.short_name,
            "target": finfo.qid.split("#")[0],
            "file": ctx.file,
            "line": node.lineno,
            "callee_file": finfo.file,
            "callee_line": finfo.node.lineno,
        }
        call_path = ctx.path + [hop] if ctx.path is not None else None
        if finfo.name in EGRESS_METHODS and call_path is not None:
            url_val = next((v for v in list(args) + list(kwargs.values()) if is_url_val(v)), None)
            if url_val is not None:
                self.record_endpoint(ctx, node, url_val, path_override=call_path)
            else:
                first_arg = args[0] if args else None
                url_kw = next(
                    (v for k, v in kwargs.items() if k in URLISH_NAMES and v.kind == "unknown"),
                    None,
                )
                candidate = first_arg if (first_arg is not None and first_arg.kind == "unknown") else url_kw
                if candidate is not None:
                    self.record_unknown(
                        ctx,
                        node,
                        "unknown_sink",
                        f"ambiguous argument passed to egress method {finfo.short_name}: {candidate.value}",
                        path_override=call_path,
                    )
        bound_self = func_val.extra.get("bound_self")
        env = self.bind_params(finfo, args, kwargs, bound_self)
        active2 = set(ctx.active) | {finfo.qid}
        returns = self.execute_function(finfo, env, call_path, active2)
        result = self.choose_return(returns, origin)
        if ctx.path is not None:
            result = _with_provenance(result, call_path)
        return result

    # --------------------------------------------------------------- findings
    def record_endpoint(self, ctx, node, url_val, path_override=None):
        base_path = path_override if path_override is not None else ctx.path
        if base_path is None:
            return
        if path_override is not None:
            base_path = _merge_provenance(url_val, path_override[:-1]) + [path_override[-1]]
        url = url_val.value
        origin = url_val.origin or (ctx.file, getattr(node, "lineno", 1))
        classification = self.policy.classify(url)
        hop = {
            "kind": "endpoint",
            "label": url,
            "target": f"endpoint:{url}",
            "file": origin[0],
            "line": origin[1],
            "url": url,
            "callsite": {"file": ctx.file, "line": getattr(node, "lineno", 1)},
            "via": url_val.via or "",
            "resource_class": classification["class"],
            "required_credential": classification["credential"],
            "rule_id": classification["rule_id"],
        }
        path = list(base_path) + [hop]
        key = f"{self.current_entry_id}|{path_key_for(path)}"
        if key in self.current_endpoints:
            return
        self.current_endpoints[key] = {
            "entry_id": self.current_entry_id,
            "url": url,
            "resource_class": classification["class"],
            "required_credential": classification["credential"],
            "rule_id": classification["rule_id"],
            "path": path,
            "path_key": path_key_for(path),
            "path_str": format_path(path),
        }

    def record_unknown(self, ctx, node, kind, detail, path_override=None):
        base_path = path_override if path_override is not None else ctx.path
        if self.other_arguments and kind == "unknown_sink":
            here = {"file": ctx.file, "line": getattr(node, "lineno", 1)}
            if "from the caller" in detail or any(e["path"][-1]["callsite"] == here for e in self.current_endpoints.values()):
                return  # the caller chose this address, or the same call was already traced with the default
        if base_path is None:
            return
        hop = {
            "kind": "unknown",
            "label": f"UNKNOWN[{kind}]",
            "target": f"unknown:{kind}:{detail}",
            "file": ctx.file,
            "line": getattr(node, "lineno", 1),
            "detail": detail,
        }
        path = list(base_path) + [hop]
        pkey = path_key_for(path)
        key = f"{self.current_entry_id}|{kind}|{detail}|{pkey}"
        if key in self.current_unknowns:
            return
        self.current_unknowns[key] = {
            "entry_id": self.current_entry_id,
            "kind": kind,
            "detail": detail,
            "file": ctx.file,
            "line": getattr(node, "lineno", 1),
            "path": path,
            "path_key": pkey,
            "path_str": format_path(path),
        }

    # -------------------------------------------------------------- statements
    def assign_targets(self, targets, val, ctx):
        for target in targets:
            self.assign_target(target, val, ctx)

    def assign_target(self, target, val, ctx):
        if isinstance(target, ast.Name):
            ctx.env[target.id] = val
            if ctx.func is not None and target.id in self.global_names(ctx.func):
                old = ctx.module.env.get(target.id)
                options = self.resolve_all([old, val] if old is not None else [val])
                merged = choice(f"global '{target.id}' is set while running", options, val.origin)
                if old is None or val_signature(old) != val_signature(merged):
                    self.globals_changed = True
                ctx.module.env[target.id] = merged
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            if val.kind == "const" and isinstance(val.value, (list, tuple)) and len(val.value) == len(target.elts):
                for elt, item in zip(target.elts, val.value):
                    self.assign_target(elt, item, ctx)
            else:
                for elt in target.elts:
                    if isinstance(elt, ast.Starred):
                        self.assign_target(elt.value, bag("starred unpack", elements(val) or [val], (ctx.file, target.lineno)), ctx)
                    else:
                        self.assign_target(elt, choice("unpacked value", elements(val) or [val], (ctx.file, target.lineno)), ctx)
            return
        if isinstance(target, ast.Attribute):
            base = self.eval_expr(target.value, ctx)
            base = self.resolve(base)
            if base.kind == "instance":
                base.extra.setdefault("attrs", {})[target.attr] = val
            return
        if isinstance(target, ast.Subscript):
            base = self.eval_expr(target.value, ctx)
            base = self.resolve(base)
            if isinstance(target.slice, ast.Slice):
                return
            key = self.eval_expr(target.slice, ctx)
            if base.kind == "const" and isinstance(base.value, dict):
                name = key.value if key.kind == "const" else f"<dynamic:{val_signature(self.resolve(val))}>"
                if name not in base.value:
                    self.globals_changed = True
                base.value[name] = val
            elif base.kind == "const" and isinstance(base.value, list) and key.kind == "const" and isinstance(key.value, int):
                if 0 <= key.value < len(base.value):
                    base.value[key.value] = val
            return
        if isinstance(target, ast.Starred):
            self.assign_target(target.value, unknown("starred assignment", (ctx.file, target.lineno)), ctx)
            return

    def _exec_augassign(self, stmt, ctx):
        origin = (ctx.file, getattr(stmt, "lineno", 1))
        right = self.eval_expr(stmt.value, ctx)
        if isinstance(stmt.target, ast.Name):
            left = self.eval_expr(ast.Name(id=stmt.target.id, ctx=ast.Store()), ctx)
            if left.kind == "const" and right.kind == "const":
                try:
                    if isinstance(stmt.op, ast.Add):
                        ctx.env[stmt.target.id] = const(left.value + right.value, origin)
                        return
                except Exception:  # noqa: BLE001
                    pass
            ctx.env[stmt.target.id] = unknown("augmented assignment", origin)

    def exec_block(self, stmts, ctx):
        for stmt in stmts:
            try:
                self.exec_stmt(stmt, ctx)
            except _ReturnSignal:
                raise
            except _RaiseSignal:
                raise
            except _BreakSignal:
                break
            except _ContinueSignal:
                continue

    def exec_stmt(self, stmt, ctx):
        origin = (ctx.file, getattr(stmt, "lineno", 1))
        if isinstance(stmt, ast.Assign):
            val = self.eval_expr(stmt.value, ctx)
            self.assign_targets(stmt.targets, val, ctx)
            return
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                val = self.eval_expr(stmt.value, ctx)
                self.assign_target(stmt.target, val, ctx)
            return
        if isinstance(stmt, ast.AugAssign):
            self._exec_augassign(stmt, ctx)
            return
        if isinstance(stmt, ast.Expr):
            self.eval_expr(stmt.value, ctx)
            return
        if isinstance(stmt, ast.Return):
            val = self.eval_expr(stmt.value, ctx) if stmt.value is not None else const(None, origin)
            ctx.returns.append(val)
            raise _ReturnSignal()
        if isinstance(stmt, ast.Raise):
            if stmt.exc is not None:
                self.eval_expr(stmt.exc, ctx)
            raise _RaiseSignal()
        if isinstance(stmt, ast.Assert):
            self.eval_expr(stmt.test, ctx)
            if stmt.msg is not None:
                self.eval_expr(stmt.msg, ctx)
            return
        if isinstance(stmt, ast.If):
            test_val = self.eval_expr(stmt.test, ctx)
            truth = truthiness(test_val)
            if truth is True:
                self.exec_block(stmt.body, ctx)
                return
            if truth is False:
                self.exec_block(stmt.orelse, ctx)
                return
            env_then = dict(ctx.env)
            env_else = dict(ctx.env)
            then_ctx = ctx.branch(env_then)
            else_ctx = ctx.branch(env_else)
            try:
                self.exec_block(stmt.body, then_ctx)
            except (_ReturnSignal, _RaiseSignal, _BreakSignal, _ContinueSignal):
                pass
            try:
                self.exec_block(stmt.orelse, else_ctx)
            except (_ReturnSignal, _RaiseSignal, _BreakSignal, _ContinueSignal):
                pass
            self._merge_branch_envs(ctx, env_then, env_else)
            return
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            iterable = self.eval_expr(stmt.iter, ctx)
            iterable = self.resolve(iterable)
            self.call_dunder(iterable, ("__iter__", "__aiter__", "__next__", "__anext__"), ctx, stmt)
            if iterable.kind == "const" and isinstance(iterable.value, (list, tuple)) and len(iterable.value) <= 200:
                items = iterable.value
                for item in items:
                    self.assign_target(stmt.target, item, ctx)
                    try:
                        self.exec_block(stmt.body, ctx)
                    except (_ReturnSignal, _RaiseSignal):
                        break
                    except (_BreakSignal,):
                        break
                    except (_ContinueSignal,):
                        continue
                else:
                    if stmt.orelse:
                        self.exec_block(stmt.orelse, ctx)
            else:
                self.assign_target(stmt.target, pick("loop item from unknown iterable", iterable, origin), ctx)
                try:
                    self.exec_block(stmt.body, ctx)
                except (_ReturnSignal, _RaiseSignal, _BreakSignal, _ContinueSignal):
                    pass
                if stmt.orelse:
                    self.exec_block(stmt.orelse, ctx)
            return
        if isinstance(stmt, ast.While):
            test_val = self.eval_expr(stmt.test, ctx)
            if truthiness(test_val) is False:
                if stmt.orelse:
                    self.exec_block(stmt.orelse, ctx)
                return
            try:
                self.exec_block(stmt.body, ctx)
            except (_ReturnSignal, _RaiseSignal):
                pass
            except (_BreakSignal, _ContinueSignal):
                pass
            if stmt.orelse:
                self.exec_block(stmt.orelse, ctx)
            return
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            managers = []
            for item in stmt.items:
                value = self.resolve(self.eval_expr(item.context_expr, ctx))
                managers.append(value)
                entered = self.call_dunder(value, ("__enter__", "__aenter__"), ctx, stmt)
                if value.kind == "external" and value.value == "httpx":
                    entered = value  # with httpx.Client() as client
                if item.optional_vars is not None:
                    self.assign_target(item.optional_vars, entered or unknown("context manager value", origin), ctx)
            try:
                self.exec_block(stmt.body, ctx)
            finally:
                for value in managers:
                    self.call_dunder(value, ("__exit__", "__aexit__"), ctx, stmt)
            return
        if isinstance(stmt, TRY):
            env_before = dict(ctx.env)
            try:
                self.exec_block(stmt.body, ctx)
            except (_ReturnSignal, _RaiseSignal):
                pass
            body_env = dict(ctx.env)
            if stmt.orelse:
                try:
                    self.exec_block(stmt.orelse, ctx)
                except (_ReturnSignal, _RaiseSignal):
                    pass
            for handler in stmt.handlers:
                h_env = dict(env_before)
                h_ctx = ctx.branch(h_env)
                if handler.name:
                    h_ctx.env[handler.name] = unknown("caught exception", origin)
                if handler.type is not None:
                    try:
                        self.eval_expr(handler.type, ctx)
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    self.exec_block(handler.body, h_ctx)
                except (_ReturnSignal, _RaiseSignal):
                    continue
                self._add_branch_options(ctx, h_env)
            if stmt.finalbody:
                try:
                    self.exec_block(stmt.finalbody, ctx)
                except (_ReturnSignal, _RaiseSignal):
                    pass
            for key, value in body_env.items():
                ctx.env.setdefault(key, value)
            return
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            parent_qid = ctx.func.qid if ctx.func is not None else ctx.module.name
            info = self._register_nested(ctx.module, stmt, parent_qid)
            info.closure = ctx.env if ctx.func is not None else {}
            ctx.env[stmt.name] = Val("function", info.qid, origin)
            # Evaluate default expressions for nested functions (no tracing).
            for default in list(stmt.args.defaults) + [d for d in stmt.args.kw_defaults if d is not None]:
                dctx = Ctx(ctx.module, dict(ctx.module.env), ctx.file, None, None, set())
                self.eval_expr(default, dctx)
            return
        if isinstance(stmt, ast.ClassDef):
            parent_qid = ctx.func.qid if ctx.func is not None else ctx.module.name
            cls = self._register_nested(ctx.module, stmt, parent_qid)
            ctx.env[stmt.name] = Val("class", cls.qid, origin)
            for expr in list(stmt.bases) + [k.value for k in stmt.keywords]:
                self.eval_expr(expr, ctx)
            return
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            self.bind_import(stmt, ctx, ctx.module)
            if ctx.path is not None:
                self.run_import(stmt, ctx)
            return
        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    ctx.env[target.id] = unknown("deleted name", origin)
            return
        if isinstance(stmt, (ast.Pass, ast.Global, ast.Nonlocal)):
            return
        if isinstance(stmt, MATCH):
            self.eval_expr(stmt.subject, ctx)
            case_envs = []
            for case in stmt.cases:
                case_env = dict(ctx.env)
                case_ctx = ctx.branch(case_env)
                if case.guard is not None:
                    self.eval_expr(case.guard, case_ctx)
                try:
                    self.exec_block(case.body, case_ctx)
                except (_ReturnSignal, _RaiseSignal, _BreakSignal, _ContinueSignal):
                    continue
                case_envs.append(case_env)
            for case_env in case_envs:
                self._add_branch_options(ctx, case_env)
            return
        # Unknown statement types: evaluate any child expressions conservatively.
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self.eval_expr(child, ctx)

    def _add_branch_options(self, ctx, env):
        """Remember a callable that an except or case branch may have put in a name."""
        for name, value in env.items():
            value = self.resolve(value)
            if value.kind not in CALLABLE_KINDS and not value.extra.get("candidates"):
                continue
            current = self.resolve(ctx.env[name]) if name in ctx.env else unknown("variable defined in one branch")
            if val_signature(current) != val_signature(value):
                ctx.env[name] = choice("value differs across branches", [current, value], (ctx.file, 1))

    def _merge_branch_envs(self, ctx, env_a, env_b):
        merged = {}
        for name in set(env_a) | set(env_b):
            if name in env_a and name in env_b:
                if val_signature(env_a[name]) == val_signature(env_b[name]):
                    merged[name] = env_a[name]
                else:
                    options = self.resolve_all([env_a[name], env_b[name]])
                    merged[name] = choice("value differs across branches", options, (ctx.file, 1))
            elif name in ctx.env:
                # Variable existed before the branch but was overwritten in only one branch.
                merged[name] = unknown("value assigned in one branch", (ctx.file, 1))
            else:
                options = self.resolve_all([env_a[name] if name in env_a else env_b[name]])
                merged[name] = choice("variable defined in one branch", options, (ctx.file, 1))
        ctx.env.clear()
        ctx.env.update(merged)

    # ------------------------------------------------------------------ entry
    def analyze(self):
        """One entry can set a global that another one uses, so repeat until the globals settle."""
        for _ in range(4):
            self.globals_changed = False
            results = self._analyze_entries()
            if not self.globals_changed:
                break
        return results

    def _follow_entry(self, module, finfo, entry_hop):
        env = self.bind_params(finfo, [], {}, None)
        active = {finfo.qid}
        self.modules_run = set()
        self.run_module_code(module, [entry_hop], active)
        self.execute_function(finfo, env, [entry_hop], active)
        args = finfo.node.args
        if args.defaults or any(args.kw_defaults):
            # Whoever starts the agent may pass something other than the default, so follow those branches too.
            self.other_arguments = True
            names = [a.arg for a in [*args.posonlyargs, *args.args]][len(args.posonlyargs) + len(args.args) - len(args.defaults):]
            names += [a.arg for a, default in zip(args.kwonlyargs, args.kw_defaults) if default is not None]
            env = self.bind_params(finfo, [], {name: unknown(f"argument '{name}' from the caller") for name in names}, None)
            self.execute_function(finfo, env, [entry_hop], active)
            self.other_arguments = False
        stub = ast.Pass(lineno=finfo.node.lineno)
        self.call_decorated(finfo, Val("function", finfo.qid), [], {}, Ctx(module, dict(module.env), finfo.file, None, [entry_hop]), stub)

    def _analyze_entries(self):
        results = []
        for entry in self.manifest["entries"]:
            module = self.modules.get(entry["module"])
            if module is None:
                raise GateError(
                    "invalid_manifest",
                    f"entry '{entry['id']}' references missing module '{entry['module']}'",
                )
            qid = f"{entry['module']}.{entry['function']}"
            finfo = self.functions.get(qid)
            if finfo is None:
                raise GateError(
                    "invalid_manifest",
                    f"entry '{entry['id']}' references missing function '{qid}'",
                )
            self.current_entry_id = entry["id"]
            self.approved_packages, self.unread_packages = set(entry.get("approved_packages", ())), set()
            self.current_endpoints = {}
            self.current_unknowns = {}
            entry_hop = {
                "kind": "entry",
                "label": finfo.short_name,
                "target": f"entry:{entry['id']}",
                "file": finfo.file,
                "line": finfo.node.lineno,
                "function": finfo.qid,
                "entry_id": entry["id"],
            }
            self.work = 0
            try:
                self._follow_entry(module, finfo, entry_hop)
            except _TooMuchWork:
                self.other_arguments = False
                self.undecorated = set()
                for other in self.modules.values():
                    if other.env_loading:
                        other.env, other.env_loading, other.env_ready = {}, False, False
                here = Ctx(module, module.env, finfo.file, None, [entry_hop])
                self.record_unknown(here, finfo.node, "too_much_work", f"{finfo.short_name} branches too much to follow to the end")
            endpoints = sorted(
                self.current_endpoints.values(),
                key=lambda f: (f["url"], f["path_key"], f["path_str"]),
            )
            unknowns = sorted(
                self.current_unknowns.values(),
                key=lambda f: (f["file"], f["line"], f["kind"], f["detail"]),
            )
            results.append(
                {
                    "entry": entry,
                    "source": {
                        "module": entry["module"],
                        "function": entry["function"],
                        "file": finfo.file,
                        "line": finfo.node.lineno,
                    },
                    "endpoints": endpoints,
                    "unknowns": unknowns,
                    "reachable_functions": sorted(
                        {hop["callee_file"] + ":" + str(hop["callee_line"]) for ep in endpoints for hop in ep["path"] if hop["kind"] == "call"}
                    ),
                }
            )
        return results


def analyze_snapshot(snapshot_dir, policy):
    analyzer = Analyzer(snapshot_dir, policy)
    return analyzer, analyzer.analyze()
