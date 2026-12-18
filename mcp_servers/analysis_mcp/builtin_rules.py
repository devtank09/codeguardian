"""Built-in deterministic analysers (AST + regex). No LLM involvement.

They guarantee evidence-backed findings even where Semgrep / Gitleaks are not installed
(e.g. local Windows dev). Each raw result is a dict normalised to Finding by normalize.py.
"""
from __future__ import annotations

import ast
import hashlib
import re

# rule_id -> (category, severity, title, cwe, owasp, explanation, fix)
RULES: dict[str, tuple] = {
    "CG-SQLI": ("vulnerability", "critical", "SQL injection through string-built query", "CWE-89",
                "A03:2021 Injection",
                "User-controlled input is concatenated into the SQL statement, allowing an attacker to alter the query.",
                "Use a parameterised query: keep the SQL text constant with placeholders (? or %s) and pass the values "
                "separately as parameters. Never build SQL with +, % or f-strings."),
    "CG-CMDI": ("vulnerability", "critical", "OS command injection", "CWE-78", "A03:2021 Injection",
                "A shell command is built from variable input; shell metacharacters in that input execute arbitrary commands.",
                "Remove shell=True / os.system and pass the command as an argument list to subprocess.run(..., check=True); "
                "validate or allow-list the variable input."),
    "CG-EVAL": ("vulnerability", "critical", "Code injection via eval/exec", "CWE-95", "A03:2021 Injection",
                "eval/exec on non-constant input executes attacker-controlled code.",
                "Use ast.literal_eval for literals or an explicit dispatch table."),
    "CG-SECRET": ("vulnerability", "critical", "Hard-coded secret", "CWE-798",
                  "A07:2021 Identification and Authentication Failures",
                  "A credential is stored in source code and is exposed to anyone with repository access.",
                  "Remove the value from source, rotate the exposed credential, and load it at runtime from a secret store "
                  "(Key Vault / managed identity) or an environment variable named after this credential."),
    "CG-PICKLE": ("vulnerability", "critical", "Insecure deserialization", "CWE-502",
                  "A08:2021 Software and Data Integrity Failures",
                  "Deserialising untrusted data with pickle/marshal can execute arbitrary code.",
                  "Use a data-only format such as json.loads, and authenticate the payload."),
    "CG-YAML": ("vulnerability", "major", "Unsafe YAML load", "CWE-502", "A08:2021 Software and Data Integrity Failures",
                "yaml.load without SafeLoader can construct arbitrary Python objects.",
                "Use yaml.safe_load(text)."),
    "CG-WEAKHASH": ("vulnerability", "major", "Weak cryptographic hash", "CWE-327", "A02:2021 Cryptographic Failures",
                    "MD5/SHA-1 are broken and unsuitable for passwords or integrity protection.",
                    "Use hashlib.sha256 for integrity, or bcrypt/argon2/hashlib.scrypt for passwords."),
    "CG-TLS-VERIFY": ("vulnerability", "major", "TLS certificate verification disabled", "CWE-295",
                      "A02:2021 Cryptographic Failures", "verify=False allows man-in-the-middle attacks.",
                      "Remove verify=False (or point verify= at a CA bundle)."),
    "CG-DEBUG": ("vulnerability", "major", "Debug mode enabled", "CWE-489", "A05:2021 Security Misconfiguration",
                 "Running with debug=True exposes an interactive debugger and stack traces.",
                 "Read debug mode from configuration and keep it off in production."),
    "CG-OFF-BY-ONE": ("bug", "major", "Off-by-one loop bound", "CWE-193", None,
                      "The loop iterates to len(x) inclusive, so the last iteration indexes past the end and raises IndexError.",
                      "Iterate with range(len(seq)) (exclusive upper bound) or, better, iterate over the items directly."),
    "CG-RESOURCE-LEAK": ("bug", "major", "Resource leak: file not closed", "CWE-772", None,
                         "open() is called outside a with-block and the handle is never closed.",
                         "Open the file in a context manager (with open(...) as fh:) so the handle is always closed."),
    "CG-NONE-DEREF": ("bug", "major", "Possible None dereference", "CWE-476", None,
                      "The call can return None (dict.get / re.match / re.search) and its result is dereferenced without a check.",
                      "Store the result in a variable and check it for None before using it; handle the missing case explicitly "
                      "(raise, return a default, or skip)."),
    "CG-MUTABLE-DEFAULT": ("bug", "minor", "Mutable default argument", None, None,
                           "A mutable default is shared between calls, so state leaks across invocations.",
                           "Default the parameter to None and create a new object inside the function when it is None."),
    "CG-BARE-EXCEPT": ("error", "minor", "Exception swallowed by bare except", "CWE-396", None,
                       "A bare except with pass hides every error (including KeyboardInterrupt) and makes failures silent.",
                       "Catch specific exceptions and log or re-raise them."),
    "CG-UNUSED-IMPORT": ("code_smell", "info", "Unused import", None, None, "The imported name is never used.",
                         "Remove the unused import."),
    "CG-STAR-IMPORT": ("code_smell", "info", "Wildcard import", None, None,
                       "Wildcard imports pollute the namespace and hide where names come from.",
                       "Import the specific names you need."),
    "CG-TOO-MANY-PARAMS": ("code_smell", "info", "Too many parameters", None, None,
                           "Functions with many parameters are hard to call correctly and to test.",
                           "Group related parameters into a dataclass or split the function."),
    "CG-GLOBAL": ("code_smell", "info", "Use of global statement", None, None,
                  "Mutable global state makes behaviour order-dependent and hard to test.",
                  "Pass state explicitly or encapsulate it in a class."),
    "CG-DEEP-NESTING": ("code_smell", "info", "Deeply nested code", None, None,
                        "Nesting deeper than 4 levels reduces readability.",
                        "Use guard clauses / early returns to flatten the logic."),
    "CG-NAMING": ("code_smell", "info", "Poor function naming", None, None,
                  "Function name is not descriptive snake_case (PEP 8).",
                  "Rename to a descriptive snake_case name."),
    "CG-EQ-NONE": ("code_smell", "info", "Comparison to None with ==", None, None,
                   "== None can be overridden by __eq__; identity comparison is correct.",
                   "Use `is None` / `is not None`."),
    "CG-UNUSED-VAR": ("code_smell", "info", "Unused local variable", None, None,
                      "The variable is assigned but never read.", "Remove the variable."),
    "CG-DEAD-CODE": ("code_smell", "info", "Unreachable code", None, None,
                     "Statements after return/raise never execute.", "Delete the unreachable statements."),
    "CG-DUPLICATE": ("code_smell", "info", "Duplicated code", None, None,
                     "This function body duplicates another function.", "Extract the shared logic into one function."),
    "CG-COMPLEXITY": ("code_smell", "info", "High cyclomatic complexity", None, None,
                      "The function has too many branches to understand and test easily.",
                      "Split into smaller functions or use a lookup table."),
    "CG-TODO": ("code_smell", "info", "TODO left in code", None, None, "Unfinished work marker.",
                "Resolve the TODO or track it in the issue tracker."),
    "CG-JS-EVAL": ("vulnerability", "critical", "Code injection via eval (JS)", "CWE-95", "A03:2021 Injection",
                   "eval executes attacker-controlled code.", "Use JSON.parse or explicit logic."),
    "CG-JS-XSS": ("vulnerability", "major", "Possible DOM XSS via innerHTML", "CWE-79", "A03:2021 Injection",
                  "Assigning untrusted data to innerHTML allows script injection.", "Use textContent or sanitise with DOMPurify."),
    "CG-JS-CMDI": ("vulnerability", "critical", "Command injection via child_process.exec", "CWE-78",
                   "A03:2021 Injection", "exec runs a shell with variable input.", "Use execFile/spawn with an argument array."),
}

SECRET_NAME = re.compile(r"(password|passwd|pwd|secret|api_?key|access_?key|token|private_?key)", re.I)
SECRET_VALUE_RX = [re.compile(r"AKIA[0-9A-Z]{16}"), re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
                   re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----")]
RESPONSE_ATTRS = {"json", "text", "content", "status_code", "raise_for_status", "headers", "ok", "iter_lines"}
PLACEHOLDER = re.compile(r"^(changeme|example|your[_-]?|xxx+|<.*>|\$\{.*\}|test|dummy)", re.I)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _call_name(node.func) + "()"
    return ""


def _is_built_string(node: ast.AST) -> bool:
    """f-string with values, '%' formatting, '+' concat with non-literals, or .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        lits = [n for n in (node.left, node.right) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        return bool(lits) and not all(isinstance(n, ast.Constant) for n in (node.left, node.right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return isinstance(node.func.value, ast.Constant)
    return False


def _kw(call: ast.Call, name: str):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: str, source: str):
        self.path, self.lines, self.out = path, source.splitlines(), []
        self.func_stack: list[dict] = []
        self.with_opens: set[int] = set()
        self.closed_names: set[str] = set()
        self.guards: list[set[str]] = []

    def add(self, rule, node, end=None, extra=""):
        start = node.lineno if hasattr(node, "lineno") else node
        end = end or getattr(node, "end_lineno", start) or start
        end = min(end, start + 8)
        self.out.append({"rule_id": rule, "file_path": self.path, "start_line": start, "end_line": end,
                         "evidence": "\n".join(self.lines[start - 1:end]), "extra": extra})

    # ---- security ----
    def visit_Call(self, node: ast.Call):
        name = _call_name(node.func)
        short = name.split(".")[-1]
        arg0 = node.args[0] if node.args else None
        scope = self.func_stack[-1] if self.func_stack else {"built": {}}
        if short in ("execute", "executemany", "executescript", "raw") and arg0 is not None:
            if _is_built_string(arg0):
                self.add("CG-SQLI", node)
            elif isinstance(arg0, ast.Name) and arg0.id in scope["built"]:
                self.add("CG-SQLI", scope["built"][arg0.id], end=node.end_lineno)
        if name in ("os.system", "os.popen", "commands.getoutput") and arg0 is not None \
                and not isinstance(arg0, ast.Constant):
            self.add("CG-CMDI", node)
        if name.startswith("subprocess.") and short in ("run", "call", "Popen", "check_output", "check_call"):
            sh = _kw(node, "shell")
            if isinstance(sh, ast.Constant) and sh.value is True and arg0 is not None \
                    and not isinstance(arg0, ast.Constant):
                self.add("CG-CMDI", node)
        if name in ("eval", "exec") and arg0 is not None and not isinstance(arg0, ast.Constant):
            self.add("CG-EVAL", node)
        if name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads"):
            self.add("CG-PICKLE", node)
        if name == "yaml.load":
            loader = _kw(node, "Loader")
            if loader is None or "Safe" not in _call_name(loader):
                self.add("CG-YAML", node)
        ufs = _kw(node, "usedforsecurity")
        not_security = isinstance(ufs, ast.Constant) and ufs.value is False
        if name in ("hashlib.md5", "hashlib.sha1", "md5.new") and not not_security:
            self.add("CG-WEAKHASH", node)
        if name == "hashlib.new" and arg0 is not None and isinstance(arg0, ast.Constant) \
                and str(arg0.value).lower() in ("md5", "sha1"):
            self.add("CG-WEAKHASH", node)
        v = _kw(node, "verify")
        if isinstance(v, ast.Constant) and v.value is False and name.split(".")[0] in ("requests", "httpx", "session"):
            self.add("CG-TLS-VERIFY", node)
        d = _kw(node, "debug")
        if short == "run" and isinstance(d, ast.Constant) and d.value is True:
            self.add("CG-DEBUG", node)
        # ---- bugs ----
        if name == "range" and node.args:
            last = node.args[-1] if len(node.args) <= 2 else node.args[1]
            if isinstance(last, ast.BinOp) and isinstance(last.op, ast.Add) and isinstance(last.left, ast.Call) \
                    and _call_name(last.left.func) == "len" and isinstance(last.right, ast.Constant) and last.right.value == 1:
                self.add("CG-OFF-BY-ONE", node)
        if name == "open" and id(node) not in self.with_opens and not getattr(node, "_assigned_closed", False):
            self.add("CG-RESOURCE-LEAK", node)
        self.generic_visit(node)

    def visit_IfExp(self, node: ast.IfExp):
        # `x.group(1) if x else None` style guards: calls in the test protect the body
        guard = {ast.dump(n) for n in ast.walk(node.test) if isinstance(n, ast.Call)}
        self.guards.append(guard)
        self.visit(node.body)
        self.guards.pop()
        self.visit(node.test)
        self.visit(node.orelse)

    def visit_Attribute(self, node: ast.Attribute):
        # x.get(k).attr / re.match(...).group()
        guarded = any(ast.dump(node.value) in g for g in self.guards)
        response_attr = node.attr in RESPONSE_ATTRS
        if isinstance(node.value, ast.Call) and not guarded and not response_attr:
            inner = _call_name(node.value.func)
            http_like = inner.split(".")[0] in ("requests", "httpx", "session", "client", "self", "app", "router")
            if (inner.endswith(".get") and len(node.value.args) == 1 and not http_like) \
                    or inner in ("re.match", "re.search", "re.fullmatch"):
                self.add("CG-NONE-DEREF", node)
        self.generic_visit(node)

    def visit_With(self, node: ast.With):
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                self.with_opens.add(id(item.context_expr))
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    def visit_Assign(self, node: ast.Assign):
        scope = self.func_stack[-1] if self.func_stack else None
        for t in node.targets:
            if isinstance(t, ast.Name):
                if scope is not None and _is_built_string(node.value):
                    scope["built"][t.id] = node
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    val = node.value.value
                    if SECRET_NAME.search(t.id) and len(val) >= 8 and not PLACEHOLDER.match(val):
                        self.add("CG-SECRET", node)
                    elif any(rx.search(val) for rx in SECRET_VALUE_RX):
                        self.add("CG-SECRET", node)
                if scope is not None:
                    scope["assigned"].setdefault(t.id, node)
                # handle = open(...) ; handle.close() later => not a leak
                if isinstance(node.value, ast.Call) and _call_name(node.value.func) == "open":
                    fn_src = "\n".join(self.lines[(scope or {}).get("start", 1) - 1:(scope or {}).get("end", len(self.lines))])
                    if re.search(rf"\b{re.escape(t.id)}\.close\(\)", fn_src):
                        node.value._assigned_closed = True
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.type is None and len(node.body) == 1 and isinstance(node.body[0], (ast.Pass, ast.Expr)):
            self.add("CG-BARE-EXCEPT", node, end=node.body[0].lineno)
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare):
        for op, comp in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) and comp.value is None:
                self.add("CG-EQ-NONE", node)
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global):
        self.add("CG-GLOBAL", node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if any(a.name == "*" for a in node.names):
            self.add("CG-STAR-IMPORT", node)

    # ---- functions ----
    def visit_FunctionDef(self, node):
        args = node.args
        defaults = args.defaults + [d for d in args.kw_defaults if d is not None]
        for d in defaults:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                self.add("CG-MUTABLE-DEFAULT", node, end=node.lineno)
        n_params = len(args.args) + len(args.kwonlyargs) - (1 if args.args and args.args[0].arg in ("self", "cls") else 0)
        if n_params > 6:
            self.add("CG-TOO-MANY-PARAMS", node, end=node.lineno)
        if not node.name.startswith("__") and (len(node.name) <= 1 or node.name != node.name.lower()):
            self.add("CG-NAMING", node, end=node.lineno)
        # complexity
        cc = 1 + sum(isinstance(n, (ast.If, ast.For, ast.While, ast.IfExp, ast.ExceptHandler, ast.With,
                                    ast.BoolOp, ast.comprehension, ast.AsyncFor)) for n in ast.walk(node))
        if cc > 10:
            self.add("CG-COMPLEXITY", node, end=node.lineno, extra=f"complexity={cc}")
        # deep nesting
        deepest = self._max_depth(node.body, 1)
        if deepest[0] > 4:
            self.add("CG-DEEP-NESTING", node, end=deepest[1])
        # dead code
        self._dead_code(node.body)
        self.func_stack.append({"built": {}, "assigned": {}, "start": node.lineno, "end": node.end_lineno})
        self.generic_visit(node)
        scope = self.func_stack.pop()
        loaded = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        nonlocal_names = {nm for n in ast.walk(node) if isinstance(n, (ast.Global, ast.Nonlocal)) for nm in n.names}
        for var, assign in scope["assigned"].items():
            if var not in loaded and var not in nonlocal_names and not var.startswith("_"):
                self.add("CG-UNUSED-VAR", assign)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _max_depth(self, body, depth):
        best = (depth - 1, body[0].lineno if body else 0)
        for st in body:
            if isinstance(st, (ast.If, ast.For, ast.While, ast.With, ast.Try, ast.AsyncFor, ast.AsyncWith)):
                for sub in (getattr(st, "body", []), getattr(st, "orelse", [])):
                    if sub:
                        nested_if_elif = isinstance(st, ast.If) and sub is st.orelse and len(sub) == 1 and isinstance(sub[0], ast.If)
                        r = self._max_depth(sub, depth if nested_if_elif else depth + 1)
                        if r[0] > best[0]:
                            best = r
            elif depth > best[0]:
                best = (depth, st.lineno)
        return best

    def _dead_code(self, body):
        for i, st in enumerate(body[:-1]):
            if isinstance(st, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                self.add("CG-DEAD-CODE", body[i + 1], end=body[-1].end_lineno)
                break
        for st in body:
            for sub in ("body", "orelse", "finalbody"):
                if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and getattr(st, sub, None):
                    self._dead_code(getattr(st, sub))


def _unused_imports(tree: ast.Module, path: str, lines: list[str]) -> list[dict]:
    if path.endswith("__init__.py"):
        return []
    imported: dict[str, ast.AST] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for a in node.names:
                imported[(a.asname or a.name).split(".")[0]] = node
        elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
            for a in node.names:
                if a.name != "*":
                    imported[a.asname or a.name] = node
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    used |= {_call_name(n).split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    dunder_all = re.search(r"__all__\s*=", "\n".join(lines))
    out = []
    for name, node in imported.items():
        if name not in used and not dunder_all:
            out.append({"rule_id": "CG-UNUSED-IMPORT", "file_path": path, "start_line": node.lineno,
                        "end_line": node.lineno, "evidence": lines[node.lineno - 1], "extra": name})
    return out


def _duplicates(tree: ast.Module, path: str, lines: list[str]) -> list[dict]:
    seen: dict[str, ast.AST] = {}
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (node.end_lineno - node.lineno) >= 4:
            h = hashlib.md5("".join(ast.dump(s) for s in node.body).encode(), usedforsecurity=False).hexdigest()
            if h in seen:
                out.append({"rule_id": "CG-DUPLICATE", "file_path": path, "start_line": node.lineno,
                            "end_line": node.end_lineno, "evidence": "\n".join(lines[node.lineno - 1:node.end_lineno]),
                            "extra": f"duplicates {seen[h].name} (line {seen[h].lineno})"})
            else:
                seen[h] = node
    return out


def analyse_python(path: str, source: str) -> list[dict]:
    lines = source.splitlines()
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        ln = max(1, e.lineno or 1)
        return [{"rule_id": "CG-SYNTAX", "file_path": path, "start_line": ln, "end_line": ln,
                 "evidence": lines[ln - 1] if ln <= len(lines) else "", "extra": str(e.msg)}]
    v = _Visitor(path, source)
    v.visit(tree)
    out = v.out + _unused_imports(tree, path, lines) + _duplicates(tree, path, lines)
    for i, line in enumerate(lines, 1):
        if re.search(r"#\s*(TODO|FIXME|XXX)\b", line):
            out.append({"rule_id": "CG-TODO", "file_path": path, "start_line": i, "end_line": i, "evidence": line})
        for rx in SECRET_VALUE_RX:  # secrets outside simple assignments (dicts, calls)
            if rx.search(line) and not any(o["rule_id"] == "CG-SECRET" and o["start_line"] == i for o in out):
                out.append({"rule_id": "CG-SECRET", "file_path": path, "start_line": i, "end_line": i, "evidence": line})
    return out


JS_RULES = [("CG-JS-EVAL", re.compile(r"\beval\s*\((?!\s*['\"])")),
            ("CG-JS-XSS", re.compile(r"\.innerHTML\s*=\s*(?!['\"])")),
            ("CG-JS-CMDI", re.compile(r"\bexec\s*\(\s*(`[^`]*\$\{|[^'\"`)]*\+)"))]


def analyse_js(path: str, source: str) -> list[dict]:
    out = []
    for i, line in enumerate(source.splitlines(), 1):
        for rule, rx in JS_RULES:
            if rx.search(line):
                out.append({"rule_id": rule, "file_path": path, "start_line": i, "end_line": i, "evidence": line})
        for rx in SECRET_VALUE_RX:
            if rx.search(line):
                out.append({"rule_id": "CG-SECRET", "file_path": path, "start_line": i, "end_line": i, "evidence": line})
    return out


RULES["CG-SYNTAX"] = ("error", "major", "Syntax error", None, None,
                      "The file cannot be parsed, so it will fail at import time.", "Fix the syntax error.")
