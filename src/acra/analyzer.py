"""Dependency-free, AST-based security checks for Python source code."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .language_support import SUPPORTED_EXTENSIONS, language_for_path
from .polyglot import analyze_polyglot_source


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_SECRET_NAME = re.compile(r"(?:api[_-]?key|secret|password|passwd|token|access[_-]?key)", re.I)
_SQL_WORD = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b", re.I)
_PLACEHOLDERS = {
    "changeme",
    "example",
    "password",
    "placeholder",
    "replace_me",
    "secret",
    "test",
    "your_api_key",
    "your_password",
}
_PYTHON_ROUTE = re.compile(
    r"@\w+\.(?:get|post|put|patch|delete|route)\s*\(|"
    r"/(?:[^'\"]*/)?(?:\{[\w-]+\}|<[^>]+>)|"
    r"\brequest\.(?:path_params|view_args|args|query_params)\b",
    re.I,
)
_PYTHON_RECORD_LOOKUP = re.compile(
    r"\b(?:get_object_or_404|get_or_404|find_by_id|findById|find_one|"
    r"objects\.get|session\.get|\.filter_by)\s*\(",
    re.I,
)
_PYTHON_AUTHORIZATION = re.compile(
    r"\b(?:current_user|request\.user|principal|has_perm|has_permission|"
    r"authorize|authorization|owner_id|tenant_id|is_owner)\b",
    re.I,
)


class _SecurityVisitor(ast.NodeVisitor):
    def __init__(self, source: str, file_path: str) -> None:
        self.source_lines = source.splitlines()
        self.file_path = file_path
        self.findings: list[dict[str, Any]] = []
        self.dynamic_sql_names: list[dict[str, str]] = [{}]

    def _visit_scope(self, node: ast.AST) -> None:
        self.dynamic_sql_names.append({})
        self.generic_visit(node)
        self.dynamic_sql_names.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_idor(node)
        self._visit_scope(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_idor(node)
        self._visit_scope(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._visit_scope(node)

    def _remember_sql_assignment(self, target: ast.AST, value: ast.AST) -> None:
        if not isinstance(target, ast.Name):
            return
        current_scope = self.dynamic_sql_names[-1]
        if self._is_dynamic(value) and _SQL_WORD.search(self._constant_text(value)):
            current_scope[target.id] = self._constant_text(value)
        else:
            current_scope.pop(target.id, None)

    def _lookup_sql_assignment(self, name: str) -> str:
        for scope in reversed(self.dynamic_sql_names):
            if name in scope:
                return scope[name]
        return ""

    def _add(
        self,
        node: ast.AST,
        rule_id: str,
        title: str,
        severity: str,
        message: str,
        fix: str,
        confidence: str = "high",
        redact: bool = False,
    ) -> None:
        line = getattr(node, "lineno", 1)
        code = (
            self.source_lines[line - 1].strip()
            if 0 < line <= len(self.source_lines)
            else ""
        )
        if redact:
            code = re.sub(r"""(['"])[^'"]*\1""", r"\1[REDACTED]\1", code)
        self.findings.append(
            {
                "rule_id": rule_id,
                "title": title,
                "category": title,
                "severity": severity,
                "confidence": confidence,
                "message": message,
                "fix": fix,
                "file_path": self.file_path,
                "line": line,
                "column": getattr(node, "col_offset", 0) + 1,
                "source": "static",
                "code": code,
            }
        )

    @staticmethod
    def _constant_text(node: ast.AST) -> str:
        return " ".join(
            item.value
            for item in ast.walk(node)
            if isinstance(item, ast.Constant) and isinstance(item.value, str)
        )

    @staticmethod
    def _is_dynamic(node: ast.AST) -> bool:
        return not (
            isinstance(node, ast.Constant)
            and isinstance(node.value, (str, bytes, int, float))
        )

    def _check_secret(self, target: ast.AST, value: ast.AST, node: ast.AST) -> None:
        if not isinstance(target, ast.Name) or not _SECRET_NAME.search(target.id):
            return
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return
        secret = value.value.strip()
        if len(secret) < 8 or secret.lower() in _PLACEHOLDERS:
            return
        if secret.lower().startswith(("your_", "example_", "placeholder_")):
            return
        self._add(
            node,
            "ACRA-SECRET-001",
            "Hardcoded credential",
            "HIGH",
            f"The value assigned to '{target.id}' looks like a credential embedded in source.",
            "Read the value from an environment variable or a dedicated secrets manager, "
            "and rotate it if it has been exposed.",
            redact=True,
        )

    def _check_idor(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if node.end_lineno is None:
            return
        start_line = min(
            [node.lineno]
            + [decorator.lineno for decorator in node.decorator_list]
        )
        function_source = "\n".join(
            self.source_lines[start_line - 1 : node.end_lineno]
        )
        if (
            _PYTHON_ROUTE.search(function_source)
            and _PYTHON_RECORD_LOOKUP.search(function_source)
            and not _PYTHON_AUTHORIZATION.search(function_source)
        ):
            self._add(
                node,
                "ACRA-IDOR-001",
                "Possible missing object-level authorization",
                "MEDIUM",
                "This route-like function reads a record using a caller-controlled identifier, "
                "but no ownership or authorization check is obvious in the same function.",
                "Authorize access to the specific record for the authenticated principal before "
                "returning it. A login check alone may not prove record ownership.",
                confidence="low",
            )

    def visit_Assign(self, node: ast.Assign) -> None:
        value = node.value
        for target in node.targets:
            self._remember_sql_assignment(target, value)
        for target in node.targets:
            self._check_secret(target, value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_secret(node.target, node.value, node)
            self._remember_sql_assignment(node.target, node.value)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = self._call_name(node.func)
        short_name = name.rsplit(".", 1)[-1]

        if short_name in {"execute", "executemany"} and node.args:
            statement = node.args[0]
            dynamic_statement = isinstance(statement, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(statement, ast.Name)
                and bool(self._lookup_sql_assignment(statement.id))
            )
            statement_text = (
                self._lookup_sql_assignment(statement.id)
                if isinstance(statement, ast.Name)
                else self._constant_text(statement)
            )
            if dynamic_statement and _SQL_WORD.search(statement_text):
                self._add(
                    node,
                    "ACRA-SQL-001",
                    "SQL injection risk",
                    "HIGH",
                    "SQL text is assembled with dynamic values before it reaches a database execution call.",
                    "Use a parameterized query and pass values separately, for example "
                    "cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
                )

        if name == "os.system" and node.args and self._is_dynamic(node.args[0]):
            self._add(
                node,
                "ACRA-CMD-001",
                "Shell command injection risk",
                "HIGH",
                "A dynamically constructed command is passed to os.system, which invokes a shell.",
                "Prefer subprocess.run([executable, argument], check=True) with an argument list "
                "and shell=False.",
            )

        if short_name in {"run", "Popen", "call", "check_call", "check_output"}:
            shell_enabled = any(
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )
            if shell_enabled and node.args and self._is_dynamic(node.args[0]):
                self._add(
                    node,
                    "ACRA-CMD-002",
                    "Shell command injection risk",
                    "HIGH",
                    "A dynamic command is passed to subprocess with shell=True.",
                    "Pass the executable and each argument as a list, and leave shell=False.",
                )

        if short_name in {"eval", "exec"} and node.args and self._is_dynamic(node.args[0]):
            self._add(
                node,
                "ACRA-EVAL-001",
                "Dynamic code execution",
                "HIGH",
                f"{short_name} executes a value that is not a literal constant.",
                "Avoid evaluating input as code. Use a constrained parser or an explicit mapping "
                "of permitted operations.",
            )

        if name in {"pickle.load", "pickle.loads"}:
            self._add(
                node,
                "ACRA-DESER-001",
                "Unsafe deserialization",
                "HIGH",
                "pickle can execute attacker-controlled behavior while loading untrusted data.",
                "Use a data-only format such as JSON for untrusted input.",
            )

        if name == "yaml.load":
            safe_loader = any(
                keyword.arg == "Loader"
                and isinstance(keyword.value, ast.Attribute)
                and keyword.value.attr == "SafeLoader"
                for keyword in node.keywords
            )
            if not safe_loader:
                self._add(
                    node,
                    "ACRA-DESER-002",
                    "Unsafe YAML loading",
                    "HIGH",
                    "yaml.load is used without an explicit SafeLoader.",
                    "Use yaml.safe_load for untrusted YAML input.",
                )

        if name in {"hashlib.md5", "hashlib.sha1"}:
            self._add(
                node,
                "ACRA-CRYPTO-001",
                "Weak hash algorithm",
                "LOW",
                f"{name.rsplit('.', 1)[-1]} is not suitable for password storage or collision-resistant security checks.",
                "For passwords, use a password-hashing function such as Argon2id, scrypt, or bcrypt. "
                "For integrity checks, choose a modern cryptographic hash.",
                confidence="medium",
            )

        if short_name in {"print", "debug", "info", "warning", "error", "critical"}:
            if any(self._contains_sensitive_name(arg) for arg in node.args):
                self._add(
                    node,
                    "ACRA-LOG-001",
                    "Possible sensitive-data exposure",
                    "MEDIUM",
                    "A value named like a password, token, or secret is passed to output or logging.",
                    "Do not log credentials or tokens; redact sensitive values before logging.",
                    confidence="medium",
                )

        self.generic_visit(node)

    @staticmethod
    def _contains_sensitive_name(node: ast.AST) -> bool:
        return any(
            isinstance(item, ast.Name) and _SECRET_NAME.search(item.id)
            for item in ast.walk(node)
        )

    @staticmethod
    def _call_name(node: ast.AST) -> str:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
        return ".".join(reversed(parts))


def analyze_source(
    source: str, file_path: str = "<memory>", language: str | None = None
) -> dict[str, Any]:
    """Run the deterministic language rules without executing source code."""
    detected = language_for_path(file_path)
    if language is None:
        if detected is None and file_path != "<memory>":
            return {
                "file_path": file_path,
                "language": None,
                "findings": [],
                "error": (
                    f"Unsupported file extension. Supported extensions: "
                    f"{', '.join(SUPPORTED_EXTENSIONS)}."
                ),
                "lines_analyzed": len(source.splitlines()),
            }
        display_language, grammar_name = detected or ("Python", "python")
    else:
        grammar_name = language.lower()
        display_language = {
            "python": "Python",
            "javascript": "JavaScript",
            "typescript": "TypeScript",
            "tsx": "TypeScript / TSX",
            "java": "Java / Spring",
            "csharp": "C# / ASP.NET",
            "go": "Go",
        }.get(grammar_name, language)

    if grammar_name != "python":
        return analyze_polyglot_source(
            source, file_path, display_language, grammar_name
        )

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        return {
            "file_path": file_path,
            "language": display_language,
            "findings": [],
            "error": f"Syntax error on line {exc.lineno or '?'}: {exc.msg}",
            "lines_analyzed": len(source.splitlines()),
        }

    visitor = _SecurityVisitor(source, file_path)
    visitor.visit(tree)
    visitor.findings.sort(
        key=lambda finding: (
            _SEVERITY_ORDER[finding["severity"]],
            finding["line"],
            finding["rule_id"],
        )
    )
    return {
        "file_path": file_path,
        "language": display_language,
        "findings": visitor.findings,
        "error": None,
        "lines_analyzed": len(source.splitlines()),
    }


def analyze_file(path: str | Path) -> dict[str, Any]:
    """Read and analyze one supported source file, preserving file errors."""
    file_path = Path(path)
    if language_for_path(file_path) is None:
        return {
            "file_path": str(file_path),
            "language": None,
            "findings": [],
            "error": f"Unsupported file extension: {file_path.suffix or '(none)'}",
            "lines_analyzed": 0,
        }
    try:
        source = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return {
            "file_path": str(file_path),
            "findings": [],
            "error": f"Could not read file: {exc}",
            "lines_analyzed": 0,
        }
    return analyze_source(source, str(file_path))


def create_report(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the same report shape for the CLI and browser interface."""
    files_with_findings = sum(bool(result["findings"]) for result in results)
    findings = [finding for result in results for finding in result["findings"]]
    errors = [
        {"file_path": result["file_path"], "message": result["error"]}
        for result in results
        if result["error"]
    ]
    severity_breakdown = {severity: 0 for severity in _SEVERITY_ORDER}
    language_counts: dict[str, int] = {}
    for finding in findings:
        severity_breakdown[finding["severity"]] += 1
    for result in results:
        language = result.get("language")
        if language:
            language_counts[language] = language_counts.get(language, 0) + 1
    return {
        "summary": {
            "files_scanned": len(results),
            "files_with_findings": files_with_findings,
            "findings": len(findings),
            "errors": len(errors),
            "severity_breakdown": severity_breakdown,
            "languages": language_counts,
        },
        "findings": findings,
        "errors": errors,
        "files": [
            {
                "file_path": result["file_path"],
                "language": result.get("language"),
                "lines_analyzed": result["lines_analyzed"],
                "finding_count": len(result["findings"]),
                "error": result["error"],
            }
            for result in results
        ],
    }
