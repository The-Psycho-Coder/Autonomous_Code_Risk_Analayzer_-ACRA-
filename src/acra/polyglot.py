"""Conservative Tree-sitter-assisted checks for JavaScript, Java, C#, and Go."""

from __future__ import annotations

import re
from typing import Any

from .language_support import LanguageSupportError, parse_tree


_SQL_WORD = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b", re.I)
_SQL_SINK = re.compile(
    r"\b(?:query\w*|execute\w*|exec\w*|update\w*|sqlcommand|commandtext)\b",
    re.I,
)
_DYNAMIC_SQL = re.compile(
    r"\+\s*[A-Za-z_$]|\$\s*['\"]|`[^`]*\$\{|fmt\.Sprintf|String\.Format|\.format\s*\(",
    re.I,
)
_SECRET_ASSIGNMENT = re.compile(
    r"\b(?:api[_-]?key|password|passwd|secret|token|access[_-]?key)\b"
    r"\s*(?::\s*[\w.[\]<>?]+\s*)?(?:=|:)\s*(['\"])([^'\"]{8,})\1",
    re.I,
)
_PLACEHOLDER_SECRETS = {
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
_FUNCTION_NODES = {
    "arrow_function",
    "function_declaration",
    "function_definition",
    "function_expression",
    "method_declaration",
    "method_definition",
    "local_function_statement",
    "constructor_declaration",
}
_CALL_NODES = {
    "call_expression",
    "invocation_expression",
    "method_invocation",
    "object_creation_expression",
}
_ROUTE_ID = re.compile(
    r"@\w*(?:Get|Put|Post|Patch|Delete|Request)Mapping|"
    r"\bHttp(?:Get|Put|Post|Patch|Delete)\b|"
    r"\bPathVariable\b|\.params?\.(?:id|userId|accountId)\b|"
    r"\bPathValue\s*\(|\brouteValues\b|\{(?:id|userId|accountId)\}",
    re.I,
)
_RECORD_LOOKUP = re.compile(
    r"\b(?:findById|findOne|findUnique|findFirst|FindAsync|Find|"
    r"GetById|FirstOrDefault|SingleOrDefault|QueryRow(?:Context)?|"
    r"Query(?:Context)?|GetUser|GetAccount)\s*\(",
    re.I,
)
_AUTHORIZATION = re.compile(
    r"@PreAuthorize\b|\[Authorize\b|\b(?:req|request)\.user\b|"
    r"\b(?:CurrentUser|currentUser|Principal|principal|IsOwner|"
    r"hasPermission|HasPermission|authorize|Authorize|ownerId|owner_id|tenant_id)\b",
    re.I,
)
_SQL_CALLS_BY_LANGUAGE = {
    "javascript": _CALL_NODES,
    "typescript": _CALL_NODES,
    "tsx": _CALL_NODES,
    "java": _CALL_NODES,
    "csharp": _CALL_NODES,
    "go": _CALL_NODES,
}


def _node_text(node: Any) -> str:
    return node.text.decode("utf-8", errors="replace")


def _dynamic_sql_variables(source: str) -> set[str]:
    variables: set[str] = set()
    for line in source.splitlines():
        assignment = re.search(
            r"\b(?:const|let|var|string|String|sql|query)?\s*"
            r"([A-Za-z_$][\w$]*)\s*(?::=|=)\s*(.*)",
            line,
        )
        if (
            assignment
            and _SQL_WORD.search(assignment.group(2))
            and _DYNAMIC_SQL.search(assignment.group(2))
        ):
            variables.add(assignment.group(1))
    return variables


def _make_finding(
    source: str,
    file_path: str,
    line: int,
    rule_id: str,
    title: str,
    severity: str,
    message: str,
    fix: str,
    confidence: str,
    redact: bool = False,
) -> dict[str, Any]:
    lines = source.splitlines()
    code = lines[line - 1].strip() if 0 < line <= len(lines) else ""
    if redact:
        code = _SECRET_ASSIGNMENT.sub(
            lambda match: match.group(0).replace(match.group(2), "[REDACTED]"),
            code,
        )
    return {
        "rule_id": rule_id,
        "title": title,
        "category": title,
        "severity": severity,
        "confidence": confidence,
        "source": "static",
        "message": message,
        "fix": fix,
        "file_path": file_path,
        "line": line,
        "column": 1,
        "code": code,
    }


def analyze_polyglot_source(
    source: str, file_path: str, language: str, grammar_name: str
) -> dict[str, Any]:
    """Run language-aware syntax parsing and conservative source checks."""
    try:
        tree = parse_tree(source, grammar_name)
    except LanguageSupportError as exc:
        return {
            "file_path": file_path,
            "language": language,
            "findings": [],
            "error": str(exc),
            "lines_analyzed": len(source.splitlines()),
        }

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def add(
        line: int,
        rule_id: str,
        title: str,
        severity: str,
        message: str,
        fix: str,
        confidence: str,
        redact: bool = False,
    ) -> None:
        key = (rule_id, line, file_path)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            _make_finding(
                source,
                file_path,
                line,
                rule_id,
                title,
                severity,
                message,
                fix,
                confidence,
                redact,
            )
        )

    source_bytes = source.encode("utf-8")
    stack = [tree.root_node]
    functions: list[Any] = []
    calls: list[Any] = []
    while stack:
        node = stack.pop()
        if node.type in _FUNCTION_NODES:
            functions.append(node)
        if node.type in _SQL_CALLS_BY_LANGUAGE[grammar_name]:
            calls.append(node)
        stack.extend(reversed(node.named_children))

    for line_number, line in enumerate(source.splitlines(), start=1):
        for match in _SECRET_ASSIGNMENT.finditer(line):
            secret = match.group(2).strip()
            if (
                secret.lower() in _PLACEHOLDER_SECRETS
                or secret.lower().startswith(("your_", "example_", "placeholder_"))
            ):
                continue
            add(
                line_number,
                "ACRA-SECRET-001",
                "Hardcoded credential",
                "HIGH",
                "A credential-like variable is assigned a string literal in source.",
                "Move it to environment configuration or a secrets manager, and rotate it "
                "if it has been exposed.",
                "high",
                redact=True,
            )

        if (
            grammar_name == "csharp"
            and re.search(r"\bCommandText\s*=", line, re.I)
            and _SQL_WORD.search(line)
            and _DYNAMIC_SQL.search(line)
        ):
            add(
                line_number,
                "ACRA-SQL-001",
                "SQL injection risk",
                "HIGH",
                "SQL text assigned to CommandText appears to contain dynamically joined values.",
                "Use parameterized commands and pass values separately.",
                "medium",
            )

    for node in calls:
        text = _node_text(node)
        if not _SQL_SINK.search(text):
            continue
        is_dynamic = bool(_SQL_WORD.search(text) and _DYNAMIC_SQL.search(text))
        if not is_dynamic:
            scope = node
            while scope.parent is not None and scope.type not in _FUNCTION_NODES:
                scope = scope.parent
            scope_text = _node_text(scope)
            is_dynamic = bool(
                _SQL_WORD.search(scope_text)
                and _DYNAMIC_SQL.search(scope_text)
                and any(
                    re.search(rf"\b{re.escape(name)}\b", text)
                    for name in _dynamic_sql_variables(scope_text)
                )
            )
        if is_dynamic:
            add(
                node.start_point.row + 1,
                "ACRA-SQL-001",
                "SQL injection risk",
                "HIGH",
                "A database execution call appears to receive SQL assembled with dynamic values.",
                "Use a parameterized query and pass values separately; avoid building SQL with "
                "string concatenation or interpolation.",
                "medium",
            )

    for node in functions:
        function_text = _node_text(node)
        if (
            _ROUTE_ID.search(function_text)
            and _RECORD_LOOKUP.search(function_text)
            and not _AUTHORIZATION.search(function_text)
        ):
            add(
                node.start_point.row + 1,
                "ACRA-IDOR-001",
                "Possible missing object-level authorization",
                "MEDIUM",
                "This route-like function reads a record by a caller-controlled identifier, "
                "but no ownership or authorization check is obvious in the same function.",
                "Authorize access to the specific record for the authenticated principal before "
                "returning it. A route annotation or login check alone may not prove ownership.",
                "low",
            )

        if (
            grammar_name in {"javascript", "typescript", "tsx"}
            and re.search(r"\binnerHTML\s*=", function_text)
            and re.search(r"\b(?:req\.(?:query|params|body)|location\.(?:search|hash))\b", function_text)
            and not re.search(r"\b(?:DOMPurify|sanitize|escapeHtml)\b", function_text, re.I)
        ):
            add(
                node.start_point.row + 1,
                "ACRA-XSS-001",
                "Possible cross-site scripting",
                "MEDIUM",
                "A browser HTML sink and a request or location value occur in the same function "
                "without an obvious sanitization call.",
                "Prefer textContent for plain text or sanitize HTML with a maintained allow-list "
                "sanitizer before inserting it.",
                "low",
            )

    full_source = source_bytes.decode("utf-8", errors="replace")
    for match in re.finditer(
        r"\b(?:createHash|MessageDigest\.getInstance|MD5\.Create|SHA1\.Create|"
        r"md5\.New|sha1\.New)\s*\(?\s*['\"]?(?:MD5|SHA-?1|md5|sha1)",
        full_source,
        re.I,
    ):
        line = full_source.count("\n", 0, match.start()) + 1
        add(
            line,
            "ACRA-CRYPTO-001",
            "Weak hash algorithm",
            "LOW",
            "MD5 or SHA-1 appears in a cryptographic hash construction.",
            "Use a modern cryptographic hash for integrity, or a dedicated password-hashing "
            "function such as Argon2id, scrypt, or bcrypt for passwords.",
            "medium",
        )

    for match in re.finditer(
        r"\b(?:pickle\.loads?|ObjectInputStream|BinaryFormatter|"
        r"child_process\.(?:exec|execSync)|Runtime\.getRuntime\(\)\.exec|"
        r"os/exec\.Command)\b",
        full_source,
        re.I,
    ):
        line = full_source.count("\n", 0, match.start()) + 1
        if re.search(r"pickle|ObjectInputStream|BinaryFormatter", match.group(), re.I):
            add(
                line,
                "ACRA-DESER-001",
                "Potentially unsafe deserialization",
                "HIGH",
                "A deserialization API with a history of unsafe object loading appears in source.",
                "Do not deserialize untrusted data into arbitrary object types; use a constrained, "
                "data-only format and safe configuration.",
                "medium",
            )
        else:
            context = full_source[match.start() : match.start() + 500]
            command_shell = bool(
                re.search(r"os/exec\.Command", match.group(), re.I)
                and re.search(r'["\']-c["\']', context)
            )
            if command_shell or _DYNAMIC_SQL.search(context) or re.search(
                r"(?:req\.(?:query|params|body)|request\.(?:query|params))",
                context,
                re.I,
            ):
                add(
                    line,
                    "ACRA-CMD-001",
                    "Possible command injection",
                    "HIGH",
                    "A shell-capable command API appears close to dynamically supplied input.",
                    "Avoid shell command construction. Pass a fixed executable and validated "
                    "arguments through a safe process API.",
                    "medium",
                )

    findings.sort(key=lambda finding: (finding["line"], finding["rule_id"]))
    return {
        "file_path": file_path,
        "language": language,
        "findings": findings,
        "error": (
            "The parser found syntax errors; findings may be incomplete."
            if tree.root_node.has_error
            else None
        ),
        "lines_analyzed": len(source.splitlines()),
    }
