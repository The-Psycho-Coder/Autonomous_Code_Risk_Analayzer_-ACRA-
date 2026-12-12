"""Split source into function-sized, line-addressable LLM review chunks."""

from __future__ import annotations

import ast
from typing import Any

from .language_support import parse_tree


_FUNCTION_NODES = {
    "arrow_function",
    "constructor_declaration",
    "function_declaration",
    "function_definition",
    "function_expression",
    "lambda_expression",
    "local_function_statement",
    "method_declaration",
    "method_definition",
}
_MAX_CHUNK_CHARACTERS = 10000


def _split_large_chunk(code: str, name: str, start_line: int) -> list[dict[str, Any]]:
    lines = code.splitlines()
    chunks: list[dict[str, Any]] = []
    current: list[str] = []
    current_start = start_line
    current_size = 0

    for offset, line in enumerate(lines):
        if current and current_size + len(line) + 1 > _MAX_CHUNK_CHARACTERS:
            chunks.append(
                {
                    "name": name,
                    "start_line": current_start,
                    "end_line": current_start + len(current) - 1,
                    "code": "\n".join(current),
                }
            )
            current = []
            current_start = start_line + offset
            current_size = 0
        current.append(line)
        current_size += len(line) + 1

    if current:
        chunks.append(
            {
                "name": name,
                "start_line": current_start,
                "end_line": current_start + len(current) - 1,
                "code": "\n".join(current),
            }
        )
    return chunks


def _python_ranges(source: str) -> list[tuple[int, int, str]]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    definitions = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.end_lineno is not None
    ]
    ranges: list[tuple[int, int, str]] = []
    for node in sorted(
        definitions,
        key=lambda item: (item.lineno, item.end_lineno or item.lineno),
    ):
        if node.end_lineno is not None:
            ranges.append((node.lineno, node.end_lineno, node.name))
    return ranges


def _tree_sitter_ranges(
    source: str, grammar_name: str
) -> list[tuple[int, int, str]]:
    tree = parse_tree(source, grammar_name)
    ranges: list[tuple[int, int, str]] = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in _FUNCTION_NODES:
            name_node = node.child_by_field_name("name")
            name = name_node.text.decode("utf-8", errors="replace") if name_node else node.type
            ranges.append(
                (node.start_point.row + 1, node.end_point.row + 1, name)
            )
        stack.extend(reversed(node.named_children))
    return sorted(ranges)


def code_chunks(
    source: str, grammar_name: str, file_path: str
) -> list[dict[str, Any]]:
    """Return AST-aligned chunks, falling back to bounded file chunks when needed."""
    ranges = (
        _python_ranges(source)
        if grammar_name == "python"
        else _tree_sitter_ranges(source, grammar_name)
    )
    lines = source.splitlines()
    chunks: list[dict[str, Any]] = []
    for start_line, end_line, name in ranges:
        start = max(start_line - 1, 0)
        end = min(end_line, len(lines))
        code = "\n".join(lines[start:end])
        chunks.extend(_split_large_chunk(code, name, start_line))

    if not chunks and source.strip():
        chunks.extend(_split_large_chunk(source, file_path, 1))
    return chunks
