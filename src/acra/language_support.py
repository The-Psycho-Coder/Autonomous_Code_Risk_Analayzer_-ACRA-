"""Supported source extensions and shared Tree-sitter parsing helpers."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any


_LANGUAGES = {
    ".py": ("Python", "python"),
    ".js": ("JavaScript", "javascript"),
    ".jsx": ("JavaScript / JSX", "javascript"),
    ".mjs": ("JavaScript", "javascript"),
    ".cjs": ("JavaScript", "javascript"),
    ".ts": ("TypeScript", "typescript"),
    ".tsx": ("TypeScript / TSX", "tsx"),
    ".java": ("Java / Spring", "java"),
    ".cs": ("C# / ASP.NET", "csharp"),
    ".go": ("Go", "go"),
}

SUPPORTED_EXTENSIONS = tuple(_LANGUAGES)


class LanguageSupportError(Exception):
    """Raised when an installed grammar cannot parse the selected language."""


def language_for_path(file_path: str | Path) -> tuple[str, str] | None:
    """Return a display label and Tree-sitter grammar for supported source files."""
    return _LANGUAGES.get(Path(file_path).suffix.lower())


@lru_cache(maxsize=8)
def _language(grammar_name: str) -> Any:
    from tree_sitter_language_pack import Error, get_language

    try:
        return get_language(grammar_name)
    except Error as exc:
        raise LanguageSupportError(
            f"Could not load the {grammar_name} parser grammar: {exc}"
        ) from exc


def parse_tree(source: str, grammar_name: str) -> Any:
    """Parse source without importing or executing it."""
    try:
        from tree_sitter import Parser
        from tree_sitter_language_pack import Error
    except ImportError as exc:
        raise LanguageSupportError(
            "Install the required source parser with: python -m pip install -r requirements.txt"
        ) from exc

    try:
        parser = Parser(_language(grammar_name))
        return parser.parse(source.encode("utf-8"))
    except Error as exc:
        raise LanguageSupportError(
            f"Could not parse source with the {grammar_name} grammar: {exc}"
        ) from exc
