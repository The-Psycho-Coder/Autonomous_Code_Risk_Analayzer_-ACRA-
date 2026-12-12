"""Shared deterministic and opt-in AI scan orchestration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .analyzer import analyze_file, analyze_source, create_report
from .ai_review import AIReviewError, review_sources


def _finish_scan(
    results: list[dict[str, Any]],
    sources: list[tuple[str, str]],
    use_ai: bool,
) -> dict[str, Any]:
    report = create_report(results)
    if not use_ai:
        report["ai"] = {
            "requested": False,
            "status": "off",
            "message": "AI review was not requested; deterministic checks ran locally.",
            "chunks_reviewed": 0,
            "chunks_skipped": 0,
        }
        return report

    try:
        ai_result = review_sources(sources)
    except AIReviewError as exc:
        report["ai"] = {
            "requested": True,
            "status": "error",
            "message": str(exc),
            "chunks_reviewed": 0,
            "chunks_skipped": 0,
        }
        return report

    findings_by_path: dict[str, list[dict[str, Any]]] = {}
    for finding in ai_result["findings"]:
        findings_by_path.setdefault(finding["file_path"], []).append(finding)
    for result in results:
        result["findings"].extend(findings_by_path.pop(result["file_path"], []))
    if findings_by_path:
        raise RuntimeError("AI findings referenced files that were not in the scan.")

    report = create_report(results)
    report["ai"] = {
        "requested": True,
        "status": "complete",
        "message": "OpenAI review used function-sized chunks and FAISS-retrieved references.",
        "chunks_reviewed": ai_result["chunks_reviewed"],
        "chunks_skipped": ai_result["chunks_skipped"],
        "model": ai_result["model"],
        "retrieval": ai_result["retrieval"],
    }
    return report


def scan_sources(
    sources: list[tuple[str, str]], use_ai: bool = False
) -> dict[str, Any]:
    """Scan browser-provided source text without reading arbitrary server paths."""
    results = [analyze_source(source, path) for path, source in sources]
    return _finish_scan(results, sources, use_ai)


def scan_paths(paths: list[Path], use_ai: bool = False) -> dict[str, Any]:
    """Scan CLI paths and optionally send readable source to the AI reviewer."""
    results = [analyze_file(path) for path in paths]
    if not use_ai:
        return _finish_scan(results, [], False)
    sources: list[tuple[str, str]] = []
    for result in results:
        if result["error"]:
            continue
        path = Path(result["file_path"])
        try:
            sources.append((str(path), path.read_text(encoding="utf-8")))
        except (OSError, UnicodeError) as exc:
            return _finish_ai_error(
                results,
                f"Could not read {path} for explicitly requested AI review: {exc}",
            )
    return _finish_scan(results, sources, True)


def _finish_ai_error(
    results: list[dict[str, Any]], message: str
) -> dict[str, Any]:
    report = create_report(results)
    report["ai"] = {
        "requested": True,
        "status": "error",
        "message": message,
        "chunks_reviewed": 0,
        "chunks_skipped": 0,
    }
    return report
