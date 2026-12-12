"""Command-line entry point for ACRA."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from .language_support import SUPPORTED_EXTENSIONS
from .pipeline import scan_paths


_IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "env",
    "node_modules",
    "venv",
}


def _source_files(target: Path, recursive: bool) -> list[Path]:
    if target.is_file():
        if target.suffix.lower() not in SUPPORTED_EXTENSIONS:
            raise ValueError(
                f"Unsupported file extension {target.suffix or '(none)'}. "
                f"Supported: {', '.join(SUPPORTED_EXTENSIONS)}"
            )
        return [target]
    if not target.is_dir():
        raise FileNotFoundError(f"Target does not exist: {target}")
    if not recursive:
        raise ValueError(
            "Target is a directory; add --recursive to scan supported source files."
        )
    source_files: list[Path] = []
    for root, directories, filenames in os.walk(target):
        directories[:] = sorted(
            name for name in directories if name not in _IGNORED_DIRECTORIES
        )
        for filename in filenames:
            path = Path(root) / filename
            if path.suffix.lower() in SUPPORTED_EXTENSIONS:
                source_files.append(path)
    return sorted(source_files)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="acra",
        description="A local static security analyzer for Python, JavaScript/TypeScript, Java, C#, and Go.",
        epilog=(
            "Examples:\n"
            "  python run_acra.py examples/vulnerable_demo.py\n"
            "  python run_acra.py . --recursive --output report.json\n"
            "  python run_acra.py . --recursive --ai\n"
            "  python run_acra.py --web"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", nargs="?", help="Supported source file or directory to scan")
    parser.add_argument(
        "--recursive",
        "-r",
        action="store_true",
        help="Recursively scan supported source files in a directory",
    )
    parser.add_argument("--output", "-o", help="Write the report as JSON")
    parser.add_argument(
        "--ai",
        action="store_true",
        help="Opt in to OpenAI review; source chunks are sent to OpenAI",
    )
    parser.add_argument("--web", action="store_true", help="Start the local browser UI")
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Web UI listen address (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Web UI port (default: 8765)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.web:
        try:
            if args.port < 1 or args.port > 65535:
                raise ValueError("Port must be between 1 and 65535.")
            from .web import serve
            serve(args.host, args.port)
        except (OSError, ValueError) as exc:
            print(f"ACRA could not start the web server: {exc}", file=sys.stderr)
            return 2
        return 0

    if not args.target:
        _parser().error("provide a target path or use --web")
    target = Path(args.target).expanduser()
    try:
        files = _source_files(target, args.recursive)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ACRA: {exc}", file=sys.stderr)
        return 2

    report = scan_paths(files, use_ai=args.ai)
    summary = report["summary"]
    print(
        f"ACRA scanned {summary['files_scanned']} file(s): "
        f"{summary['findings']} finding(s), {summary['errors']} error(s)."
    )
    for finding in report["findings"]:
        print(
            f"{finding['severity']:8} {finding['file_path']}:{finding['line']} "
            f"{finding['title']} [{finding['rule_id']}]"
        )
        print(f"         {finding['message']}")
        print(f"         Fix: {finding['fix']}")
    for error in report["errors"]:
        print(f"ERROR    {error['file_path']}: {error['message']}", file=sys.stderr)
    if report["ai"]["status"] == "error":
        print(f"AI review failed: {report['ai']['message']}", file=sys.stderr)
    elif report["ai"]["status"] == "complete":
        print(
            f"AI review: {report['ai']['chunks_reviewed']} chunk(s) reviewed; "
            f"{report['ai']['chunks_skipped']} skipped."
        )

    if args.output:
        output_path = Path(args.output).expanduser()
        try:
            output_path.write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"ACRA could not write report {output_path}: {exc}", file=sys.stderr)
            return 2
        print(f"JSON report written to {output_path}")

    if summary["errors"] or report["ai"]["status"] == "error":
        return 2
    return 1 if summary["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
