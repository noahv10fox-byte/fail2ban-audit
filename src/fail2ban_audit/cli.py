"""Command line interface for fail2ban-audit."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from fail2ban_audit import __version__
from fail2ban_audit.analyzer import analyze
from fail2ban_audit.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from fail2ban_audit.parser import (
    ParsedFail2ban,
    looks_like_client_dump,
    merge,
    parse_client_dump,
    parse_text,
)

PROG = "fail2ban-audit"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Audit fail2ban jail configuration for weak ban and allowlist settings.",
    )
    parser.add_argument("files", nargs="+", help="fail2ban INI files or fail2ban-client -d output.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "ini", "client-dump"),
        default="auto",
        help="Input format: INI files or fail2ban-client -d list dump (default: auto).",
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['jails']} jail(s), "
        f"{summary['settings']} setting(s), "
        f"{summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No risky fail2ban settings found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        examples = f" examples={' | '.join(item['examples'])}" if item["examples"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['rule']} ({item['count']}): "
            f"{item['message']}{examples}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedFail2ban()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        use_dump = args.input_format == "client-dump" or (
            args.input_format == "auto" and looks_like_client_dump(text)
        )
        if use_dump:
            merge(parsed, parse_client_dump(text, source=raw_path))
        else:
            merge(parsed, parse_text(text, source=raw_path))
    result = analyze(parsed.settings, min_severity=min_severity)
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )
