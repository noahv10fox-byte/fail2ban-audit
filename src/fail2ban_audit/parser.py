"""Parse fail2ban INI-style configuration files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_SECTION_RE = re.compile(r"^\[([^\]]+)\]\s*(?:[#;].*)?$")
_SETTING_RE = re.compile(r"^([^=]+?)\s*=\s*(.*)$")


@dataclass(frozen=True)
class Setting:
    """One fail2ban configuration assignment."""

    source: str
    line: int
    section: str
    key: str
    value: str


@dataclass
class ParsedFail2ban:
    """Settings and malformed lines from one or more files."""

    settings: list[Setting] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def parse_text(text: str, source: str = "<stdin>") -> ParsedFail2ban:
    """Parse fail2ban config text. Full-line comments use # or ;."""

    parsed = ParsedFail2ban()
    section = ""
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line[0] in {"#", ";"}:
            continue
        section_match = _SECTION_RE.match(line)
        if section_match is not None:
            section = section_match.group(1).strip().lower()
            continue
        setting_match = _SETTING_RE.match(line)
        if setting_match is None or not section:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        key = setting_match.group(1).strip().lower()
        if not key:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        parsed.settings.append(
            Setting(
                source=source,
                line=number,
                section=section,
                key=key,
                value=setting_match.group(2).strip(),
            )
        )
    return parsed


def merge(parsed: ParsedFail2ban, other: ParsedFail2ban) -> None:
    """Append settings and malformed lines from another parsed file."""

    parsed.settings.extend(other.settings)
    parsed.malformed_lines.extend(other.malformed_lines)
