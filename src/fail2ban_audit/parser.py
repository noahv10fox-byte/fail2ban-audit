"""Parse fail2ban INI-style configuration files."""

from __future__ import annotations

import ast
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
    last_index: int | None = None
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line[0] in {"#", ";"}:
            continue
        if (
            raw_line[:1].isspace()
            and last_index is not None
            and not _SETTING_RE.match(line)
            and not _SECTION_RE.match(line)
        ):
            previous = parsed.settings[last_index]
            parsed.settings[last_index] = Setting(
                source=previous.source,
                line=previous.line,
                section=previous.section,
                key=previous.key,
                value=f"{previous.value} {line}".strip(),
            )
            continue
        section_match = _SECTION_RE.match(line)
        if section_match is not None:
            section = section_match.group(1).strip().lower()
            last_index = None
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
        last_index = len(parsed.settings) - 1
    return parsed


CLIENT_GLOBAL_KEYS = {"syslogsocket", "loglevel", "logtarget", "socket", "pidfile", "dbfile"}


def looks_like_client_dump(text: str) -> bool:
    """Return True when the first non-empty line starts a Python list literal."""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line:
            return line.startswith(("['", '["', "('"))
    return False


def parse_client_dump(text: str, source: str = "<stdin>") -> ParsedFail2ban:
    """Parse the list output printed by ``fail2ban-client -d``."""

    parsed = ParsedFail2ban()
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            tokens = ast.literal_eval(line)
        except (ValueError, SyntaxError):
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        if not isinstance(tokens, (list, tuple)) or not tokens:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        parts = [str(token) for token in tokens]
        command = parts[0].lower()
        if command == "set" and len(parts) >= 5 and parts[2] == "add":
            section = parts[1].lower()
            key = parts[3].strip().lower()
            value = " ".join(parts[4:]).strip()
            if not key or not section:
                parsed.malformed_lines.append((source, number, line[:200]))
                continue
            parsed.settings.append(
                Setting(source=source, line=number, section=section, key=key, value=value)
            )
            continue
        if command == "set" and len(parts) == 3 and parts[1].lower() in CLIENT_GLOBAL_KEYS:
            continue
        if command in {"start", "restart"} and len(parts) >= 2 and parts[1].strip():
            parsed.settings.append(
                Setting(
                    source=source,
                    line=number,
                    section=parts[1].lower(),
                    key="enabled",
                    value="true",
                )
            )
            continue
        parsed.malformed_lines.append((source, number, line[:200]))
    return parsed


def merge(parsed: ParsedFail2ban, other: ParsedFail2ban) -> None:
    """Append settings and malformed lines from another parsed file."""

    parsed.settings.extend(other.settings)
    parsed.malformed_lines.extend(other.malformed_lines)
