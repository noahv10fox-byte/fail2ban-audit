"""Heuristic hardening checks for fail2ban jails."""

from __future__ import annotations

import re
from typing import Any

from fail2ban_audit.parser import Setting

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
NON_JAILS = {"default", "includedir", "init"}
ALLOW_ALL_TOKENS = {"0.0.0.0/0", "::/0", "*", "all"}
_DURATION_RE = re.compile(r"^([+-]?\d+)\s*([smhdw]?)$", re.IGNORECASE)
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_duration(value: str) -> int | None:
    """Convert fail2ban durations such as 10m, 1h, 1d, 1w, or seconds to int."""

    match = _DURATION_RE.match(value.strip())
    if match is None:
        return None
    return int(match.group(1)) * _UNITS[match.group(2).lower()]


def _parse_int(value: str) -> int | None:
    try:
        return int(value.strip())
    except ValueError:
        return None


def analyze(settings: list[Setting], min_severity: str = "low") -> dict[str, Any]:
    """Analyze fail2ban settings and return a JSON-ready report."""

    last: dict[tuple[str, str], Setting] = {}
    for entry in settings:
        last[(entry.section, entry.key)] = entry
    jails = sorted({section for section, _ in last if section not in NON_JAILS})

    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}

    def hit(rule: str, jail: str, setting: Setting) -> None:
        counts[rule] = counts.get(rule, 0) + 1
        bucket = examples.setdefault(rule, [])
        if len(bucket) < 3:
            bucket.append(f"line {setting.line}: [{jail}] {setting.key} = {setting.value}")

    def effective(jail: str, key: str) -> Setting | None:
        return last.get((jail, key)) or last.get(("default", key))

    setting: Setting | None
    for jail in jails:
        setting = effective(jail, "ignoreip")
        if setting is not None:
            tokens = {token.strip().lower() for token in re.split(r"[\s,]+", setting.value)}
            if tokens & ALLOW_ALL_TOKENS:
                hit("open_allowlist", jail, setting)

        banaction = effective(jail, "banaction")
        action = effective(jail, "action")
        if banaction is not None and "dummy" in banaction.value.lower():
            hit("ban_action_disabled", jail, banaction)
        elif action is not None and "dummy" in action.value.lower():
            hit("ban_action_disabled", jail, action)

        setting = effective(jail, "bantime")
        if setting is not None:
            seconds = parse_duration(setting.value)
            if seconds is None:
                hit("invalid_value", jail, setting)
            elif 0 <= seconds < 600:
                hit("short_bantime", jail, setting)

        bantime_setting = effective(jail, "bantime")
        bantime_seconds = (
            parse_duration(bantime_setting.value) if bantime_setting is not None else None
        )
        setting = effective(jail, "findtime")
        if setting is not None:
            seconds = parse_duration(setting.value)
            if seconds is None:
                hit("invalid_value", jail, setting)
            elif seconds < 60:
                hit("short_findtime", jail, setting)
            if (
                seconds is not None
                and bantime_seconds is not None
                and 0 <= bantime_seconds < seconds
            ):
                hit("bantime_shorter_than_findtime", jail, setting)

        setting = effective(jail, "bantime.increment")
        if setting is not None and setting.value.strip().lower() in {"false", "no", "0", "off"}:
            hit("ban_increment_disabled", jail, setting)

        setting = effective(jail, "maxretry")
        if setting is not None:
            retries = _parse_int(setting.value)
            if retries is None or retries < 1:
                hit("invalid_value", jail, setting)
            elif retries > 5:
                hit("high_maxretry", jail, setting)

        setting = effective(jail, "usedns")
        if setting is not None and setting.value.lower() == "yes":
            hit("dns_lookup_enabled", jail, setting)

        setting = effective(jail, "backend")
        if setting is not None and setting.value.lower() == "polling":
            hit("polling_backend", jail, setting)

        setting = effective(jail, "enabled")
        if setting is not None and setting.value.strip().lower() in {"false", "no", "0", "off"}:
            hit("jail_disabled", jail, setting)

        ban_text = " ".join(
            item.value.lower()
            for item in (effective(jail, "banaction"), effective(jail, "action"))
            if item is not None
        )
        if "allports" in ban_text:
            allports_setting = effective(jail, "banaction") or effective(jail, "action")
            if allports_setting is not None:
                hit("allports_ban", jail, allports_setting)

        setting = effective(jail, "bantime")
        if setting is not None and parse_duration(setting.value) == -1:
            hit("permanent_ban", jail, setting)

        setting = effective(jail, "ignoreself")
        if setting is not None and setting.value.strip().lower() in {"false", "no", "0", "off"}:
            hit("ignoreself_disabled", jail, setting)

    meta = {
        "open_allowlist": ("high", "ignoreip allows every address"),
        "ban_action_disabled": ("high", "ban action is dummy or contains dummy"),
        "short_bantime": ("medium", "bantime is below 600 seconds"),
        "short_findtime": ("medium", "findtime is below 60 seconds"),
        "high_maxretry": ("medium", "maxretry is above 5"),
        "dns_lookup_enabled": ("medium", "usedns is enabled"),
        "polling_backend": ("low", "backend is set to polling"),
        "invalid_value": ("low", "value cannot be parsed as a number or duration"),
        "jail_disabled": ("medium", "jail is explicitly disabled"),
        "allports_ban": ("medium", "ban action blocks all ports instead of the service port"),
        "permanent_ban": ("low", "bantime is -1, so bans never expire"),
        "ignoreself_disabled": ("low", "ignoreself is disabled, so the host can ban itself"),
        "bantime_shorter_than_findtime": (
            "medium",
            "bantime is shorter than findtime, so bans expire before retries accumulate",
        ),
        "ban_increment_disabled": ("low", "bantime.increment is disabled"),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule, count in counts.items():
        severity, message = meta[rule]
        if SEVERITY_RANK[severity] > threshold:
            continue
        findings.append(
            {
                "rule": rule,
                "severity": severity,
                "count": count,
                "examples": examples[rule],
                "message": message,
            }
        )
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"]))
    by_severity = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] += 1
        by_rule[item["rule"]] = item["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "jails": len(jails),
            "settings": len(settings),
            "malformed_lines": 0,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": findings,
    }
