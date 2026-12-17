from typing import Any

from fail2ban_audit.analyzer import analyze, parse_duration
from fail2ban_audit.parser import parse_text


def analyze_text(text: str, min_severity: str = "low") -> dict[str, Any]:
    return analyze(parse_text(text).settings, min_severity=min_severity)


def test_detects_allowlist_dummy_ban_short_times_retries_dns_and_polling() -> None:
    config = "\n".join(
        [
            "[DEFAULT]",
            "banaction = iptables-multiport",
            "bantime = 10m",
            "findtime = 10m",
            "maxretry = 5",
            "[sshd]",
            "enabled = true",
            "ignoreip = 127.0.0.1/8 0.0.0.0/0",
            "bantime = 60",
            "findtime = 30",
            "maxretry = 10",
            "usedns = yes",
            "backend = polling",
            "[recidive]",
            "ignoreip = 127.0.0.1/8",
            "bantime = 1w",
            "maxretry = 3",
            "banaction = dummy",
            "[broken]",
            "bantime = soon",
            "maxretry = many",
            "findtime = never",
        ]
    )
    result = analyze_text(config)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["open_allowlist"]["severity"] == "high"
    assert rules["ban_action_disabled"]["severity"] == "high"
    assert rules["short_bantime"]["severity"] == "medium"
    assert rules["short_findtime"]["severity"] == "medium"
    assert rules["high_maxretry"]["severity"] == "medium"
    assert rules["dns_lookup_enabled"]["severity"] == "medium"
    assert rules["polling_backend"]["severity"] == "low"
    assert rules["invalid_value"]["count"] == 3
    assert result["summary"]["jails"] == 3
    assert result["summary"]["settings"] == 18
    assert result["findings"][0]["severity"] == "high"


def test_inheritance_from_default_and_action_dummy() -> None:
    config = "\n".join(
        [
            "[DEFAULT]",
            "usedns = yes",
            "bantime = 5m",
            "[sshd]",
            "action = dummy",
            "[web]",
            "enabled = true",
        ]
    )
    result = analyze_text(config)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["dns_lookup_enabled"]["count"] == 2
    assert rules["short_bantime"]["count"] == 2
    assert rules["ban_action_disabled"]["count"] == 1
    assert "[sshd] action = dummy" in rules["ban_action_disabled"]["examples"][0]


def test_hardened_clean_and_severity_filter() -> None:
    hard = "\n".join(
        [
            "[DEFAULT]",
            "banaction = nftables-multiport",
            "bantime = 1h",
            "findtime = 10m",
            "maxretry = 3",
            "usedns = warn",
            "backend = auto",
            "[sshd]",
            "enabled = true",
            "ignoreip = 127.0.0.1/8 ::1",
        ]
    )
    assert analyze_text(hard)["findings"] == []

    low_only = analyze_text("[DEFAULT]\nbackend=polling\n[sshd]\nenabled=true\n")
    assert [item["rule"] for item in low_only["findings"]] == ["polling_backend"]
    assert analyze_text("[DEFAULT]\nbackend=polling\n[sshd]\n", "medium")["findings"] == []


def test_duration_parser_and_zero_or_negative_values() -> None:
    assert parse_duration("10m") == 600
    assert parse_duration("1H") == 3600
    assert parse_duration("2d") == 172800
    assert parse_duration("1w") == 604800
    assert parse_duration("45") == 45
    assert parse_duration("-1") == -1
    assert parse_duration("soon") is None
    assert parse_duration("") is None

    config = "[sshd]\nbantime = 0\nfindtime = -5\nmaxretry = 0\n"
    result = analyze_text(config)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["short_bantime"]["count"] == 1
    assert rules["short_findtime"]["count"] == 1
    assert rules["invalid_value"]["count"] == 1


def test_default_only_config_has_no_jails_and_direct_analyze_default() -> None:
    assert analyze(parse_text("[DEFAULT]\nbantime=0\n").settings)["findings"] == []
