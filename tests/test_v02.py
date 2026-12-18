import json
from pathlib import Path
from typing import Any

from fail2ban_audit.analyzer import analyze
from fail2ban_audit.cli import main
from fail2ban_audit.parser import looks_like_client_dump, parse_client_dump, parse_text

DUMP = "\n".join(
    [
        "['set', 'syslogsocket', 'auto']",
        "['set', 'loglevel', 'INFO']",
        "['set', 'sshd', 'add', 'bantime', '600']",
        "['set', 'sshd', 'add', 'findtime', '10m']",
        "['set', 'sshd', 'add', 'maxretry', '3']",
        "['set', 'sshd', 'add', 'action', 'iptables-allports[name=SSH, port=ssh]']",
        "['start', 'sshd']",
        "['set', 'web', 'add', 'bantime', '-1']",
        "['set', 'web', 'add', 'ignoreself', 'false']",
        "['set', 'web', 'add', 'enabled', 'false']",
        "['restart', 'api']",
        "['set', 'sshd', 'add']",
        "['unknown', 'thing']",
        "['bad', 'unterminated']",
        "{'not': 'a list'}",
        "not python at all",
    ]
)

CONFIG = "\n".join(
    [
        "[DEFAULT]",
        "banaction = iptables-multiport",
        "bantime = 1h",
        "[sshd]",
        "enabled = false",
        "banaction = iptables-allports",
        "bantime = -1",
        "ignoreself = false",
        "[web]",
        "enabled = yes",
        "findtime = 10m",
    ]
)


def test_client_dump_parsing() -> None:
    assert looks_like_client_dump(DUMP)
    assert not looks_like_client_dump("[sshd]\nenabled = true\n")
    assert not looks_like_client_dump("")
    parsed = parse_client_dump(DUMP, source="dump.txt")
    keys = [(item.section, item.key, item.value) for item in parsed.settings]
    assert ("sshd", "bantime", "600") in keys
    assert ("sshd", "action", "iptables-allports[name=SSH, port=ssh]") in keys
    assert ("sshd", "enabled", "true") in keys
    assert ("web", "bantime", "-1") in keys
    assert keys[-2] == ("web", "enabled", "false") or ("web", "enabled", "false") in keys
    assert ("api", "enabled", "true") in keys
    assert [item[1] for item in parsed.malformed_lines] == [12, 13, 14, 15, 16]
    empty = parse_client_dump("# comment\n\n()\n", source="x")
    assert empty.settings == []
    assert len(empty.malformed_lines) == 1


def test_new_fail2ban_rules() -> None:
    parsed = parse_text(CONFIG)
    result = analyze(parsed.settings)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["jail_disabled"]["severity"] == "medium"
    assert rules["allports_ban"]["severity"] == "medium"
    assert rules["permanent_ban"]["severity"] == "low"
    assert rules["ignoreself_disabled"]["severity"] == "low"
    assert "open_allowlist" not in rules

    dump_result = analyze(parse_client_dump(DUMP).settings)
    dump_rules = {item["rule"] for item in dump_result["findings"]}
    assert {"allports_ban", "permanent_ban", "ignoreself_disabled"} <= dump_rules

    safe = parse_text("[sshd]\nenabled = true\nbantime = 1h\nbanaction = nftables-multiport\n")
    assert analyze(safe.settings)["findings"] == []
    empty = parse_text("[sshd]\naction = dummy\n")
    assert {item["rule"] for item in analyze(empty.settings)["findings"]} == {"ban_action_disabled"}


def test_cli_client_dump_and_gate(tmp_path: Path, capsys: Any) -> None:
    dump = tmp_path / "dump.txt"
    dump.write_text(DUMP + "\n", encoding="utf-8")
    assert main([str(dump), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["settings"] == 9
    assert payload["summary"]["malformed_lines"] == 5
    total = payload["summary"]["findings"]
    assert total >= 3

    assert main([str(dump), "--format", "sarif", "--input-format", "client-dump"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert len(sarif["runs"][0]["results"]) == total

    baseline = tmp_path / "baseline.json"
    assert main([str(dump), "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert main([str(dump), "--baseline", str(baseline), "--fail-on", "any", "--json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["findings"] == []
    assert filtered["summary"]["baselined"] == total

    assert main([str(dump), "--ignore", "allports_ban,permanent_*", "--json"]) == 0
    ignored = json.loads(capsys.readouterr().out)
    assert ignored["summary"]["ignored"] == 2
    assert main([str(dump), "--fail-on", "medium"]) == 1
    capsys.readouterr()
    assert main([str(dump), "--min-severity", "medium", "--json"]) == 0
    medium = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "medium" for item in medium["findings"])


def test_cli_ini_text_and_missing(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "jail.local"
    conf.write_text(CONFIG + "\n", encoding="utf-8")
    assert main([str(conf)]) == 0
    text = capsys.readouterr().out
    assert "[MEDIUM] jail_disabled" in text
    assert "examples=" in text
    clean = tmp_path / "clean.local"
    clean.write_text("[sshd]\nenabled = true\nbantime = 1h\nmaxretry = 3\n", encoding="utf-8")
    assert main([str(clean)]) == 0
    assert "No risky fail2ban settings found." in capsys.readouterr().out
    assert main([str(tmp_path / "missing.local"), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out
    assert "warning:" in captured.err
