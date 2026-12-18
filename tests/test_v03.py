import json
from pathlib import Path
from typing import Any

from fail2ban_audit.analyzer import analyze
from fail2ban_audit.cli import main
from fail2ban_audit.parser import parse_text


def test_ini_continuation_values() -> None:
    text = "\n".join(
        [
            "[DEFAULT]",
            "ignoreip = 127.0.0.1/8",
            "  10.0.0.0/8",
            "bantime = 1m",
            "findtime = 10m",
            "bantime.increment = false",
            "[sshd]",
            "enabled = true",
            "ignoreself = true",
        ]
    )
    parsed = parse_text(text, source="jail.local")
    values = {(item.section, item.key): item.value for item in parsed.settings}
    assert values[("default", "ignoreip")] == "127.0.0.1/8 10.0.0.0/8"
    result = analyze(parsed.settings)
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["bantime_shorter_than_findtime"]["severity"] == "medium"
    assert rules["ban_increment_disabled"]["severity"] == "low"


def test_cli_config_and_error(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "jail.local"
    conf.write_text(
        "[DEFAULT]\nbantime = 60\nfindtime = 10m\n[sshd]\nenabled = true\nignoreself = true\n",
        encoding="utf-8",
    )
    assert main([str(conf), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(item["rule"] == "bantime_shorter_than_findtime" for item in payload["findings"])

    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "ignore": ["bantime_shorter_*", "short_bantime"],
                "fail_on": "medium",
                "correlate": True,
            }
        ),
        encoding="utf-8",
    )
    assert main([str(conf), "--config", str(config), "--json"]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(conf), "--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
