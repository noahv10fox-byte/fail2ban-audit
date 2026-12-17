import json
from pathlib import Path
from typing import Any

from fail2ban_audit import __version__
from fail2ban_audit.cli import main, render_text

SAMPLE = "\n".join(
    [
        "[DEFAULT]",
        "banaction = iptables-multiport",
        "bantime = 10m",
        "[sshd]",
        "enabled = true",
        "ignoreip = 127.0.0.1/8 0.0.0.0/0",
        "bantime = 60",
        "maxretry = 10",
        "badline",
    ]
)


def test_cli_json_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "jail.local"
    conf.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(conf), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["jails"] == 1
    assert payload["summary"]["settings"] == 6
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["high"] == 1

    assert main([str(conf), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert [item["rule"] for item in high["findings"]] == ["open_allowlist"]


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "jail.local"
    conf.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(conf)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 1 jail(s), 6 setting(s), 1 malformed line(s)." in text
    assert "Findings (3):" in text
    assert "[HIGH] open_allowlist" in text
    assert "examples=line 6: [sshd] ignoreip = 127.0.0.1/8 0.0.0.0/0" in text

    assert main([str(conf), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.local"
    clean.write_text("[sshd]\nbantime = 1h\nmaxretry = 3\n", encoding="utf-8")
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No risky fail2ban settings found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.local"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.local")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "jails": 0,
            "settings": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No risky fail2ban settings found." in render_text(result)
