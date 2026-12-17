from fail2ban_audit.parser import ParsedFail2ban, merge, parse_text

SAMPLE = """
# fail2ban config
[DEFAULT]
banaction = iptables-multiport
bantime = 10m
; comment
[SSHD]
enabled = true
ignoreip = 127.0.0.1/8 192.0.2.10
[Recidive] # inline note
maxretry = 3
"""


def test_parse_sections_keys_and_comments() -> None:
    parsed = parse_text(SAMPLE, source="jail.local")
    assert [(s.section, s.key, s.value, s.line) for s in parsed.settings] == [
        ("default", "banaction", "iptables-multiport", 4),
        ("default", "bantime", "10m", 5),
        ("sshd", "enabled", "true", 8),
        ("sshd", "ignoreip", "127.0.0.1/8 192.0.2.10", 9),
        ("recidive", "maxretry", "3", 11),
    ]
    assert parsed.malformed_lines == []


def test_parse_malformed_before_section_and_without_equals() -> None:
    text = "\n".join(
        [
            "orphan = value",
            "[sshd]",
            "enabled true",
            "= novalue",
            "empty =",
            "key = a = b",
        ]
    )
    parsed = parse_text(text, source="bad.conf")
    assert [(s.key, s.value) for s in parsed.settings] == [
        ("empty", ""),
        ("key", "a = b"),
    ]
    assert len(parsed.malformed_lines) == 3
    assert parsed.malformed_lines[0][1] == 1
    assert parsed.malformed_lines[1][1] == 3
    assert parsed.malformed_lines[2][1] == 4


def test_merge_and_empty_input() -> None:
    target = ParsedFail2ban()
    merge(target, parse_text("[sshd]\nmaxretry=3\n", source="a"))
    merge(target, parse_text("bad\n", source="b"))
    assert len(target.settings) == 1
    assert target.malformed_lines == [("b", 1, "bad")]
    assert parse_text("  \n# only\n").settings == []
