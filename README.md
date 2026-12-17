# fail2ban-audit

`fail2ban-audit` is an offline Python CLI that audits fail2ban jail
configuration. It highlights open allowlists, dummy ban actions, short bans,
short find windows, permissive retry counts, DNS lookups, polling backends, and
invalid values. Version **0.1.0**.

It reads local files only. It never restarts fail2ban, edits firewall rules, or
contacts the network.

## Input format

The parser accepts INI-style fail2ban files with `[section]` headers and
`key = value` settings. Full-line comments start with `#` or `;`. Section
names and keys are lowercased. When a key appears more than once in the same
section, the last value wins. Malformed lines are counted.

Values in a jail come from that jail, or from `[DEFAULT]` when the jail does
not set the key. Sections named `DEFAULT`, `INIT`, and `INCLUDEDIR` are not
treated as jails.

## Checks

- **high – `open_allowlist`:** effective `ignoreip` contains `0.0.0.0/0`,
  `::/0`, `*`, or `all`.
- **high – `ban_action_disabled`:** effective `banaction` or `action` contains
  `dummy`.
- **medium – `short_bantime`:** effective `bantime` is 0 or below 600 seconds.
- **medium – `short_findtime`:** effective `findtime` is below 60 seconds.
- **medium – `high_maxretry`:** effective `maxretry` is above 5.
- **medium – `dns_lookup_enabled`:** effective `usedns` is `yes`.
- **low – `polling_backend`:** effective `backend` is `polling`.
- **low – `invalid_value`:** `bantime` or `findtime` is not a valid duration,
  or `maxretry` is not an integer of at least 1.

Durations accept seconds, `s`, `m`, `h`, `d`, and `w` suffixes. A negative
bantime is treated as permanent and is not flagged.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
fail2ban-audit jail.local
fail2ban-audit jail.local --json
fail2ban-audit jail.local --min-severity high
fail2ban-audit jail.local --fail-on-findings
python -m fail2ban_audit jail.local
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `jail.local` had two jails. `[sshd]` allowed `0.0.0.0/0`, used
`bantime = 60`, and enabled `usedns`. `[web]` used `banaction = dummy` and
`maxretry = 10`.

Command:

```bash
fail2ban-audit jail.local
```

Real output:

```text
Scanned 1 file(s): 2 jail(s), 11 setting(s), 0 malformed line(s).
Findings (5):
  [HIGH] ban_action_disabled (1): ban action is dummy or contains dummy examples=line 15: [web] banaction = dummy
  [HIGH] open_allowlist (1): ignoreip allows every address examples=line 9: [sshd] ignoreip = 127.0.0.1/8 0.0.0.0/0
  [MEDIUM] dns_lookup_enabled (1): usedns is enabled examples=line 11: [sshd] usedns = yes
  [MEDIUM] high_maxretry (1): maxretry is above 5 examples=line 16: [web] maxretry = 10
  [MEDIUM] short_bantime (1): bantime is below 600 seconds examples=line 10: [sshd] bantime = 60
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=fail2ban_audit --cov-branch --cov-fail-under=85
```

These checks run on Python 3.10, 3.11, and 3.12. A `v*` tag runs the release
workflow, checks the tag against `pyproject.toml`, builds the wheel and source
distribution, and uploads both to a GitHub release.

## Honest limits

- The parser is not a full fail2ban configurator. It does not follow
  `[INCLUDEDIR]` or `include` paths, read files from `jail.d/`, or evaluate
  `%(...)s` interpolation.
- `[DEFAULT]` inheritance is supported, but defaults built into fail2ban (for
  example a missing `bantime`) are not evaluated. A setting must appear in the
  jail or in `[DEFAULT]` to be checked.
- Enforcement is not checked. A jail can look hardened here and still be
  disabled, lack a filter, or point to a missing log path. `enabled` is not
  used to suppress or change checks.
- Only full-line `#` and `;` comments are removed. An inline comment after a
  value stays in the value and may cause a parse warning or a wrong result.
- Action and firewall semantics are not analyzed. The dummy check is a text
  match on `banaction` and `action`.
- Only the checked keys are inspected. `logpath`, `filter`, `port`, `protocol`,
  and custom actions are ignored.
- Duration units are fixed to seconds, minutes, hours, days, and weeks. Month
  and year units are reported as invalid even if another fail2ban version
  accepts them.
- There is no log analysis, baseline, allowlist, or diff mode.
