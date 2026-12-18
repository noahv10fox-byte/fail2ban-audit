# fail2ban-audit

`fail2ban-audit` is an offline Python CLI that audits fail2ban jail configuration. It checks allowlists, ban actions, ban timings, retry counts, DNS lookups, and dump output. Version **0.3.0**.

It reads local files only. It never edits configuration, runs external tools, or contacts the network.

## What it checks

- Parses fail2ban INI jail configuration and `fail2ban-client -d` list dumps (auto-detected).
- Detects open `ignoreip` allowlists, dummy ban actions, short ban/find times, permissive retry counts, DNS lookups, polling backends, and invalid values.
- **medium** – `jail_disabled` (explicit `enabled = false`) and `allports_ban` (ban action contains `allports`).
- **low** – `permanent_ban` (`bantime = -1`) and `ignoreself_disabled` (`ignoreself = false`).
- Jail settings inherit from DEFAULT; `[INCLUDES]`/`[DEFAULT]` are not reported as jails.
- **medium** – `bantime_shorter_than_findtime`: bans expire before retries accumulate; **low** – `ban_increment_disabled`: `bantime.increment` is disabled.

Malformed or unreadable records are counted and reported, not raised as errors.

## Input formats

INI files and `fail2ban-client -d` output (`--input-format {auto,ini,client-dump}`). In dump mode, `['set', '<jail>', 'add', key, value...]` lines become settings and `['start', '<jail>']` or `['restart', '<jail>']` marks a jail enabled; other lines are counted as malformed. Also supports indented INI continuation lines that fold into the previous setting value, matching fail2ban's ConfigParser behavior.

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
fail2ban-audit /etc/fail2ban/jail.local /etc/fail2ban/jail.d/*.local
fail2ban-client -d > f2b-dump.txt && fail2ban-audit f2b-dump.txt
fail2ban-audit jail.local --min-severity medium --format sarif
fail2ban-audit jail.local --write-baseline f2b-baseline.json
fail2ban-audit jail.local --config policy.json --correlate --fail-on high
python -m fail2ban_audit jail.local
```

### Common CI gate options

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). `--json` is an alias for `--format json`. |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low` or the config value). |
| `--fail-on {any,high,medium,low,none}` | Exit with status 1 when a remaining finding meets the threshold (`--fail-on-findings` is an alias for `--fail-on any`). |
| `--ignore RULE[,RULE]` | Drop findings whose rule matches the comma-separated names or glob patterns. |
| `--baseline FILE` | Hide findings whose fingerprint exists in a baseline JSON file. |
| `--write-baseline FILE` | Write the current finding fingerprints to FILE and exit 0. |
| `--config FILE` | Read JSON settings: `ignore`, `disabled_rules`, `min_severity`, `fail_on`, `severity_overrides`, `correlate`. |
| `--correlate` | Add a `correlated_entity` finding when one entity (client, principal, actor, workload) triggers two or more rules. |
| `--version` | Print the version. |

Exit codes: `0` for a completed scan with no failing condition, `1` when a `--fail-on` condition (CLI or config) is met by findings that remain after ignore, baseline, and severity filtering, and `2` when no input file could be read, the baseline file is invalid, or the config file is missing or invalid. Unreadable files produce warnings on stderr and entries in `errors`. `--write-baseline` always exits `0` after a successful scan.

Text output ends with a severity summary line such as `Summary: 2 finding(s) [high=1 medium=1 low=0], ignored=0, baselined=0`.

### External config and correlation

A JSON config file can be kept next to your policy. CLI options override config values:

```json
{
  "min_severity": "medium",
  "fail_on": "high",
  "ignore": ["low-noise-rule"],
  "disabled_rules": ["accepted-rule"],
  "severity_overrides": {"some-rule": "medium"},
  "correlate": true
}
```

Use it with `--config policy.json`. `--correlate` (or `"correlate": true`) groups findings that share the same client, principal, actor, workload, or identity. When one entity triggers two or more distinct rules, the tool adds a `correlated_entity` finding that lists the rules and raises the combined severity.

Baseline entries store a truncated SHA-256 fingerprint of each finding, computed from stable fields only (rule, message, source, and similar values) and ignoring volatile fields such as line numbers, counts, examples, and timestamps. To refresh an accepted-risk baseline:

```bash
fail2ban-audit jail.local --write-baseline baseline.json
fail2ban-audit jail.local --baseline baseline.json --fail-on any --format sarif > report.sarif
```

### Real output example

Input `jail.local`:

```text
[DEFAULT]
banaction = iptables-multiport
bantime = 1h
[sshd]
enabled = true
banaction = iptables-allports
findtime = 10m
maxretry = 3
ignoreself = false
[web]
enabled = false
bantime = -1
```

Command:

```bash
fail2ban-audit jail.local
```

Output:

```text
Scanned 1 file(s): 2 jail(s), 9 setting(s), 0 malformed line(s).
Findings (4):
  [MEDIUM] allports_ban (1): ban action blocks all ports instead of the service port examples=line 6: [sshd] banaction = iptables-allports
  [MEDIUM] jail_disabled (1): jail is explicitly disabled examples=line 11: [web] enabled = false
  [LOW] ignoreself_disabled (1): ignoreself is disabled, so the host can ban itself examples=line 9: [sshd] ignoreself = false
  [LOW] permanent_ban (1): bantime is -1, so bans never expire examples=line 12: [web] bantime = -1
Summary: 4 finding(s) [high=0 medium=2 low=2], ignored=0, baselined=0
```

## Tests and CI

```bash
ruff format --check .
ruff check .
mypy src
pytest -q --cov=fail2ban_audit --cov-branch --cov-fail-under=90
python -m build
```

The GitHub Actions workflow runs the same checks on Python 3.10, 3.11, and 3.12 and enforces 90% branch coverage. Tests cover parsers, analyzers, CLI behavior, gate and baseline logic, corrupt input, and seeded fuzz cases.

## Honest limits

- Parses configuration text, not filter regexes or action scripts; ban effectiveness is not simulated.
- fail2ban-client dump parsing expects Python list literals as emitted by `fail2ban-client -d`; log output or interactive output is not accepted.
- Missing `enabled` keys are treated as enabled (fail2ban default) and are not flagged.
- Filter regexes and action scripts are not evaluated; only jail and default settings are checked.
- Detection is heuristic and meant to speed up human review; it is not a compliance certification or a replacement for reading the configuration.
