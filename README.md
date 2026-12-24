# sigma-rule-tester

Tests [Sigma](https://github.com/SigmaHQ/sigma) detection rules against sample events, so broken or regressed rules fail CI before they ship.

Each rule is checked against its own fixtures: events that must fire it and events that must not.

## Quick start

```sh
go build -o sigma-rule-tester ./cmd/sigma-rule-tester
./sigma-rule-tester --rules examples/rules
```

Or without building:

```sh
go run ./cmd/sigma-rule-tester --rules examples/rules
```

## Rules and fixtures

Put each rule in a `*.yml` file in the rules directory. Next to it, create `<name>.fixtures.json` with two arrays of JSON events:

- `should_match`: events the rule must fire on.
- `should_not_match`: events the rule must not fire on.

Example rule, `examples/rules/powershell_encoded_command.yml`:

```yaml
title: Suspicious PowerShell Encoded Command
id: 6f1c2a9e-3b7d-4c1e-9a52-1d8e0b7f4a10
detection:
  selection_image:
    Image|contains:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_encoded:
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
      - ' -ec '
  condition: selection_image and selection_encoded
```

Its fixtures, `examples/rules/powershell_encoded_command.fixtures.json`:

```json
{
  "should_match": [
    {
      "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"
    }
  ],
  "should_not_match": [
    {
      "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "CommandLine": "powershell.exe -NoProfile -File C:\\Scripts\\backup.ps1"
    }
  ]
}
```

## Output and exit codes

One line per rule:

```text
PASS <id> <title>
FAIL <id> <title>: <reason>
```

| Exit code | Meaning |
|-----------|---------|
| `0` | All rules pass. |
| `1` | At least one rule fails its fixtures. |
| `2` | Load, parse, or fixture error (including an empty rules directory). |

## Supported Sigma subset

- Top-level `title`, `id`, and `detection`.
- Named selections under `detection`. Each is a map of field to value:
  - A list value means any-of.
  - `Field|contains` matches a substring.
  - Any other field is an exact string match.
  - String matching is case-insensitive for both forms, as Sigma specifies (`CommandLine|contains: powershell` matches `PowerShell.exe`). Non-string event values never match.
- `condition` built from selection names with `and`, `or`, `not`, and parentheses.

Anything else in a rule is rejected with an unsupported-syntax error (exit code `2`).

**Migration note:** earlier versions compared strings case-sensitively. This version compares them case-insensitively for exact and `|contains` matches. Rules that relied on case-sensitive matching may now match more events and should be reviewed.

## CI usage

Use the composite action in a GitHub workflow:

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: r00tc0d3r/sigma-rule-tester@main
    with:
      rules-dir: examples/rules
```

The job fails when the CLI exits non-zero.
