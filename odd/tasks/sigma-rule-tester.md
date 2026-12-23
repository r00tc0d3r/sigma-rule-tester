# sigma-rule-tester MVP
Go CLI that tests Sigma detection rules against sample events, for CI. Public portfolio repo: github.com/r00tc0d3r/sigma-rule-tester. Go module: github.com/r00tc0d3r/sigma-rule-tester.
Feature branch: feat/mvp.

## Specs
- S1: CLI `sigma-rule-tester --rules <dir>` loads every `*.yml` Sigma rule in the directory. Each rule has a sibling fixtures file `<name>.fixtures.json` with two arrays of events: `should_match` and `should_not_match`.
- S2: Supported Sigma subset: `title`, `id`, `detection` with named selections (each a map of field to value; a list value means any-of; a field with `|contains` modifier means substring match; other fields are exact string equality), and `condition` built from selection names with `and`, `or`, `not` and parentheses. Anything else in the rule is an unsupported-syntax error.
- S3: A rule passes when every `should_match` event fires it and no `should_not_match` event fires it. Output: one line per rule, `PASS <id> <title>` or `FAIL <id> <title>: <reason>` naming the event index and expectation. Exit code 0 when all rules pass, 1 when any rule fails, 2 on load, parse or fixture errors.
- S4: Behavior is asserted through the public CLI interface only (exact stdout, stderr and exit code). Tests use isolated temp directories.
- S5: A composite GitHub Action (action.yml at repo root) builds the CLI and runs it against a rules directory input; the job fails when the CLI exits non-zero. A workflow in .github/workflows/ runs the Go tests and this action on the repo's own examples.
- S6: README with purpose, quick start, an example rule with its fixtures, and the CI usage snippet.
- S7: examples/rules contains at least two Sigma rules with fixtures that all pass.

## Tasks
- T1 (S1, S4): Go module scaffold, CLI entry point, argument parsing, `go test ./...` green. Done: acdb786 (PR #1).
- T2 (S2): Sigma subset YAML parser into a rule model; unsupported syntax rejected. Done: 11029c4 (PR #1).
- T3 (S2): Evaluator for selections and condition against JSON events. Done: 860b762 (PR #2).
- T4 (S1, S3, S4): Fixture loading, per-rule PASS/FAIL report, exit codes. Done: d11d508 (PR #2).
- T5 (S5): action.yml and CI workflow. Done: 8c1d0d8 (PR #3, via #4); SHA-pinned in cd173e2 (PR #10).
- T6 (S6, S7): README and examples/rules. Done: 7d26d2d (verified: example run PASS x2, exit 0; go test, vet, gofmt clean). Merged via #3/#4.

## Log
- L2: T3 verified by parent (tests, gofmt, vet) and committed as 860b762. Malformed condition returns an error from eval.Evaluate; Per S3 a malformed condition is a parse error: T4 must exit 2, not report it as a rule FAIL.
- L3: T4 verified by parent and committed as d11d508. Decisions taken by the writer and accepted: zero rules in the directory is exit 2 (no silent pass in CI); all rules are loaded and checked before any output (load error gives exit 2 with empty stdout); missing should_match or should_not_match is exit 2; multiple violations per rule joined with '; ' in fixture order; rules processed in filename order; subdirectories and non-.yml files ignored.
- L4: T5 (action.yml, .github/workflows/ci.yml) written, not committed; pending independent verify (gentle-ai-verify, high-risk item 5) and a real GitHub Actions run. Publishing: user chose chained PRs against main; branches and PRs wait until T5 is verified.
- L5: MVP closed. Merged to main: #1 (spec, scaffold, parser), #4 (evaluator, CLI, action, CI, README, examples; carries the content of #2 and #3, which merged into intermediate branches). Fixes merged: #8 (test for undefined selection, closes #6), #9 (reject repeated --rules, closes #5), #10 (pin actions to SHAs, closes #7). All three issues closed. RDD reviews on the CI/action changes approved with no findings; no correction was required.
- L1: user request (Spanish, verbatim): "es para tipo un portafolio que quiero armarme.." then "dale me gusta el nombre.. el tema 2, publico" and "dale vamos a darle atomos.. levanta los subagentes que necesites para cada cosa.. full delegation.. como arrancamos?". Decisions: name sigma-rule-tester, public, Go, commit identity r00tc0d3r (noreply), MVP scope as in Specs.
