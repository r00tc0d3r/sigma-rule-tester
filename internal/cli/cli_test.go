package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r00tc0d3r/sigma-rule-tester/internal/cli"
)

const usageLine = "usage: sigma-rule-tester --rules <dir>\n"

type result struct {
	code   int
	stdout string
	stderr string
}

func run(t *testing.T, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	code := cli.Run(args, &out, &errOut)
	return result{code: code, stdout: out.String(), stderr: errOut.String()}
}

func assertResult(t *testing.T, got result, wantCode int, wantStdout, wantStderr string) {
	t.Helper()
	if got.code != wantCode {
		t.Errorf("exit code = %d, want %d", got.code, wantCode)
	}
	if got.stdout != wantStdout {
		t.Errorf("stdout = %q, want %q", got.stdout, wantStdout)
	}
	if got.stderr != wantStderr {
		t.Errorf("stderr = %q, want %q", got.stderr, wantStderr)
	}
}

func TestNoArgsPrintsUsageToStderrAndExits2(t *testing.T) {
	got := run(t)
	assertResult(t, got, 2, "", usageLine)
}

func TestHelpPrintsUsageToStdoutAndExits0(t *testing.T) {
	got := run(t, "--help")
	assertResult(t, got, 0, usageLine, "")
}

func TestRulesWithoutValuePrintsUsageToStderrAndExits2(t *testing.T) {
	got := run(t, "--rules")
	assertResult(t, got, 2, "", usageLine)
}

// writeRule writes a rule whose only selection matches CommandLine "whoami",
// plus its sibling fixtures file.
func writeRule(t *testing.T, dir, file, id, title, fixtures string) {
	t.Helper()
	src := "id: " + id + "\ntitle: " + title + "\ndetection:\n  selection:\n    CommandLine: whoami\n  condition: selection\n"
	writeFile(t, dir, file, src)
	writeFile(t, dir, strings.TrimSuffix(file, ".yml")+".fixtures.json", fixtures)
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	whoamiFixtures = `{"should_match":[{"CommandLine":"whoami"}],"should_not_match":[{"CommandLine":"id"}]}`
)

func TestRepeatedRulesFlagExits2WithNoStdout(t *testing.T) {
	first := t.TempDir()
	writeRule(t, first, "a.yml", "r-first", "First", whoamiFixtures)
	second := t.TempDir()
	writeRule(t, second, "b.yml", "r-second", "Second", whoamiFixtures)
	got := run(t, "--rules", first, "--rules", second)
	assertResult(t, got, 2, "", "sigma-rule-tester: --rules may only be given once\n")
}

func TestAllRulesPassExits0(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a-one.yml", "r-one", "One", whoamiFixtures)
	writeRule(t, dir, "b-two.yml", "r-two", "Two", whoamiFixtures)
	got := run(t, "--rules", dir)
	assertResult(t, got, 0, "PASS r-one One\nPASS r-two Two\n", "")
}

func TestFailingRuleExits1WithExactFailLine(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a-pass.yml", "r-pass", "Pass", whoamiFixtures)
	writeRule(t, dir, "b-fail.yml", "r-fail", "Fail",
		`{"should_match":[{"CommandLine":"whoami"},{"CommandLine":"id"}],"should_not_match":[{"CommandLine":"id"}]}`)
	got := run(t, "--rules", dir)
	assertResult(t, got, 1, "PASS r-pass Pass\nFAIL r-fail Fail: should_match[1] did not fire\n", "")
}

func TestFailReasonsNameEveryViolationInOrder(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a.yml", "r-a", "A",
		`{"should_match":[{"CommandLine":"id"}],"should_not_match":[{"CommandLine":"whoami"}]}`)
	got := run(t, "--rules", dir)
	assertResult(t, got, 1, "FAIL r-a A: should_match[0] did not fire; should_not_match[0] fired\n", "")
}

func TestMissingFixturesExits2(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a.yml", "r-a", "A", whoamiFixtures)
	if err := os.Remove(filepath.Join(dir, "a.fixtures.json")); err != nil {
		t.Fatal(err)
	}
	got := run(t, "--rules", dir)
	want := "sigma-rule-tester: " + filepath.Join(dir, "a.fixtures.json") + ": missing fixtures file\n"
	assertResult(t, got, 2, "", want)
}

func TestInvalidFixtureJSONExits2(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a.yml", "r-a", "A", `{"should_match": [`)
	got := run(t, "--rules", dir)
	want := "sigma-rule-tester: " + filepath.Join(dir, "a.fixtures.json") +
		": invalid fixtures JSON: unexpected end of JSON input\n"
	assertResult(t, got, 2, "", want)
}

func TestMalformedConditionExits2WithNoStdout(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a-pass.yml", "r-pass", "Pass", whoamiFixtures)
	writeFile(t, dir, "b-bad.yml", "id: r-bad\ntitle: Bad\ndetection:\n  selection:\n    CommandLine: whoami\n  condition: selection and\n")
	writeFile(t, dir, "b-bad.fixtures.json", whoamiFixtures)
	got := run(t, "--rules", dir)
	want := "sigma-rule-tester: " + filepath.Join(dir, "b-bad.yml") +
		": invalid condition: condition ends unexpectedly\n"
	assertResult(t, got, 2, "", want)
}

func TestUnsupportedSyntaxExits2(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.yml", "id: r-a\ntitle: A\nauthor: someone\ndetection:\n  selection:\n    CommandLine: whoami\n  condition: selection\n")
	writeFile(t, dir, "a.fixtures.json", whoamiFixtures)
	got := run(t, "--rules", dir)
	want := "sigma-rule-tester: " + filepath.Join(dir, "a.yml") + `: unsupported top-level key "author"` + "\n"
	assertResult(t, got, 2, "", want)
}

func TestDirectoryWithZeroRulesExits2(t *testing.T) {
	dir := t.TempDir()
	got := run(t, "--rules", dir)
	assertResult(t, got, 2, "", "sigma-rule-tester: "+dir+": no rules found\n")
}

func TestRulesInSubdirectoriesAreIgnored(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a.yml", "r-a", "A", whoamiFixtures)
	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, sub, "bad.yml", "not a rule")
	got := run(t, "--rules", dir)
	assertResult(t, got, 0, "PASS r-a A\n", "")
}

func TestUndefinedSelectionInConditionExits2WithNoStdout(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a-pass.yml", "r-pass", "Pass", whoamiFixtures)
	writeFile(t, dir, "b-bad.yml", "id: r-bad\ntitle: Bad\ndetection:\n  selection:\n    CommandLine: whoami\n  condition: selection and missing\n")
	writeFile(t, dir, "b-bad.fixtures.json", whoamiFixtures)
	got := run(t, "--rules", dir)
	want := "sigma-rule-tester: " + filepath.Join(dir, "b-bad.yml") +
		": condition references unknown selection \"missing\"\n"
	assertResult(t, got, 2, "", want)
}
