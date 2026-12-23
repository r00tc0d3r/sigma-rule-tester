package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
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

func TestRulesGivenReturnsNotImplementedStubAndExits2(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rule.yml"), []byte("title: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := run(t, "--rules", dir)
	assertResult(t, got, 2, "", "not implemented yet\n")
}
