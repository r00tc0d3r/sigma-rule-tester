// Package cli implements the sigma-rule-tester command-line interface.
package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/r00tc0d3r/sigma-rule-tester/internal/eval"
)

const usage = "usage: sigma-rule-tester --rules <dir>\n"

// Exit codes returned by Run.
const (
	exitPass  = 0
	exitFail  = 1
	exitError = 2
)

// Run executes the CLI with the given arguments (excluding the program name)
// and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	rulesDir := ""
	hasRules := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--help":
			io.WriteString(stdout, usage)
			return exitPass
		case "--rules":
			if i+1 >= len(args) {
				io.WriteString(stderr, usage)
				return exitError
			}
			if hasRules {
				io.WriteString(stderr, "sigma-rule-tester: --rules may only be given once\n")
				return exitError
			}
			hasRules = true
			rulesDir = args[i+1]
			i++
		}
	}

	if !hasRules {
		io.WriteString(stderr, usage)
		return exitError
	}

	return runRules(rulesDir, stdout, stderr)
}

// runRules loads and checks every rule in dir. Nothing is written to stdout
// unless every rule and fixture loads and every condition evaluates, so a
// load or parse error never leaves a partial report behind.
func runRules(dir string, stdout, stderr io.Writer) int {
	loaded, err := loadRules(dir)
	if err != nil {
		fmt.Fprintf(stderr, "sigma-rule-tester: %v\n", err)
		return exitError
	}

	type report struct {
		line   string
		failed bool
	}
	reports := make([]report, 0, len(loaded))
	for _, lr := range loaded {
		reasons, err := check(lr)
		if err != nil {
			fmt.Fprintf(stderr, "sigma-rule-tester: %s: %v\n", lr.path, err)
			return exitError
		}
		if len(reasons) == 0 {
			reports = append(reports, report{line: fmt.Sprintf("PASS %s %s\n", lr.rule.ID, lr.rule.Title)})
			continue
		}
		reports = append(reports, report{
			line:   fmt.Sprintf("FAIL %s %s: %s\n", lr.rule.ID, lr.rule.Title, strings.Join(reasons, "; ")),
			failed: true,
		})
	}

	code := exitPass
	for _, r := range reports {
		io.WriteString(stdout, r.line)
		if r.failed {
			code = exitFail
		}
	}
	return code
}

// check evaluates every fixture event of a loaded rule and returns one reason
// per violated expectation, in fixture order. An empty result means the rule
// passes.
func check(lr loadedRule) ([]string, error) {
	var reasons []string
	for i, event := range lr.fixtures.ShouldMatch {
		fired, err := eval.Evaluate(lr.rule, event)
		if err != nil {
			return nil, err
		}
		if !fired {
			reasons = append(reasons, fmt.Sprintf("should_match[%d] did not fire", i))
		}
	}
	for i, event := range lr.fixtures.ShouldNotMatch {
		fired, err := eval.Evaluate(lr.rule, event)
		if err != nil {
			return nil, err
		}
		if fired {
			reasons = append(reasons, fmt.Sprintf("should_not_match[%d] fired", i))
		}
	}
	return reasons, nil
}
