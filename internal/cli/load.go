package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/r00tc0d3r/sigma-rule-tester/internal/eval"
	"github.com/r00tc0d3r/sigma-rule-tester/internal/rule"
)

// fixtures is the content of a <name>.fixtures.json file.
type fixtures struct {
	ShouldMatch    []map[string]any `json:"should_match"`
	ShouldNotMatch []map[string]any `json:"should_not_match"`
}

// loadedRule is a parsed rule with its sibling fixtures.
type loadedRule struct {
	path     string
	rule     *rule.Rule
	fixtures fixtures
}

// loadRules reads every *.yml file directly inside dir (non-recursive), in
// filename order, together with its <name>.fixtures.json sibling. A directory
// with no rules is an error, so an empty rules directory cannot pass CI.
func loadRules(dir string) ([]loadedRule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read rules directory %s: %w", dir, err)
	}

	var loaded []loadedRule
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".yml") {
			continue
		}
		lr, err := loadRule(dir, name)
		if err != nil {
			return nil, err
		}
		loaded = append(loaded, lr)
	}
	if len(loaded) == 0 {
		return nil, fmt.Errorf("%s: no rules found", dir)
	}
	return loaded, nil
}

// loadRule parses one rule file and its fixtures file, and checks that the
// rule's condition can be evaluated.
func loadRule(dir, name string) (loadedRule, error) {
	rulePath := filepath.Join(dir, name)
	src, err := os.ReadFile(rulePath)
	if err != nil {
		return loadedRule{}, fmt.Errorf("%s: %w", rulePath, err)
	}
	r, err := rule.Parse(string(src))
	if err != nil {
		return loadedRule{}, fmt.Errorf("%s: %w", rulePath, err)
	}

	// An unparsable condition is a rule error, not a FAIL. Evaluation errors
	// depend only on the condition, so an empty event exposes them.
	if _, err := eval.Evaluate(r, map[string]any{}); err != nil {
		return loadedRule{}, fmt.Errorf("%s: invalid condition: %w", rulePath, err)
	}

	fx, err := loadFixtures(filepath.Join(dir, strings.TrimSuffix(name, ".yml")+".fixtures.json"))
	if err != nil {
		return loadedRule{}, err
	}
	return loadedRule{path: rulePath, rule: r, fixtures: fx}, nil
}

// loadFixtures reads and validates one fixtures file. Both arrays are required.
func loadFixtures(path string) (fixtures, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fixtures{}, fmt.Errorf("%s: missing fixtures file", path)
	}
	if err != nil {
		return fixtures{}, fmt.Errorf("%s: %w", path, err)
	}
	var fx fixtures
	if err := json.Unmarshal(raw, &fx); err != nil {
		return fixtures{}, fmt.Errorf("%s: invalid fixtures JSON: %w", path, err)
	}
	if fx.ShouldMatch == nil {
		return fixtures{}, fmt.Errorf(`%s: missing "should_match" array`, path)
	}
	if fx.ShouldNotMatch == nil {
		return fixtures{}, fmt.Errorf(`%s: missing "should_not_match" array`, path)
	}
	return fx, nil
}
