package eval_test

import (
	"strings"
	"testing"

	"github.com/r00tc0d3r/sigma-rule-tester/internal/eval"
	"github.com/r00tc0d3r/sigma-rule-tester/internal/rule"
)

// parseRule builds a rule through the public parser. detection is the YAML
// body placed under the detection key; it must include the condition.
func parseRule(t *testing.T, detection string) *rule.Rule {
	t.Helper()
	var b strings.Builder
	b.WriteString("id: test-rule\ntitle: Test rule\ndetection:\n")
	for _, line := range strings.Split(strings.TrimRight(detection, "\n"), "\n") {
		b.WriteString("  " + line + "\n")
	}
	r, err := rule.Parse(b.String())
	if err != nil {
		t.Fatalf("rule.Parse: %v", err)
	}
	return r
}

// fires reports whether the rule fires on the event, failing the test on error.
func fires(t *testing.T, r *rule.Rule, event map[string]any) bool {
	t.Helper()
	got, err := eval.Evaluate(r, event)
	if err != nil {
		t.Fatalf("Evaluate: unexpected error: %v", err)
	}
	return got
}

func TestExactMatch(t *testing.T) {
	r := parseRule(t, `
sel:
  Image: "cmd.exe"
condition: sel`)

	t.Run("equal value matches", func(t *testing.T) {
		if !fires(t, r, map[string]any{"Image": "cmd.exe"}) {
			t.Error("exact equal value: want match")
		}
	})
	t.Run("different value does not match", func(t *testing.T) {
		if fires(t, r, map[string]any{"Image": "powershell.exe"}) {
			t.Error("different value: want no match")
		}
	})
	t.Run("event value case is ignored", func(t *testing.T) {
		if !fires(t, r, map[string]any{"Image": "CMD.EXE"}) {
			t.Error("upper-case event value: want match")
		}
	})

	// Folding must also apply to the rule side, so this rule uses a
	// mixed-case value against a lower-case event.
	mixed := parseRule(t, `
sel:
  Image: "Cmd.Exe"
condition: sel`)
	t.Run("rule value case is ignored", func(t *testing.T) {
		if !fires(t, mixed, map[string]any{"Image": "cmd.exe"}) {
			t.Error("mixed-case rule value vs lower-case event: want match")
		}
	})
}

func TestAnyOfList(t *testing.T) {
	r := parseRule(t, `
sel:
  Image:
    - "a.exe"
    - "b.exe"
condition: sel`)

	if !fires(t, r, map[string]any{"Image": "a.exe"}) {
		t.Error("first list value: want match")
	}
	if !fires(t, r, map[string]any{"Image": "b.exe"}) {
		t.Error("second list value: want match")
	}
	if fires(t, r, map[string]any{"Image": "c.exe"}) {
		t.Error("value outside list: want no match")
	}
}

func TestContainsModifier(t *testing.T) {
	r := parseRule(t, `
sel:
  CommandLine|contains: "-enc"
condition: sel`)

	if !fires(t, r, map[string]any{"CommandLine": "powershell.exe -enc SQBFAFgA"}) {
		t.Error("substring present: want match")
	}
	if fires(t, r, map[string]any{"CommandLine": "powershell.exe -noprofile"}) {
		t.Error("substring absent: want no match")
	}
}

func TestContainsWithAnyOfList(t *testing.T) {
	r := parseRule(t, `
sel:
  CommandLine|contains:
    - "-enc"
    - "IEX"
condition: sel`)

	if !fires(t, r, map[string]any{"CommandLine": "run IEX now"}) {
		t.Error("second contains value present: want match")
	}
	if fires(t, r, map[string]any{"CommandLine": "run notepad"}) {
		t.Error("no contains value present: want no match")
	}
}

func TestContainsIsCaseInsensitive(t *testing.T) {
	r := parseRule(t, `
sel:
  CommandLine|contains: "powershell"
condition: sel`)

	if !fires(t, r, map[string]any{"CommandLine": "PowerShell.exe -enc SQBFAFgA"}) {
		t.Error("mixed-case substring: want match")
	}
	if !fires(t, r, map[string]any{"CommandLine": "POWERSHELL"}) {
		t.Error("upper-case substring: want match")
	}
	if fires(t, r, map[string]any{"CommandLine": "notepad.exe"}) {
		t.Error("substring absent in any case: want no match")
	}
}

func TestContainsWithAnyOfListIsCaseInsensitive(t *testing.T) {
	r := parseRule(t, `
sel:
  CommandLine|contains:
    - "-enc"
    - "iex"
condition: sel`)

	if !fires(t, r, map[string]any{"CommandLine": "run IEX now"}) {
		t.Error("upper-case second list value: want match")
	}
	if !fires(t, r, map[string]any{"CommandLine": "powershell -ENC abc"}) {
		t.Error("upper-case first list value: want match")
	}
	if fires(t, r, map[string]any{"CommandLine": "run notepad"}) {
		t.Error("no list value present in any case: want no match")
	}
}

func TestSelectionFieldsAreAnded(t *testing.T) {
	r := parseRule(t, `
sel:
  Image: "cmd.exe"
  User: "bob"
condition: sel`)

	if fires(t, r, map[string]any{"Image": "cmd.exe"}) {
		t.Error("only one of two fields matches: want no match")
	}
	if !fires(t, r, map[string]any{"Image": "cmd.exe", "User": "bob"}) {
		t.Error("both fields match: want match")
	}
}

func TestAndOrNot(t *testing.T) {
	r := parseRule(t, `
a:
  X: "1"
b:
  Y: "1"
condition: a and not b`)

	if !fires(t, r, map[string]any{"X": "1"}) {
		t.Error("a true, b false: want match")
	}
	if fires(t, r, map[string]any{"X": "1", "Y": "1"}) {
		t.Error("a true, b true: want no match")
	}

	or := parseRule(t, `
a:
  X: "1"
b:
  Y: "1"
condition: a or b`)
	if !fires(t, or, map[string]any{"Y": "1"}) {
		t.Error("or with only b true: want match")
	}
	if fires(t, or, map[string]any{}) {
		t.Error("or with neither true: want no match")
	}
}

func TestParentheses(t *testing.T) {
	r := parseRule(t, `
a:
  X: "1"
b:
  Y: "1"
c:
  Z: "1"
condition: (a or b) and c`)

	if fires(t, r, map[string]any{"X": "1"}) {
		t.Error("a true but c false: want no match")
	}
	if !fires(t, r, map[string]any{"X": "1", "Z": "1"}) {
		t.Error("a true and c true: want match")
	}
}

func TestPrecedenceAndBindsTighterThanOr(t *testing.T) {
	r := parseRule(t, `
a:
  X: "1"
b:
  Y: "1"
c:
  Z: "1"
condition: a or b and c`)

	// Parsed as a or (b and c): a alone is enough.
	if !fires(t, r, map[string]any{"X": "1"}) {
		t.Error("a alone with a or (b and c): want match")
	}
	// b alone is not enough because and requires c.
	if fires(t, r, map[string]any{"Y": "1"}) {
		t.Error("b alone with a or (b and c): want no match")
	}
}

func TestPrecedenceNotBindsTighterThanAnd(t *testing.T) {
	r := parseRule(t, `
a:
  X: "1"
b:
  Y: "1"
condition: not a and b`)

	// Parsed as (not a) and b: b alone fires.
	if !fires(t, r, map[string]any{"Y": "1"}) {
		t.Error("b alone with (not a) and b: want match")
	}
	// Parsed as not (a and b) would match here; it must not.
	if fires(t, r, map[string]any{}) {
		t.Error("neither a nor b with (not a) and b: want no match")
	}
}

func TestMissingFieldNeverMatches(t *testing.T) {
	r := parseRule(t, `
sel:
  Image: "cmd.exe"
condition: sel`)

	if fires(t, r, map[string]any{}) {
		t.Error("field absent from event: want no match")
	}

	neg := parseRule(t, `
sel:
  Image: "cmd.exe"
condition: not sel`)
	if !fires(t, neg, map[string]any{}) {
		t.Error("not over missing field: want match")
	}
}

func TestMissingContainsFieldNeverMatches(t *testing.T) {
	r := parseRule(t, `
sel:
  CommandLine|contains: "-enc"
condition: sel`)

	if fires(t, r, map[string]any{"Image": "-enc"}) {
		t.Error("contains field absent from event: want no match")
	}
}

func TestNonStringEventValueDoesNotMatchStringField(t *testing.T) {
	r := parseRule(t, `
sel:
  ProcessId: "4"
condition: sel`)

	// JSON numbers decode to float64.
	if fires(t, r, map[string]any{"ProcessId": float64(4)}) {
		t.Error("numeric event value vs string field: want no match")
	}
	if fires(t, r, map[string]any{"ProcessId": true}) {
		t.Error("boolean event value vs string field: want no match")
	}
}

func TestNonStringEventValueDoesNotMatchContains(t *testing.T) {
	r := parseRule(t, `
sel:
  CommandLine|contains: "4"
condition: sel`)

	if fires(t, r, map[string]any{"CommandLine": float64(4)}) {
		t.Error("numeric event value vs contains field: want no match")
	}
}

func TestMalformedConditionIsError(t *testing.T) {
	r := parseRule(t, `
a:
  X: "1"
condition: a and`)

	if _, err := eval.Evaluate(r, map[string]any{"X": "1"}); err == nil {
		t.Error("dangling operator: want error")
	}
}

func TestUndefinedSelectionInConditionIsError(t *testing.T) {
	// rule.Parse rejects unknown selections up front, so the rule is built
	// directly to exercise the evaluator's own unknown-selection check.
	r := &rule.Rule{
		ID:         "test-rule",
		Title:      "Test rule",
		Selections: map[string][]rule.Criterion{"a": {{Field: "X", Values: []string{"1"}}}},
		Condition:  "a and missing",
	}

	fired, err := eval.Evaluate(r, map[string]any{"X": "1"})
	if err == nil {
		t.Fatal("undefined selection: want error")
	}
	if want := `condition references unknown selection "missing"`; err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if fired {
		t.Error("undefined selection: want no fired result alongside the error")
	}
}
