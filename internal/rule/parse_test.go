package rule_test

import (
	"reflect"
	"testing"

	"github.com/r00tc0d3r/sigma-rule-tester/internal/rule"
)

const validRule = `
title: Suspicious PowerShell
id: 1234-abcd
detection:
  selection:
    Image: 'C:\Windows\powershell.exe'
    CommandLine|contains: '-enc'
  filter:
    User:
      - SYSTEM
      - admin
  condition: selection and not filter
`

func TestParseReadsIDTitleAndCondition(t *testing.T) {
	r, err := rule.Parse(validRule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.ID != "1234-abcd" {
		t.Errorf("ID = %q, want %q", r.ID, "1234-abcd")
	}
	if r.Title != "Suspicious PowerShell" {
		t.Errorf("Title = %q, want %q", r.Title, "Suspicious PowerShell")
	}
	if r.Condition != "selection and not filter" {
		t.Errorf("Condition = %q, want %q", r.Condition, "selection and not filter")
	}
	if len(r.Selections) != 2 {
		t.Fatalf("len(Selections) = %d, want 2 (condition must not be a selection)", len(r.Selections))
	}
}

func TestParseExactFieldIsExactStringEquality(t *testing.T) {
	r, err := rule.Parse(validRule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []rule.Criterion{
		{Field: "CommandLine", Contains: true, Values: []string{"-enc"}},
		{Field: "Image", Contains: false, Values: []string{`C:\Windows\powershell.exe`}},
	}
	if got := r.Selections["selection"]; !reflect.DeepEqual(got, want) {
		t.Errorf("Selections[selection] = %#v, want %#v", got, want)
	}
}

func TestParseListValueIsAnyOf(t *testing.T) {
	r, err := rule.Parse(validRule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []rule.Criterion{
		{Field: "User", Contains: false, Values: []string{"SYSTEM", "admin"}},
	}
	if got := r.Selections["filter"]; !reflect.DeepEqual(got, want) {
		t.Errorf("Selections[filter] = %#v, want %#v", got, want)
	}
}

func TestParseContainsModifierIsStrippedFromField(t *testing.T) {
	src := `
title: t
id: i
detection:
  sel:
    TargetFilename|contains:
      - '\temp\'
      - '\downloads\'
  condition: sel
`
	r, err := rule.Parse(src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []rule.Criterion{
		{Field: "TargetFilename", Contains: true, Values: []string{`\temp\`, `\downloads\`}},
	}
	if got := r.Selections["sel"]; !reflect.DeepEqual(got, want) {
		t.Errorf("Selections[sel] = %#v, want %#v", got, want)
	}
}

func TestParseAcceptsIgnoredOptionalKeys(t *testing.T) {
	src := `
title: t
id: i
status: experimental
description: d
level: high
logsource:
  product: windows
detection:
  sel:
    Image: x
  condition: sel
`
	r, err := rule.Parse(src)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.Title != "t" || r.ID != "i" || r.Condition != "sel" {
		t.Errorf("parsed = %+v, want title t, id i, condition sel", r)
	}
}

func TestParseRejections(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "missing title",
			src:  "id: i\ndetection:\n  sel:\n    Image: x\n  condition: sel\n",
			want: `missing required field "title"`,
		},
		{
			name: "missing id",
			src:  "title: t\ndetection:\n  sel:\n    Image: x\n  condition: sel\n",
			want: `missing required field "id"`,
		},
		{
			name: "missing detection",
			src:  "title: t\nid: i\n",
			want: `missing required field "detection"`,
		},
		{
			name: "missing condition",
			src:  "title: t\nid: i\ndetection:\n  sel:\n    Image: x\n",
			want: `missing required field "detection.condition"`,
		},
		{
			name: "unsupported top-level key",
			src:  "title: t\nid: i\nauthor: me\ndetection:\n  sel:\n    Image: x\n  condition: sel\n",
			want: `unsupported top-level key "author"`,
		},
		{
			name: "selection not a map",
			src:  "title: t\nid: i\ndetection:\n  sel:\n    - Image\n  condition: sel\n",
			want: `selection "sel" must be a map`,
		},
		{
			name: "detection not a map",
			src:  "title: t\nid: i\ndetection: sel\n",
			want: `detection must be a map`,
		},
		{
			name: "unsupported modifier endswith",
			src:  "title: t\nid: i\ndetection:\n  sel:\n    Image|endswith: x\n  condition: sel\n",
			want: `unsupported modifier "endswith" on field "Image"`,
		},
		{
			name: "unsupported modifier re",
			src:  "title: t\nid: i\ndetection:\n  sel:\n    Image|re: x\n  condition: sel\n",
			want: `unsupported modifier "re" on field "Image"`,
		},
		{
			name: "condition references unknown selection",
			src:  "title: t\nid: i\ndetection:\n  sel:\n    Image: x\n  condition: sel and missing\n",
			want: `condition references unknown selection "missing"`,
		},
		{
			name: "empty condition",
			src:  "title: t\nid: i\ndetection:\n  sel:\n    Image: x\n  condition: '   '\n",
			want: `detection.condition must be a non-empty string`,
		},
		{
			name: "non-string value",
			src:  "title: t\nid: i\ndetection:\n  sel:\n    EventID: 4688\n  condition: sel\n",
			want: `field "EventID" value must be a string or a list of strings`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := rule.Parse(tc.src)
			if err == nil {
				t.Fatalf("Parse() = %+v, nil error; want error %q", r, tc.want)
			}
			if err.Error() != tc.want {
				t.Errorf("error = %q, want %q", err.Error(), tc.want)
			}
		})
	}
}
