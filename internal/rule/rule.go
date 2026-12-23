// Package rule parses the supported Sigma rule subset into a model.
package rule

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is a parsed Sigma rule.
type Rule struct {
	ID    string
	Title string
	// Selections maps a selection name to its criteria, one per field.
	Selections map[string][]Criterion
	// Condition is the raw condition string; its syntax is validated later.
	Condition string
}

// Criterion is one field of a selection.
type Criterion struct {
	// Field is the field name without any modifier.
	Field string
	// Contains is true when the field used the |contains modifier.
	Contains bool
	// Values holds the accepted values; any one of them matching is a match.
	Values []string
}

// allowedTopLevel lists the top-level keys accepted in a rule. status,
// description, level and logsource are accepted and ignored.
var allowedTopLevel = map[string]bool{
	"title": true, "id": true, "detection": true,
	"status": true, "description": true, "level": true, "logsource": true,
}

// Parse parses a Sigma rule YAML document in the supported subset.
func Parse(src string) (*Rule, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}

	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !allowedTopLevel[k] {
			return nil, fmt.Errorf("unsupported top-level key %q", k)
		}
	}

	id, err := requiredString(doc, "id", "id")
	if err != nil {
		return nil, err
	}
	title, err := requiredString(doc, "title", "title")
	if err != nil {
		return nil, err
	}

	rawDetection, ok := doc["detection"]
	if !ok {
		return nil, errors.New(`missing required field "detection"`)
	}
	detection, ok := rawDetection.(map[string]any)
	if !ok {
		return nil, errors.New("detection must be a map")
	}

	condition, err := requiredString(detection, "condition", "detection.condition")
	if err != nil {
		return nil, err
	}

	selections := make(map[string][]Criterion)
	names := make([]string, 0, len(detection))
	for name := range detection {
		if name != "condition" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		criteria, err := parseSelection(name, detection[name])
		if err != nil {
			return nil, err
		}
		selections[name] = criteria
	}

	if err := checkCondition(condition, selections); err != nil {
		return nil, err
	}

	return &Rule{ID: id, Title: title, Selections: selections, Condition: condition}, nil
}

// requiredString returns the non-blank string at key, or an error naming path.
func requiredString(m map[string]any, key, path string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", fmt.Errorf("missing required field %q", path)
	}
	s, ok := raw.(string)
	if !ok || strings.TrimSpace(s) == "" {
		if path == "detection.condition" {
			return "", errors.New("detection.condition must be a non-empty string")
		}
		return "", fmt.Errorf("missing required field %q", path)
	}
	return s, nil
}

// parseSelection converts one named selection into its criteria, sorted by field.
func parseSelection(name string, raw any) ([]Criterion, error) {
	fields, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("selection %q must be a map", name)
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	criteria := make([]Criterion, 0, len(keys))
	for _, key := range keys {
		field, contains, err := parseFieldKey(key)
		if err != nil {
			return nil, err
		}
		values, err := parseValues(field, fields[key])
		if err != nil {
			return nil, err
		}
		criteria = append(criteria, Criterion{Field: field, Contains: contains, Values: values})
	}
	return criteria, nil
}

// parseFieldKey splits "Field|contains" into the field name and modifier flag.
// Any modifier other than a single "contains" is rejected.
func parseFieldKey(key string) (string, bool, error) {
	parts := strings.Split(key, "|")
	field := parts[0]
	if len(parts) == 1 {
		return field, false, nil
	}
	if len(parts) == 2 && parts[1] == "contains" {
		return field, true, nil
	}
	return "", false, fmt.Errorf("unsupported modifier %q on field %q", strings.Join(parts[1:], "|"), field)
}

// parseValues accepts a string or a list of strings.
func parseValues(field string, raw any) ([]string, error) {
	switch v := raw.(type) {
	case string:
		return []string{v}, nil
	case []any:
		values := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("field %q value must be a string or a list of strings", field)
			}
			values = append(values, s)
		}
		return values, nil
	default:
		return nil, fmt.Errorf("field %q value must be a string or a list of strings", field)
	}
}

// checkCondition rejects any identifier in the condition that is not a
// selection name. The operators and, or, not are keywords, not identifiers.
func checkCondition(condition string, selections map[string][]Criterion) error {
	tokens := strings.FieldsFunc(condition, func(r rune) bool {
		return !(r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
	})
	for _, tok := range tokens {
		switch tok {
		case "and", "or", "not":
			continue
		}
		if _, ok := selections[tok]; !ok {
			return fmt.Errorf("condition references unknown selection %q", tok)
		}
	}
	return nil
}
