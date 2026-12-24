// Package eval decides whether a parsed Sigma rule fires on a JSON event.
package eval

import (
	"errors"
	"fmt"
	"strings"

	"github.com/r00tc0d3r/sigma-rule-tester/internal/rule"
)

// Evaluate reports whether rule r fires on event. An error is returned when
// the rule's condition cannot be parsed or references an unknown selection.
func Evaluate(r *rule.Rule, event map[string]any) (bool, error) {
	tokens, err := tokenize(r.Condition)
	if err != nil {
		return false, err
	}
	p := &parser{tokens: tokens, selections: r.Selections}
	expr, err := p.parseExpr()
	if err != nil {
		return false, err
	}
	if p.pos != len(p.tokens) {
		return false, fmt.Errorf("unexpected token %q in condition", p.tokens[p.pos])
	}
	return expr(event), nil
}

// matcher is a condition node evaluated against one event.
type matcher func(event map[string]any) bool

// tokenize splits a condition into identifiers, the operators and, or, not,
// and parentheses.
func tokenize(condition string) ([]string, error) {
	var tokens []string
	i := 0
	for i < len(condition) {
		c := condition[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(' || c == ')':
			tokens = append(tokens, string(c))
			i++
		case isIdentByte(c):
			start := i
			for i < len(condition) && isIdentByte(condition[i]) {
				i++
			}
			tokens = append(tokens, condition[start:i])
		default:
			return nil, fmt.Errorf("unexpected character %q in condition", c)
		}
	}
	if len(tokens) == 0 {
		return nil, errors.New("empty condition")
	}
	return tokens, nil
}

func isIdentByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// parser is a recursive-descent parser with precedence not > and > or.
type parser struct {
	tokens     []string
	pos        int
	selections map[string][]rule.Criterion
}

func (p *parser) peek() string {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return ""
}

func (p *parser) next() string {
	tok := p.peek()
	p.pos++
	return tok
}

func (p *parser) parseExpr() (matcher, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek() == "or" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(e map[string]any) bool { return l(e) || r(e) }
	}
	return left, nil
}

func (p *parser) parseAnd() (matcher, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.peek() == "and" {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(e map[string]any) bool { return l(e) && r(e) }
	}
	return left, nil
}

func (p *parser) parseNot() (matcher, error) {
	if p.peek() == "not" {
		p.next()
		operand, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return func(e map[string]any) bool { return !operand(e) }, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (matcher, error) {
	tok := p.next()
	switch tok {
	case "":
		return nil, errors.New("condition ends unexpectedly")
	case "(":
		inner, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, errors.New("missing closing parenthesis in condition")
		}
		return inner, nil
	case ")", "and", "or":
		return nil, fmt.Errorf("unexpected %q in condition", tok)
	case "not":
		return nil, errors.New("unexpected \"not\" in condition")
	}
	criteria, ok := p.selections[tok]
	if !ok {
		return nil, fmt.Errorf("condition references unknown selection %q", tok)
	}
	return func(e map[string]any) bool { return selectionMatches(criteria, e) }, nil
}

// selectionMatches reports whether every criterion of a selection matches.
func selectionMatches(criteria []rule.Criterion, event map[string]any) bool {
	for _, c := range criteria {
		if !criterionMatches(c, event) {
			return false
		}
	}
	return true
}

// criterionMatches reports whether the event field satisfies any of the
// criterion's values. Matching is case-insensitive, as Sigma specifies. A
// missing or non-string field never matches.
func criterionMatches(c rule.Criterion, event map[string]any) bool {
	raw, ok := event[c.Field]
	if !ok {
		return false
	}
	s, ok := raw.(string)
	if !ok {
		return false
	}
	// The subject is loop-invariant, so it is lowered once for all values.
	lower := strings.ToLower(s)
	for _, v := range c.Values {
		if c.Contains {
			if strings.Contains(lower, strings.ToLower(v)) {
				return true
			}
		} else if strings.EqualFold(s, v) {
			// Exact matching keeps EqualFold rather than ToLower equality on
			// purpose: EqualFold folds U+017F (ſ) to s, ToLower does not, so
			// switching would change which events match.
			return true
		}
	}
	return false
}
