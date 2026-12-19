// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The SPDX expressions here are read as share/pins/check-licences.py reads
// them, and each function is that script's of the same name: the label
// the tool writes is the one the build checks, word for word.

var (
	spdxIdentifier = regexp.MustCompile(`^(?:LicenseRef-[A-Za-z0-9.-]+|[A-Za-z0-9][A-Za-z0-9.+-]*)$`)
	spdxToken      = regexp.MustCompile(`^\s*(\(|\)|[A-Za-z0-9][A-Za-z0-9.+-]*)`)
)

// spdxOperators are the words that join licences.
var spdxOperators = map[string]bool{"AND": true, "OR": true, "WITH": true}

// spdxTokens splits an SPDX expression into its words and parentheses,
// each operator in capitals.
func spdxTokens(expression string) ([]string, error) {
	var out []string
	rest := strings.TrimSpace(expression)
	for rest != "" {
		m := spdxToken.FindStringSubmatchIndex(rest)
		if m == nil {
			return nil, fmt.Errorf("%q holds %q, which is no part of an SPDX expression", expression, rest)
		}
		word := rest[m[2]:m[3]]
		if spdxOperators[strings.ToUpper(word)] {
			word = strings.ToUpper(word)
		}
		out = append(out, word)
		rest = strings.TrimLeft(rest[m[1]:], " \t\n\r\v\f")
	}
	return out, nil
}

// spdxNode is an expression as a tree: an ID's word, a WITH's licence and
// exception, or an AND's or OR's parts.
type spdxNode struct {
	kind  string
	words []string
	parts []spdxNode
}

// spdxParser reads an expression by recursive descent.
type spdxParser struct {
	expression string
	words      []string
	at         int
}

func (p *spdxParser) peek() string {
	if p.at < len(p.words) {
		return p.words[p.at]
	}
	return ""
}

func (p *spdxParser) take() (string, error) {
	if p.at >= len(p.words) {
		return "", fmt.Errorf("%q ends too soon", p.expression)
	}
	p.at++
	return p.words[p.at-1], nil
}

func (p *spdxParser) joined(kind string, next func() (spdxNode, error)) (spdxNode, error) {
	first, err := next()
	if err != nil {
		return spdxNode{}, err
	}
	parts := []spdxNode{first}
	for p.peek() == kind {
		p.at++
		part, err := next()
		if err != nil {
			return spdxNode{}, err
		}
		parts = append(parts, part)
	}
	if len(parts) == 1 {
		return first, nil
	}
	return spdxNode{kind: kind, parts: parts}, nil
}

func (p *spdxParser) disjunction() (spdxNode, error) { return p.joined("OR", p.conjunction) }

func (p *spdxParser) conjunction() (spdxNode, error) { return p.joined("AND", p.atom) }

func (p *spdxParser) atom() (spdxNode, error) {
	word, err := p.take()
	if err != nil {
		return spdxNode{}, err
	}
	if word == "(" {
		tree, err := p.disjunction()
		if err != nil {
			return spdxNode{}, err
		}
		if closing, err := p.take(); err != nil || closing != ")" {
			return spdxNode{}, fmt.Errorf("%q leaves a parenthesis open", p.expression)
		}
		return tree, nil
	}
	if spdxOperators[word] || word == ")" || !spdxIdentifier.MatchString(word) {
		return spdxNode{}, fmt.Errorf("%q has %q where a licence should be", p.expression, word)
	}
	if p.peek() == "WITH" {
		p.at++
		exception, err := p.take()
		if err != nil {
			return spdxNode{}, err
		}
		if !spdxIdentifier.MatchString(exception) || spdxOperators[exception] {
			return spdxNode{}, fmt.Errorf("%q has %q where an exception should be", p.expression, exception)
		}
		return spdxNode{kind: "WITH", words: []string{word, exception}}, nil
	}
	return spdxNode{kind: "ID", words: []string{word}}, nil
}

// parseSPDX reads a whole expression as a tree.
func parseSPDX(expression string) (spdxNode, error) {
	words, err := spdxTokens(expression)
	if err != nil {
		return spdxNode{}, err
	}
	p := &spdxParser{expression: expression, words: words}
	tree, err := p.disjunction()
	if err != nil {
		return spdxNode{}, err
	}
	if p.at < len(p.words) {
		return spdxNode{}, fmt.Errorf("%q has %q where it should end", expression, p.peek())
	}
	return tree, nil
}

// caseless orders words as Python's sorted with key=str.casefold does,
// with the words themselves after, so the order never depends on a set's.
func caseless(a, b string) int {
	return cmp.Or(cmp.Compare(strings.ToLower(a), strings.ToLower(b)), cmp.Compare(a, b))
}

// render writes a tree in its normal form, as a term of the label: each
// AND and OR flattened one level and sorted, each word once, and all but
// a single licence in parentheses.
func render(tree spdxNode) string {
	switch tree.kind {
	case "ID":
		return tree.words[0]
	case "WITH":
		return "(" + tree.words[0] + " WITH " + tree.words[1] + ")"
	}
	var flat []spdxNode
	for _, part := range tree.parts {
		if part.kind == tree.kind {
			flat = append(flat, part.parts...)
		} else {
			flat = append(flat, part)
		}
	}
	var words []string
	for _, part := range flat {
		if w := render(part); !slices.Contains(words, w) {
			words = append(words, w)
		}
	}
	slices.SortFunc(words, caseless)
	if len(words) == 1 {
		return words[0]
	}
	return "(" + strings.Join(words, " "+tree.kind+" ") + ")"
}

// SPDXTerms returns the terms of an expression's top-level AND, each in
// its normal form, into set.
func SPDXTerms(expression string, set map[string]bool) error {
	tree, err := parseSPDX(expression)
	if err != nil {
		return err
	}
	andTerms(tree, set)
	return nil
}

// andTerms puts the terms of tree's top-level AND, however deep its
// parentheses nest it, into set.
func andTerms(tree spdxNode, set map[string]bool) {
	if tree.kind != "AND" {
		set[render(tree)] = true
		return
	}
	for _, part := range tree.parts {
		andTerms(part, set)
	}
}

// sortedTerms returns terms in the label's order: the single licences
// first, then the expressions in parentheses, each caseless.
func sortedTerms(terms map[string]bool) []string {
	out := make([]string, 0, len(terms))
	for t := range terms {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(cmp.Compare(boolInt(strings.HasPrefix(a, "(")), boolInt(strings.HasPrefix(b, "("))), caseless(a, b))
	})
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
