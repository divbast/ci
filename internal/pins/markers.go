// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"errors"
	"fmt"
	"strings"
)

// MarkerEnv is the platform a requirement's environment marker is judged
// for, by PEP 508's variables: python_version, sys_platform and
// platform_system, and platform_machine when PlatformMachine is set; a
// marker naming any other variable is an error. Dist, when set, is a
// released package's Requires-Dist, or a line uv export writes, which
// names more.
type MarkerEnv struct {
	PythonVersion, SysPlatform, PlatformSystem string
	// PlatformMachine is the architecture, as x86_64, or "" when a
	// marker naming it is an error
	PlatformMachine string
	Dist            *DistEnv
}

// arches are the architectures the image builds for, as wheels and
// platform_machine name them.
var arches = []string{"x86_64", "aarch64"}

// DistEnv is what a Requires-Dist marker names beyond a requirements
// file's three variables, read as pip check reads it: with no extra, so a
// requirement only an extra asks for is never one, unless Extra names
// the extra a requirement asks of the package, on CPython on Linux, where
// os_name is "posix", implementation_name "cpython" and
// platform_python_implementation "CPython".
type DistEnv struct{ PythonFullVersion, PlatformMachine, Extra string }

// DistEnvs are the platforms a Requires-Dist marker is judged for: the
// image's Linux and CPython pythonFull, such as 3.15.2, on each
// architecture it builds for, in the order of arches.
func DistEnvs(pythonFull string) []MarkerEnv {
	major, rest, _ := strings.Cut(pythonFull, ".")
	minor, _, _ := strings.Cut(rest, ".")
	envs := make([]MarkerEnv, 0, len(arches))
	for _, arch := range arches {
		envs = append(envs, MarkerEnv{
			PythonVersion: major + "." + minor, SysPlatform: "linux", PlatformSystem: "Linux",
			Dist: &DistEnv{PythonFullVersion: pythonFull, PlatformMachine: arch},
		})
	}
	return envs
}

// EvalMarker judges expr, a PEP 508 environment marker, for env. It reads
// comparisons joined by "and" and "or", in parentheses or not, each a
// variable of env against a quoted value, either way round. A variable it
// does not know, or an operator it does not read, is an error rather than
// a guess: a wrong guess would put a package in the image, or leave one
// out, with no word.
func EvalMarker(expr string, env MarkerEnv) (bool, error) {
	toks, err := tokenize(expr)
	if err != nil {
		return false, fmt.Errorf("marker %q: %w", expr, err)
	}
	p := &markerParser{toks: toks, env: env}
	v, err := p.or()
	if err == nil && p.pos < len(p.toks) {
		err = fmt.Errorf("unexpected %s", p.toks[p.pos].text)
	}
	if err != nil {
		return false, fmt.Errorf("marker %q: %w", expr, err)
	}
	return v, nil
}

// token is one word of a marker: an identifier, a quoted value, an
// operator or a parenthesis.
type token struct {
	text   string
	quoted bool
}

func tokenize(s string) ([]token, error) {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '(' || c == ')':
			toks = append(toks, token{text: string(c)})
			i++
		case c == '\'' || c == '"':
			end := strings.IndexByte(s[i+1:], c)
			if end < 0 {
				return nil, errors.New("a value has no closing quote")
			}
			toks = append(toks, token{text: s[i+1 : i+1+end], quoted: true})
			i += end + 2
		case strings.ContainsRune("=!<>~", rune(c)):
			j := i
			for j < len(s) && strings.ContainsRune("=!<>~", rune(s[j])) {
				j++
			}
			toks = append(toks, token{text: s[i:j]})
			i = j
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t()'\"=!<>~", rune(s[j])) {
				j++
			}
			toks = append(toks, token{text: s[i:j]})
			i = j
		}
	}
	return toks, nil
}

type markerParser struct {
	toks []token
	pos  int
	env  MarkerEnv
}

func (p *markerParser) peek(text string) bool {
	return p.pos < len(p.toks) && !p.toks[p.pos].quoted && p.toks[p.pos].text == text
}

func (p *markerParser) or() (bool, error) {
	v, err := p.and()
	for err == nil && p.peek("or") {
		p.pos++
		var w bool
		w, err = p.and()
		v = v || w
	}
	return v, err
}

func (p *markerParser) and() (bool, error) {
	v, err := p.atom()
	for err == nil && p.peek("and") {
		p.pos++
		var w bool
		w, err = p.atom()
		v = v && w
	}
	return v, err
}

func (p *markerParser) atom() (bool, error) {
	if p.peek("(") {
		p.pos++
		v, err := p.or()
		if err != nil {
			return false, err
		}
		if !p.peek(")") {
			return false, errors.New("a parenthesis is not closed")
		}
		p.pos++
		return v, nil
	}
	if p.pos+3 > len(p.toks) {
		return false, errors.New("it ends where a comparison should follow")
	}
	left, op, right := p.toks[p.pos], p.toks[p.pos+1], p.toks[p.pos+2]
	p.pos += 3
	if op.quoted || left.quoted == right.quoted {
		return false, fmt.Errorf("%s %s %s is no comparison of a variable with a quoted value", left.text, op.text, right.text)
	}
	variable, value, reversed := left.text, right.text, false
	if left.quoted {
		variable, value, reversed = right.text, left.text, true
	}
	return p.compare(variable, op.text, value, reversed)
}

// compare judges variable op value, or value op variable when reversed.
func (p *markerParser) compare(variable, op, value string, reversed bool) (bool, error) {
	if !map[string]bool{"==": true, "!=": true, "<": true, "<=": true, ">": true, ">=": true}[op] {
		return false, fmt.Errorf("the operator %s is not one this tool reads", op)
	}
	unknown := fmt.Errorf("the variable %s is not one this tool knows the image's value of", variable)
	d := p.env.Dist
	var have string
	switch variable {
	case "python_version", "python_full_version":
		v := p.env.PythonVersion
		if variable == "python_full_version" {
			if d == nil {
				return false, unknown
			}
			v = d.PythonFullVersion
		}
		if strings.HasSuffix(value, ".*") {
			// A prefix match, as "3.14.*": == and != alone take one, and
			// read the same either way round
			return satisfiesClause(v, op, value)
		}
		order, err := compareVersions(v, value)
		if err != nil {
			return false, err
		}
		if reversed {
			order = -order
		}
		return map[string]bool{"==": order == 0, "!=": order != 0, ">=": order >= 0, "<=": order <= 0, ">": order > 0, "<": order < 0}[op], nil
	case "sys_platform":
		have = p.env.SysPlatform
	case "platform_system":
		have = p.env.PlatformSystem
	case "platform_machine":
		switch {
		case p.env.PlatformMachine != "":
			have = p.env.PlatformMachine
		case d != nil:
			have = d.PlatformMachine
		default:
			return false, unknown
		}
	case "extra":
		if d == nil {
			return false, unknown
		}
		// pip check reads no extra: extra == "x" is false, and != true,
		// unless the package is asked for with that extra. PEP 685
		// compares extras by their normalised names.
		have, value = d.Extra, Normalize(value)
	case "os_name", "implementation_name", "platform_python_implementation":
		if d == nil {
			return false, unknown
		}
		have = map[string]string{"os_name": "posix", "implementation_name": "cpython", "platform_python_implementation": "CPython"}[variable]
	default:
		return false, unknown
	}
	switch op {
	case "==":
		return have == value, nil
	case "!=":
		return have != value, nil
	}
	return false, fmt.Errorf("%s compares as text, so only == and != apply, not %s", variable, op)
}
