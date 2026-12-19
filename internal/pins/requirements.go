// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// requirementLine is one PEP 508 requirement as a requirements file writes
// it: a name, its extras, a version specifier, and an environment marker
// after a ';'.
var requirementLine = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[([^\]]*)\])?\s*([^;]*?)\s*(?:;\s*(.*?))?\s*$`)

// specifier is a version specifier with no space in it: one or more
// comparisons, comma-separated.
var specifier = regexp.MustCompile(`^(?:~=|===|==|!=|<=|>=|<|>)[A-Za-z0-9.*+!_-]+(?:,(?:~=|===|==|!=|<=|>=|<|>)[A-Za-z0-9.*+!_-]+)*$`)

// extraName is one extra a requirement asks for.
var extraName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// NormalizeRequirement returns one requirement as pyproject.toml lists it:
// the name as PyPI compares names, its extras the same and sorted, its
// specifier with no space, and its marker, with each run of space one, after
// " ; ". A direct reference (name @ url) or anything else it cannot read is
// an error, since uv would read it differently, or not at all.
func NormalizeRequirement(req string) (string, error) {
	m := requirementLine.FindStringSubmatch(strings.TrimSpace(req))
	if m == nil {
		return "", fmt.Errorf("%q is no requirement this tool reads (a name, its [extras], a version specifier and a ; marker)", req)
	}
	name, extras, spec, marker := m[1], m[2], m[3], m[4]
	out := Normalize(name)
	if strings.TrimSpace(extras) != "" {
		var names []string
		for e := range strings.SplitSeq(extras, ",") {
			e = strings.TrimSpace(e)
			if !extraName.MatchString(e) {
				return "", fmt.Errorf("%q names an extra %q this tool does not read", req, e)
			}
			if n := Normalize(e); !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		out += "[" + strings.Join(names, ",") + "]"
	}
	spec = strings.Join(strings.Fields(spec), "")
	// PEP 508 lets a specifier sit in parentheses, as old setup.py lists did
	if strings.HasPrefix(spec, "(") && strings.HasSuffix(spec, ")") {
		spec = spec[1 : len(spec)-1]
	}
	switch {
	case strings.HasPrefix(spec, "@"):
		return "", fmt.Errorf("%q is a direct reference, which the lock cannot hold to a release on the index", req)
	case spec != "" && !specifier.MatchString(spec):
		return "", fmt.Errorf("%q has a version specifier %q this tool does not read", req, spec)
	}
	out += spec
	if strings.Contains(req, ";") {
		marker = strings.Join(strings.Fields(marker), " ")
		if marker == "" {
			return "", fmt.Errorf("%q has a ; with no marker after it", req)
		}
		out += " ; " + marker
	}
	return out, nil
}

// lineOptions finds the per-line options after a requirement: from the
// first " --" on.
var lineOptions = regexp.MustCompile(`\s--\S`)

// onlyBinary is the one per-line option cutOptions drops, as Bazarr's
// Pillow>=9.0.0 --only-binary=Pillow gives it: it asks pip for a
// package's wheel, never its source, and the build compiles every package
// with C code from its source release, against DHI's libraries.
var onlyBinary = regexp.MustCompile(`^--only-binary=\S+$`)

// cutOptions returns line without the per-line options after its
// requirement, when each is --only-binary=<names>. Any other option is an
// error: it would change what pip installs, and pyproject.toml has no
// place for it.
func cutOptions(line string) (string, error) {
	loc := lineOptions.FindStringIndex(line)
	if loc == nil {
		return line, nil
	}
	for o := range strings.FieldsSeq(line[loc[0]:]) {
		if !onlyBinary.MatchString(o) {
			return "", fmt.Errorf("%q gives the option %s, which this tool does not read: it drops --only-binary=<names> alone", line, o)
		}
	}
	return strings.TrimSpace(line[:loc[0]]), nil
}

// include is a -r line, which names another requirements file.
var include = regexp.MustCompile(`^(?:-r|--requirement)(?:\s+|=)(\S+)$`)

// ParseRequirements reads a requirements file: one requirement a line,
// with comments, blank lines and lines continued by a trailing backslash,
// joined as pip joins them.
// It returns each requirement normalised, in the file's order, and the
// files its -r lines name, as written. A per-line --only-binary after a
// requirement is dropped, as cutOptions says. Any other option, such as an
// index, a constraint file, an editable or a hash, is an error naming the
// line, since pyproject.toml has no place for it.
func ParseRequirements(text []byte) (reqs, includes []string, err error) {
	sc := bufio.NewScanner(bytes.NewReader(text))
	n, start := 0, 0
	var logical strings.Builder
	for sc.Scan() {
		n++
		line := sc.Text()
		if logical.Len() == 0 {
			start = n
		}
		// As pip joins lines: a whole-line comment never continues, even one
		// that ends in a backslash, so it cannot swallow the next
		// requirement; any other line that ends in one continues on the next
		comment := strings.HasPrefix(strings.TrimLeft(line, " \t"), "#")
		if more, ok := strings.CutSuffix(line, `\`); ok && !comment {
			logical.WriteString(more)
			continue
		}
		if comment {
			line = " " + line
		}
		logical.WriteString(line)
		text := stripComment(logical.String())
		logical.Reset()
		switch {
		case text == "":
		case include.MatchString(text):
			includes = append(includes, include.FindStringSubmatch(text)[1])
		case strings.HasPrefix(text, "-"):
			return nil, nil, fmt.Errorf("line %d: %q is an option this tool does not read: only -r is", start, text)
		default:
			req, err := cutOptions(text)
			if err != nil {
				return nil, nil, fmt.Errorf("line %d: %w", start, err)
			}
			r, err := NormalizeRequirement(req)
			if err != nil {
				return nil, nil, fmt.Errorf("line %d: %w", start, err)
			}
			reqs = append(reqs, r)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if logical.Len() > 0 {
		return nil, nil, fmt.Errorf("line %d: the file ends on a continued line", start)
	}
	return reqs, includes, nil
}

// stripComment returns line without a comment, which starts at a '#' that
// begins the line or follows a space, as pip reads one, trimmed.
func stripComment(line string) string {
	if strings.HasPrefix(strings.TrimSpace(line), "#") {
		return ""
	}
	for i := 1; i < len(line); i++ {
		if line[i] == '#' && (line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
			break
		}
	}
	return strings.TrimSpace(line)
}
