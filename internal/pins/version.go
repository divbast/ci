// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Normalize is a package's name as PyPI compares names: lower case, with
// each run of '-', '_' and '.' one '-'.
func Normalize(name string) string {
	return strings.ToLower(separators.ReplaceAllString(name, "-"))
}

var separators = regexp.MustCompile(`[-_.]+`)

// pep440 is the part of PEP 440's version scheme the packages use: an
// epoch, a release, and a pre-, post- and dev-release, with no local part.
var pep440 = regexp.MustCompile(`^(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|rc)[-_.]?(\d+))?(?:\.post(\d+))?(?:\.dev(\d+))?$`)

// version is a parsed PEP 440 version, in the fields it sorts by.
type version struct {
	epoch   int
	release []int
	// phase orders the pre-release: -1 for a dev release of a final, 0, 1
	// and 2 for a, b and rc, and 3 for none
	phase, pre int
	// post is -1 for none, dev is maxInt for none
	post, dev int
}

func parseVersion(s string) (version, error) {
	m := pep440.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if m == nil {
		return version{}, fmt.Errorf("%q is no version this tool reads", s)
	}
	num := func(t string, none int) int {
		if t == "" {
			return none
		}
		n, _ := strconv.Atoi(t) // the pattern holds digits alone
		return n
	}
	v := version{epoch: num(m[1], 0), phase: 3, post: num(m[5], -1), dev: num(m[6], int(^uint(0)>>1))}
	for p := range strings.SplitSeq(m[2], ".") {
		v.release = append(v.release, num(p, 0))
	}
	// 1.0 and 1.0.0 are one release
	for len(v.release) > 1 && v.release[len(v.release)-1] == 0 {
		v.release = v.release[:len(v.release)-1]
	}
	switch {
	case m[3] != "":
		v.phase, v.pre = slices.Index([]string{"a", "b", "rc"}, m[3]), num(m[4], 0)
	case m[5] == "" && m[6] != "":
		v.phase = -1
	}
	return v, nil
}

// compareVersions orders a and b as PEP 440 does: below 0 when a is the
// lower, 0 when they are one version, above 0 when a is the higher.
func compareVersions(a, b string) (int, error) {
	va, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	return cmp.Or(
		cmp.Compare(va.epoch, vb.epoch),
		slices.Compare(va.release, vb.release),
		cmp.Compare(va.phase, vb.phase),
		cmp.Compare(va.pre, vb.pre),
		cmp.Compare(va.post, vb.post),
		cmp.Compare(va.dev, vb.dev),
	), nil
}

// clause is one comparison of a specifier, such as ">=3.0".
var clause = regexp.MustCompile(`^(~=|==|!=|>=|<=|>|<)\s*([^\s,]+)$`)

// Satisfies reports whether version meets spec, a comma-separated list of
// comparisons, each ~=, ==, !=, >=, <=, > or <, with a .* wildcard after
// == or != alone, as PEP 440 reads them. Its exclusive comparisons apply
// too: >V takes no post-release of V, and <V no pre-release or dev
// release of V, unless V is one itself, so 1.3.0.post0 does not meet
// >1.3.0, nor 2.0rc1 <2.0. Any other operator, === among them, is an
// error, since the tool does not read it.
func Satisfies(version, spec string) (bool, error) {
	for c := range strings.SplitSeq(spec, ",") {
		c = strings.TrimSpace(c)
		m := clause.FindStringSubmatch(c)
		if m == nil || strings.HasPrefix(c, "===") {
			return false, fmt.Errorf("%q in %q is no comparison this tool reads (~=, ==, !=, >=, <=, > or <)", c, spec)
		}
		op, want := m[1], m[2]
		ok, err := satisfiesClause(version, op, want)
		if err != nil {
			return false, fmt.Errorf("%q in %q: %w", c, spec, err)
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// satisfiesClause judges version op want, one comparison.
func satisfiesClause(version, op, want string) (bool, error) {
	if prefix, wild := strings.CutSuffix(want, ".*"); wild {
		if op != "==" && op != "!=" {
			return false, fmt.Errorf("only == and != take a .* wildcard, not %s", op)
		}
		match, err := prefixMatch(version, prefix)
		return match == (op == "=="), err
	}
	order, err := compareVersions(version, want)
	if err != nil {
		return false, err
	}
	switch op {
	case ">", "<":
		if order == 0 || (op == ">") != (order > 0) {
			return false, nil
		}
		sibling, sibErr := exclusiveSibling(version, want, op)
		return !sibling && sibErr == nil, sibErr
	case "~=":
	default:
		return map[string]bool{"==": order == 0, "!=": order != 0, ">=": order >= 0, "<=": order <= 0}[op], nil
	}
	// ~=X.Y.Z is >=X.Y.Z and ==X.Y.*
	epoch, release, err := releaseOf(want)
	if err != nil {
		return false, err
	}
	if len(release) < 2 {
		return false, fmt.Errorf("~= needs a version of two parts at least, not %s", want)
	}
	if order < 0 {
		return false, nil
	}
	prefix := make([]string, 0, len(release)-1)
	for _, n := range release[:len(release)-1] {
		prefix = append(prefix, strconv.Itoa(n))
	}
	return prefixMatch(version, strconv.Itoa(epoch)+"!"+strings.Join(prefix, "."))
}

// exclusiveSibling reports whether version is one PEP 440's exclusive
// comparison op against want leaves out though it orders past want: for >,
// a post-release of want's release when want is no post-release; for <, a
// pre- or dev release of want's release when want is neither, as
// packaging compares the two by their release alone.
func exclusiveSibling(version, want, op string) (bool, error) {
	v, err := parseVersion(version)
	if err != nil {
		return false, err
	}
	w, err := parseVersion(want)
	if err != nil {
		return false, err
	}
	if v.epoch != w.epoch || !slices.Equal(v.release, w.release) {
		return false, nil
	}
	if op == ">" {
		return v.post >= 0 && w.post < 0, nil
	}
	return v.phase < 3 && w.phase == 3, nil
}

// releaseOf reads the epoch and release parts of v, as written, with no
// trailing zero dropped: 2.0 is two parts.
func releaseOf(v string) (epoch int, release []int, err error) {
	m := pep440.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v)))
	if m == nil {
		return 0, nil, fmt.Errorf("%q is no version this tool reads", v)
	}
	if m[1] != "" {
		epoch, _ = strconv.Atoi(m[1]) // the pattern holds digits alone
	}
	for p := range strings.SplitSeq(m[2], ".") {
		n, _ := strconv.Atoi(p) // the pattern holds digits alone
		release = append(release, n)
	}
	return epoch, release, nil
}

// prefixMatch reports whether version's release starts with prefix's,
// padded with zeros, in the same epoch, as PEP 440's == X.Y.* asks: its
// pre-, post- and dev-releases match too.
func prefixMatch(version, prefix string) (bool, error) {
	pe, pr, err := releaseOf(prefix)
	if err != nil {
		return false, err
	}
	v, err := parseVersion(version)
	if err != nil {
		return false, err
	}
	if v.epoch != pe {
		return false, nil
	}
	for i, n := range pr {
		have := 0
		if i < len(v.release) {
			have = v.release[i]
		}
		if have != n {
			return false, nil
		}
	}
	return true, nil
}
