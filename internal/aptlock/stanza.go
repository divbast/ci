// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"slices"
	"strings"
)

// stanza is one paragraph of a Debian control file, such as a dpkg status
// entry or a Packages index entry: its lines, continuation lines
// included, without the blank line that ends it.
type stanza []string

// installedStatus is the Status field of a package dpkg has installed.
const installedStatus = "install ok installed"

// heldStatus is the Status field of an installed package that apt must
// not replace of its own accord.
const heldStatus = "hold ok installed"

// parseStanzas splits a control file into its paragraphs.
func parseStanzas(s string) []stanza {
	var out []stanza
	var cur stanza
	for line := range strings.Lines(s) {
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			if len(cur) > 0 {
				out = append(out, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// field returns the value of the first line of field name, matched in any
// case, or "".
func (s stanza) field(name string) string {
	for _, line := range s {
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(k, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// installed returns s with a Status field saying dpkg installed it,
// right after its Package line, as a dpkg status file has it. A stanza
// with a Status already is returned as it is.
func (s stanza) installed() stanza {
	if s.field("Status") != "" {
		return s
	}
	at := 1 + slices.IndexFunc(s, func(line string) bool {
		k, _, _ := strings.Cut(line, ":")
		return strings.EqualFold(k, "Package")
	})
	out := slices.Clone(s)
	return slices.Insert(out, at, "Status: "+installedStatus)
}

// text returns s as a control file paragraph, ending in a newline.
func (s stanza) text() string {
	return strings.Join(s, "\n") + "\n"
}

// writeStanzas returns ss as a control file.
func writeStanzas(ss []stanza) []byte {
	texts := make([]string, len(ss))
	for i, s := range ss {
		texts[i] = s.text()
	}
	return []byte(strings.Join(texts, "\n"))
}

// mergeStanzas returns base with each of add in place of base's stanzas
// for the same package, which a dev image can list twice, in its status
// and in status.d; and the rest of add after them.
func mergeStanzas(base, add []stanza) []stanza {
	out := slices.Clone(base)
	for _, a := range add {
		name := a.field("Package")
		same := func(s stanza) bool { return s.field("Package") == name }
		i := slices.IndexFunc(out, same)
		if i < 0 {
			out = append(out, a)
			continue
		}
		out[i] = a
		out = append(out[:i+1], slices.DeleteFunc(out[i+1:], same)...)
	}
	return out
}

// installedVersion returns the version of name that ss says dpkg
// installed, and whether it did.
func installedVersion(ss []stanza, name string) (string, bool) {
	for _, s := range ss {
		if st := s.field("Status"); s.field("Package") == name && (st == installedStatus || st == heldStatus) {
			return s.field("Version"), true
		}
	}
	return "", false
}
