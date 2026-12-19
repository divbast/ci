// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// The files Licences reads and writes, and the Containerfile's ARG that
// holds the image's licences label.
const (
	// LicencesPath is the table share/pins/check-licences.py reads the image's
	// licences by, which Licences keeps in step with the packages. The
	// licences, and LicencesArg, are written only when the repository
	// has one.
	LicencesPath = "build/licences.json"
	// FrozenPath is the licence of each Python package the app freezes
	// into a bundle of its own, the packages python/sources.toml's
	// [licences] frozen names, which the build writes into the bundle's
	// SBOM.
	FrozenPath = "sbom/frozen.json"
	// LicencesArg is the Containerfile's ARG that holds the image's
	// licences label.
	LicencesArg = "LICENSES"
)

// Metadata is what a Python package's core metadata says of it: its
// METADATA, as a wheel carries it, or the PKG-INFO of its source release.
type Metadata struct {
	Name, Expression string
	// HasExpression is true when it declares a License-Expression
	HasExpression bool
	// Declared is what it says of its licence without one, as
	// check-licences.py's declared() writes it
	Declared string
	// Requires are its Requires-Dist entries, in order
	Requires []string
}

// ParseMetadata reads core metadata's headers as Python's email parser,
// which check-licences.py reads them with, does: up to the first empty
// line, a line that starts with a space or a tab going on the one before.
func ParseMetadata(text []byte) (Metadata, error) {
	type field struct{ name, value string }
	var fields []field
	sc := bufio.NewScanner(bytes.NewReader(text))
	sc.Buffer(nil, maxProject)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(fields) > 0 {
			fields[len(fields)-1].value += "\n" + line
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields = append(fields, field{strings.ToLower(strings.TrimSpace(name)), strings.TrimLeft(value, " \t")})
	}
	if err := sc.Err(); err != nil {
		return Metadata{}, err
	}
	var m Metadata
	var licence *string
	var classifiers []string
	for _, f := range fields {
		switch f.name {
		case "name":
			if m.Name == "" {
				m.Name = f.value
			}
		case "license-expression":
			if !m.HasExpression {
				m.Expression, m.HasExpression = f.value, strings.TrimSpace(f.value) != ""
			}
		case "license":
			if licence == nil {
				licence = &f.value
			}
		case "requires-dist":
			m.Requires = append(m.Requires, f.value)
		case "classifier":
			if strings.HasPrefix(f.value, "License ::") {
				classifiers = append(classifiers, strings.TrimPrefix(f.value, "License :: "))
			}
		}
	}
	if m.Name == "" {
		return Metadata{}, errors.New("the metadata names no package")
	}
	first := ""
	if licence != nil {
		if lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(*licence), "\r", "\n"), "\n"); len(lines) > 0 {
			first = strings.TrimSpace(lines[0])
		}
	}
	// Older setuptools wrote UNKNOWN where a package gave no License, and
	// a wheel built from such a source release now writes none, as
	// check-licences.py reads it
	if first == "UNKNOWN" {
		first = ""
	}
	slices.Sort(classifiers)
	m.Declared = "License: " + first + "; Classifiers: " + strings.Join(classifiers, ", ")
	return m, nil
}

// ProjectMetadata is the metadata of name, a package built from its
// pyproject.toml, project: its [project] license, read as TOML, as its
// License-Expression when it is a string, which setuptools writes as one.
// A table, or none, declares no expression, so build/licences.json must
// name the package, as for any other that declares none: a license key
// in another table is never read as one. Text that is no TOML is an
// error.
func ProjectMetadata(name string, project []byte) (Metadata, error) {
	var pr struct {
		Project struct {
			License any `toml:"license"`
		} `toml:"project"`
	}
	if _, err := toml.Decode(string(project), &pr); err != nil {
		return Metadata{}, err
	}
	m := Metadata{Name: name, Declared: "License: ; Classifiers: "}
	if l, ok := pr.Project.License.(string); ok {
		m.Expression, m.HasExpression = l, strings.TrimSpace(l) != ""
	}
	return m, nil
}

// entry is a table's reading of a package that declares no
// License-Expression: the metadata it was read from, and its expression.
type entry struct {
	Metadata string `json:"metadata"`
	SPDX     string `json:"spdx"`
}

// Licences returns the licences label of an image whose venv installs the
// packages of venv, which compile in crates, and whose bundle freezes those
// of frozen, with table, build/licences.json, giving what the rest of the
// image ships; the table
// as it should be; and sbom/frozen.json, each frozen package's
// expression. check-licences.py reads the label the same way:
//   - table's own terms, first this repository's, then the rest;
//   - each package's License-Expression, or, for one that declares none,
//     the expression table's python entry for it, or its frozen one for a
//     frozen package, gives, which holds when the entry's metadata is the
//     package's;
//   - each crate's licence, as the SBOM maturin writes beside the wheel
//     gives it (ShippedCrates);
//   - table's other terms, which the build reads from what the tool cannot
//     see before it, such as the DHI packages and what the image builds
//     outside Python, and check-licences.py holds to the tree.
//
// An entry for a package that now declares a License-Expression is taken
// out, and so is one for a package no meta names: the expression, or the
// package's absence, wins, and the label follows it. A package that
// declares no License-Expression and has no entry, or whose entry was read
// from other metadata, is a note, and its terms are left out: only a person
// reading its licence files can say them, and the build fails, naming it,
// until one does. A table or an expression that cannot be read is an
// error.
func Licences(table []byte, venv, frozen []Metadata, crates []Crate) (out []byte, label string, frozenOut []byte, notes []string, err error) {
	var t struct {
		Own    map[string]string `json:"own"`
		Python map[string]entry  `json:"python"`
		Frozen map[string]entry  `json:"frozen"`
		Other  *[]string         `json:"other"`
	}
	if err = json.Unmarshal(table, &t); err != nil {
		return nil, "", nil, nil, fmt.Errorf("%s: %w", LicencesPath, err)
	}
	mine, ok := t.Own["this repository"]
	if !ok || t.Other == nil {
		return nil, "", nil, nil, fmt.Errorf("%s names no own licence of this repository, or no other terms", LicencesPath)
	}
	first := map[string]bool{}
	if err = SPDXTerms(mine, first); err != nil {
		return nil, "", nil, nil, fmt.Errorf("%s's own licence: %w", LicencesPath, err)
	}
	found := map[string]bool{}
	var errs []error
	for what, expression := range t.Own {
		errs = append(errs, wrap(LicencesPath+"'s own licence of "+what, SPDXTerms(expression, found)))
	}
	for _, term := range *t.Other {
		errs = append(errs, wrap(LicencesPath+"'s other terms", SPDXTerms(term, found)))
	}
	for _, c := range crates {
		errs = append(errs, wrap("the licence of the crate "+c.Name+" "+c.Version, SPDXTerms(c.Licence, found)))
	}
	drops := map[string][]string{}
	var frozenSPDX map[string]string
	for _, part := range []struct {
		member  string
		entries map[string]entry
		metas   []Metadata
		out     *map[string]string
	}{{"python", t.Python, venv, nil}, {"frozen", t.Frozen, frozen, &frozenSPDX}} {
		exprs, drop, partNotes := declare(part.member, part.entries, part.metas)
		for name, expression := range exprs {
			errs = append(errs, wrap(name+"'s licence", SPDXTerms(expression, found)))
		}
		drops[part.member], notes = drop, append(notes, partNotes...)
		if part.out != nil {
			*part.out = exprs
		}
	}
	if jerr := errors.Join(errs...); jerr != nil {
		return nil, "", nil, nil, jerr
	}
	slices.Sort(notes)
	var words []string
	for term := range first {
		words = append(words, term)
		delete(found, term)
	}
	slices.Sort(words)
	label = strings.Join(append(words, sortedTerms(found)...), " AND ")
	if frozenOut, err = json.MarshalIndent(frozenSPDX, "", "  "); err != nil {
		return nil, "", nil, nil, err
	}
	frozenOut = append(frozenOut, '\n')
	if len(drops["python"])+len(drops["frozen"]) == 0 {
		return table, label, frozenOut, notes, nil
	}
	if out, err = dropEntries(table, drops); err != nil {
		return nil, "", nil, nil, err
	}
	return out, label, frozenOut, notes, nil
}

// declare returns the expression of each package of metas, by its
// normalised name, as the table's member entries give it for one that
// declares no License-Expression; the entries no longer needed; and a
// note for each entry taken out, and for each package it has no
// expression for.
func declare(member string, entries map[string]entry, metas []Metadata) (exprs map[string]string, drop, notes []string) {
	where := LicencesPath + "'s " + member + " table"
	exprs = map[string]string{}
	seen := map[string]bool{}
	for _, m := range metas {
		name := Normalize(m.Name)
		seen[name] = true
		e, listed := entries[name]
		switch {
		case m.HasExpression:
			exprs[name] = m.Expression
			if listed {
				drop = append(drop, name)
				notes = append(notes, fmt.Sprintf("%s now declares License-Expression: %s, so its entry in %s is taken out", name, m.Expression, where))
			}
		case !listed:
			notes = append(notes, fmt.Sprintf("%s declares no License-Expression, and %s does not name it: read its licence files, and add it, "+
				"with its metadata, %q; the build fails until then", name, where, m.Declared))
		case e.Metadata != m.Declared:
			notes = append(notes, fmt.Sprintf("%s's metadata now says %q, where %s read %q: read its licence files again, and update its entry; "+
				"the build fails until then", name, m.Declared, where, e.Metadata))
		default:
			exprs[name] = e.SPDX
		}
	}
	for name := range entries {
		if !seen[name] {
			drop = append(drop, name)
			notes = append(notes, fmt.Sprintf("the image no longer ships %s, so its entry in %s is taken out", name, where))
		}
	}
	return exprs, drop, notes
}

// wrap names what an error is of, or is nil.
func wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", what, err)
}

// member is one member of a JSON object, its value as it is written.
type member struct {
	key   string
	value json.RawMessage
}

// members returns an object's members, in their order.
func members(raw []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.Join(err, errors.New("not a JSON object"))
	}
	var out []member
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("a key is %v", tok)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		out = append(out, member{key, value})
	}
	return out, nil
}

// object writes members as a compact JSON object.
func object(ms []member) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range ms {
		if i > 0 {
			b.WriteByte(',')
		}
		key, _ := json.Marshal(m.key) //nolint:errchkjson // a string always marshals
		b.Write(key)
		b.WriteByte(':')
		b.Write(m.value)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// dropEntries returns table with the entries drops names taken out of
// each member, every other member in its place, indented by two spaces
// as it is.
func dropEntries(table []byte, drops map[string][]string) ([]byte, error) {
	top, err := members(table)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", LicencesPath, err)
	}
	for i := range top {
		names := drops[top[i].key]
		if len(names) == 0 {
			continue
		}
		inner, innerErr := members(top[i].value)
		if innerErr != nil {
			return nil, fmt.Errorf("%s's %s table: %w", LicencesPath, top[i].key, innerErr)
		}
		inner = slices.DeleteFunc(inner, func(m member) bool { return slices.Contains(names, m.key) })
		top[i].value = object(inner)
	}
	var compact, out bytes.Buffer
	if err := json.Compact(&compact, object(top)); err != nil {
		return nil, err
	}
	if err := json.Indent(&out, compact.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

// frozenLine is a dependency of the pyproject.toml [licences] frozen
// names: a name, == a version, and maybe a marker, as the build's SBOM
// writer reads it; platformMarker is the one marker it reads.
var (
	frozenLine     = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*([A-Za-z0-9.!+_-]+)\s*(?:;\s*(.*))?$`)
	platformMarker = regexp.MustCompile(`^sys_platform\s*(==|!=)\s*['"]([a-z0-9]+)['"]$`)
)

// venvMetadata returns the metadata of each of runtime, the packages the
// venv installs, in its order: its source release's PKG-INFO when built,
// the packages the image builds, holds it, else its pure wheel's, or, for
// a package python/sources.toml's wheels names, its first wheel's, which
// PyPI serves beside it.
func (p *Plan) venvMetadata(ctx context.Context, up *Upstream, runtime, built []Locked) ([]Metadata, error) {
	venv := make([]Metadata, len(runtime))
	errs := make([]error, len(runtime))
	each(len(runtime), func(i int) {
		l := runtime[i]
		if slices.ContainsFunc(built, func(b Locked) bool { return b.Name == l.Name }) {
			// fromSource has refused one with no source release
			s, sErr := p.sdist(ctx, up, *l.Sdist)
			venv[i], errs[i] = parseFrom(s.Metadata, sErr, l.Sdist.URL)
			return
		}
		w, ok := l.pureWheel()
		switch {
		case ok:
		case len(l.Wheels) == 0:
			errs[i] = fmt.Errorf("%s %s has no wheel in %s to read its metadata from", l.Name, l.Version, LockPath)
			return
		default:
			w = l.Wheels[0]
		}
		// A wheel's core metadata, which PyPI serves beside it, as PEP 658
		// says
		text, getErr := up.get(ctx, w.URL+".metadata")
		venv[i], errs[i] = parseFrom(text, getErr, w.URL+".metadata")
	})
	return venv, errors.Join(errs...)
}

// parseFrom is ParseMetadata of text, read from where, or the error that
// kept it from being read.
func parseFrom(text []byte, err error, where string) (Metadata, error) {
	if err == nil {
		var m Metadata
		if m, err = ParseMetadata(text); err == nil {
			return m, nil
		}
	}
	return Metadata{}, fmt.Errorf("%s: %w", where, err)
}

// frozenMetas returns the metadata of each package the app's build
// freezes for Linux, at the version the pyproject.toml python/sources.toml's
// [licences] frozen names, with the Containerfile's ARGs, pins, as the
// build's SBOM writer reads it.
func (p *Plan) frozenMetas(ctx context.Context, up *Upstream) ([]Metadata, error) {
	u, err := Expand(p.Containerfile, p.Sources.Licences.Frozen)
	if err != nil {
		return nil, fmt.Errorf("%s: [licences] frozen: %w", SourcesPath, err)
	}
	text, err := up.get(ctx, u)
	if err != nil {
		return nil, err
	}
	var pr struct {
		Project struct {
			Dependencies []string `toml:"dependencies"`
		} `toml:"project"`
	}
	if _, err = toml.Decode(string(text), &pr); err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	type pin struct{ name, version string }
	var pins []pin
	for _, dep := range pr.Project.Dependencies {
		m := frozenLine.FindStringSubmatch(strings.TrimSpace(dep))
		if m == nil {
			return nil, fmt.Errorf("%s: the dependency %q is not one name == version", u, dep)
		}
		if marker := strings.TrimSpace(m[3]); marker != "" {
			pm := platformMarker.FindStringSubmatch(marker)
			if pm == nil {
				return nil, fmt.Errorf("%s: the marker %q is not one this tool or the build's SBOM writer reads: teach both to", u, marker)
			}
			if (pm[2] == "linux") != (pm[1] == "==") {
				continue
			}
		}
		pins = append(pins, pin{m[1], m[2]})
	}
	if len(pins) == 0 {
		return nil, fmt.Errorf("%s lists no [project] dependencies", u)
	}
	out := make([]Metadata, len(pins))
	errs := make([]error, len(pins))
	each(len(pins), func(i int) { out[i], errs[i] = p.releaseMetadata(ctx, up, pins[i].name, pins[i].version) })
	return out, errors.Join(errs...)
}

// releaseMetadata returns the core metadata of a release on PyPI: a
// wheel's, which PyPI serves beside it, or else its source release's
// PKG-INFO.
func (p *Plan) releaseMetadata(ctx context.Context, up *Upstream, name, version string) (Metadata, error) {
	u := up.release(name, version)
	body, err := up.get(ctx, u)
	if err != nil {
		return Metadata{}, err
	}
	var rel struct {
		URLs []struct {
			Filename     string          `json:"filename"`
			URL          string          `json:"url"`
			PackageType  string          `json:"packagetype"`
			CoreMetadata json.RawMessage `json:"core_metadata"`
			Digests      struct {
				SHA256 string `json:"sha256"`
			} `json:"digests"`
		} `json:"urls"`
	}
	if err = json.Unmarshal(body, &rel); err != nil {
		return Metadata{}, fmt.Errorf("%s: PyPI's answer is no release: %w", u, err)
	}
	var sdist *File
	for _, f := range rel.URLs {
		switch {
		case f.PackageType == "bdist_wheel" && len(f.CoreMetadata) > 0 && string(f.CoreMetadata) != "false" && string(f.CoreMetadata) != "null":
			text, getErr := up.get(ctx, f.URL+".metadata")
			return parseFrom(text, getErr, f.URL+".metadata")
		case f.PackageType == "sdist" && sdist == nil:
			sdist = &File{Name: f.Filename, URL: f.URL, SHA256: f.Digests.SHA256}
		}
	}
	if sdist == nil {
		return Metadata{}, fmt.Errorf("%s: %s %s has neither a wheel with its metadata nor a source release on PyPI", u, name, version)
	}
	s, err := p.sdist(ctx, up, *sdist)
	return parseFrom(s.Metadata, err, sdist.URL)
}

// shippedCrates returns the crates each of built compiles in, as
// ShippedCrates reads them: none for a package maturin does not build.
func (p *Plan) shippedCrates(ctx context.Context, up *Upstream, built []Locked) ([]Crate, error) {
	var crates []Crate
	for _, l := range built {
		s, err := p.sdist(ctx, up, *l.Sdist)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", l.Sdist.URL, err)
		}
		shipped, err := ShippedCrates(ctx, up, l.Name, s)
		if err != nil {
			return nil, err
		}
		crates = append(crates, shipped...)
	}
	return crates, nil
}
