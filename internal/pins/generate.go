// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package pins generates an image's Python project, pyproject.toml, from
// what python/sources.toml names and the DHI Python the Containerfile
// pins, has uv lock it into uv.lock, and writes what follows from the
// lock.
//
// Upstream's own requirements files are the app's requirements, at the
// commit the Containerfile builds, less the packages the image leaves out,
// with the app's extra ones added, each with its reason. uv resolves the
// whole set, so nothing here chooses a version.
package pins

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"

	"github.com/divbast/ci/internal/cirun"
)

// The files the tool reads and writes, by their paths in the directory it
// is given.
const (
	ContainerfilePath = "Containerfile"
	PyprojectPath     = "pyproject.toml"
	LockPath          = "uv.lock"
)

// FromSourceArg is the Containerfile's ARG that names, comma-separated, the
// packages the image builds from their source releases, in the
// PYTHON_FROM_SOURCE model python/sources.toml's wheels key selects: every
// package of the runtime set with C or Rust code, which is any with a
// compiled wheel or no wheel, but those wheels takes compiled wheels of.
// The build fetches every other package as its wheel.
const FromSourceArg = "PYTHON_FROM_SOURCE"

// fromSourceLine is the Containerfile's ARG PYTHON_FROM_SOURCE line.
var fromSourceLine = regexp.MustCompile(`(?m)^ARG ` + FromSourceArg + `=`)

// maxIncludes bounds how many requirements files one source's -r lines
// may reach, so a loop of them ends.
const maxIncludes = 16

// fetchers bounds how many fetches each makes at once.
const fetchers = 8

// maxLocks bounds how many times Settle has uv lock the project, each
// time with the groups alone read from the lock before.
const maxLocks = 4

// pinnedByCommit is a full commit SHA, as a path segment of a URL.
var pinnedByCommit = regexp.MustCompile(`/[0-9a-f]{40}/`)

// Regenerate returns the command that rewrites the files in dir, as a
// repository runs it from its .ci checkout, as [cirun.Command] names it:
// its -C is dir from the nearest .ci above that has divbast-pins, such
// as ../layers/python for a template layer, or .. where none has.
func Regenerate(dir string) string {
	return cirun.Command("divbast-pins", dir)
}

// Group is one dependency group a package's build takes alone, over the
// group build: its name, why it is there, and what it requires.
type Group struct {
	Name, Reason string
	Requires     []string
}

// Plan is what the repository and upstream say of the project before uv
// locks it.
type Plan struct {
	// Containerfile is the file as the tool writes it: with the checksums
	// and IMAGE_PAIR filled in, but for the LICENSES label, which Finish
	// sets.
	Containerfile []byte
	// Notes are what filling the checksums says, for the person running it.
	Notes   []string
	Args    Args
	Sources Sources
	// Project is pyproject.toml, but for its group build, which Settle
	// sets from the lock.
	Project Project
	// hand is python/sources.toml's build, normalised.
	hand []string
	// tagged is what each of python/sources.toml's tagged says, in order.
	tagged []taggedPackage
	// fetched are the upstream files Prepare read for ranged and tagged,
	// by URL, so a file both name is fetched once.
	fetched map[string][]byte
	mu      sync.Mutex
	// sdists are the source releases read, by their sha256, so each is
	// fetched once, however often it is asked for.
	sdists map[string]Sdist
	// compiled is Compiled's answer for each release asked of, by
	// lockKey, so PyPI is asked of each once.
	compiled map[string]bool
}

// sdist returns what ReadSdist reads from f, reading each source release
// once.
func (p *Plan) sdist(ctx context.Context, up *Upstream, f File) (Sdist, error) {
	p.mu.Lock()
	s, ok := p.sdists[f.SHA256]
	p.mu.Unlock()
	if ok {
		return s, nil
	}
	s, err := ReadSdist(ctx, up, f)
	if err != nil {
		return s, err
	}
	p.mu.Lock()
	if p.sdists == nil {
		p.sdists = map[string]Sdist{}
	}
	p.sdists[f.SHA256] = s
	p.mu.Unlock()
	return s, nil
}

// Prepare reads the Containerfile and sources.toml in root, fetches each
// requirements file sources.toml names, and those their -r lines name,
// the files that ask the ranges of its ranged and tagged packages, and
// each tagged package's pyproject.toml, and returns the Plan. It runs
// nothing and writes nothing.
func Prepare(ctx context.Context, up *Upstream, root *os.Root) (*Plan, error) {
	p := &Plan{}
	var err error
	if p.Containerfile, err = root.ReadFile(ContainerfilePath); err != nil {
		return nil, err
	}
	if p.Args, err = ReadArgs(p.Containerfile); err != nil {
		return nil, err
	}
	data, err := root.ReadFile(SourcesPath)
	if err != nil {
		return nil, err
	}
	if p.Sources, err = ParseSources(data); err != nil {
		return nil, err
	}
	if hasArg := fromSourceLine.Match(p.Containerfile); hasArg != p.Sources.FromSource {
		return nil, fmt.Errorf("%s's wheels and the Containerfile's ARG %s= go together, and only one of them is there: "+
			"add both to build packages with C or Rust code from source, or take both out to take each package's pure wheel", SourcesPath, FromSourceArg)
	}
	if p.Sources.Licences.Frozen != "" {
		if _, statErr := root.Stat(LicencesPath); errors.Is(statErr, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s: [licences] frozen needs %s, the table the frozen packages' licences are read by: add it, or take [licences] frozen out", SourcesPath, LicencesPath)
		} else if statErr != nil {
			return nil, statErr
		}
	}
	err = p.fill(ctx, up)
	if err != nil {
		return nil, err
	}
	if p.tagged, err = p.readTagged(ctx, up); err != nil {
		return nil, err
	}
	if p.Project, err = p.project(ctx, up); err != nil {
		return nil, err
	}
	p.Project.Command = Regenerate(root.Name())
	p.hand = p.Project.Build
	return p, nil
}

// fill sets p.Containerfile's empty checksum ARGs from what [[checksum]]
// names, each file's sha256 or the digest its publisher's checksum file
// gives, and its ARG IMAGE_PAIR from [image_pair], and keeps the notes.
// With neither configured, it does nothing. Every ARG a key names is
// checked before the first fetch.
func (p *Plan) fill(ctx context.Context, up *Upstream) error {
	for _, c := range p.Sources.Checksums {
		if _, err := arg(p.Containerfile, c.Arg); err != nil {
			return fmt.Errorf("%s: [[checksum]] arg %q: %w", SourcesPath, c.Arg, err)
		}
	}
	if ip := p.Sources.ImagePair; ip != nil {
		if _, err := arg(p.Containerfile, ImagePairArg); err != nil {
			return fmt.Errorf("%s: [image_pair] sets ARG %s: %w", SourcesPath, ImagePairArg, err)
		}
	}
	if len(p.Sources.Checksums) > 0 {
		var err error
		if p.Containerfile, p.Notes, err = up.FillHashes(ctx, p.Containerfile, p.Sources.Checksums); err != nil {
			return err
		}
	}
	if ip := p.Sources.ImagePair; ip != nil {
		pair, err := ip.Value(p.Containerfile)
		if err != nil {
			return err
		}
		if p.Containerfile, err = SetArg(p.Containerfile, ImagePairArg, pair); err != nil {
			return err
		}
	}
	return nil
}

// project returns pyproject.toml's project: upstream's requirements less
// leave_out, then extra, then each ranged package in the range its file
// asks, then what each tagged package requires; build's backends;
// vendored's releases; and drop.
func (p *Plan) project(ctx context.Context, up *Upstream) (Project, error) {
	var deps []string
	add := func(r string) {
		if !slices.Contains(deps, r) {
			deps = append(deps, r)
		}
	}
	for _, raw := range p.Sources.Requirements {
		u, err := Expand(p.Containerfile, raw)
		if err != nil {
			return Project{}, fmt.Errorf("%s: requirements %s: %w", SourcesPath, raw, err)
		}
		reqs, err := up.requirements(ctx, u)
		if err != nil {
			return Project{}, err
		}
		for _, r := range reqs {
			add(r)
		}
	}
	deps, err := leaveOut(deps, p.Sources.LeaveOut)
	if err != nil {
		return Project{}, err
	}
	for _, e := range p.Sources.Extra {
		r, reqErr := NormalizeRequirement(e.Requirement)
		if reqErr != nil {
			return Project{}, fmt.Errorf("%s: extra: %w", SourcesPath, reqErr)
		}
		add(r)
	}
	for _, rg := range p.Sources.Ranged {
		u, file, err := p.upstreamFile(ctx, up, rg.URL)
		if err != nil {
			return Project{}, fmt.Errorf("%s: ranged %s: %w", SourcesPath, rg.Name, err)
		}
		spec, err := UpstreamRange(file, rg.Name)
		if err != nil {
			return Project{}, fmt.Errorf("%s: %w", u, err)
		}
		r, err := NormalizeRequirement(rg.Name + spec)
		if err != nil {
			return Project{}, fmt.Errorf("%s: %w", u, err)
		}
		add(r)
	}
	for i := range p.tagged {
		for _, r := range p.tagged[i].deps {
			add(r)
		}
	}
	var build []string
	for _, b := range p.Sources.Build {
		r, reqErr := NormalizeRequirement(b)
		switch {
		case reqErr != nil:
			return Project{}, fmt.Errorf("%s: build: %w", SourcesPath, reqErr)
		case strings.Contains(r, " ; "):
			return Project{}, fmt.Errorf("%s: build: %q has a marker: the build group serves the image's one platform, so write the backend without one", SourcesPath, b)
		}
		if !slices.Contains(build, r) {
			build = append(build, r)
		}
	}
	var vendored []string
	for _, v := range p.Sources.Vendored {
		r, reqErr := NormalizeRequirement(v)
		if reqErr != nil {
			return Project{}, fmt.Errorf("%s: vendored: %w", SourcesPath, reqErr)
		}
		if !slices.Contains(vendored, r) {
			vendored = append(vendored, r)
		}
	}
	var drop []string
	for _, d := range p.Sources.Drop {
		n := Normalize(d.Name)
		for _, r := range deps {
			if Normalize(requirementName(r)) == n {
				return Project{}, fmt.Errorf("%s: drop %s: the project's own dependencies name it, so it cannot be dropped: leave it out of upstream's with leave_out, or take it out of extra", SourcesPath, d.Name)
			}
		}
		for _, r := range slices.Concat(build, vendored) {
			if Normalize(requirementName(r)) == n {
				return Project{}, fmt.Errorf("%s: drop %s: build or vendored names it, so it cannot be dropped: take it out of there", SourcesPath, d.Name)
			}
		}
		if !slices.Contains(drop, n) {
			drop = append(drop, n)
		}
	}
	return Project{Python: p.Args.PythonVersion, Dependencies: deps, Build: build, Vendored: vendored, Drop: drop}, nil
}

// pyproject returns pyproject.toml with the groups alone given.
func (p *Plan) pyproject(alone []Group) ([]byte, error) {
	pr := p.Project
	pr.Alone = alone
	return Pyproject(&pr)
}

// undropped returns pyproject.toml with the groups alone given and
// without drop's overrides, which CheckDrops resolves.
func (p *Plan) undropped(alone []Group) ([]byte, error) {
	pr := p.Project
	pr.Alone, pr.Drop = alone, nil
	return Pyproject(&pr)
}

// AloneGroups returns the groups of each build alone: for each of
// sources.toml's alone, the backends its source release's pyproject.toml,
// at the version lock holds, pins with == in its [build-system], read
// from the archive, checked by its sha256 and never run; then each tagged
// package's, from its pyproject.toml at its commit. A package lock
// does not hold yet, as before the first lock, takes no backend: the next
// lock reads it. A build alone that pins nothing with == is an error: it
// needs no venv of its own.
func (p *Plan) AloneGroups(ctx context.Context, up *Upstream, lock []byte) ([]Group, error) {
	var locked map[string]Locked
	if lock != nil {
		var err error
		if locked, err = ReadLock(lock); err != nil {
			return nil, err
		}
	}
	groups := make([]Group, len(p.Sources.Alone))
	errs := make([]error, len(p.Sources.Alone))
	each(len(p.Sources.Alone), func(i int) {
		a := p.Sources.Alone[i]
		name := Normalize(a.Name)
		groups[i] = Group{Name: "build-" + name, Reason: fmt.Sprintf("%s builds alone, with what its source release's [build-system] pins with ==: %s", name, a.Reason)}
		var found []Locked
		for _, l := range locked {
			if l.Name == name {
				found = append(found, l)
			}
		}
		switch {
		case len(found) == 0:
			return
		case len(found) > 1:
			errs[i] = fmt.Errorf("%s: alone %s: %s must hold one source release of it, and holds %d releases", SourcesPath, a.Name, LockPath, len(found))
			return
		case found[0].Sdist == nil:
			errs[i] = fmt.Errorf("%s: alone %s: %s must hold one source release of it, and holds none", SourcesPath, a.Name, LockPath)
			return
		}
		s, err := p.sdist(ctx, up, *found[0].Sdist)
		if err != nil {
			errs[i] = err
			return
		}
		groups[i].Requires, errs[i] = exactRequires(s.Project, found[0].Sdist.URL)
	})
	for i := range p.tagged {
		groups = append(groups, p.tagged[i].group)
	}
	return groups, errors.Join(errs...)
}

// exactRequires returns the entries of project's [build-system] requires
// that pin a version with ==, normalised; where names project. One that
// pins none is an error: its build needs no venv of its own.
func exactRequires(project []byte, where string) ([]string, error) {
	var pr struct {
		BuildSystem struct {
			Requires []string `toml:"requires"`
		} `toml:"build-system"`
	}
	if _, err := toml.Decode(string(project), &pr); err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	var out []string
	for _, r := range pr.BuildSystem.Requires {
		n, err := NormalizeRequirement(r)
		if err != nil {
			return nil, fmt.Errorf("%s: [build-system] requires: %w", where, err)
		}
		if m := requirementLine.FindStringSubmatch(n); strings.HasPrefix(m[3], "==") && !strings.Contains(m[3], ",") {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: its [build-system] pins no backend with ==, so its build needs no venv of its own: take it out of %s's alone or tagged", where, SourcesPath)
	}
	return out, nil
}

// Settle has uv lock the project, starting from lock, the uv.lock there is
// now, nil for none, and keeping every version it allows, with the groups
// alone and the group build, which b gives, read from lock; then reads
// them from the new lock, and locks again, until they stay: the lock
// picks the source releases, they give the groups' bounds, and the bounds
// hold the lock. It returns pyproject.toml, uv.lock and the groups alone.
// In check, it locks nothing: it returns pyproject.toml with the groups
// lock gives, and lock.
func (p *Plan) Settle(ctx context.Context, up *Upstream, b *Backends, lock []byte, check bool) (pyproject, out []byte, alone []Group, err error) {
	if alone, err = p.AloneGroups(ctx, up, lock); err != nil {
		return nil, nil, nil, err
	}
	if pyproject, err = p.pyproject(alone); err != nil {
		return nil, nil, nil, err
	}
	if p.Project.Build, err = b.For(ctx, pyproject, lock); err != nil {
		return nil, nil, nil, err
	}
	if pyproject, err = p.pyproject(alone); err != nil || check {
		return pyproject, lock, alone, err
	}
	var moved []string
	for range maxLocks {
		if lock, err = Lock(ctx, up, pyproject, lock); err != nil {
			return nil, nil, nil, err
		}
		next, groupErr := p.AloneGroups(ctx, up, lock)
		if groupErr != nil {
			return nil, nil, nil, groupErr
		}
		build, buildErr := b.For(ctx, pyproject, lock)
		if buildErr != nil {
			return nil, nil, nil, buildErr
		}
		moved = moved[:0]
		for i, g := range next {
			if !slices.Equal(g.Requires, alone[i].Requires) {
				moved = append(moved, g.Name)
			}
		}
		if !slices.Equal(build, p.Project.Build) {
			moved = append(moved, BuildGroup)
		}
		if len(moved) == 0 {
			return pyproject, lock, alone, nil
		}
		alone, p.Project.Build = next, build
		if pyproject, err = p.pyproject(alone); err != nil {
			return nil, nil, nil, err
		}
	}
	return nil, nil, nil, fmt.Errorf("the groups did not settle after %d locks: each lock moved a package whose build then asked for other backends, last in %s", maxLocks, strings.Join(moved, ", "))
}

// Finish returns every file that follows from pyproject and lock, the
// uv.lock it resolves to, nil in check when there is none, with the
// groups alone given, by its path: pyproject.toml and uv.lock themselves;
// the Containerfile, with its checksums and IMAGE_PAIR filled in, and, in
// the PYTHON_FROM_SOURCE model, its ARG PYTHON_FROM_SOURCE; ty.toml and
// ruff.toml, each when root has one, with its Python the Containerfile's;
// when root has build/licences.json, the table, the Containerfile with
// its LICENSES label, and, with [licences] frozen, sbom/frozen.json, as
// Licences writes them; and, when root has python/renovate-bounds.json,
// the caps the venv's packages put on pyproject.toml's; and notes for the
// person running it. The licences and the caps read the metadata of each
// package the venv installs: its source release's, when the image builds
// it, checked by its sha256 and never run, else its wheel's. With no
// uv.lock, what follows from it is left as it is.
func (p *Plan) Finish(ctx context.Context, up *Upstream, root *os.Root, pyproject, lock []byte, alone []Group) (files map[string][]byte, notes []string, err error) {
	files = map[string][]byte{PyprojectPath: pyproject, LockPath: lock, ContainerfilePath: p.Containerfile}
	notes = slices.Clone(p.Notes)
	for _, c := range []struct {
		path string
		set  func([]byte, string) ([]byte, error)
	}{{TyPath, TyConfig}, {RuffPath, RuffConfig}} {
		data, readErr := optional(root, c.path)
		switch {
		case readErr != nil:
			return nil, nil, readErr
		case data != nil:
			if files[c.path], err = c.set(data, p.Args.PythonVersion); err != nil {
				return nil, nil, err
			}
		}
	}
	table, err := optional(root, LicencesPath)
	if err != nil {
		return nil, nil, err
	}
	bounds, err := optional(root, BoundsPath)
	if err != nil || (table == nil && bounds == nil && !p.Sources.FromSource) || lock == nil {
		return files, notes, err
	}
	runtime, err := p.exported(ctx, up, pyproject, lock, "--no-dev")
	if err != nil {
		return nil, nil, err
	}
	built, err := p.fromSource(ctx, up, runtime)
	if err != nil {
		return nil, nil, err
	}
	if p.Sources.FromSource {
		names := make([]string, 0, len(built))
		for _, l := range built {
			names = append(names, l.Name)
		}
		if files[ContainerfilePath], err = SetArg(files[ContainerfilePath], FromSourceArg, strings.Join(names, ",")); err != nil {
			return nil, nil, err
		}
	}
	if table == nil && bounds == nil {
		return files, notes, nil
	}
	venv, err := p.venvMetadata(ctx, up, runtime, built)
	if err != nil {
		return nil, nil, err
	}
	if table != nil {
		var licenceNotes []string
		var crates []Crate
		if crates, err = p.shippedCrates(ctx, up, built); err != nil {
			return nil, nil, err
		}
		if licenceNotes, err = p.licences(ctx, up, table, slices.Concat(venv, p.taggedMetas()), crates, files); err != nil {
			return nil, nil, err
		}
		notes = append(notes, licenceNotes...)
	}
	if bounds != nil {
		if files[BoundsPath], err = p.bounds(lock, runtime, venv, alone); err != nil {
			return nil, nil, err
		}
	}
	return files, notes, nil
}

// optional returns the file at path in root, or nil when there is none.
func optional(root *os.Root, path string) ([]byte, error) {
	data, err := root.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// licences adds to files build/licences.json, the Containerfile with its
// LICENSES label, and, with [licences] frozen, sbom/frozen.json, as
// Licences writes them from table, venv, the metadata of the venv's
// packages, and returns its notes.
func (p *Plan) licences(ctx context.Context, up *Upstream, table []byte, venv []Metadata, crates []Crate, files map[string][]byte) ([]string, error) {
	var frozen []Metadata
	if p.Sources.Licences.Frozen != "" {
		var err error
		if frozen, err = p.frozenMetas(ctx, up); err != nil {
			return nil, err
		}
	}
	out, label, frozenOut, notes, err := Licences(table, venv, frozen, crates)
	if err != nil {
		return nil, err
	}
	if files[ContainerfilePath], err = SetArg(files[ContainerfilePath], LicencesArg, `"`+label+`"`); err != nil {
		return nil, err
	}
	files[LicencesPath] = out
	if p.Sources.Licences.Frozen != "" {
		files[FrozenPath] = frozenOut
	}
	return notes, nil
}

// bounds returns python/renovate-bounds.json: the range each tagged
// package's tags are held to; the backends the group build and a group
// alone both take, which twice names; and the caps the Requires-Dist of
// the venv's packages, venv[i] being runtime[i]'s, put on
// pyproject.toml's packages, the ones Renovate's pep621 manager proposes
// updates of, the groups alone's among them.
func (p *Plan) bounds(lock []byte, runtime []Locked, venv []Metadata, alone []Group) ([]byte, error) {
	extras, err := LockExtras(lock)
	if err != nil {
		return nil, err
	}
	askers := make([]Asker, len(runtime))
	for i, l := range runtime {
		askers[i] = Asker{Name: l.Name, Version: l.Version, Requires: venv[i].Requires, Extras: extras[l.Name]}
	}
	caps, err := Caps(askers, DistEnvs(p.Args.PythonFullVersion))
	if err != nil {
		return nil, err
	}
	direct := map[string]bool{}
	for _, r := range slices.Concat(p.Project.Dependencies, p.Project.Build) {
		direct[Normalize(requirementName(r))] = true
	}
	for _, g := range alone {
		for _, r := range g.Requires {
			direct[Normalize(requirementName(r))] = true
		}
	}
	maps.DeleteFunc(caps, func(n string, _ Cap) bool { return !direct[n] })
	var b bytes.Buffer
	if writeErr := WriteBounds(&b, p.Project.Command, p.tags(), p.twice(alone), caps); writeErr != nil {
		return nil, writeErr
	}
	return b.Bytes(), nil
}

// twice returns, by their normalised names in the group build's order,
// the backends the group build takes that a group of alone pins too, at
// another version, so uv.lock holds each twice.
func (p *Plan) twice(alone []Group) []string {
	var out []string
	for _, b := range p.Project.Build {
		name := Normalize(requirementName(b))
		for _, g := range alone {
			if slices.ContainsFunc(g.Requires, func(r string) bool { return Normalize(requirementName(r)) == name }) && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// exported returns the releases of lock that uv export gives with args,
// in name order: with --no-dev, those the app's venv installs, the
// project's dependencies with no group. Each line's marker is judged for
// the image's Python on each architecture, which must give the same set,
// since the image takes one lock for both.
func (p *Plan) exported(ctx context.Context, up *Upstream, pyproject, lock []byte, args ...string) ([]Locked, error) {
	locked, err := ReadLock(lock)
	if err != nil {
		return nil, err
	}
	exported, err := Export(ctx, up, pyproject, lock, args...)
	if err != nil {
		return nil, err
	}
	envs := DistEnvs(p.Args.PythonFullVersion)
	sets := make([][]string, len(envs))
	for line := range strings.Lines(string(exported)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		req, marker, _ := strings.Cut(line, ";")
		name, version, ok := strings.Cut(strings.TrimSpace(req), "==")
		if !ok {
			return nil, fmt.Errorf("uv export wrote %q, which pins no version", line)
		}
		for i, env := range envs {
			in := true
			if m := strings.TrimSpace(marker); m != "" {
				if in, err = EvalMarker(m, env); err != nil {
					return nil, fmt.Errorf("uv export: %s: %w", name, err)
				}
			}
			if in {
				sets[i] = append(sets[i], lockKey(name, version))
			}
		}
	}
	for i := range sets {
		slices.Sort(sets[i])
		if !slices.Equal(sets[i], sets[0]) {
			return nil, fmt.Errorf("the app's packages differ between %s and %s: %s on one, %s on the other; the image takes one lock for both",
				envs[0].Dist.PlatformMachine, envs[i].Dist.PlatformMachine, strings.Join(sets[0], " "), strings.Join(sets[i], " "))
		}
	}
	out := make([]Locked, 0, len(sets[0]))
	for _, k := range sets[0] {
		l, ok := locked[k]
		if !ok {
			return nil, fmt.Errorf("uv export names %s, which %s does not hold from a package index", k, LockPath)
		}
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b Locked) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// fromSource returns the packages of runtime the image builds from their
// source releases, in runtime's order. By the pure-wheel rule, those are
// the ones with no pure wheel; in the PYTHON_FROM_SOURCE model, those with
// C or Rust code, as Compiled says, but those python/sources.toml's wheels
// names. One with no source release to build is an error, and so is a
// package of alone that the image does not build from source.
func (p *Plan) fromSource(ctx context.Context, up *Upstream, runtime []Locked) ([]Locked, error) {
	var out []Locked
	var errs []error
	if p.Sources.FromSource {
		compiled, err := p.compiledOf(ctx, up, runtime)
		if err != nil {
			return nil, err
		}
		out, errs = p.formats(runtime, compiled)
	} else {
		for _, l := range runtime {
			switch {
			case l.PureWheel():
			case l.Sdist == nil:
				errs = append(errs, fmt.Errorf("%s %s has neither a pure wheel nor a source release in %s, so the build has nothing to take", l.Name, l.Version, LockPath))
			default:
				out = append(out, l)
			}
		}
	}
	for _, a := range p.Sources.Alone {
		if !slices.ContainsFunc(out, func(l Locked) bool { return l.Name == Normalize(a.Name) }) {
			errs = append(errs, fmt.Errorf("%s: alone %s: the image does not build it from source, so it needs no build of its own: take it out", SourcesPath, a.Name))
		}
	}
	return out, errors.Join(errs...)
}

// formats returns the packages of runtime the image builds from their
// source releases, in runtime's order, and the mistakes it finds: each
// compiled names, but those sources.toml's wheels names. A package of
// wheels must be in runtime, have compiled wheels, and one for each
// architecture; and a package built from source must have a source
// release.
func (p *Plan) formats(runtime []Locked, compiled map[string]bool) ([]Locked, []error) {
	byName := map[string]Locked{}
	for _, l := range runtime {
		byName[l.Name] = l
	}
	var errs []error
	wheels := map[string]bool{}
	python := strings.ReplaceAll(p.Args.PythonVersion, ".", "")
	for _, w := range p.Sources.Wheels {
		n := Normalize(w.Name)
		wheels[n] = true
		l, ok := byName[n]
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("%s: wheels %s: the app's packages no longer hold it: take it out", SourcesPath, w.Name))
			continue
		case !compiled[l.Name]:
			errs = append(errs, fmt.Errorf("%s: wheels %s: %s %s ships no compiled wheel, so the build takes its pure wheel anyway: take it out", SourcesPath, w.Name, l.Name, l.Version))
			continue
		}
		for _, arch := range arches {
			if _, found := l.CompiledWheelFor(python, arch); !found {
				errs = append(errs, fmt.Errorf("%s: wheels %s: %s %s has no manylinux wheel for CPython %s on %s that needs glibc 2.%d or older",
					SourcesPath, w.Name, l.Name, l.Version, p.Args.PythonVersion, arch, maxGlibc))
			}
		}
	}
	var out []Locked
	for _, l := range runtime {
		if !compiled[l.Name] || wheels[l.Name] {
			continue
		}
		if l.Sdist == nil {
			errs = append(errs, fmt.Errorf("%s %s has compiled wheels and no source release to build: name it in %s's wheels, with the reason, to take its wheels", l.Name, l.Version, SourcesPath))
			continue
		}
		out = append(out, l)
	}
	return out, errs
}

// compiledOf returns Compiled's answer for runtime, asking PyPI of each
// release once, however many locks it is asked of.
func (p *Plan) compiledOf(ctx context.Context, up *Upstream, runtime []Locked) (map[string]bool, error) {
	var ask []Locked
	p.mu.Lock()
	for _, l := range runtime {
		if _, ok := p.compiled[lockKey(l.Name, l.Version)]; !ok {
			ask = append(ask, l)
		}
	}
	p.mu.Unlock()
	answers, err := Compiled(ctx, up, ask)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.compiled == nil {
		p.compiled = map[string]bool{}
	}
	for _, l := range ask {
		p.compiled[lockKey(l.Name, l.Version)] = answers[l.Name]
	}
	for _, l := range runtime {
		out[l.Name] = p.compiled[lockKey(l.Name, l.Version)]
	}
	return out, nil
}

// Compiled returns, by name, which packages of runtime have C or Rust
// code: those with a compiled wheel or no wheel in uv.lock, and those
// whose release on PyPI ships a compiled wheel for any Python or
// platform. uv.lock holds only the wheels the image's Python can take, so
// a release with compiled wheels for older Pythons alone, and a pure one
// beside them, as frozenlist 1.8.0, reads as pure there; its source
// release still builds its C code.
func Compiled(ctx context.Context, up *Upstream, runtime []Locked) (map[string]bool, error) {
	compiled := make([]bool, len(runtime))
	errs := make([]error, len(runtime))
	each(len(runtime), func(i int) {
		l := runtime[i]
		if !l.Pure() {
			compiled[i] = true
			return
		}
		if l.Sdist == nil {
			return
		}
		u := up.release(l.Name, l.Version)
		body, err := up.get(ctx, u)
		if err != nil {
			errs[i] = err
			return
		}
		var rel struct {
			URLs []struct {
				Filename string `json:"filename"`
			} `json:"urls"`
		}
		if err = json.Unmarshal(body, &rel); err != nil {
			errs[i] = fmt.Errorf("%s: PyPI's answer is no release: %w", u, err)
			return
		}
		for _, f := range rel.URLs {
			if _, _, platform := wheelTags(f.Filename); strings.HasSuffix(f.Filename, ".whl") && platform != "any" {
				compiled[i] = true
			}
		}
	})
	out := map[string]bool{}
	for i, l := range runtime {
		out[l.Name] = compiled[i]
	}
	return out, errors.Join(errs...)
}

// each runs f for 0 to n-1, fetchers at once.
func each(n int, f func(i int)) {
	slots := make(chan struct{}, fetchers)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			f(i)
		})
	}
	wg.Wait()
}

// leaveOut returns deps without each requirement for a package out names.
// A name that no requirement in deps has is an error, so one upstream has
// dropped is not kept for nothing.
func leaveOut(deps []string, out []Named) ([]string, error) {
	var errs []error
	for _, l := range out {
		name := Normalize(l.Name)
		n := len(deps)
		deps = slices.DeleteFunc(deps, func(r string) bool { return Normalize(requirementName(r)) == name })
		if len(deps) == n {
			errs = append(errs, fmt.Errorf("%s leaves out %s, which upstream's requirements do not name: remove it", SourcesPath, l.Name))
		}
	}
	return deps, errors.Join(errs...)
}

// requirementName is the package a normalised requirement names.
func requirementName(r string) string {
	return requirementLine.FindStringSubmatch(r)[1]
}

// requirements fetches the requirements file at u, which must be https at
// a full commit, and each one its -r lines name, relative to it, and
// returns their requirements, in order.
func (up *Upstream) requirements(ctx context.Context, u string) ([]string, error) {
	var out, seen []string
	queue := []string{u}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if slices.Contains(seen, cur) {
			continue
		}
		if seen = append(seen, cur); len(seen) > maxIncludes {
			return nil, fmt.Errorf("%s: its -r lines reach more than %d files", u, maxIncludes)
		}
		if err := pinned(cur); err != nil {
			return nil, err
		}
		text, err := up.get(ctx, cur)
		if err != nil {
			return nil, err
		}
		reqs, includes, err := ParseRequirements(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cur, err)
		}
		out = append(out, reqs...)
		base, err := url.Parse(cur)
		if err != nil {
			return nil, err
		}
		for _, inc := range includes {
			ref, err := url.Parse(inc)
			if err != nil {
				return nil, fmt.Errorf("%s: -r %s: %w", cur, inc, err)
			}
			queue = append(queue, base.ResolveReference(ref).String())
		}
	}
	return out, nil
}

// pinned refuses u, an upstream file's URL, unless it is https at a full
// commit, so what it says moves only when the Containerfile's commit does.
func pinned(u string) error {
	switch {
	case !strings.HasPrefix(u, "https://"):
		return fmt.Errorf("%s names %s, which is not https", SourcesPath, u)
	case !pinnedByCommit.MatchString(u):
		return fmt.Errorf("%s names %s, at no full commit: name one by the Containerfile's ARG, as ${APP_COMMIT}", SourcesPath, u)
	}
	return nil
}

// upstreamFile returns raw, with the Containerfile's ARGs expanded, and
// the file there, which must be https at a full commit, fetching each URL
// once.
func (p *Plan) upstreamFile(ctx context.Context, up *Upstream, raw string) (u string, file []byte, err error) {
	if u, err = Expand(p.Containerfile, raw); err != nil {
		return "", nil, err
	}
	if cached, ok := p.fetched[u]; ok {
		return u, cached, nil
	}
	if pinErr := pinned(u); pinErr != nil {
		return "", nil, pinErr
	}
	if file, err = up.get(ctx, u); err != nil {
		return "", nil, err
	}
	if p.fetched == nil {
		p.fetched = map[string][]byte{}
	}
	p.fetched[u] = file
	return u, file, nil
}

// taggedPackage is what a tagged package's pyproject.toml and the file
// that asks its range say: what it requires, normalised; its group
// build-<name>; the range its tags are held to; and its metadata.
type taggedPackage struct {
	deps  []string
	group Group
	bound TagBound
	meta  Metadata
}

// dependencyRequirement is one requirement upstream installs beside its
// requirements, as a Dockerfile's pip or uv names it on a command line: a
// name and its specifier, bare or in quotes.
var dependencyRequirement = regexp.MustCompile(`(?m)(?:^|[\s"'])([A-Za-z0-9][A-Za-z0-9._-]*)((?:~=|==|!=|>=|<=|<|>)[^\s"'\;]+)`)

// UpstreamRange returns the one specifier file, such as upstream's
// Dockerfile, asks of name, a package it installs beside its
// requirements: "~=1.56.0" for playwright~=1.56.0. A file that asks
// nothing of name, or more than one thing, is an error: the tool would be
// guessing.
func UpstreamRange(file []byte, name string) (string, error) {
	var found []string
	for _, m := range dependencyRequirement.FindAllSubmatch(file, -1) {
		if Normalize(string(m[1])) == Normalize(name) && !slices.Contains(found, string(m[2])) {
			found = append(found, string(m[2]))
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("it must ask one version range of %s, and asks %d: %q", name, len(found), found)
	}
	return found[0], nil
}

// readTagged reads each of sources.toml's tagged packages: the range its
// range_url asks, which the version its version_arg gives must meet, and
// its pyproject.toml at the commit its commit_arg gives, which must say
// what it requires and what its [build-system] asks for, and pin one
// backend with == at least, since it builds in a venv of its own.
func (p *Plan) readTagged(ctx context.Context, up *Upstream) ([]taggedPackage, error) {
	out := make([]taggedPackage, 0, len(p.Sources.Tagged))
	for i := range p.Sources.Tagged {
		t := &p.Sources.Tagged[i]
		version, err := arg(p.Containerfile, t.VersionArg)
		if err != nil {
			return nil, fmt.Errorf("%s: tagged %s: %w", SourcesPath, t.Name, err)
		}
		if version == "" {
			return nil, fmt.Errorf("%s: tagged %s: the Containerfile's %s is empty, so nothing says which %s the image builds: "+
				"set it to a release in the range upstream asks", SourcesPath, t.Name, t.VersionArg, t.Name)
		}
		rangeURL, file, err := p.upstreamFile(ctx, up, t.RangeURL)
		if err != nil {
			return nil, fmt.Errorf("%s: tagged %s: %w", SourcesPath, t.Name, err)
		}
		spec, err := UpstreamRange(file, t.Name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rangeURL, err)
		}
		allowed, err := TagPattern(spec)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", rangeURL, err)
		}
		switch ok, sErr := Satisfies(version, spec); {
		case sErr != nil:
			return nil, fmt.Errorf("%s: tagged %s: %w", SourcesPath, t.Name, sErr)
		case !ok:
			return nil, fmt.Errorf("the Containerfile's %s gives %s %s, which %s does not install: it asks for %s%s",
				t.VersionArg, t.Name, version, rangeURL, t.Name, spec)
		}
		tp, err := p.taggedProject(ctx, up, t)
		if err != nil {
			return nil, err
		}
		tp.bound = TagBound{DepName: t.Repository, Package: t.Name, Spec: spec, Allowed: allowed}
		out = append(out, tp)
	}
	return out, nil
}

// taggedProject reads t's pyproject.toml, at the commit its commit_arg
// gives. One with no dependencies, or no [build-system] requires, is an
// error, never read as one that asks for nothing.
func (p *Plan) taggedProject(ctx context.Context, up *Upstream, t *Tagged) (taggedPackage, error) {
	where, text, err := p.upstreamFile(ctx, up, up.github()+"/"+t.Repository+"/${"+t.CommitArg+"}/"+PyprojectPath)
	if err != nil {
		return taggedPackage{}, fmt.Errorf("%s: tagged %s: %w", SourcesPath, t.Name, err)
	}
	var pr struct {
		Project struct {
			Dependencies *[]string `toml:"dependencies"`
		} `toml:"project"`
		BuildSystem struct {
			Requires *[]string `toml:"requires"`
		} `toml:"build-system"`
	}
	if _, err = toml.Decode(string(text), &pr); err != nil {
		return taggedPackage{}, fmt.Errorf("%s: %w", where, err)
	}
	if pr.Project.Dependencies == nil || pr.BuildSystem.Requires == nil {
		return taggedPackage{}, fmt.Errorf("%s holds no [project] dependencies or no [build-system] requires, so nothing says what %s needs", where, t.Name)
	}
	tp := taggedPackage{group: Group{Name: "build-" + Normalize(t.Name), Reason: t.Reason}}
	for _, d := range *pr.Project.Dependencies {
		r, reqErr := NormalizeRequirement(d)
		if reqErr != nil {
			return taggedPackage{}, fmt.Errorf("%s: %w", where, reqErr)
		}
		tp.deps = append(tp.deps, r)
	}
	if tp.group.Requires, err = exactRequires(text, where); err != nil {
		return taggedPackage{}, err
	}
	if tp.meta, err = ProjectMetadata(Normalize(t.Name), text); err != nil {
		return taggedPackage{}, fmt.Errorf("%s: %w", where, err)
	}
	return tp, nil
}

// tags returns the range each tagged package's tags are held to, in
// order.
func (p *Plan) tags() []TagBound {
	out := make([]TagBound, 0, len(p.tagged))
	for i := range p.tagged {
		out = append(out, p.tagged[i].bound)
	}
	return out
}

// taggedMetas returns each tagged package's metadata, in order.
func (p *Plan) taggedMetas() []Metadata {
	out := make([]Metadata, 0, len(p.tagged))
	for i := range p.tagged {
		out = append(out, p.tagged[i].meta)
	}
	return out
}

// inProject writes pyproject and lock, nil for none, into a directory of
// its own, runs f there, and removes it, so uv writes nothing in the
// repository.
func inProject(pyproject, lock []byte, f func(dir string) error) error {
	dir, err := os.MkdirTemp("", "divbast-pins-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }() // a temporary copy, nothing to lose
	if writeErr := os.WriteFile(filepath.Join(dir, PyprojectPath), pyproject, 0o600); writeErr != nil {
		return writeErr
	}
	if lock != nil {
		if writeErr := os.WriteFile(filepath.Join(dir, LockPath), lock, 0o600); writeErr != nil {
			return writeErr
		}
	}
	return f(dir)
}

// Lock resolves pyproject, the contents of pyproject.toml, with uv,
// starting from lock, the uv.lock there is now, nil for none, so that
// every version it allows stays. It returns the uv.lock uv writes, and
// writes nothing in the repository, so a set uv cannot resolve leaves
// every file as it was.
func Lock(ctx context.Context, up *Upstream, pyproject, lock []byte) ([]byte, error) {
	var out []byte
	err := inProject(pyproject, lock, func(dir string) error {
		if err := up.UV.Lock(ctx, dir); err != nil {
			return err
		}
		var err error
		out, err = os.ReadFile(filepath.Join(dir, LockPath)) //nolint:gosec // G304: the file uv just wrote in this function's own directory
		return err
	})
	return out, err
}

// Export runs uv export on pyproject and lock, with args, from the lock
// alone.
func Export(ctx context.Context, up *Upstream, pyproject, lock []byte, args ...string) ([]byte, error) {
	var out []byte
	err := inProject(pyproject, lock, func(dir string) error {
		var err error
		out, err = up.UV.Export(ctx, dir, args...)
		return err
	})
	return out, err
}

// CheckDrops fails if any of sources.toml's drops is no longer needed: it
// has uv lock pyproject.toml without their overrides, with the groups
// alone given, keeping lock's versions, and each dropped package must be
// in what uv resolves, so some package still requires it. A resolve that
// fails is an error too: it cannot say.
func (p *Plan) CheckDrops(ctx context.Context, up *Upstream, alone []Group, lock []byte) error {
	if len(p.Project.Drop) == 0 {
		return nil
	}
	pyproject, err := p.undropped(alone)
	if err != nil {
		return err
	}
	undropped, err := Lock(ctx, up, pyproject, lock)
	if err != nil {
		return fmt.Errorf("resolve without %s's drop, to see each is still needed: %w", SourcesPath, err)
	}
	var stale []string
	for _, n := range p.Project.Drop {
		if !bytes.Contains(undropped, []byte("[[package]]\nname = \""+n+"\"\n")) {
			stale = append(stale, n)
		}
	}
	if len(stale) > 0 {
		return fmt.Errorf("%s: drop %s is no longer needed: no package of the set requires it, so take it out", SourcesPath, strings.Join(stale, ", "))
	}
	return nil
}
