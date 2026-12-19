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

	"github.com/divbast/ci/internal/cirun"
)

// The files the tool reads and writes, by their paths in the directory it
// is given.
const (
	ContainerfilePath = "Containerfile"
	PyprojectPath     = "pyproject.toml"
	LockPath          = "uv.lock"
)

// maxIncludes bounds how many requirements files one source's -r lines
// may reach, so a loop of them ends.
const maxIncludes = 16

// fetchers bounds how many fetches each makes at once.
const fetchers = 8

// maxLocks bounds how many times Settle has uv lock the project.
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
	mu   sync.Mutex
	// sdists are the source releases read, by their sha256, so each is
	// fetched once, however often it is asked for.
	sdists map[string]Sdist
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
// and returns the Plan. It runs nothing and writes nothing.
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
// leave_out, then extra; build's backends; vendored's releases; and drop.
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

// pyproject returns pyproject.toml.
func (p *Plan) pyproject() ([]byte, error) {
	return Pyproject(&p.Project)
}

// undropped returns pyproject.toml without drop's overrides, which
// CheckDrops resolves.
func (p *Plan) undropped() ([]byte, error) {
	pr := p.Project
	pr.Drop = nil
	return Pyproject(&pr)
}

// Settle has uv lock the project, starting from lock, the uv.lock there is
// now, nil for none, and keeping every version it allows, with the group
// build b gives for lock; then reads the group build the new lock's
// source releases ask for, and locks again, until the group stays: the
// lock picks the source releases, they give the group's bounds, and the
// bounds hold the lock. It returns pyproject.toml, uv.lock and the groups
// alone, of which there are none: every build takes the group build. In
// check, it locks nothing: it returns pyproject.toml with the group lock
// gives, and lock.
func (p *Plan) Settle(ctx context.Context, up *Upstream, b *Backends, lock []byte, check bool) (pyproject, out []byte, alone []Group, err error) {
	if pyproject, err = p.pyproject(); err != nil {
		return nil, nil, nil, err
	}
	if p.Project.Build, err = b.For(ctx, pyproject, lock); err != nil {
		return nil, nil, nil, err
	}
	if pyproject, err = p.pyproject(); err != nil || check {
		return pyproject, lock, nil, err
	}
	for range maxLocks {
		if lock, err = Lock(ctx, up, pyproject, lock); err != nil {
			return nil, nil, nil, err
		}
		build, buildErr := b.For(ctx, pyproject, lock)
		if buildErr != nil {
			return nil, nil, nil, buildErr
		}
		if slices.Equal(build, p.Project.Build) {
			return pyproject, lock, nil, nil
		}
		p.Project.Build = build
		if pyproject, err = p.pyproject(); err != nil {
			return nil, nil, nil, err
		}
	}
	return nil, nil, nil, fmt.Errorf("the group %s did not settle after %d locks: each lock moved a source release whose [build-system] then asked for other backends, last %s",
		BuildGroup, maxLocks, strings.Join(p.Project.Build, ", "))
}

// Finish returns every file that follows from pyproject and lock, the
// uv.lock it resolves to, nil in check when there is none, by its path:
// pyproject.toml and uv.lock themselves; the Containerfile, with its
// checksums and IMAGE_PAIR filled in; ty.toml, when root has one, with
// its python-version the Containerfile's Python; when root has
// build/licences.json, the table, the Containerfile with its LICENSES
// label, and, with [licences] frozen, sbom/frozen.json, as Licences writes
// them; and, when root has python/renovate-bounds.json, the caps the
// venv's packages put on pyproject.toml's; and notes for the person
// running it. The licences and the caps read the metadata of each package
// the venv installs: its source release's, when the image builds it,
// checked by its sha256 and never run, else its pure wheel's. With no
// uv.lock, they are left as they are. Every build takes the group build,
// so alone is empty.
func (p *Plan) Finish(ctx context.Context, up *Upstream, root *os.Root, pyproject, lock []byte, _ []Group) (files map[string][]byte, notes []string, err error) {
	files = map[string][]byte{PyprojectPath: pyproject, LockPath: lock, ContainerfilePath: p.Containerfile}
	notes = slices.Clone(p.Notes)
	ty, err := optional(root, TyPath)
	switch {
	case err != nil:
		return nil, nil, err
	case ty != nil:
		if files[TyPath], err = TyConfig(ty, p.Args.PythonVersion); err != nil {
			return nil, nil, err
		}
	}
	table, err := optional(root, LicencesPath)
	if err != nil {
		return nil, nil, err
	}
	bounds, err := optional(root, BoundsPath)
	if err != nil || (table == nil && bounds == nil) || lock == nil {
		return files, notes, err
	}
	runtime, err := p.exported(ctx, up, pyproject, lock, "--no-dev")
	if err != nil {
		return nil, nil, err
	}
	venv, err := p.venvMetadata(ctx, up, runtime)
	if err != nil {
		return nil, nil, err
	}
	if table != nil {
		var licenceNotes []string
		if licenceNotes, err = p.licences(ctx, up, table, venv, files); err != nil {
			return nil, nil, err
		}
		notes = append(notes, licenceNotes...)
	}
	if bounds != nil {
		if files[BoundsPath], err = p.bounds(lock, runtime, venv); err != nil {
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
// Licences writes them from table and venv, the metadata of the venv's
// packages, and returns its notes.
func (p *Plan) licences(ctx context.Context, up *Upstream, table []byte, venv []Metadata, files map[string][]byte) ([]string, error) {
	var frozen []Metadata
	if p.Sources.Licences.Frozen != "" {
		var err error
		if frozen, err = p.frozenMetas(ctx, up); err != nil {
			return nil, err
		}
	}
	out, label, frozenOut, notes, err := Licences(table, venv, frozen)
	if err != nil {
		return nil, err
	}
	if files[ContainerfilePath], err = SetArg(p.Containerfile, LicencesArg, `"`+label+`"`); err != nil {
		return nil, err
	}
	files[LicencesPath] = out
	if p.Sources.Licences.Frozen != "" {
		files[FrozenPath] = frozenOut
	}
	return notes, nil
}

// bounds returns python/renovate-bounds.json: the caps the Requires-Dist
// of the venv's packages, venv[i] being runtime[i]'s, put on
// pyproject.toml's packages, the ones Renovate's pep621 manager proposes
// updates of.
func (p *Plan) bounds(lock []byte, runtime []Locked, venv []Metadata) ([]byte, error) {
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
	maps.DeleteFunc(caps, func(n string, _ Cap) bool { return !direct[n] })
	var b bytes.Buffer
	if writeErr := WriteBounds(&b, p.Project.Command, nil, nil, caps); writeErr != nil {
		return nil, writeErr
	}
	return b.Bytes(), nil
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
		switch {
		case !strings.HasPrefix(cur, "https://"):
			return nil, fmt.Errorf("%s names %s, which is not https", SourcesPath, cur)
		case !pinnedByCommit.MatchString(cur):
			return nil, fmt.Errorf("%s names %s, at no full commit: name one by the Containerfile's ARG, as ${APP_COMMIT}", SourcesPath, cur)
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
// has uv lock pyproject.toml without their overrides, keeping lock's
// versions, and each dropped package must be in what uv resolves, so some
// package still requires it. A resolve that fails is an error too: it
// cannot say. Every build takes the group build, so alone is empty.
func (p *Plan) CheckDrops(ctx context.Context, up *Upstream, _ []Group, lock []byte) error {
	if len(p.Project.Drop) == 0 {
		return nil
	}
	pyproject, err := p.undropped()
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
