// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"archive/tar"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
)

// CratesBase is where crates.io serves each crate's .crate archive.
const CratesBase = "https://static.crates.io/crates"

// CratesBudget caps how long reading one release's crates from
// crates.io may take, so that a host that never answers fails the run
// in minutes, inside Renovate's limit on a post-upgrade task, rather than
// after each crate's tries.
const CratesBudget = 3 * time.Minute

// maxManifest bounds a Cargo.toml or Cargo.lock this tool reads.
const maxManifest = 4 << 20

// CratesIO reads crates' Cargo.toml from crates.io's archives, each one
// once.
type CratesIO struct {
	// Base is where the archives are, CratesBase.
	Base string

	mu    sync.Mutex
	cache map[string][]byte
}

// Crate is a crate a build compiles in: its name, its version, and the
// licence its Cargo.toml declares, with the old slash form of OR read as
// OR, as the SBOM maturin writes gives it.
type Crate struct {
	Name, Version, Licence string
}

// Maturin reports whether project, a pyproject.toml, has maturin build
// its release, which then writes an SBOM of the crates it compiles in:
// maturin is its build-backend, or its [build-system] requires maturin,
// as litellm's does for the backend of its own that runs maturin.
func Maturin(project []byte) (bool, error) {
	var p struct {
		BuildSystem struct {
			Requires     []string `toml:"requires"`
			BuildBackend string   `toml:"build-backend"`
		} `toml:"build-system"`
	}
	if err := toml.Unmarshal(project, &p); err != nil {
		return false, fmt.Errorf("pyproject.toml: %w", err)
	}
	if p.BuildSystem.BuildBackend == "maturin" {
		return true, nil
	}
	for _, r := range p.BuildSystem.Requires {
		if name, _, _, err := ParseRequiresDist(r); err == nil && Normalize(name) == "maturin" {
			return true, nil
		}
	}
	return false, nil
}

// Manifest returns the Cargo.toml of crate name at version, from its
// archive on crates.io, read only as far as that file, with up's client
// and attempts.
func (c *CratesIO) Manifest(ctx context.Context, up *Upstream, name, version string) ([]byte, error) {
	key := name + "-" + version
	c.mu.Lock()
	text, ok := c.cache[key]
	c.mu.Unlock()
	if ok {
		return text, nil
	}
	u := c.Base + "/" + name + "/" + key + ".crate"
	err := up.attempt(ctx, func() (retry bool, err error) {
		text, retry, err = manifestOnce(ctx, up.Client, u, key+"/Cargo.toml")
		return retry, err
	})
	if err != nil {
		return nil, fmt.Errorf("%s %s from crates.io at %s: %w", name, version, c.Base, errors.Join(err, context.Cause(ctx)))
	}
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string][]byte{}
	}
	c.cache[key] = text
	c.mu.Unlock()
	return text, nil
}

// manifestOnce fetches the archive at u and reads it as far as want.
func manifestOnce(ctx context.Context, client *http.Client, u, want string) (text []byte, retry bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("fetch %s: %w", u, err)
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests, fmt.Errorf("fetch %s: %s", u, resp.Status)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, true, fmt.Errorf("%s: %w", u, err)
	}
	tr := tar.NewReader(gz)
	for {
		h, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			return nil, false, fmt.Errorf("%s holds no %s", u, want)
		}
		if nextErr != nil {
			return nil, true, fmt.Errorf("%s: %w", u, nextErr)
		}
		if path.Clean(h.Name) != want {
			continue
		}
		text, err = io.ReadAll(io.LimitReader(tr, maxManifest+1))
		if err == nil && len(text) > maxManifest {
			return nil, false, fmt.Errorf("%s's %s is more than %d bytes", u, want, maxManifest)
		}
		return text, err != nil, err
	}
}

// lockPackage is a [[package]] of a Cargo.lock.
type lockPackage struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Source       string   `toml:"source"`
	Dependencies []string `toml:"dependencies"`
}

func (p *lockPackage) key() string { return p.Name + " " + p.Version }

// table is a TOML table, as the TOML reader reads one into a map.
type table = map[string]any

// dep is one dependency a Cargo.toml declares, as Cargo reads it.
type dep struct {
	key, pkg, req string
	kind          string
	optional      bool
	defaults      bool
	features      []string
}

// crateBuild is what resolving one release's crates reads and keeps.
type crateBuild struct {
	what      string
	packages  map[string]*lockPackage
	byName    map[string][]*lockPackage
	manifests map[string]table
	// workspaces are each path crate's workspace root's Cargo.toml, nil
	// for one in none, and members the lock's workspace's own crates,
	// whose dev-dependencies the lock holds
	workspaces map[string]table
	members    map[string]bool
	features   map[string]map[string]bool
	defaults   map[string]bool
	edges      map[string]map[string]string
	work       []*lockPackage
	errs       []error
}

// ShippedCrates returns the crates that maturin compiles into the wheel
// of s, a source release of the package what, as the SBOM it writes beside
// the wheel lists them, sorted by name and version. It reads them as
// Cargo's resolver, which that SBOM follows, does:
//   - the extension's crate is the package of the Cargo.toml [tool.maturin]
//     manifest-path names, Cargo.toml by default, with the features it
//     names and its defaults unless no-default-features is set;
//   - each dependency is the package the release's Cargo.lock, the one
//     nearest its top, as the build reads it, names;
//   - features unify across every crate of the lock's workspace, with
//     each one's dev-dependencies, on every target; a weak feature,
//     dep?/f, turns dep on;
//   - the crates shipped are those the extension's crate reaches by
//     normal and build dependencies, never dev ones, and not itself.
//
// A release maturin does not build ships none. One with no Cargo.lock, a
// crate with no licence, a dependency no locked package meets once, or
// all-features, which this tool does not read, is an error.
func ShippedCrates(ctx context.Context, up *Upstream, what string, s Sdist) ([]Crate, error) {
	maturin, err := Maturin(s.Project)
	if err != nil || !maturin {
		return nil, wrap(what, err)
	}
	var p struct {
		Tool struct {
			Maturin struct {
				ManifestPath      string   `toml:"manifest-path"`
				Features          []string `toml:"features"`
				NoDefaultFeatures bool     `toml:"no-default-features"`
				AllFeatures       bool     `toml:"all-features"`
			} `toml:"maturin"`
		} `toml:"tool"`
	}
	if err = toml.Unmarshal(s.Project, &p); err != nil {
		return nil, fmt.Errorf("%s's pyproject.toml: %w", what, err)
	}
	m := p.Tool.Maturin
	if m.AllFeatures {
		return nil, fmt.Errorf("%s's [tool.maturin] sets all-features, which this tool does not read", what)
	}
	manifestPath := path.Clean(cmp.Or(m.ManifestPath, "Cargo.toml"))
	b := &crateBuild{
		what: what, packages: map[string]*lockPackage{}, byName: map[string][]*lockPackage{},
		manifests: map[string]table{}, workspaces: map[string]table{}, members: map[string]bool{}, features: map[string]map[string]bool{},
		defaults: map[string]bool{}, edges: map[string]map[string]string{},
	}
	lockDir, err := b.readLock(s)
	if err != nil {
		return nil, err
	}
	root, err := b.readPaths(s, manifestPath, lockDir)
	if err != nil {
		return nil, err
	}
	if err := b.readRegistry(ctx, up); err != nil {
		return nil, err
	}
	for key, pkg := range b.packages {
		if b.members[key] && pkg != root {
			b.enable(pkg, nil, true)
		}
	}
	b.enable(root, m.Features, !m.NoDefaultFeatures)
	for len(b.work) > 0 {
		pkg := b.work[len(b.work)-1]
		b.work = b.work[:len(b.work)-1]
		b.resolve(pkg)
	}
	if err := errors.Join(b.errs...); err != nil {
		return nil, err
	}
	return b.shipped(root)
}

// readLock reads the Cargo.lock nearest the release's top, as the
// Containerfile's fetch stage picks it: at most two folders below. It
// returns the lock's folder, its workspace's root.
func (b *crateBuild) readLock(s Sdist) (string, error) {
	var locks []string
	for name := range s.Files {
		if path.Base(name) == "Cargo.lock" && strings.Count(name, "/") <= 2 {
			locks = append(locks, name)
		}
	}
	if len(locks) == 0 {
		return "", fmt.Errorf("%s's source release holds no Cargo.lock to hold its crates to", b.what)
	}
	slices.SortFunc(locks, func(x, y string) int {
		return cmp.Or(cmp.Compare(strings.Count(x, "/"), strings.Count(y, "/")), cmp.Compare(x, y))
	})
	var lock struct {
		Package []*lockPackage `toml:"package"`
	}
	if err := toml.Unmarshal(s.Files[locks[0]], &lock); err != nil {
		return "", fmt.Errorf("%s's %s: %w", b.what, locks[0], err)
	}
	for _, pkg := range lock.Package {
		b.packages[pkg.key()] = pkg
		b.byName[pkg.Name] = append(b.byName[pkg.Name], pkg)
	}
	return path.Dir(locks[0]), nil
}

// readPaths reads the Cargo.toml of each of the release's own crates, the
// lock's packages with no source, marks those of the workspace at
// lockDir, or the crate there when there is no workspace, as its members,
// and returns the extension's.
func (b *crateBuild) readPaths(s Sdist, manifestPath, lockDir string) (*lockPackage, error) {
	parsed := map[string]table{}
	for name, text := range s.Files {
		if path.Base(name) != "Cargo.toml" {
			continue
		}
		var t table
		if err := toml.Unmarshal(text, &t); err != nil {
			return nil, fmt.Errorf("%s's %s: %w", b.what, name, err)
		}
		parsed[name] = t
	}
	if parsed[manifestPath] == nil {
		return nil, fmt.Errorf("%s's source release holds no %s, the Cargo.toml [tool.maturin] builds", b.what, manifestPath)
	}
	var root *lockPackage
	for name, t := range parsed {
		pkg, ok := t["package"].(table)
		if !ok {
			continue
		}
		ws, wsDir := workspaceOf(parsed, name)
		version, _ := inherited(pkg, ws, "version").(string)
		crate, _ := pkg["name"].(string)
		key := crate + " " + cmp.Or(version, "0.0.0")
		if locked, ok := b.packages[key]; ok && locked.Source == "" {
			b.manifests[key], b.workspaces[key] = t, ws
			b.members[key] = wsDir == lockDir || (ws == nil && path.Dir(name) == lockDir)
			if name == manifestPath {
				root = locked
			}
		}
	}
	if root == nil {
		return nil, fmt.Errorf("%s's Cargo.lock holds no package of %s's crate", b.what, manifestPath)
	}
	var errs []error
	for key, pkg := range b.packages {
		if pkg.Source == "" && b.manifests[key] == nil {
			errs = append(errs, fmt.Errorf("%s's source release holds no Cargo.toml of %s, which its Cargo.lock names", b.what, key))
		}
	}
	return root, errors.Join(errs...)
}

// workspaceOf returns the workspace root's Cargo.toml of the crate whose
// Cargo.toml is at name, and its folder: the nearest one at or above it
// with a [workspace], or nil.
func workspaceOf(parsed map[string]table, name string) (ws table, dir string) {
	for dir = path.Dir(name); ; dir = path.Dir(dir) {
		if t, ok := parsed[path.Join(dir, "Cargo.toml")]; ok {
			if _, ok = t["workspace"].(table); ok {
				return t, dir
			}
		}
		if dir == "." || dir == "/" {
			return nil, ""
		}
	}
}

// inherited returns pkg's key, or the workspace's [workspace.package]
// one when pkg sets it with workspace = true.
func inherited(pkg, ws table, key string) any {
	v := pkg[key]
	if t, ok := v.(table); ok && t["workspace"] == true {
		w, _ := ws["workspace"].(table)
		p, _ := w["package"].(table)
		return p[key]
	}
	return v
}

// readRegistry fetches the Cargo.toml of every package the lock takes
// from crates.io, a few at once.
func (b *crateBuild) readRegistry(ctx context.Context, up *Upstream) error {
	c := up.Crates
	if c == nil {
		c = &CratesIO{Base: CratesBase}
	}
	var from []*lockPackage
	for _, pkg := range b.packages {
		if pkg.Source != "" {
			if !strings.HasPrefix(pkg.Source, "registry+") && !strings.HasPrefix(pkg.Source, "sparse+") {
				return fmt.Errorf("%s's Cargo.lock takes %s from %s, where this tool reads crates.io alone", b.what, pkg.key(), pkg.Source)
			}
			from = append(from, pkg)
		}
	}
	// The first crate that fails calls every other fetch off, so an
	// outage fails the run once one crate has used up its tries, naming
	// it, and CratesBudget caps the whole.
	ctx, cancel := context.WithTimeoutCause(ctx, CratesBudget,
		fmt.Errorf("%s's crates: crates.io (%s) did not give every crate within %s", b.what, c.Base, CratesBudget))
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	got := make([]table, len(from))
	var once sync.Once
	var first error
	slots := make(chan struct{}, 4*fetchers)
	var wg sync.WaitGroup
	for i, pkg := range from {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			text, err := c.Manifest(ctx, up, pkg.Name, pkg.Version)
			if err == nil {
				err = toml.Unmarshal(text, &got[i])
			}
			if err != nil {
				once.Do(func() {
					first = fmt.Errorf("%s's crate %s: %w", b.what, pkg.key(), err)
					stop(first)
				})
			}
		})
	}
	wg.Wait()
	if first != nil {
		return first
	}
	for i, pkg := range from {
		b.manifests[pkg.key()] = got[i]
	}
	return nil
}

// enable turns features, and the defaults when defaults is set, on in
// pkg, and queues it again when that turned anything new on.
func (b *crateBuild) enable(pkg *lockPackage, features []string, defaults bool) {
	key := pkg.key()
	on, seen := b.features[key]
	if !seen {
		on = map[string]bool{}
		b.features[key] = on
	}
	changed := !seen
	if defaults && !b.defaults[key] {
		b.defaults[key], changed = true, true
		features = append(slices.Clone(features), "default")
	}
	for _, f := range features {
		if !on[f] {
			on[f], changed = true, true
		}
	}
	if changed {
		b.work = append(b.work, pkg)
	}
}

// resolve follows pkg's dependencies, with the features it has on.
func (b *crateBuild) resolve(pkg *lockPackage) {
	key := pkg.key()
	manifest := b.manifests[key]
	defs, _ := manifest["features"].(table)
	deps, depFeatures := map[string]bool{}, map[string][]string{}
	on := map[string]bool{}
	var stack []string
	for f := range b.features[key] {
		stack = append(stack, f)
	}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if on[f] {
			continue
		}
		on[f] = true
		if name, ok := strings.CutPrefix(f, "dep:"); ok {
			deps[name] = true
			continue
		}
		if name, feature, ok := strings.Cut(f, "/"); ok {
			name = strings.TrimSuffix(name, "?")
			deps[name] = true
			depFeatures[name] = append(depFeatures[name], feature)
			continue
		}
		list, ok := defs[f].([]any)
		if !ok {
			// a feature no table names is an optional dependency's own
			deps[f] = true
			continue
		}
		for _, g := range list {
			if s, isString := g.(string); isString {
				stack = append(stack, s)
			}
		}
	}
	for _, d := range b.dependencies(key, manifest) {
		if (d.kind == "dev" && !b.members[key]) || (d.optional && !deps[d.key]) {
			continue
		}
		to, err := b.pick(pkg, &d)
		if err != nil {
			b.errs = append(b.errs, err)
			continue
		}
		if b.edges[key] == nil {
			b.edges[key] = map[string]string{}
		}
		if was, ok := b.edges[key][to.key()]; !ok || was == "dev" {
			b.edges[key][to.key()] = d.kind
		}
		b.enable(to, slices.Concat(d.features, depFeatures[d.key]), d.defaults)
	}
}

// dependencies returns every dependency manifest declares, on every
// target, with a workspace one's inherited from its workspace root.
func (b *crateBuild) dependencies(key string, manifest table) []dep {
	var out []dep
	kinds := map[string]string{
		"dependencies": "normal", "build-dependencies": "build", "build_dependencies": "build",
		"dev-dependencies": "dev", "dev_dependencies": "dev",
	}
	add := func(t table) {
		for section, kind := range kinds {
			list, _ := t[section].(table)
			for name, spec := range list {
				out = append(out, b.dependency(key, name, kind, spec))
			}
		}
	}
	add(manifest)
	targets, _ := manifest["target"].(table)
	for _, t := range targets {
		if tt, ok := t.(table); ok {
			add(tt)
		}
	}
	return out
}

// dependency reads one dependency's spec.
func (b *crateBuild) dependency(key, name, kind string, spec any) dep {
	d := dep{key: name, pkg: name, kind: kind, defaults: true}
	t, ok := spec.(table)
	if !ok {
		d.req, _ = spec.(string)
		return d
	}
	if t["workspace"] == true {
		w, _ := b.workspaces[key]["workspace"].(table)
		shared, _ := w["dependencies"].(table)
		base := dep{key: name, pkg: name, kind: kind, defaults: true}
		if s := shared[name]; s != nil {
			base = b.dependency("", name, kind, s)
		}
		base.optional = t["optional"] == true
		base.features = append(base.features, strs(t["features"])...)
		return base
	}
	d.req, _ = t["version"].(string)
	if p, isString := t["package"].(string); isString {
		d.pkg = p
	}
	d.optional = t["optional"] == true
	d.features = strs(t["features"])
	for _, k := range []string{"default-features", "default_features"} {
		if v, isBool := t[k].(bool); isBool {
			d.defaults = v
		}
	}
	return d
}

// strs returns a TOML array's strings.
func strs(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// pick returns the locked package that pkg's lock entry names for d: the
// one of its name, or of two, the one d's requirement meets.
func (b *crateBuild) pick(pkg *lockPackage, d *dep) (*lockPackage, error) {
	var found []*lockPackage
	for _, entry := range pkg.Dependencies {
		fields := strings.Fields(entry)
		if len(fields) == 0 || fields[0] != d.pkg {
			continue
		}
		if len(fields) == 1 {
			found = append(found, b.byName[d.pkg]...)
			continue
		}
		if to, ok := b.packages[fields[0]+" "+fields[1]]; ok {
			found = append(found, to)
		}
	}
	if len(found) > 1 {
		found = slices.DeleteFunc(found, func(p *lockPackage) bool { return !cargoMeets(p.Version, d.req) })
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("%s's Cargo.lock gives %s %d packages for its dependency %s %q, not one", b.what, pkg.key(), len(found), d.pkg, d.req)
	}
	return found[0], nil
}

// shipped walks root's normal and build dependencies, and returns the
// crates it reaches, but itself, with their licences.
func (b *crateBuild) shipped(root *lockPackage) ([]Crate, error) {
	seen := map[string]bool{}
	stack := []string{root.key()}
	for len(stack) > 0 {
		key := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[key] {
			continue
		}
		seen[key] = true
		for to, kind := range b.edges[key] {
			if kind != "dev" {
				stack = append(stack, to)
			}
		}
	}
	delete(seen, root.key())
	var out []Crate
	var errs []error
	for key := range seen {
		pkg := b.packages[key]
		manifest := b.manifests[key]
		p, _ := manifest["package"].(table)
		licence, _ := inherited(p, b.workspaces[key], "license").(string)
		if strings.TrimSpace(licence) == "" {
			errs = append(errs, fmt.Errorf("%s ships the crate %s %s, whose Cargo.toml declares no licence", b.what, pkg.Name, pkg.Version))
			continue
		}
		out = append(out, Crate{pkg.Name, pkg.Version, strings.ReplaceAll(licence, "/", " OR ")})
	}
	slices.SortFunc(out, func(x, y Crate) int { return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.Version, y.Version)) })
	return out, errors.Join(errs...)
}

// cargoVersion is a version's major, minor and patch.
var cargoVersion = regexp.MustCompile(`^\s*(\d+)(?:\.(\d+|\*|x|X))?(?:\.(\d+|\*|x|X))?`)

// cargoMeets reports whether version meets req, a Cargo version
// requirement: comma-separated comparators, each ^ when it names no
// operator.
func cargoMeets(version, req string) bool {
	v, _ := cargoParts(version)
	for part := range strings.SplitSeq(req, ",") {
		part = strings.TrimSpace(part)
		if part == "" || part == "*" {
			continue
		}
		op := "^"
		for _, o := range []string{">=", "<=", "^", "~", "=", ">", "<"} {
			if rest, ok := strings.CutPrefix(part, o); ok {
				op, part = o, rest
				break
			}
		}
		want, given := cargoParts(part)
		if !comparatorMeets(v, want, given, op) {
			return false
		}
	}
	return true
}

// cargoParts reads a version's or a comparator's numbers, and how many it
// gives.
func cargoParts(s string) (parts [3]int, given int) {
	m := cargoVersion.FindStringSubmatch(s)
	if m == nil {
		return parts, 0
	}
	for i := range 3 {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			break
		}
		parts[i], given = n, i+1
	}
	return parts, given
}

// comparatorMeets reports whether v meets one comparator, whose version
// gives its first given numbers.
func comparatorMeets(v, w [3]int, given int, op string) bool {
	c := slices.Compare(v[:], w[:])
	switch op {
	case ">=":
		return c >= 0
	case ">":
		return slices.Compare(v[:given], w[:given]) > 0
	case "<":
		return c < 0
	case "<=":
		return slices.Compare(v[:given], w[:given]) <= 0
	case "=":
		return slices.Equal(v[:given], w[:given])
	case "~":
		return c >= 0 && slices.Equal(v[:max(1, min(given, 2))], w[:max(1, min(given, 2))])
	}
	// ^: the leftmost non-zero number given stays
	if c < 0 {
		return false
	}
	for i := range given {
		if w[i] != 0 || i == given-1 {
			return slices.Equal(v[:i+1], w[:i+1])
		}
	}
	return true
}
