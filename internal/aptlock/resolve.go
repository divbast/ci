// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/divbast/ci/internal/execx"
)

// Snapshot is a container that was created and never started: its files
// can be read, and nothing in it has run.
type Snapshot interface {
	// Archive returns a tar stream of path, which the caller closes; a
	// path that does not exist is an error wrapping fs.ErrNotExist.
	Archive(ctx context.Context, path string) (io.ReadCloser, error)
	// Remove removes the container.
	Remove(ctx context.Context) error
}

// Container is a running container, as root, where apt runs.
type Container interface {
	Snapshot
	// Exec runs argv and waits for it; a non-zero exit is a result.
	Exec(ctx context.Context, argv ...string) (execx.Result, error)
	// Extract unpacks the tar stream r into dir, which must exist.
	Extract(ctx context.Context, dir string, r io.Reader) error
}

// Engine runs containers: Docker, or a fake in tests.
type Engine interface {
	// Pull fetches image for platform, such as linux/arm64.
	Pull(ctx context.Context, image, platform string) error
	// Start creates and starts a container of image, pulled for platform,
	// that stays up until it is removed.
	Start(ctx context.Context, image, platform string) (Container, error)
	// Create creates a container of image, pulled for platform, and
	// never starts it.
	Create(ctx context.Context, image, platform string) (Snapshot, error)
}

// Paths inside the stage's container.
const (
	workDir = "/tmp/divbast-apt-lock"
	// statusPath is the dpkg status apt resolves against.
	statusPath = workDir + "/status"
	// checkStatusPath is the status apt-get check reads: what the stage
	// leaves installed once it ran.
	checkStatusPath = workDir + "/check-status"
	// overlayScript is where an overlay's script is copied.
	overlayScript = workDir + "/overlay-script"
	// debianSources is the Debian source DHI's images ship besides
	// their own, which every stage removes before it runs apt.
	debianSources = "/etc/apt/sources.list.d/debian.sources"
)

// resolvePlatform is the platform of the one container per stage apt
// runs in, for every architecture: GitHub's Renovate runners are amd64.
const resolvePlatform = "linux/amd64"

// attempts is how many times a network fetch is made in all, and
// retryDelays the waits before the second and the third.
const attempts = 3

var retryDelays = [attempts - 1]time.Duration{10 * time.Second, 30 * time.Second}

// Resolver resolves each stage of an apt.toml with apt itself.
//
// For each stage it starts one amd64 container of the stage's image,
// removes Debian's source so that apt sees only DHI's, as the stages do,
// and then for amd64 and for arm64 in turn:
//
//  1. builds the dpkg status apt resolves against: the image's own
//     /var/lib/dpkg/status and every /var/lib/dpkg/status.d entry (of
//     status_image for a download stage), each marked installed and read
//     from the architecture's own pull, which is never started; then the
//     overlay's output, then the locked packages of the parent stage, and
//     of its parent in turn, the furthest first, from the
//     architecture's index, each marked installed, in place of the
//     base's entry for the same package;
//  2. runs apt-get update for the architecture alone, and apt-get
//     install -s --no-install-recommends of the roots against that
//     status, the roots being packages and each match_installed package
//     at the version the status has of its partner, and with them every
//     package a root, or one added so, depends on at exactly one version,
//     (= v), at that version, unless the status has it at v already;
//  3. takes every package apt would install or upgrade, and for an
//     install stage each root the base already has at its version, with
//     the nodeps packages, and reads each one's sha256 from the
//     architecture's index;
//  4. runs apt-get check over the status the stage leaves behind, which
//     must report exactly the allow_unmet pairs.
//
// Before that, in the first stage's container, each package apt.toml gives
// as name= takes the newest version, by dpkg --compare-versions, that both
// architectures' indexes have.
//
// An allow_unmet pair <package>:<dependency> whose dependency the status
// lacks is resolved as if the index's candidate of the dependency were
// installed and held, so apt neither adds nor replaces it; step 4 then
// proves no other package needed it.
//
// An overlay runs its script in the stage's container with the overlay
// image's tree for the architecture under /overlay and status_image's
// status.d under /runtime/var/lib/dpkg, passing the script its args; the
// script leaves control files in /out/var/lib/dpkg/status.d, which count
// as installed.
//
// A download stage unpacks its packages over status_image, so a package
// apt would upgrade there, or a root already installed there, is an
// error. An install stage refuses a package apt would downgrade from the
// build its image has, by dpkg --compare-versions in the container, as
// the stage's apt-get install -y would. Image pulls and apt-get update are network fetches: each is
// made up to 3 times, 10 s and then 30 s apart, and each retry is logged.
type Resolver struct {
	// Engine runs the containers.
	Engine Engine
	// Repo is the repository: overlay scripts are read from it.
	Repo *os.Root
	// Log is where progress and retries are written.
	Log io.Writer
	// Sleep waits d, or until ctx ends; nil waits on the clock.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Resolve resolves every stage of cfg, in order, for amd64 and arm64,
// and returns the lock. It fails on the first stage or architecture that
// fails, naming it, and removes every container it made either way. It
// fills in cfg's empty versions, which [Config.FillVersions] then writes
// to apt.toml's text.
func (r *Resolver) Resolve(ctx context.Context, cfg *Config) (*Lock, error) {
	lock := &Lock{Generator: Generator, Stages: map[string]StageLock{}}
	for i := range cfg.Stages {
		s := &cfg.Stages[i]
		sl, err := r.stage(ctx, cfg, s, lock)
		if err != nil {
			return nil, err
		}
		lock.Stages[s.Name] = sl
	}
	return lock, nil
}

func (r *Resolver) logf(format string, args ...any) {
	// A log that cannot be written to says nothing about the resolution
	_, _ = fmt.Fprintf(r.Log, format+"\n", args...)
}

func (r *Resolver) sleep(ctx context.Context, d time.Duration) error {
	if r.Sleep != nil {
		return r.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retry runs fetch, a network fetch, up to attempts times while it
// fails, logging each retry under where.
func (r *Resolver) retry(ctx context.Context, where, what string, fetch func() error) error {
	for attempt := 1; ; attempt++ {
		err := fetch()
		if err == nil {
			return nil
		}
		if attempt == attempts {
			return fmt.Errorf("%s, attempt %d of %d: %w", what, attempt, attempts, err)
		}
		d := retryDelays[attempt-1]
		r.logf("%s: %s, attempt %d of %d failed, trying again in %s: %v", where, what, attempt, attempts, d, err)
		if err := r.sleep(ctx, d); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
}

// pull pulls image for platform, retrying.
func (r *Resolver) pull(ctx context.Context, where, image, platform string) error {
	return r.retry(ctx, where, "pull "+image+" for "+platform, func() error {
		return r.Engine.Pull(ctx, image, platform)
	})
}

// remove removes c even when ctx has ended.
func remove(ctx context.Context, c Snapshot) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return c.Remove(ctx)
}

// stage resolves s for every architecture in one container.
func (r *Resolver) stage(ctx context.Context, cfg *Config, s *Stage, lock *Lock) (_ StageLock, err error) {
	var script []byte
	if s.Overlay != nil {
		if script, err = r.Repo.ReadFile(s.Overlay.Script); err != nil {
			return StageLock{}, fmt.Errorf("stage %s: overlay.script %s: %w", s.Name, s.Overlay.Script, err)
		}
		// The lock's inputs cover the script LoadConfig read: run no
		// other.
		if sha256Of(script) != s.Overlay.scriptSum {
			return StageLock{}, fmt.Errorf("stage %s: overlay.script %s changed since apt.toml was read", s.Name, s.Overlay.Script)
		}
	}
	where := "stage " + s.Name
	r.logf("%s: resolving in %s", where, s.Image)
	if err = r.pull(ctx, where, s.Image, resolvePlatform); err != nil {
		return StageLock{}, fmt.Errorf("%s: %w", where, err)
	}
	c, err := r.Engine.Start(ctx, s.Image, resolvePlatform)
	if err != nil {
		return StageLock{}, fmt.Errorf("%s: %w", where, err)
	}
	defer func() { err = errors.Join(err, remove(ctx, c)) }()
	for _, argv := range [][]string{{"rm", "-f", debianSources}, {"mkdir", "-p", workDir}} {
		if err := run(ctx, c, argv...); err != nil {
			return StageLock{}, fmt.Errorf("%s: %w", where, err)
		}
	}
	// Before the inputs are hashed, which cover the versions
	if err := r.fill(ctx, where, cfg, c); err != nil {
		return StageLock{}, err
	}
	// Every stage the stage builds on, its parent's parent first: each
	// one's packages are installed beneath it.
	var ancestors []string
	for p := s.Parent; p != ""; p = cfg.stage(p).Parent {
		ancestors = append(ancestors, p)
	}
	slices.Reverse(ancestors)
	sl := StageLock{Inputs: cfg.InputsHash(s.Name), Arch: map[string][]Deb{}}
	for _, arch := range Arches {
		at := where + "/" + arch
		debs, err := r.arch(ctx, at, s, ancestors, arch, c, lock, script)
		if err != nil {
			return StageLock{}, fmt.Errorf("%s: %w", at, err)
		}
		r.logf("%s: %d packages", at, len(debs))
		sl.Arch[arch] = debs
	}
	return sl, nil
}

// fill gives every package of cfg that has no version the newest one that
// both architectures' indexes have. All stages share one index, so the
// first stage's container answers for every stage, and a package with no
// such version is named without a stage.
func (r *Resolver) fill(ctx context.Context, where string, cfg *Config, c Container) error {
	var empty []*string
	for i := range cfg.Stages {
		for _, list := range [][]string{cfg.Stages[i].Packages, cfg.Stages[i].NoDeps} {
			for j := range list {
				if strings.HasSuffix(list[j], "=") {
					empty = append(empty, &list[j])
				}
			}
		}
	}
	if len(empty) == 0 {
		return nil
	}
	cfg.filled = map[string]string{}
	have := map[[2]string][]string{} // by architecture and name=
	for _, arch := range Arches {
		at := where + "/" + arch
		if err := r.update(ctx, at, c, arch); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		for _, p := range empty {
			versions, err := r.versions(ctx, at, c, arch, strings.TrimSuffix(*p, "="))
			if err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
			have[[2]string{arch, *p}] = versions
		}
	}
	for _, p := range empty {
		name := strings.TrimSuffix(*p, "=")
		amd64, arm64 := have[[2]string{"amd64", *p}], have[[2]string{"arm64", *p}]
		newest := ""
		for _, v := range amd64 {
			if !slices.Contains(arm64, v) {
				continue
			}
			if newest != "" {
				newer, err := older(ctx, c, newest, v)
				if err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
				if !newer {
					continue
				}
			}
			newest = v
		}
		if newest == "" {
			return fmt.Errorf("%s has no version in both indexes: amd64 has %s; arm64 has %s",
				name, cmp.Or(strings.Join(amd64, ", "), "none"), cmp.Or(strings.Join(arm64, ", "), "none"))
		}
		r.logf("%s had no version: set to %s", name, newest)
		cfg.filled[name] = newest
		*p += newest
	}
	return nil
}

// versions returns every version of name that arch's index has, none when
// apt-cache finds no such package, whose answer it logs.
func (r *Resolver) versions(ctx context.Context, where string, c Container, arch, name string) ([]string, error) {
	// No status: what the image has installed is not the index's.
	res, err := c.Exec(ctx, append(append([]string{"apt-cache"}, aptOptions(arch, "/dev/null")...), "show", name)...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		r.logf("%s: apt-cache show %s: exit status %d: %s", where, name, res.Code, bytes.TrimSpace(res.Stderr))
	}
	var out []string
	for _, st := range parseStanzas(string(res.Stdout)) {
		// apt-cache takes a name it does not know for a pattern
		if st.field("Package") == name {
			out = append(out, st.field("Version"))
		}
	}
	return out, nil
}

// update runs apt-get update in c for arch alone, retrying.
func (r *Resolver) update(ctx context.Context, where string, c Container, arch string) error {
	return r.retry(ctx, where, "apt-get update", func() error {
		return run(ctx, c, append([]string{"apt-get", "-q", "update", "--error-on=any"}, aptOptions(arch, statusPath)[:4]...)...)
	})
}

// run runs argv in c and fails unless it exits 0.
func run(ctx context.Context, c Container, argv ...string) error {
	res, err := c.Exec(ctx, argv...)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("%s: exit status %d: %s", strings.Join(argv, " "), res.Code, bytes.TrimSpace(append(res.Stdout, res.Stderr...)))
	}
	return nil
}

// aptOptions makes apt treat arch as the only architecture and read
// status as dpkg's.
func aptOptions(arch, status string) []string {
	return []string{"-o", "APT::Architecture=" + arch, "-o", "APT::Architectures=" + arch, "-o", "Dir::State::status=" + status}
}

// writeFile writes data to the absolute path name in c, whose directory
// must exist. The tar stream holds the file alone: Docker gives a
// directory entry's mode to the directory it names, so one for tmp/
// would take /tmp's 1777 away, and with it apt's unprivileged gpgv's
// temporary files.
func writeFile(ctx context.Context, c Container, name string, data []byte, mode int64) error {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: path.Base(name), Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(data))}); err != nil {
		return err
	}
	if _, err := tw.Write(data); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := c.Extract(ctx, path.Dir(name), &b); err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	return nil
}

// arch resolves s for arch in c.
func (r *Resolver) arch(ctx context.Context, where string, s *Stage, ancestors []string, arch string, c Container, lock *Lock, script []byte) ([]Deb, error) {
	statusImage := s.Image
	if s.Kind == KindDownload {
		statusImage = s.StatusImage
	}
	status, statusD, err := r.readStatus(ctx, where, statusImage, "linux/"+arch)
	if err != nil {
		return nil, err
	}
	err = r.update(ctx, where, c, arch)
	if err != nil {
		return nil, err
	}
	err = writeFile(ctx, c, statusPath, writeStanzas(status), 0o644)
	if err != nil {
		return nil, err
	}
	if s.Overlay != nil {
		var out []stanza
		out, err = r.overlay(ctx, where, s.Overlay, arch, c, script, statusD)
		if err != nil {
			return nil, err
		}
		status = mergeStanzas(status, out)
	}
	for _, a := range ancestors {
		var pkgs []string
		for _, d := range lock.Stages[a].Arch[arch] {
			pkgs = append(pkgs, d.Package)
		}
		var parent map[string]stanza
		parent, err = show(ctx, c, arch, pkgs)
		if err != nil {
			return nil, fmt.Errorf("reading %s's packages from the index: %w", a, err)
		}
		for _, p := range pkgs {
			status = mergeStanzas(status, []stanza{parent[p].installed()})
		}
	}

	roots := slices.Clone(s.Packages)
	for _, m := range s.MatchInstalled {
		name, partner, _ := strings.Cut(m, ":")
		v, ok := installedVersion(status, partner)
		if !ok {
			return nil, fmt.Errorf("match_installed %s: %s has no %s installed", m, statusImage, partner)
		}
		roots = append(roots, name+"="+v)
	}

	// The allowed unmet dependencies the status lacks count as installed
	// while apt resolves.
	resolving := status
	for _, pair := range s.AllowUnmet {
		_, dep, _ := strings.Cut(pair, ":")
		if _, ok := installedVersion(resolving, dep); ok {
			continue
		}
		var res execx.Result
		res, err = c.Exec(ctx, append(append([]string{"apt-cache"}, aptOptions(arch, statusPath)...), "show", "--no-all-versions", dep)...)
		if err != nil {
			return nil, err
		}
		cand := parseStanzas(string(res.Stdout))
		if res.Code != 0 || len(cand) == 0 {
			return nil, fmt.Errorf("allow_unmet %s: the index has no %s: %s", pair, dep, bytes.TrimSpace(res.Stderr))
		}
		// The stand-in's own Depends are unmet in the runtime status
		// too, and apt would refuse the roots for them: drop them.
		standIn := slices.DeleteFunc(slices.Clone(cand[0]), func(line string) bool {
			k, _, _ := strings.Cut(line, ":")
			return strings.EqualFold(k, "Depends") || strings.EqualFold(k, "Pre-Depends")
		})
		// Without them it is not the index's build to apt, which upgrades
		// a package with others of its source, even to the same version:
		// a hold keeps it.
		resolving = mergeStanzas(resolving, []stanza{append(standIn, "Status: "+heldStatus)})
	}
	err = writeFile(ctx, c, statusPath, writeStanzas(resolving), 0o644)
	if err != nil {
		return nil, err
	}
	// via names, for each root, the root apt.toml gives that it comes
	// from: itself, or the root whose exact dependency added it.
	via := map[string]string{}
	for _, root := range roots {
		name, _, _ := strings.Cut(root, "=")
		via[name] = root
	}
	siblings, err := exactDeps(ctx, c, arch, roots, resolving, via)
	if err != nil {
		return nil, err
	}
	roots = append(roots, siblings...)

	res, err := c.Exec(ctx, append(append([]string{"apt-get"}, aptOptions(arch, statusPath)...), append([]string{"install", "-s", "--no-install-recommends"}, roots...)...)...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("apt cannot install the roots: %s", aptReport(res))
	}
	insts, err := parseSimulation(string(res.Stdout))
	if err != nil {
		return nil, err
	}

	want := map[string]string{} // name to version
	add := func(name, version string) error {
		if v, ok := want[name]; ok && v != version {
			return fmt.Errorf("%s is wanted at %s and at %s", name, v, version)
		}
		want[name] = version
		return nil
	}
	var errs []error
	inInst := map[string]bool{}
	for _, in := range insts {
		inInst[in.name] = true
		switch {
		case s.Kind == KindDownload && in.old != "":
			errs = append(errs, fmt.Errorf("%s has %s %s, which the roots need at %s", statusImage, in.name, in.old, in.version))
		case in.old != "":
			var down bool
			down, err = older(ctx, c, in.version, in.old)
			if err != nil {
				return nil, err
			}
			if down {
				errs = append(errs, fmt.Errorf("%s has %s %s, which the roots need at %s (%s): apt-get install -y refuses a downgrade", statusImage, in.name, in.old, in.version, neededBy(in.name, in.version, via)))
			}
		}
		errs = append(errs, add(in.name, in.version))
	}
	for _, root := range roots {
		name, version, _ := strings.Cut(root, "=")
		if inInst[name] {
			continue
		}
		switch v, ok := installedVersion(resolving, name); {
		case ok && v == version && s.Kind == KindDownload:
			errs = append(errs, fmt.Errorf("%s, a root, is already installed in %s", root, statusImage))
		case ok && v == version:
			errs = append(errs, add(name, version))
		default:
			errs = append(errs, fmt.Errorf("apt would not install %s, a root", root))
		}
	}
	for _, p := range s.NoDeps {
		name, version, _ := strings.Cut(p, "=")
		errs = append(errs, add(name, version))
	}
	err = errors.Join(errs...)
	if err != nil {
		return nil, err
	}

	pkgs := make([]string, 0, len(want))
	for _, name := range slices.Sorted(maps.Keys(want)) {
		pkgs = append(pkgs, name+"="+want[name])
	}
	index, err := show(ctx, c, arch, pkgs)
	if err != nil {
		return nil, err
	}
	debs := make([]Deb, 0, len(pkgs))
	var installedNow []stanza
	for _, p := range pkgs {
		st := index[p]
		sum := st.field("SHA256")
		if !debSHA256.MatchString(sum) {
			errs = append(errs, fmt.Errorf("the %s index has no sha256 for %s", arch, p))
		}
		debs = append(debs, Deb{Package: p, SHA256: sum})
		if name, _, _ := strings.Cut(p, "="); inInst[name] {
			installedNow = append(installedNow, st.installed())
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if err := r.check(ctx, c, s, arch, mergeStanzas(status, installedNow)); err != nil {
		return nil, err
	}
	return debs, nil
}

// exactDep is one Depends or Pre-Depends clause on exactly one version,
// with no alternative: the name, less any :arch qualifier, and the
// version.
var exactDep = regexp.MustCompile(`^([^\s:(|]+)(?::\S+)?\s*\(\s*=\s*([^\s)]+)\s*\)$`)

// exactDeps returns, as name=version, every package that a root, or a
// package it returns in turn, depends on at exactly one version, which
// status does not have at that version and no root names: apt resolves
// each dependency to the newest build it may, and never goes back to the
// one an exact dependency of a root needs, so these join the roots. A
// root's own -dev package pinned to its build pulls its library at that
// same build this way, with nothing listed by hand. It records in via
// the root each one comes from.
func exactDeps(ctx context.Context, c Container, arch string, roots []string, status []stanza, via map[string]string) ([]string, error) {
	var added []string
	for next := roots; len(next) > 0; {
		index, err := show(ctx, c, arch, next)
		if err != nil {
			return nil, err
		}
		var more []string
		for _, p := range next {
			name, _, _ := strings.Cut(p, "=")
			st := index[p]
			for clause := range strings.SplitSeq(st.field("Depends")+","+st.field("Pre-Depends"), ",") {
				m := exactDep.FindStringSubmatch(strings.TrimSpace(clause))
				if m == nil {
					continue
				}
				dep, version := m[1], m[2]
				if _, ok := via[dep]; ok {
					continue
				}
				if v, ok := installedVersion(status, dep); ok && v == version {
					continue
				}
				via[dep] = via[name]
				more = append(more, dep+"="+version)
			}
		}
		added = append(added, more...)
		next = more
	}
	return added, nil
}

// neededBy says why the roots need name at version: as a root apt.toml
// gives, or as an exact dependency of one.
func neededBy(name, version string, via map[string]string) string {
	root, ok := via[name]
	switch {
	case !ok:
		return "a dependency of the roots"
	case strings.HasPrefix(root, name+"="):
		return root + ", a root"
	default:
		return fmt.Sprintf("%s, a root, depends on %s (= %s)", root, name, version)
	}
}

// older reports whether Debian version a sorts before b, by dpkg's own
// comparison in c.
func older(ctx context.Context, c Container, a, b string) (bool, error) {
	res, err := c.Exec(ctx, "dpkg", "--compare-versions", a, "lt", b)
	if err != nil {
		return false, err
	}
	switch res.Code {
	case 0:
		return true, nil
	case 1:
		return false, nil
	}
	return false, fmt.Errorf("dpkg --compare-versions %s lt %s: exit status %d: %s", a, b, res.Code, bytes.TrimSpace(res.Stderr))
}

// readStatus pulls image for platform and returns its dpkg status: its
// /var/lib/dpkg/status, with each /var/lib/dpkg/status.d entry, marked
// installed, md5sums files left out, in place of status's entry for the
// same package, so that each package is listed once, as status.d has
// it; and status.d's tar stream, nil when there is none.
func (r *Resolver) readStatus(ctx context.Context, where, image, platform string) (_ []stanza, statusD []byte, err error) {
	err = r.pull(ctx, where, image, platform)
	if err != nil {
		return nil, nil, err
	}
	snap, err := r.Engine.Create(ctx, image, platform)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, remove(ctx, snap)) }()
	what := image + " for " + platform
	found := false
	var status []stanza
	file, err := readArchive(ctx, snap, "/var/lib/dpkg/status")
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, nil, fmt.Errorf("reading %s's dpkg status: %w", what, err)
	default:
		found = true
		for _, f := range file.files {
			status = append(status, parseStanzas(f.data)...)
		}
	}
	dir, err := readArchive(ctx, snap, "/var/lib/dpkg/status.d")
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, nil, fmt.Errorf("reading %s's dpkg status.d: %w", what, err)
	default:
		found = true
		statusD = dir.raw
		for _, f := range dir.files {
			if strings.HasSuffix(f.name, ".md5sums") {
				continue
			}
			for _, st := range parseStanzas(f.data) {
				status = mergeStanzas(status, []stanza{st.installed()})
			}
		}
	}
	if !found {
		return nil, nil, fmt.Errorf("%s has neither /var/lib/dpkg/status nor /var/lib/dpkg/status.d", what)
	}
	return status, statusD, nil
}

// archive is a tar stream read whole: its bytes, and its regular files
// sorted by name.
type archive struct {
	raw   []byte
	files []archiveFile
}

type archiveFile struct{ name, data string }

// maxArchive bounds what readArchive reads: a dpkg status.d, never a
// tree.
const maxArchive = 256 << 20

// readArchive reads name out of snap.
func readArchive(ctx context.Context, snap Snapshot, name string) (*archive, error) {
	rc, err := snap.Archive(ctx, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }() // read-only, so nothing to lose
	raw, err := io.ReadAll(io.LimitReader(rc, maxArchive+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxArchive {
		return nil, fmt.Errorf("%s: more than %d bytes", name, maxArchive)
	}
	a := &archive{raw: raw}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		a.files = append(a.files, archiveFile{name: h.Name, data: string(b)})
	}
	slices.SortFunc(a.files, func(x, y archiveFile) int { return strings.Compare(x.name, y.name) })
	return a, nil
}

// show returns the index stanza of each name=version in pkgs, for arch.
func show(ctx context.Context, c Container, arch string, pkgs []string) (map[string]stanza, error) {
	out := map[string]stanza{}
	if len(pkgs) == 0 {
		return out, nil
	}
	res, err := c.Exec(ctx, append(append([]string{"apt-cache"}, aptOptions(arch, statusPath)...), append([]string{"show"}, pkgs...)...)...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("apt-cache show: exit status %d: %s", res.Code, bytes.TrimSpace(res.Stderr))
	}
	for _, st := range parseStanzas(string(res.Stdout)) {
		key := st.field("Package") + "=" + st.field("Version")
		if a := st.field("Architecture"); a != arch && a != "all" {
			continue
		}
		if _, ok := out[key]; !ok {
			out[key] = st
		}
	}
	var missing []string
	for _, p := range pkgs {
		if _, ok := out[p]; !ok {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("the %s index has no %s", arch, strings.Join(missing, ", "))
	}
	return out, nil
}

// overlay runs ov's script in c for arch and returns the control files it
// leaves in /out/var/lib/dpkg/status.d, each marked installed.
func (r *Resolver) overlay(ctx context.Context, where string, ov *Overlay, arch string, c Container, script, statusD []byte) (_ []stanza, err error) {
	err = run(ctx, c, "rm", "-rf", "/overlay", "/runtime", "/out")
	if err != nil {
		return nil, err
	}
	err = run(ctx, c, "mkdir", "-p", "/overlay", "/runtime/var/lib/dpkg")
	if err != nil {
		return nil, err
	}
	err = writeFile(ctx, c, overlayScript, script, 0o755)
	if err != nil {
		return nil, err
	}
	if statusD != nil {
		if err = c.Extract(ctx, "/runtime/var/lib/dpkg", bytes.NewReader(statusD)); err != nil {
			return nil, fmt.Errorf("copying the status image's status.d: %w", err)
		}
	}
	platform := "linux/" + arch
	err = r.pull(ctx, where, ov.Image, platform)
	if err != nil {
		return nil, err
	}
	snap, err := r.Engine.Create(ctx, ov.Image, platform)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, remove(ctx, snap)) }()
	tree, err := snap.Archive(ctx, "/")
	if err != nil {
		return nil, fmt.Errorf("reading %s's tree: %w", ov.Image, err)
	}
	defer func() { _ = tree.Close() }() // read-only, so nothing to lose
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(relativeTar(tree, pw)) }()
	err = c.Extract(ctx, "/overlay", pr)
	_ = pr.CloseWithError(err) // ends relativeTar if Extract stopped early
	if err != nil {
		return nil, fmt.Errorf("copying %s's tree to /overlay: %w", ov.Image, err)
	}
	res, err := c.Exec(ctx, append([]string{overlayScript}, ov.Args...)...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("overlay script %s: exit status %d: %s", ov.Script, res.Code, bytes.TrimSpace(res.Stderr))
	}
	out, err := readArchive(ctx, c, "/out/var/lib/dpkg/status.d")
	if err != nil {
		return nil, fmt.Errorf("overlay script %s: its output: %w", ov.Script, err)
	}
	var stanzas []stanza
	for _, f := range out.files {
		if strings.HasSuffix(f.name, ".md5sums") {
			continue
		}
		for _, st := range parseStanzas(f.data) {
			stanzas = append(stanzas, st.installed())
		}
	}
	return stanzas, nil
}

// relativeTar copies the tar stream of a container's / from r to w with
// each name made relative, so that it unpacks under another directory.
func relativeTar(r io.Reader, w io.Writer) error {
	tr := tar.NewReader(r)
	tw := tar.NewWriter(w)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return tw.Close()
		}
		if err != nil {
			return err
		}
		h.Name = strings.TrimLeft(h.Name, "/")
		if h.Name == "" || h.Name == "./" || h.Name == ".dockerenv" {
			continue
		}
		if h.Typeflag == tar.TypeLink {
			h.Linkname = strings.TrimLeft(h.Linkname, "/")
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := io.CopyN(tw, tr, h.Size); err != nil {
			return err
		}
	}
}

// check runs apt-get check over status, what the stage leaves installed,
// and fails unless the unmet dependencies it reports are exactly s's
// allow_unmet pairs.
func (r *Resolver) check(ctx context.Context, c Container, s *Stage, arch string, status []stanza) error {
	if err := writeFile(ctx, c, checkStatusPath, writeStanzas(status), 0o644); err != nil {
		return err
	}
	res, err := c.Exec(ctx, append(append([]string{"apt-get"}, aptOptions(arch, checkStatusPath)...), "check")...)
	if err != nil {
		return err
	}
	got := parseUnmet(string(res.Stdout))
	if res.Code != 0 && len(got) == 0 {
		return fmt.Errorf("apt-get check: exit status %d: %s", res.Code, aptReport(res))
	}
	var errs []error
	if extra := slices.DeleteFunc(slices.Clone(got), func(p string) bool { return slices.Contains(s.AllowUnmet, p) }); len(extra) > 0 {
		errs = append(errs, fmt.Errorf("apt-get check finds unmet dependencies apt.toml does not allow, %s: %s", strings.Join(extra, ", "), aptReport(res)))
	}
	for _, p := range s.AllowUnmet {
		if !slices.Contains(got, p) {
			errs = append(errs, fmt.Errorf("allow_unmet %s is met: take it out of apt.toml", p))
		}
	}
	return errors.Join(errs...)
}

// aptReport returns what apt said about a failure: the unmet
// dependencies it listed on stdout, or all of stdout when it listed
// none, then its stderr.
func aptReport(res execx.Result) string {
	out := string(res.Stdout)
	if i := strings.Index(out, "The following packages have unmet dependencies"); i >= 0 {
		out = out[i:]
		if j := strings.Index(out, "\nE:"); j >= 0 {
			out = out[:j]
		}
	}
	return strings.TrimSpace(strings.TrimSpace(out) + "\n" + strings.TrimSpace(string(res.Stderr)))
}

// inst is one package apt-get install -s would install: its name, the
// version installed now when it upgrades one, and the version it
// installs.
type inst struct {
	name, old, version string
}

var (
	instLine = regexp.MustCompile(`^Inst (\S+) (?:\[(\S+)\] )?\((\S+) `)
	remvLine = regexp.MustCompile(`^Remv (\S+)`)
)

// parseSimulation returns the packages apt-get install -s's output would
// install. A package it would remove is an error: a stage only adds.
func parseSimulation(out string) ([]inst, error) {
	var insts []inst
	var removed []string
	for line := range strings.Lines(out) {
		if m := instLine.FindStringSubmatch(line); m != nil {
			name, _, _ := strings.Cut(m[1], ":")
			insts = append(insts, inst{name: name, old: m[2], version: m[3]})
		} else if m := remvLine.FindStringSubmatch(line); m != nil {
			removed = append(removed, m[1])
		}
	}
	if len(removed) > 0 {
		return nil, fmt.Errorf("apt would remove %s", strings.Join(removed, ", "))
	}
	return insts, nil
}

// parseUnmet returns the <package>:<dependency> pairs apt-get check
// reports unmet, sorted, from the lines after "unmet dependencies:" up
// to apt's E: line, as the stages' own checks read them.
func parseUnmet(out string) []string {
	var pairs []string
	on := false
	pkg := ""
	for line := range strings.Lines(out) {
		switch {
		case strings.HasSuffix(strings.TrimSpace(line), "unmet dependencies:"):
			on = true
			continue
		case strings.HasPrefix(line, "E:"):
			on = false
		}
		f := strings.Fields(line)
		if !on || len(f) == 0 {
			continue
		}
		if len(f) > 1 && f[1] == ":" {
			pkg, f = f[0], f[2:]
		}
		if len(f) >= 2 && pkg != "" {
			pairs = append(pairs, pkg+":"+f[1])
		}
	}
	slices.Sort(pairs)
	return slices.Compact(pairs)
}
