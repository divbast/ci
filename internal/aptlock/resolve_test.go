// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/divbast/ci/internal/execx"
)

// readTestdata returns testdata/name.
func readTestdata(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(os.DirFS("testdata"), name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseSimulation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		arch      string
		count     int
		has       []string
		hasNot    []string
		upgrades  map[string]string
		wantPerl  string
		wantCount int
	}{
		{
			arch:     "amd64",
			count:    70,
			has:      []string{"binutils-x86-64-linux-gnu", "cpp-14-x86-64-linux-gnu", "cpp-x86-64-linux-gnu", "libquadmath0"},
			hasNot:   []string{"binutils-aarch64-linux-gnu"},
			upgrades: map[string]string{"perl-base": "5.40.1-6+deb13u1+dhi3", "libssl3t64": "3.5.9-1~deb13u1+dhi2"},
			wantPerl: "5.40.1-6+deb13u1+dhi4",
		},
		{
			arch:     "arm64",
			count:    69,
			has:      []string{"binutils-aarch64-linux-gnu", "cpp-14-aarch64-linux-gnu", "cpp-aarch64-linux-gnu"},
			hasNot:   []string{"libquadmath0", "binutils-x86-64-linux-gnu"},
			wantPerl: "5.40.1-6+deb13u1+dhi4",
		},
	}
	for _, tt := range tests {
		t.Run(tt.arch, func(t *testing.T) {
			t.Parallel()

			insts, err := parseSimulation(readTestdata(t, "nt-toolchain-"+tt.arch+".sim"))
			if err != nil {
				t.Fatalf("parseSimulation() error = %v", err)
			}
			if len(insts) != tt.count {
				t.Errorf("parseSimulation() = %d packages, want %d", len(insts), tt.count)
			}
			byName := map[string]inst{}
			for _, in := range insts {
				byName[in.name] = in
			}
			for _, n := range tt.has {
				if _, ok := byName[n]; !ok {
					t.Errorf("%s: %s missing", tt.arch, n)
				}
			}
			for _, n := range tt.hasNot {
				if _, ok := byName[n]; ok {
					t.Errorf("%s: %s present, want absent", tt.arch, n)
				}
			}
			for n, old := range tt.upgrades {
				if byName[n].old != old {
					t.Errorf("%s: %s upgrades from %q, want %q", tt.arch, n, byName[n].old, old)
				}
			}
			if got := byName["perl-base"].version; got != tt.wantPerl {
				t.Errorf("perl-base version = %q, want %q", got, tt.wantPerl)
			}
			if byName["git"].old != "" || byName["git"].version != "1:2.47.3-0+deb13u1+dhi4" {
				t.Errorf("git = %+v, want a new install at 1:2.47.3-0+deb13u1+dhi4", byName["git"])
			}
		})
	}
}

func TestParseSimulationRemove(t *testing.T) {
	t.Parallel()

	_, err := parseSimulation("Remv libfoo [1.0]\nInst bar (2 DHI:trixie [amd64])\n")
	if err == nil || !strings.Contains(err.Error(), "libfoo") {
		t.Errorf("parseSimulation() error = %v, want one naming the removed package", err)
	}
}

func TestStatusStanza(t *testing.T) {
	t.Parallel()

	stanzas := parseStanzas(readTestdata(t, "Packages-amd64"))
	var libpq stanza
	for _, s := range stanzas {
		if s.field("Package") == "libpq5" && s.field("Version") == "18.7-4+dhi" {
			libpq = s
		}
	}
	if libpq == nil {
		t.Fatal("Packages-amd64 has no libpq5 18.7-4+dhi")
	}
	got := libpq.installed()
	if got.field("Status") != "install ok installed" {
		t.Errorf("installed() Status = %q", got.field("Status"))
	}
	if got.field("Depends") != libpq.field("Depends") || got.field("Package") != "libpq5" {
		t.Errorf("installed() lost fields: %q", got.text())
	}
	if !strings.HasPrefix(got.text(), "Package: libpq5\nStatus: install ok installed\n") {
		t.Errorf("installed() =\n%s\nwant Status right after Package", got.text())
	}
	// Already installed stays as it is.
	again := got.installed()
	if strings.Count(again.text(), "Status:") != 1 {
		t.Errorf("installed() twice =\n%s", again.text())
	}
}

func TestMergeStatus(t *testing.T) {
	t.Parallel()

	// A dev image lists a package in its status and again in status.d.
	base := parseStanzas("Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.9\n\nPackage: libc6\nStatus: install ok installed\nVersion: 2.41\n\nPackage: libssl3t64\nStatus: install ok installed\nVersion: 3.5.9\n")
	add := parseStanzas("Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.10\n\nPackage: libpq5\nStatus: install ok installed\nVersion: 18.7-4+dhi\n")
	got := mergeStanzas(base, add)
	versions := make([]string, 0, len(got))
	for _, s := range got {
		versions = append(versions, s.field("Package")+"="+s.field("Version"))
	}
	want := []string{"libssl3t64=3.5.10", "libc6=2.41", "libpq5=18.7-4+dhi"}
	if !slices.Equal(versions, want) {
		t.Errorf("mergeStanzas() = %v, want %v", versions, want)
	}
}

func TestParseUnmet(t *testing.T) {
	t.Parallel()

	out := `Reading package lists...
Building dependency tree...
You might want to run 'apt --fix-broken install' to correct these.
The following packages have unmet dependencies:
 ca-certificates : Depends: openssl (>= 1.1.1) but it is not installed
 libegl1 : Depends: libegl-mesa0 but it is not installed
           PreDepends: libc6 (>= 2.41) but it is not installed
E: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).
`
	got := parseUnmet(out)
	want := []string{"ca-certificates:openssl", "libegl1:libc6", "libegl1:libegl-mesa0"}
	if !slices.Equal(got, want) {
		t.Errorf("parseUnmet() = %v, want %v", got, want)
	}
}

// fakeEngine is an Engine whose images are scripted: what each holds in
// /var/lib/dpkg, and what apt answers in a container per architecture.
type fakeEngine struct {
	mu sync.Mutex
	// status maps image and platform to its /var/lib/dpkg/status, and
	// statusD to its status.d entries.
	status  map[string]string
	statusD map[string]map[string]string
	// trees maps an overlay image and platform to its files.
	trees map[string]map[string]string
	// sim maps an architecture to apt-get install -s's answer.
	sim map[string]execx.Result
	// index maps an architecture to the Packages stanzas apt-cache shows.
	index map[string]string
	// check maps an architecture to apt-get check's answer.
	check map[string]execx.Result
	// failUpdates and failPulls fail that many attempts first.
	failUpdates int
	failPulls   int
	// overlayOut is what the overlay script leaves in
	// /out/var/lib/dpkg/status.d.
	overlayOut map[string]string
	// lower holds each pair of versions, lower first, for which dpkg
	// --compare-versions a lt b holds; it answers no for any other.
	lower map[[2]string]bool

	pulls      []string
	containers []*fakeContainer
	execs      [][]string
}

func (e *fakeEngine) Pull(_ context.Context, image, platform string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pulls = append(e.pulls, image+" "+platform)
	if e.failPulls > 0 {
		e.failPulls--
		return errors.New("docker pull: 503 Service Unavailable")
	}
	return nil
}

func (e *fakeEngine) newContainer(image, platform string, started bool) *fakeContainer {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := &fakeContainer{engine: e, image: image, platform: platform, started: started, files: map[string]string{}}
	e.containers = append(e.containers, c)
	return c
}

func (e *fakeEngine) Start(_ context.Context, image, platform string) (Container, error) {
	return e.newContainer(image, platform, true), nil
}

func (e *fakeEngine) Create(_ context.Context, image, platform string) (Snapshot, error) {
	return e.newContainer(image, platform, false), nil
}

// fakeContainer is one container of a fakeEngine.
type fakeContainer struct {
	engine          *fakeEngine
	image, platform string
	started         bool
	removed         bool
	// files are what Extract wrote, by absolute path.
	files map[string]string
}

func tarOf(files map[string]string) io.ReadCloser {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range files {
			if !yield(k) {
				return
			}
		}
	}) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg}); err != nil {
			panic(err)
		}
		_, _ = io.WriteString(tw, files[name])
	}
	_ = tw.Close()
	return io.NopCloser(&b)
}

func (c *fakeContainer) Archive(_ context.Context, name string) (io.ReadCloser, error) {
	e := c.engine
	key := c.image + " " + c.platform
	switch name {
	case "/var/lib/dpkg/status":
		if s, ok := e.status[key]; ok {
			return tarOf(map[string]string{"status": s}), nil
		}
	case "/var/lib/dpkg/status.d":
		if d, ok := e.statusD[key]; ok {
			files := map[string]string{}
			for k, v := range d {
				files["status.d/"+k] = v
			}
			return tarOf(files), nil
		}
	case "/":
		if tree, ok := e.trees[key]; ok {
			files := map[string]string{}
			for k, v := range tree {
				files["/"+k] = v
			}
			return tarOf(files), nil
		}
	case "/out/var/lib/dpkg/status.d":
		if c.started && e.overlayOut != nil {
			files := map[string]string{}
			for k, v := range e.overlayOut {
				files["status.d/"+k] = v
			}
			return tarOf(files), nil
		}
	}
	return nil, fmt.Errorf("no %s in %s: %w", name, key, fs.ErrNotExist)
}

func (c *fakeContainer) Remove(context.Context) error {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	c.removed = true
	return nil
}

func (c *fakeContainer) Extract(_ context.Context, dir string, r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		// A directory entry resets the mode of the directory it names,
		// as Docker unpacks it: /tmp's 1777 lost, apt's unprivileged
		// gpgv cannot verify the index. Only the copied trees carry them.
		if h.Typeflag == tar.TypeDir && dir != "/overlay" && dir != "/runtime/var/lib/dpkg" {
			return fmt.Errorf("tar entry %q unpacked into %s would reset a directory's mode", h.Name, dir)
		}
		if strings.HasPrefix(h.Name, "/") {
			return fmt.Errorf("tar entry %q is absolute: Docker would not unpack it under %s", h.Name, dir)
		}
		b, _ := io.ReadAll(tr)
		c.engine.mu.Lock()
		c.files[path.Join(dir, h.Name)] = string(b) //nolint:gosec // G305: a map key, never a file: the fake records what Docker would unpack
		c.engine.mu.Unlock()
	}
}

// archOf returns the architecture an apt argv sets.
func archOf(argv []string) string {
	for _, a := range argv {
		if v, ok := strings.CutPrefix(a, "APT::Architecture="); ok {
			return v
		}
	}
	return ""
}

func (c *fakeContainer) Exec(_ context.Context, argv ...string) (execx.Result, error) {
	e := c.engine
	e.mu.Lock()
	e.execs = append(e.execs, argv)
	e.mu.Unlock()
	arch := archOf(argv)
	switch {
	case argv[0] == "apt-get" && slices.Contains(argv, "update"):
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.failUpdates > 0 {
			e.failUpdates--
			return execx.Result{Code: 100, Stderr: []byte("E: Failed to fetch http://dhi.io/deb/debian/main/dists/trixie/main/binary-" + arch + "/Packages.gz  503  Service Unavailable\n")}, nil
		}
		return execx.Result{}, nil
	case argv[0] == "apt-get" && slices.Contains(argv, "install"):
		return e.sim[arch], nil
	case argv[0] == "apt-get" && slices.Contains(argv, "check"):
		return e.check[arch], nil
	case argv[0] == "apt-cache":
		return e.show(arch, argv[slices.Index(argv, "show")+1:]), nil
	case argv[0] == "dpkg" && len(argv) == 5 && argv[1] == "--compare-versions" && argv[3] == "lt":
		if e.lower[[2]string{argv[2], argv[4]}] {
			return execx.Result{}, nil
		}
		return execx.Result{Code: 1}, nil
	}
	return execx.Result{}, nil
}

// show answers apt-cache show for args from the fake index.
func (e *fakeEngine) show(arch string, args []string) execx.Result {
	stanzas := parseStanzas(e.index[arch])
	var out []string
	for _, a := range args {
		if a == "--no-all-versions" {
			continue
		}
		name, version, pinned := strings.Cut(a, "=")
		found := false
		for _, s := range stanzas {
			if s.field("Package") == name && (!pinned || s.field("Version") == version) {
				out = append(out, s.text())
				found = true
				if slices.Contains(args, "--no-all-versions") {
					break
				}
			}
		}
		if !found {
			return execx.Result{Code: 100, Stderr: fmt.Appendf(nil, "E: Version '%s' for '%s' was not found\n", version, name)}
		}
	}
	return execx.Result{Stdout: []byte(strings.Join(out, "\n\n") + "\n")}
}

// newResolver returns a Resolver over e that records its sleeps.
func newResolver(t *testing.T, e Engine, dir string) (*Resolver, *bytes.Buffer, *[]time.Duration) {
	t.Helper()
	var log bytes.Buffer
	var sleeps []time.Duration
	if dir == "" {
		dir = t.TempDir()
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	r := &Resolver{
		Engine: e,
		Repo:   root,
		Log:    &log,
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		},
	}
	return r, &log, &sleeps
}

const toolchainImage = "dhi.io/python:3.13.18-debian13-dev" + digest1

// baseStatus is a dev image's dpkg status holding the packages
// nt-toolchain's simulation upgrades, at the versions it upgrades from.
const baseStatus = `Package: perl-base
Status: install ok installed
Architecture: %[1]s
Version: 5.40.1-6+deb13u1+dhi3

Package: libssl3t64
Status: install ok installed
Architecture: %[1]s
Version: 3.5.9-1~deb13u1+dhi2

Package: python3
Status: install ok installed
Architecture: %[1]s
Version: 3.13.18-1+dhi0
`

func ntToolchainEngine(t *testing.T) *fakeEngine {
	t.Helper()
	e := &fakeEngine{
		status: map[string]string{
			toolchainImage + " linux/amd64": fmt.Sprintf(baseStatus, "amd64"),
			toolchainImage + " linux/arm64": fmt.Sprintf(baseStatus, "arm64"),
		},
		sim: map[string]execx.Result{
			"amd64": {Stdout: []byte(readTestdata(t, "nt-toolchain-amd64.sim"))},
			"arm64": {Stdout: []byte(readTestdata(t, "nt-toolchain-arm64.sim"))},
		},
		index: map[string]string{
			"amd64": readTestdata(t, "Packages-amd64"),
			"arm64": readTestdata(t, "Packages-arm64"),
		},
	}
	return e
}

const ntToolchainConfig = validIndex + `
[[stage]]
name = "toolchain"
image = "` + toolchainImage + `"
kind = "install"
packages = [
  "binutils=2.44-3+deb13u0+dhi10",
  "g++=4:14.2.0-1+deb13u0+dhi0",
  "gcc=4:14.2.0-1+deb13u0+dhi0",
  "git=1:2.47.3-0+deb13u1+dhi4",
  "make=4.4.1-2+deb13u0+dhi1",
  "pkgconf=1.8.1-4+deb13u0+dhi1",
]
`

func loadTestConfig(t *testing.T, body string) *Config {
	t.Helper()
	cfg, err := LoadConfig(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// loadTestConfigIn writes body to dir's apt.toml and loads it: dir holds
// the files its overlay scripts name.
func loadTestConfigIn(t *testing.T, dir, body string) *Config {
	t.Helper()
	file := filepath.Join(dir, "apt.toml")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestResolveNTToolchain(t *testing.T) {
	t.Parallel()

	e := ntToolchainEngine(t)
	cfg := loadTestConfig(t, ntToolchainConfig)
	r, log, sleeps := newResolver(t, e, "")
	lock, err := r.Resolve(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Resolve() error = %v\nlog:\n%s", err, log)
	}
	if len(*sleeps) != 0 {
		t.Errorf("Resolve() slept %v with nothing failing", *sleeps)
	}
	if err := Check(cfg, Marshal(lock)); err != nil {
		t.Errorf("Check(Resolve()) = %v", err)
	}
	sl := lock.Stages["toolchain"]
	if sl.Inputs != cfg.InputsHash("toolchain") {
		t.Errorf("inputs = %q, want %q", sl.Inputs, cfg.InputsHash("toolchain"))
	}
	if n := len(sl.Arch["amd64"]); n != 70 {
		t.Errorf("amd64 list has %d packages, want 70", n)
	}
	if n := len(sl.Arch["arm64"]); n != 69 {
		t.Errorf("arm64 list has %d packages, want 69", n)
	}
	sha := func(arch, pkg string) string {
		for _, d := range sl.Arch[arch] {
			if d.Package == pkg {
				return d.SHA256
			}
		}
		return ""
	}
	// From the Packages fixtures.
	for _, tt := range []struct{ arch, pkg string }{
		{"amd64", "libquadmath0=14.2.0-19+deb13u0+dhi9"},
		{"amd64", "perl-base=5.40.1-6+deb13u1+dhi4"},
		{"arm64", "binutils-aarch64-linux-gnu=2.44-3+deb13u0+dhi10"},
	} {
		name, version, _ := strings.Cut(tt.pkg, "=")
		var want string
		for _, s := range parseStanzas(e.index[tt.arch]) {
			if s.field("Package") == name && s.field("Version") == version {
				want = s.field("SHA256")
			}
		}
		if got := sha(tt.arch, tt.pkg); got == "" || got != want {
			t.Errorf("%s %s sha256 = %q, want %q", tt.arch, tt.pkg, got, want)
		}
	}
	if sha("arm64", "libquadmath0=14.2.0-19+deb13u0+dhi9") != "" {
		t.Error("arm64 list has libquadmath0")
	}

	// One amd64 container ran apt, for both architectures; the status of
	// each architecture came from that architecture's pull.
	var running []*fakeContainer
	for _, c := range e.containers {
		if !c.removed {
			t.Errorf("container of %s %s not removed", c.image, c.platform)
		}
		if c.started {
			running = append(running, c)
		}
	}
	if len(running) != 1 || running[0].platform != "linux/amd64" || running[0].image != toolchainImage {
		t.Errorf("started %d containers, want one of %s for linux/amd64", len(running), toolchainImage)
	}
	for _, want := range []string{toolchainImage + " linux/amd64", toolchainImage + " linux/arm64"} {
		if !slices.Contains(e.pulls, want) {
			t.Errorf("pulls %v lack %s", e.pulls, want)
		}
	}
	// apt ran on DHI's sources alone, with the architecture's options.
	if !slices.ContainsFunc(e.execs, func(a []string) bool {
		return slices.Equal(a, []string{"rm", "-f", "/etc/apt/sources.list.d/debian.sources"})
	}) {
		t.Errorf("debian.sources not removed; execs: %q", e.execs)
	}
	for _, arch := range Arches {
		i := slices.IndexFunc(e.execs, func(a []string) bool { return slices.Contains(a, "install") && archOf(a) == arch })
		if i < 0 {
			t.Fatalf("no apt-get install -s for %s", arch)
		}
		argv := strings.Join(e.execs[i], " ")
		for _, want := range []string{"-s", "--no-install-recommends", "APT::Architectures=" + arch, "Dir::State::status=", "git=1:2.47.3-0+deb13u1+dhi4"} {
			if !strings.Contains(argv, want) {
				t.Errorf("%s simulation %q lacks %q", arch, argv, want)
			}
		}
	}
}

func TestResolveUpdateRetry(t *testing.T) {
	t.Parallel()

	t.Run("third-attempt-passes", func(t *testing.T) {
		t.Parallel()

		e := ntToolchainEngine(t)
		e.failUpdates = 2
		r, log, sleeps := newResolver(t, e, "")
		if _, err := r.Resolve(t.Context(), loadTestConfig(t, ntToolchainConfig)); err != nil {
			t.Fatalf("Resolve() error = %v", err)
		}
		if !slices.Equal(*sleeps, []time.Duration{10 * time.Second, 30 * time.Second}) {
			t.Errorf("slept %v, want [10s 30s]", *sleeps)
		}
		for _, want := range []string{"attempt 1 of 3", "attempt 2 of 3", "503  Service Unavailable", "stage toolchain/amd64"} {
			if !strings.Contains(log.String(), want) {
				t.Errorf("log lacks %q:\n%s", want, log)
			}
		}
		if n := strings.Count(log.String(), "trying again"); n != 2 {
			t.Errorf("log has %d retries, want 2:\n%s", n, log)
		}
	})

	t.Run("three-failures-fail", func(t *testing.T) {
		t.Parallel()

		e := ntToolchainEngine(t)
		e.failUpdates = 3
		r, _, sleeps := newResolver(t, e, "")
		_, err := r.Resolve(t.Context(), loadTestConfig(t, ntToolchainConfig))
		if err == nil {
			t.Fatal("Resolve() error = nil, want the index failure")
		}
		for _, want := range []string{"stage toolchain/amd64", "attempt 3 of 3", "binary-amd64/Packages.gz  503  Service Unavailable"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q lacks %q", err, want)
			}
		}
		if len(*sleeps) != 2 {
			t.Errorf("slept %v, want 2 waits", *sleeps)
		}
		for _, c := range e.containers {
			if !c.removed {
				t.Errorf("container of %s %s not removed after the failure", c.image, c.platform)
			}
		}
	})
}

func TestResolvePullRetry(t *testing.T) {
	t.Parallel()

	e := ntToolchainEngine(t)
	e.failPulls = 2
	r, log, sleeps := newResolver(t, e, "")
	if _, err := r.Resolve(t.Context(), loadTestConfig(t, ntToolchainConfig)); err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if len(*sleeps) != 2 || !strings.Contains(log.String(), "pull "+toolchainImage) {
		t.Errorf("slept %v; log:\n%s", *sleeps, log)
	}

	e = ntToolchainEngine(t)
	e.failPulls = 3
	r, _, _ = newResolver(t, e, "")
	_, err := r.Resolve(t.Context(), loadTestConfig(t, ntToolchainConfig))
	if err == nil || !strings.Contains(err.Error(), "503 Service Unavailable") || !strings.Contains(err.Error(), "stage toolchain") {
		t.Errorf("Resolve() error = %v, want the pull's failure naming the stage", err)
	}
}

func TestResolveAptError(t *testing.T) {
	t.Parallel()

	e := ntToolchainEngine(t)
	e.sim["amd64"] = execx.Result{
		Code:   100,
		Stdout: []byte(readTestdata(t, "bazarr-toolchain-unmet.sim")),
		Stderr: []byte("E: Unable to correct problems, you have held broken packages.\n"),
	}
	r, _, _ := newResolver(t, e, "")
	_, err := r.Resolve(t.Context(), loadTestConfig(t, ntToolchainConfig))
	if err == nil {
		t.Fatal("Resolve() error = nil")
	}
	for _, want := range []string{
		"stage toolchain/amd64: apt cannot install the roots: ",
		"libpq-dev : Depends: libpq5 (= 18.7-3+dhi) but 19.0-0+dhi is to be installed",
		"E: Unable to correct problems",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	for _, c := range e.containers {
		if !c.removed {
			t.Errorf("container of %s %s not removed after the failure", c.image, c.platform)
		}
	}
}

func TestResolveMissingNoDeps(t *testing.T) {
	t.Parallel()

	// nodeps is a download stage's alone; the index lacks this one.
	image := "dhi.io/python:3.13.18-debian13-dev" + digest1
	e := smallEngine(image,
		"Package: libc6\nStatus: install ok installed\nArchitecture: ARCH\nVersion: 2.41\n",
		"Inst libpq5 (18.7-4+dhi DHI:trixie [ARCH])\n",
		"Package: libpq5\nArchitecture: ARCH\nVersion: 18.7-4+dhi\nSHA256: "+strings.Repeat("b", 64)+"\n")
	cfg := loadTestConfig(t, validIndex+`
[[stage]]
name = "runtimelibs"
image = "`+image+`"
status_image = "`+image+`"
kind = "download"
packages = ["libpq5=18.7-4+dhi"]
nodeps = ["libharfbuzz-dev=12.1.0-1+dhi0"]
`)
	r, _, _ := newResolver(t, e, "")
	_, err := r.Resolve(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "stage runtimelibs/amd64") || !strings.Contains(err.Error(), "libharfbuzz-dev") {
		t.Errorf("Resolve() error = %v, want one naming the stage and the package", err)
	}
}

// TestResolveEmptyVersion checks that a root or nodeps package written
// name= takes the newest version both indexes have, by dpkg's comparison,
// before its stage is resolved and its inputs are hashed.
func TestResolveEmptyVersion(t *testing.T) {
	t.Parallel()

	image := "dhi.io/golang:1.27.5-debian13-dev" + digest1
	config := func(server, llvm string) string {
		return validIndex + `
[[stage]]
name = "server"
image = "` + image + `"
status_image = "` + image + `"
kind = "download"
packages = ["postgresql-20=` + server + `"]
nodeps = ["postgresql-20-llvm=` + llvm + `"]
`
	}
	entry := func(name, version string) string {
		return "Package: " + name + "\nArchitecture: ARCH\nVersion: " + version + "\nSHA256: " + strings.Repeat("a", 64) + "\n\n"
	}
	newEngine := func() *fakeEngine {
		e := smallEngine(image, "", "Inst postgresql-20 (20.10-1 DHI:trixie [ARCH])\n",
			// The newest is neither first nor last
			entry("postgresql-20", "20.8-1")+entry("postgresql-20", "20.10-1")+entry("postgresql-20", "20.9-1")+entry("postgresql-20-llvm", "20.10-1"))
		e.lower = map[[2]string]bool{{"20.8-1", "20.10-1"}: true, {"20.9-1", "20.10-1"}: true, {"20.10-1", "20.11-1"}: true}
		return e
	}

	e := newEngine()
	e.index["amd64"] += strings.ReplaceAll(entry("postgresql-20", "20.11-1"), "ARCH", "amd64")
	cfg := loadTestConfig(t, config("", ""))
	r, _, _ := newResolver(t, e, "")
	lock, err := r.Resolve(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	filled := loadTestConfig(t, config("20.10-1", "20.10-1"))
	if err = Check(filled, Marshal(lock)); err != nil {
		t.Errorf("the lock is not that of apt.toml with both versions filled in: %v", err)
	}

	e = newEngine()
	e.index["arm64"] = strings.ReplaceAll(entry("postgresql-20", "20.11-1"), "ARCH", "arm64")
	r, _, _ = newResolver(t, e, "")
	_, err = r.Resolve(t.Context(), loadTestConfig(t, config("", "")))
	// No stage: the container asked is the first stage's, whichever stage
	// the package is in.
	want := "postgresql-20 has no version in both indexes: amd64 has 20.8-1, 20.10-1, 20.9-1; arm64 has 20.11-1"
	if err == nil || err.Error() != want {
		t.Errorf("Resolve() error = %v, want %q", err, want)
	}
}

// smallEngine scripts a stage whose simulation installs one package.
func smallEngine(image, status, sim, index string) *fakeEngine {
	e := &fakeEngine{status: map[string]string{}, sim: map[string]execx.Result{}, index: map[string]string{}}
	for _, arch := range Arches {
		e.status[image+" linux/"+arch] = strings.ReplaceAll(status, "ARCH", arch)
		e.sim[arch] = execx.Result{Stdout: []byte(strings.ReplaceAll(sim, "ARCH", arch))}
		e.index[arch] = strings.ReplaceAll(index, "ARCH", arch)
	}
	return e
}

func TestResolveMatchInstalled(t *testing.T) {
	t.Parallel()

	image := "dhi.io/node:22.23.5-debian13-dev" + digest1
	e := smallEngine(image,
		"Package: nodejs-22\nStatus: install ok installed\nArchitecture: ARCH\nVersion: 22.23.5-1+dhi0\n",
		"Inst nodejs-22-dev (22.23.5-1+dhi0 DHI:trixie [ARCH])\n",
		// Another architecture's build of the same version, first, which
		// the lock must not take.
		"Package: nodejs-22-dev\nArchitecture: s390x\nVersion: 22.23.5-1+dhi0\nSHA256: "+strings.Repeat("9", 64)+"\n\n"+
			"Package: nodejs-22-dev\nArchitecture: ARCH\nVersion: 22.23.5-1+dhi0\nSHA256: "+strings.Repeat("c", 64)+"\n\n"+
			"Package: nodejs-22-dev\nArchitecture: ARCH\nVersion: 22.24.0-1+dhi0\nSHA256: "+strings.Repeat("d", 64)+"\n")
	cfg := loadTestConfig(t, validIndex+`
[[stage]]
name = "toolchain"
image = "`+image+`"
kind = "install"
match_installed = ["nodejs-22-dev:nodejs-22"]
`)
	r, _, _ := newResolver(t, e, "")
	lock, err := r.Resolve(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	for _, arch := range Arches {
		got := lock.Stages["toolchain"].Arch[arch]
		want := []Deb{{Package: "nodejs-22-dev=22.23.5-1+dhi0", SHA256: strings.Repeat("c", 64)}}
		if !slices.Equal(got, want) {
			t.Errorf("%s list = %v, want %v", arch, got, want)
		}
		i := slices.IndexFunc(e.execs, func(a []string) bool { return slices.Contains(a, "install") && archOf(a) == arch })
		if i < 0 || !slices.Contains(e.execs[i], "nodejs-22-dev=22.23.5-1+dhi0") {
			t.Errorf("%s simulation did not ask for the installed version", arch)
		}
	}

	// A base without the package is an error naming both.
	e.status[image+" linux/amd64"] = "Package: libc6\nStatus: install ok installed\nVersion: 2.41\n"
	r, _, _ = newResolver(t, e, "")
	_, err = r.Resolve(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "nodejs-22") || !strings.Contains(err.Error(), "stage toolchain/amd64") {
		t.Errorf("Resolve() error = %v, want one naming the stage and nodejs-22", err)
	}
}

func TestResolveParentAndDownload(t *testing.T) {
	t.Parallel()

	dev := "dhi.io/python:3.13.18-debian13-dev" + digest1
	runtime := "dhi.io/python:3.13.18-debian13" + digest2
	sha := func(c string) string { return strings.Repeat(c, 64) }
	index := "Package: libpq-dev\nArchitecture: ARCH\nVersion: 18.7-4+dhi\nDepends: libpq5 (= 18.7-4+dhi)\nSHA256: " + sha("a") + "\n\n" +
		"Package: libpq5\nArchitecture: ARCH\nVersion: 18.7-4+dhi\nDepends: libc6 (>= 2.41)\nSHA256: " + sha("b") + "\n\n" +
		"Package: libharfbuzz-dev\nArchitecture: ARCH\nVersion: 12.1.0-1+dhi0\nSHA256: " + sha("e") + "\n"
	e := &fakeEngine{
		status:  map[string]string{},
		statusD: map[string]map[string]string{},
		sim:     map[string]execx.Result{},
		index:   map[string]string{},
	}
	for _, arch := range Arches {
		e.status[dev+" linux/"+arch] = "Package: libc6\nStatus: install ok installed\nArchitecture: " + arch + "\nVersion: 2.41\n"
		// DHI's runtime keeps one control file per package, with no
		// Status, and md5sums beside some.
		e.statusD[runtime+" linux/"+arch] = map[string]string{
			"libc6":         "Package: libc6\nArchitecture: " + arch + "\nVersion: 2.41\n",
			"libc6.md5sums": "0123  usr/lib/libc.so.6\n",
		}
		e.index[arch] = strings.ReplaceAll(index, "ARCH", arch)
	}
	cfg := loadTestConfig(t, validIndex+`
[[stage]]
name = "toolchain"
image = "`+dev+`"
kind = "install"
packages = ["libpq-dev=18.7-4+dhi"]

[[stage]]
name = "runtimelibs"
image = "`+dev+`"
status_image = "`+runtime+`"
kind = "download"
parent = "toolchain"
packages = ["libpq5=18.7-4+dhi"]
nodeps = ["libharfbuzz-dev=12.1.0-1+dhi0"]
`)
	// The fake answers each stage's simulation in turn.
	var sims []string
	e.sim = nil
	calls := map[string]int{}
	simFor := func(arch string) execx.Result {
		calls[arch]++
		if calls[arch] == 1 {
			return execx.Result{Stdout: []byte("Inst libpq5 (18.7-4+dhi DHI:trixie [" + arch + "])\nInst libpq-dev (18.7-4+dhi DHI:trixie [" + arch + "])\n")}
		}
		return execx.Result{Stdout: []byte("Inst libpq5 (18.7-4+dhi DHI:trixie [" + arch + "])\n")}
	}
	r, log, _ := newResolver(t, &simEngine{fakeEngine: e, sim: simFor, seen: &sims}, "")
	lock, err := r.Resolve(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Resolve() error = %v\n%s", err, log)
	}
	if err := Check(cfg, Marshal(lock)); err != nil {
		t.Errorf("Check(Resolve()) = %v", err)
	}
	want := []Deb{{Package: "libharfbuzz-dev=12.1.0-1+dhi0", SHA256: sha("e")}, {Package: "libpq5=18.7-4+dhi", SHA256: sha("b")}}
	got := slices.SortedFunc(slices.Values(lock.Stages["runtimelibs"].Arch["arm64"]), func(a, b Deb) int { return strings.Compare(a.Package, b.Package) })
	if !slices.Equal(got, want) {
		t.Errorf("runtimelibs arm64 = %v, want %v", got, want)
	}

	// The download stage's status: the runtime's status.d, each entry
	// marked installed and md5sums left out, then the parent's locked
	// packages from the index, marked installed.
	var status string
	for _, c := range e.containers {
		if c.started {
			if s, ok := c.files[statusPath]; ok && strings.Contains(s, "libpq-dev") {
				status = s
			}
		}
	}
	if status == "" {
		t.Fatal("no status holding the parent's packages was written")
	}
	for _, want := range []string{
		"Package: libc6\nStatus: install ok installed\n",
		"Package: libpq-dev\nStatus: install ok installed\n",
		"Package: libpq5\nStatus: install ok installed\n",
	} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
	if strings.Contains(status, "usr/lib/libc.so.6") {
		t.Errorf("status holds an md5sums file:\n%s", status)
	}
	// The download stage's status came from the runtime, both arches.
	for _, want := range []string{runtime + " linux/amd64", runtime + " linux/arm64"} {
		if !slices.Contains(e.pulls, want) {
			t.Errorf("pulls %v lack %s", e.pulls, want)
		}
	}
}

// TestResolveGrandparent checks that a stage stacked two deep counts
// every ancestor's locked packages as installed, not only its parent's:
// libvips-seerr builds on libvips-deps, which builds on toolchain, and
// apt must see toolchain's compiler under libvips-deps' libtool.
func TestResolveGrandparent(t *testing.T) {
	t.Parallel()

	image := "dhi.io/python:3.13.18-debian13-dev" + digest1
	sha := func(c string) string { return strings.Repeat(c, 64) }
	e := smallEngine(image,
		"Package: libc6\nStatus: install ok installed\nArchitecture: ARCH\nVersion: 2.41\n",
		"",
		"Package: gcc\nArchitecture: ARCH\nVersion: 14\nSHA256: "+sha("a")+"\n\n"+
			"Package: libtool\nArchitecture: ARCH\nVersion: 2.5\nDepends: gcc\nSHA256: "+sha("b")+"\n\n"+
			"Package: libpng-dev\nArchitecture: ARCH\nVersion: 1.6\nSHA256: "+sha("c")+"\n")
	cfg := loadTestConfig(t, validIndex+`
[[stage]]
name = "toolchain"
image = "`+image+`"
kind = "install"
packages = ["gcc=14"]

[[stage]]
name = "libvips-deps"
image = "`+image+`"
kind = "install"
parent = "toolchain"
packages = ["libtool=2.5"]

[[stage]]
name = "libvips-seerr"
image = "`+image+`"
kind = "install"
parent = "libvips-deps"
packages = ["libpng-dev=1.6"]
`)
	calls := map[string]int{}
	simFor := func(arch string) execx.Result {
		calls[arch]++
		pkg := []string{"gcc (14", "libtool (2.5", "libpng-dev (1.6"}[calls[arch]-1]
		return execx.Result{Stdout: []byte("Inst " + pkg + " DHI:trixie [" + arch + "])\n")}
	}
	var sims []string
	r, log, _ := newResolver(t, &simEngine{fakeEngine: e, sim: simFor, seen: &sims}, "")
	if _, err := r.Resolve(t.Context(), cfg); err != nil {
		t.Fatalf("Resolve() error = %v\n%s", err, log)
	}
	var status string
	for _, c := range e.containers {
		// The status apt-get check reads, which adds what the stage
		// installs to what apt resolved against
		if s, ok := c.files[checkStatusPath]; ok && strings.Contains(s, "Package: libpng-dev\n") {
			status = s
		}
	}
	if status == "" {
		t.Fatal("no status written for libvips-seerr")
	}
	for _, want := range []string{
		"Package: gcc\nStatus: install ok installed\n",
		"Package: libtool\nStatus: install ok installed\n",
	} {
		if !strings.Contains(status, want) {
			t.Errorf("libvips-seerr's status lacks %q:\n%s", want, status)
		}
	}
}

// simEngine is a fakeEngine whose simulation answer is a function: of
// the architecture, or of the whole argv when simArgv is set.
type simEngine struct {
	*fakeEngine
	sim     func(arch string) execx.Result
	simArgv func(argv []string) execx.Result
	seen    *[]string
}

func (s *simEngine) Start(ctx context.Context, image, platform string) (Container, error) {
	c, err := s.fakeEngine.Start(ctx, image, platform)
	if err != nil {
		return nil, err
	}
	return &simContainer{fakeContainer: c.(*fakeContainer), sim: s.sim, simArgv: s.simArgv}, nil
}

type simContainer struct {
	*fakeContainer
	sim     func(arch string) execx.Result
	simArgv func(argv []string) execx.Result
}

func (c *simContainer) Exec(ctx context.Context, argv ...string) (execx.Result, error) {
	if argv[0] == "apt-get" && slices.Contains(argv, "install") {
		_, _ = c.fakeContainer.Exec(ctx, argv...)
		if c.simArgv != nil {
			return c.simArgv(argv), nil
		}
		return c.sim(archOf(argv)), nil
	}
	return c.fakeContainer.Exec(ctx, argv...)
}

func TestResolveDownloadRefusals(t *testing.T) {
	t.Parallel()

	dev := "dhi.io/python:3.13.18-debian13-dev" + digest1
	runtime := "dhi.io/python:3.13.18-debian13" + digest2
	index := "Package: libpq5\nArchitecture: ARCH\nVersion: 18.7-4+dhi\nSHA256: " + strings.Repeat("b", 64) + "\n\n" +
		"Package: libssl3t64\nArchitecture: ARCH\nVersion: 3.5.10\nSHA256: " + strings.Repeat("f", 64) + "\n"
	cfg := validIndex + `
[[stage]]
name = "runtimelibs"
image = "` + dev + `"
status_image = "` + runtime + `"
kind = "download"
packages = ["libpq5=18.7-4+dhi"]
`
	tests := []struct {
		name, status, sim, want string
	}{
		{
			name:   "upgrade-of-the-runtime",
			status: "Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.9\n",
			sim:    "Inst libssl3t64 [3.5.9] (3.5.10 DHI:trixie [ARCH])\nInst libpq5 (18.7-4+dhi DHI:trixie [ARCH])\n",
			want:   "libssl3t64 3.5.9, which the roots need at 3.5.10",
		},
		{
			name:   "root-already-installed",
			status: "Package: libpq5\nStatus: install ok installed\nVersion: 18.7-4+dhi\n",
			sim:    "",
			want:   "libpq5=18.7-4+dhi, a root, is already installed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := smallEngine(runtime, tt.status, tt.sim, index)
			for _, arch := range Arches {
				e.status[dev+" linux/"+arch] = ""
			}
			r, _, _ := newResolver(t, e, "")
			_, err := r.Resolve(t.Context(), loadTestConfig(t, cfg))
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "stage runtimelibs/amd64") {
				t.Errorf("Resolve() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestResolveAllowUnmet(t *testing.T) {
	t.Parallel()

	dev := "dhi.io/golang:1.27.4-debian13-dev" + digest1
	runtime := "dhi.io/static:20250419-glibc-debian13" + digest2
	index := "Package: xvfb\nArchitecture: ARCH\nVersion: 2:21.1.16\nSHA256: " + strings.Repeat("1", 64) + "\n\n" +
		"Package: openssl\nArchitecture: ARCH\nVersion: 3.5.10\nSHA256: " + strings.Repeat("2", 64) + "\n"
	base := validIndex + `
[[stage]]
name = "closure"
image = "` + dev + `"
status_image = "` + runtime + `"
kind = "download"
packages = ["xvfb=2:21.1.16"]
`
	unmet := execx.Result{Code: 100, Stdout: []byte("The following packages have unmet dependencies:\n ca-certificates : Depends: openssl but it is not installed\nE: Unmet dependencies.\n")}
	tests := []struct {
		name  string
		allow string
		check execx.Result
		want  string
	}{
		{name: "allowed", allow: `allow_unmet = ["ca-certificates:openssl"]`, check: unmet},
		{name: "not-allowed", check: unmet, want: "ca-certificates:openssl"},
		{name: "allowed-but-met", allow: `allow_unmet = ["ca-certificates:openssl"]`, check: execx.Result{}, want: "allow_unmet ca-certificates:openssl is met"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := smallEngine(runtime,
				"Package: ca-certificates\nStatus: install ok installed\nArchitecture: all\nVersion: 1\nDepends: openssl\n",
				"Inst xvfb (2:21.1.16 DHI:trixie [ARCH])\n", index)
			e.check = map[string]execx.Result{"amd64": tt.check, "arm64": tt.check}
			for _, arch := range Arches {
				e.status[dev+" linux/"+arch] = ""
			}
			r, _, _ := newResolver(t, e, "")
			lock, err := r.Resolve(t.Context(), loadTestConfig(t, base+tt.allow+"\n"))
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Resolve() error = %v", err)
				}
				for _, d := range lock.Stages["closure"].Arch["amd64"] {
					if strings.HasPrefix(d.Package, "openssl=") {
						t.Errorf("the lock holds %s, which allow_unmet leaves out", d.Package)
					}
				}
				// apt saw openssl as present while it resolved, and not
				// in the status apt-get check read.
				var sawFake, checkClean bool
				for _, c := range e.containers {
					if strings.Contains(c.files[statusPath], "Package: openssl\n") {
						sawFake = true
					}
					if s, ok := c.files[checkStatusPath]; ok && !strings.Contains(s, "Package: openssl\n") && strings.Contains(s, "Package: xvfb\n") {
						checkClean = true
					}
				}
				if !sawFake || !checkClean {
					t.Errorf("resolution status had openssl: %v; check status without it but with xvfb: %v", sawFake, checkClean)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Resolve() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

// TestResolveAllowUnmetStandIn checks that the stanza standing in for an
// allowed unmet package keeps no Depends or Pre-Depends: they are unmet in
// the runtime status too, and apt would refuse the roots for them. It is
// held, so that apt does not replace it by the index's build of the same
// version, and still counts as installed where a root needs that version.
func TestResolveAllowUnmetStandIn(t *testing.T) {
	t.Parallel()

	dev := "dhi.io/golang:1.27.4-debian13-dev" + digest1
	runtime := "dhi.io/static:20250419-glibc-debian13" + digest2
	index := "Package: xvfb\nArchitecture: ARCH\nVersion: 2:21.1.16\nDepends: openssl (= 3.5.10)\nSHA256: " + strings.Repeat("1", 64) + "\n\n" +
		"Package: openssl\nArchitecture: ARCH\nVersion: 3.5.10\nPre-Depends: libssl3t64\ndepends: libc6, perl\nSHA256: " + strings.Repeat("2", 64) + "\n"
	unmet := execx.Result{Code: 100, Stdout: []byte("The following packages have unmet dependencies:\n ca-certificates : Depends: openssl but it is not installed\nE: Unmet dependencies.\n")}
	e := smallEngine(runtime,
		"Package: ca-certificates\nStatus: install ok installed\nArchitecture: all\nVersion: 1\nDepends: openssl\n",
		"Inst xvfb (2:21.1.16 DHI:trixie [ARCH])\n", index)
	e.check = map[string]execx.Result{"amd64": unmet, "arm64": unmet}
	for _, arch := range Arches {
		e.status[dev+" linux/"+arch] = ""
	}
	r, _, _ := newResolver(t, e, "")
	cfg := validIndex + `
[[stage]]
name = "closure"
image = "` + dev + `"
status_image = "` + runtime + `"
kind = "download"
packages = ["xvfb=2:21.1.16"]
allow_unmet = ["ca-certificates:openssl"]
`
	if _, err := r.Resolve(t.Context(), loadTestConfig(t, cfg)); err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	var seen bool
	for _, c := range e.containers {
		for _, st := range parseStanzas(c.files[statusPath]) {
			if st.field("Package") != "openssl" {
				continue
			}
			seen = true
			if got := st.field("Status"); got != "hold ok installed" {
				t.Errorf("the stand-in's Status = %q, want it held", got)
			}
			for _, f := range []string{"Depends", "Pre-Depends"} {
				if v := st.field(f); v != "" {
					t.Errorf("the stand-in keeps %s: %s", f, v)
				}
			}
		}
	}
	if !seen {
		t.Error("no resolution status held a stand-in for openssl")
	}
}

func TestResolveOverlay(t *testing.T) {
	t.Parallel()

	dev := "dhi.io/golang:1.27.4-debian13-dev" + digest1
	runtime := "dhi.io/static:20250419-glibc-debian13" + digest2
	playwright := "dhi.io/playwright:1.65.2-debian13@sha256:" + strings.Repeat("3", 64)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "build"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "build", "closure.sh"), []byte("#!/bin/bash\necho closure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := smallEngine(runtime, "", "Inst xvfb (2:21.1.16 DHI:trixie [ARCH])\n",
		"Package: xvfb\nArchitecture: ARCH\nVersion: 2:21.1.16\nSHA256: "+strings.Repeat("1", 64)+"\n")
	e.statusD = map[string]map[string]string{}
	e.trees = map[string]map[string]string{}
	for _, arch := range Arches {
		e.status[dev+" linux/"+arch] = ""
		e.statusD[runtime+" linux/"+arch] = map[string]string{"libc6": "Package: libc6\nVersion: 2.41\n"}
		e.trees[playwright+" linux/"+arch] = map[string]string{"usr/lib/chromium/chromium": "elf-" + arch}
	}
	delete(e.status, runtime+" linux/amd64")
	delete(e.status, runtime+" linux/arm64")
	e.overlayOut = map[string]string{"chromium": "Package: chromium\nVersion: 158.0\nArchitecture: amd64\n"}
	cfg := loadTestConfigIn(t, dir, validIndex+`
[[stage]]
name = "closure"
image = "`+dev+`"
status_image = "`+runtime+`"
kind = "download"
packages = ["xvfb=2:21.1.16"]
overlay = { image = "`+playwright+`", script = "build/closure.sh", args = ["/overlay", "/runtime/var/lib/dpkg/status.d", "/out", "/lists", "chromium"] }
`)
	r, log, _ := newResolver(t, e, dir)
	if _, err := r.Resolve(t.Context(), cfg); err != nil {
		t.Fatalf("Resolve() error = %v\n%s", err, log)
	}
	var stage *fakeContainer
	for _, c := range e.containers {
		if c.started {
			stage = c
		}
	}
	if stage.files[overlayScript] != "#!/bin/bash\necho closure\n" {
		t.Errorf("script in the container = %q", stage.files[overlayScript])
	}
	if stage.files["/overlay/usr/lib/chromium/chromium"] == "" {
		t.Errorf("the overlay image's tree is not under /overlay: %v", slices.Sorted(func(y func(string) bool) {
			for k := range stage.files {
				if !y(k) {
					return
				}
			}
		}))
	}
	if stage.files["/runtime/var/lib/dpkg/status.d/libc6"] == "" {
		t.Error("the status image's status.d is not under /runtime/var/lib/dpkg")
	}
	ran := slices.ContainsFunc(e.execs, func(a []string) bool {
		return slices.Equal(a, []string{overlayScript, "/overlay", "/runtime/var/lib/dpkg/status.d", "/out", "/lists", "chromium"})
	})
	if !ran {
		t.Errorf("the script did not run with its args; execs: %q", e.execs)
	}
	if !strings.Contains(stage.files[statusPath], "Package: chromium\nStatus: install ok installed\n") {
		t.Errorf("the overlay's output is not installed in the status:\n%s", stage.files[statusPath])
	}
	for _, want := range []string{playwright + " linux/amd64", playwright + " linux/arm64"} {
		if !slices.Contains(e.pulls, want) {
			t.Errorf("pulls %v lack %s", e.pulls, want)
		}
	}
}

func TestResolveOverlayScriptChanged(t *testing.T) {
	t.Parallel()

	dev := "dhi.io/golang:1.27.4-debian13-dev" + digest1
	playwright := "dhi.io/playwright:1.65.2-debian13@sha256:" + strings.Repeat("3", 64)
	dir := t.TempDir()
	script := filepath.Join(dir, "closure.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := smallEngine(dev, "", "Inst xvfb (2 DHI:trixie [ARCH])\n", "Package: xvfb\nVersion: 2\nSHA256: "+strings.Repeat("1", 64)+"\n")
	cfg := loadTestConfigIn(t, dir, validIndex+`
[[stage]]
name = "closure"
image = "`+dev+`"
kind = "install"
packages = ["xvfb=2"]
overlay = { image = "`+playwright+`", script = "closure.sh" }
`)
	// The lock's inputs cover the script apt.toml was read with, so one
	// that has changed since must not be run.
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, _, _ := newResolver(t, e, dir)
	_, err := r.Resolve(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "stage closure: overlay.script closure.sh changed since apt.toml was read") {
		t.Errorf("Resolve() error = %v, want one naming the changed script", err)
	}
	if len(e.containers) != 0 {
		t.Errorf("Resolve() started %d containers before refusing", len(e.containers))
	}
}

func TestResolveStatusAndStatusDOnce(t *testing.T) {
	t.Parallel()

	// A dev image that lists libssl3t64 in its status and, at another
	// version, in status.d: apt must see it once, at status.d's version,
	// which installedVersion reads too.
	image := "dhi.io/python:3.13.18-debian13-dev" + digest1
	e := smallEngine(image,
		"Package: libssl3t64\nStatus: install ok installed\nArchitecture: ARCH\nVersion: 3.5.9\n\nPackage: libc6\nStatus: install ok installed\nArchitecture: ARCH\nVersion: 2.41\n",
		"",
		"Package: libssl3t64\nArchitecture: ARCH\nVersion: 3.5.10\nSHA256: "+strings.Repeat("f", 64)+"\n")
	e.statusD = map[string]map[string]string{}
	for _, arch := range Arches {
		e.statusD[image+" linux/"+arch] = map[string]string{"libssl3t64": "Package: libssl3t64\nArchitecture: " + arch + "\nVersion: 3.5.10\n"}
	}
	cfg := loadTestConfig(t, validIndex+`
[[stage]]
name = "toolchain"
image = "`+image+`"
kind = "install"
packages = ["libssl3t64=3.5.10"]
`)
	r, log, _ := newResolver(t, e, "")
	lock, err := r.Resolve(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Resolve() error = %v\n%s", err, log)
	}
	// Already installed at the root's version, so locked without an Inst.
	if got := lock.Stages["toolchain"].Arch["amd64"]; len(got) != 1 || got[0].Package != "libssl3t64=3.5.10" {
		t.Errorf("amd64 list = %v, want libssl3t64=3.5.10 alone", got)
	}
	for _, c := range e.containers {
		s, ok := c.files[statusPath]
		if !ok {
			continue
		}
		if n := strings.Count(s, "Package: libssl3t64\n"); n != 1 || !strings.Contains(s, "Version: 3.5.10") {
			t.Errorf("status lists libssl3t64 %d times, want once at 3.5.10:\n%s", n, s)
		}
	}
}

func TestSleepOnTheClock(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := &Resolver{Log: io.Discard} // Sleep nil: the real clock
		calls := 0
		start := time.Now()
		err := r.retry(t.Context(), "stage s/amd64", "apt-get update", func() error {
			calls++
			if calls < 3 {
				return errors.New("503")
			}
			return nil
		})
		if err != nil || calls != 3 {
			t.Fatalf("retry() = %v after %d calls, want nil after 3", err, calls)
		}
		if got := time.Since(start); got != 40*time.Second {
			t.Errorf("retry() waited %s, want 10s + 30s", got)
		}

		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(3*time.Second, cancel)
		start = time.Now()
		err = r.retry(ctx, "stage s/amd64", "apt-get update", func() error { return errors.New("503") })
		if !errors.Is(err, context.Canceled) {
			t.Errorf("retry() cancelled during its wait = %v, want context.Canceled", err)
		}
		if got := time.Since(start); got != 3*time.Second {
			t.Errorf("retry() returned after %s, want 3s, when the context ended", got)
		}
	})
}

// TestResolveInstallDowngrade checks that an install stage refuses a
// lock that would downgrade a package its image has: apt-get install -y
// in the build refuses a downgrade, so the lock must fail first.
func TestResolveInstallDowngrade(t *testing.T) {
	t.Parallel()

	dev := "dhi.io/python:3.15.3-debian13-dev" + digest1
	sha := func(c string) string { return strings.Repeat(c, 64) }
	index := "Package: libssl3t64\nArchitecture: ARCH\nVersion: 3.5.9\nSHA256: " + sha("a") + "\n\n" +
		"Package: libssl3t64\nArchitecture: ARCH\nVersion: 3.5.10\nSHA256: " + sha("b") + "\n\n" +
		"Package: libssl-dev\nArchitecture: ARCH\nVersion: 3.5.9\nDepends: libssl3t64 (= 3.5.9)\nSHA256: " + sha("c") + "\n\n" +
		"Package: perl-base\nArchitecture: ARCH\nVersion: 5.40.1-6+dhi4\nSHA256: " + sha("d") + "\n"
	status := "Package: libssl3t64\nStatus: install ok installed\nArchitecture: ARCH\nVersion: 3.5.10\n\n" +
		"Package: perl-base\nStatus: install ok installed\nArchitecture: ARCH\nVersion: 5.40.1-6+dhi3\n"
	tests := []struct {
		name, packages, sim string
		want                []string
	}{
		{
			name:     "root",
			packages: `["libssl3t64=3.5.9"]`,
			sim:      "Inst libssl3t64 [3.5.10] (3.5.9 DHI:trixie [ARCH])\n",
			want: []string{
				"stage toolchain/amd64: " + dev + " has libssl3t64 3.5.10, which the roots need at 3.5.9",
				"libssl3t64=3.5.9, a root",
				"apt-get install -y refuses a downgrade",
			},
		},
		{
			name:     "exact-dependency-of-a-root",
			packages: `["libssl-dev=3.5.9"]`,
			sim:      "Inst libssl3t64 [3.5.10] (3.5.9 DHI:trixie [ARCH])\nInst libssl-dev (3.5.9 DHI:trixie [ARCH])\n",
			want: []string{
				"stage toolchain/amd64: " + dev + " has libssl3t64 3.5.10, which the roots need at 3.5.9",
				"libssl-dev=3.5.9, a root, depends on libssl3t64 (= 3.5.9)",
			},
		},
		{
			// An upgrade is no downgrade: perl-base moves up.
			name:     "upgrade",
			packages: `["perl-base=5.40.1-6+dhi4"]`,
			sim:      "Inst perl-base [5.40.1-6+dhi3] (5.40.1-6+dhi4 DHI:trixie [ARCH])\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := smallEngine(dev, status, tt.sim, index)
			e.lower = map[[2]string]bool{{"3.5.9", "3.5.10"}: true, {"5.40.1-6+dhi3", "5.40.1-6+dhi4"}: true}
			cfg := loadTestConfig(t, validIndex+`
[[stage]]
name = "toolchain"
image = "`+dev+`"
kind = "install"
packages = `+tt.packages+`
`)
			r, _, _ := newResolver(t, e, "")
			_, err := r.Resolve(t.Context(), cfg)
			if len(tt.want) == 0 {
				if err != nil {
					t.Fatalf("Resolve() error = %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Resolve() error = nil, want the downgrade refused")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
		})
	}
}

// TestResolveExactSiblings checks that each root's exact-version
// dependencies join the roots at that version, as changedetection's
// libxslt1-dev needs libxslt1.1 at its own build: without them apt takes
// the newest libxslt1.1 and cannot install the root.
func TestResolveExactSiblings(t *testing.T) {
	t.Parallel()

	const (
		dhi2 = "1.1.35-1.2+deb13u3+dhi2"
		dhi3 = "1.1.35-1.2+deb13u3+dhi3"
	)
	dev := "dhi.io/python:3.13.18-debian13-dev" + digest1
	sha := func(c string) string { return strings.Repeat(c, 64) }
	index := "Package: libxslt1-dev\nArchitecture: ARCH\nVersion: " + dhi2 + "\n" +
		"Depends: libxslt1.1 (= " + dhi2 + "), libxml2-dev (>= 2.9), libfoo (= 1) | libbar, libc6:any (= 2.41)\nSHA256: " + sha("a") + "\n\n" +
		"Package: libxslt1.1\nArchitecture: ARCH\nVersion: " + dhi2 + "\nSHA256: " + sha("b") + "\n\n" +
		"Package: libxslt1.1\nArchitecture: ARCH\nVersion: " + dhi3 + "\nSHA256: " + sha("c") + "\n\n" +
		"Package: libc6\nArchitecture: ARCH\nVersion: 2.41\nSHA256: " + sha("d") + "\n"
	e := smallEngine(dev, "Package: libc6\nStatus: install ok installed\nArchitecture: ARCH\nVersion: 2.41\n", "", index)
	cfg := loadTestConfig(t, validIndex+`
[[stage]]
name = "toolchain"
image = "`+dev+`"
kind = "install"
packages = ["libxslt1-dev=`+dhi2+`"]
`)
	var sims [][]string
	simArgv := func(argv []string) execx.Result {
		sims = append(sims, argv)
		arch := archOf(argv)
		if !slices.Contains(argv, "libxslt1.1="+dhi2) {
			return execx.Result{
				Code:   100,
				Stdout: []byte("The following packages have unmet dependencies:\n libxslt1-dev : Depends: libxslt1.1 (= " + dhi2 + ") but " + dhi3 + " is to be installed\n"),
				Stderr: []byte("E: Unable to correct problems, you have held broken packages.\n"),
			}
		}
		return execx.Result{Stdout: []byte("Inst libxslt1.1 (" + dhi2 + " DHI:trixie [" + arch + "])\nInst libxslt1-dev (" + dhi2 + " DHI:trixie [" + arch + "])\n")}
	}
	r, log, _ := newResolver(t, &simEngine{fakeEngine: e, simArgv: simArgv}, "")
	lock, err := r.Resolve(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Resolve() error = %v\n%s", err, log)
	}
	for _, arch := range Arches {
		want := []Deb{{Package: "libxslt1-dev=" + dhi2, SHA256: sha("a")}, {Package: "libxslt1.1=" + dhi2, SHA256: sha("b")}}
		if got := lock.Stages["toolchain"].Arch[arch]; !slices.Equal(got, want) {
			t.Errorf("%s list = %v, want %v", arch, got, want)
		}
	}
	for _, argv := range sims {
		// An alternative is apt's to choose, and an installed package at
		// the version needed stays as it is.
		for _, not := range []string{"libfoo=1", "libc6=2.41"} {
			if slices.Contains(argv, not) {
				t.Errorf("simulation %v asks for %s", argv, not)
			}
		}
	}
}
