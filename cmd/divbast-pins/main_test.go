// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/divbast/ci/internal/execx"
	"github.com/divbast/ci/internal/pins"
)

const commit = "ffc619947b5ba4e6520e3a0bc70680024e184b2f"

// containerfile is the start of the image's Containerfile, as the tool
// reads it: the commit of the upstream it builds, and DHI's Python.
const containerfile = `ARG APP_VERSION=1.2.0
ARG APP_COMMIT=` + commit + `
ARG RUNTIME_IMAGE=dhi.io/python:3.15.2-debian13@sha256:c6c9414d78bd285be1a4dacfb94ae61732c77019605b1678792823e319b720f6
FROM dhi.io/python:3.15.2-debian13-dev@sha256:c73e2cb9e8d56cfab7f01b99f67b2c830e84e7397dfe666d8bfaf5a69ad0ce85 AS deps
FROM ${RUNTIME_IMAGE}
`

// upstreamPath is where the test's GitHub serves upstream's own
// requirements.txt, at the Containerfile's commit.
const upstreamPath = "/owner/app/" + commit + "/requirements.txt"

// downloadPath is where the test's server serves a release file that
// [[checksum]] holds a build to, and download is what it serves.
const (
	downloadPath = "/download/file"
	download     = "the bytes of a release"
)

// wheel writes a pure wheel of name at version into dir, as a package
// index would serve it, requiring each of requires.
func wheel(t *testing.T, dir, name, version string, requires ...string) {
	t.Helper()
	taggedWheel(t, dir, name, version, "py3-none-any", requires...)
}

// taggedWheel writes a wheel of name at version, tagged tag, into dir,
// requiring each of requires.
func taggedWheel(t *testing.T, dir, name, version, tag string, requires ...string) {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	// A wheel's file name and its metadata folder spell the name with '_'
	file := strings.ReplaceAll(name, "-", "_")
	info := file + "-" + version + ".dist-info/"
	for path, text := range map[string]string{
		file + "/__init__.py": "",
		info + "METADATA":     "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n" + requiresDist(requires),
		info + "WHEEL":        "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: " + tag + "\n",
		info + "RECORD":       "",
	} {
		w, err := z.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file+"-"+version+"-"+tag+".whl"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// native writes a package with compiled code into dir: its source
// release, whose pyproject.toml's [build-system] requires each of build,
// and its compiled wheels for CPython 3.15 on Linux, on each architecture
// the image builds for. With no pure wheel,
// the image builds it from its source release.
func native(t *testing.T, dir, name, version string, build []string) {
	t.Helper()
	for _, arch := range []string{"x86_64", "aarch64"} {
		taggedWheel(t, dir, name, version, "cp315-cp315-manylinux_2_17_"+arch)
	}
	sdist(t, dir, name, version, build)
}

// sdist writes the source release of name at version into dir, whose
// pyproject.toml's [build-system] requires each of build.
func sdist(t *testing.T, dir, name, version string, build []string) {
	t.Helper()
	file := strings.ReplaceAll(name, "-", "_")
	top := file + "-" + version + "/"
	quoted := make([]string, 0, len(build))
	for _, b := range build {
		quoted = append(quoted, `"`+b+`"`)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ path, text string }{
		{top + "PKG-INFO", "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n"},
		{top + "pyproject.toml", "[build-system]\nrequires = [" + strings.Join(quoted, ", ") + "]\nbuild-backend = \"flit_core.buildapi\"\n"},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.path, Mode: 0o644, Size: int64(len(f.text)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file+"-"+version+".tar.gz"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// requiresDist is the METADATA lines that require each of requires.
func requiresDist(requires []string) string {
	var b strings.Builder
	for _, r := range requires {
		b.WriteString("Requires-Dist: " + r + "\n")
	}
	return b.String()
}

// server is the test's stand-in for GitHub and for a package index: what
// it serves can change while a test runs, and a path in failing is
// answered 503 that many times first. The index serves, by PEP 503's
// simple API, each file in index, with its sha256.
type server struct {
	mu       sync.Mutex
	upstream string
	failing  map[string]int
	index    string
	// compiledElsewhere names the projects whose every release PyPI's
	// JSON API says ships a compiled wheel for an older Python too, which
	// the index leaves out
	compiledElsewhere map[string]bool
}

func (s *server) set(upstream string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upstream = upstream
}

// serveIndex answers a request for the index: /simple/<name>/ lists the
// files of that project, by PEP 503's names, and /files/<file> serves
// one, by PEP 691's JSON, with an upload time 3 days ago and more. It
// reports whether the path was the index's.
func (s *server) serveIndex(t *testing.T, w http.ResponseWriter, path string) bool {
	t.Helper()
	if file, ok := strings.CutPrefix(path, "/files/"); ok {
		data, err := os.ReadFile(filepath.Join(s.index, filepath.Base(file)))
		if err != nil {
			http.NotFound(w, nil)
			return true
		}
		_, _ = w.Write(data) //nolint:gosec // G705: the test's own wheels and source releases, which uv reads as files, never a page
		return true
	}
	if release, ok := strings.CutPrefix(path, "/pypi/"); ok {
		s.serveRelease(t, w, release)
		return true
	}
	project, ok := strings.CutPrefix(path, "/simple/")
	if !ok {
		return false
	}
	project = strings.TrimSuffix(project, "/")
	entries, err := os.ReadDir(s.index)
	if err != nil {
		t.Error(err)
		return true
	}
	type file struct {
		Filename   string            `json:"filename"`
		URL        string            `json:"url"`
		Hashes     map[string]string `json:"hashes"`
		UploadTime string            `json:"upload-time"`
	}
	files := []file{}
	for _, e := range entries {
		name, _, _ := strings.Cut(e.Name(), "-")
		if pins.Normalize(name) != pins.Normalize(project) {
			continue
		}
		data, readErr := os.ReadFile(filepath.Join(s.index, e.Name()))
		if readErr != nil {
			t.Error(readErr)
			return true
		}
		// Long enough ago for the 3-day hold
		files = append(files, file{e.Name(), "/files/" + e.Name(), map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256(data))}, "2020-01-01T00:00:00Z"})
	}
	w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
	if err = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": project, "files": files}); err != nil {
		t.Error(err)
	}
	return true
}

// serveRelease answers PyPI's JSON API for release, <name>/<version>/json:
// the files of the index for it, and one compiled wheel for CPython 3.14
// when compiledElsewhere names it.
func (s *server) serveRelease(t *testing.T, w http.ResponseWriter, release string) {
	t.Helper()
	name, rest, _ := strings.Cut(release, "/")
	version, _, _ := strings.Cut(rest, "/")
	entries, err := os.ReadDir(s.index)
	if err != nil {
		t.Error(err)
		return
	}
	prefix := strings.ReplaceAll(name, "-", "_") + "-" + version
	urls := []map[string]string{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix+"-") || e.Name() == prefix+".tar.gz" {
			urls = append(urls, map[string]string{"filename": e.Name()})
		}
	}
	if s.compiledElsewhere[name] {
		urls = append(urls, map[string]string{"filename": prefix + "-cp314-cp314-manylinux_2_17_x86_64.whl"})
	}
	if err = json.NewEncoder(w).Encode(map[string]any{"urls": urls}); err != nil {
		t.Error(err)
	}
}

// fixture is a repository whose upstream requirements.txt is upstream,
// until the server changes it, served by a stand-in for GitHub, and a uv
// that resolves from the stand-in's package index alone, with a cache of
// its own. The index holds demo 1.0 and 2.0, gdrive 1.0, divbast-reader
// 1.0, which requires divbast-nose 1.0, and setuptools for the build
// group; a test adds what else it needs to srv.index. python/sources.toml
// is sources, with BASE for the server's URL.
func fixture(t *testing.T, upstream, sources string) (up *pins.Upstream, dir string, srv *server, log *bytes.Buffer) {
	t.Helper()
	srv = &server{upstream: upstream, failing: map[string]int{}, index: t.TempDir(), compiledElsewhere: map[string]bool{}}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		switch {
		case srv.failing[r.URL.Path] > 0:
			srv.failing[r.URL.Path]--
			http.Error(w, "busy", http.StatusServiceUnavailable)
		case r.URL.Path == downloadPath:
			_, _ = w.Write([]byte(download))
		case r.URL.Path == upstreamPath:
			_, _ = w.Write([]byte(srv.upstream))
		case srv.serveIndex(t, w, r.URL.Path):
		default:
			http.NotFound(w, r)
		}
	}))
	// uv drops connections it no longer needs, which is no failure
	ts.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	wheel(t, srv.index, "demo", "1.0")
	wheel(t, srv.index, "demo", "2.0")
	wheel(t, srv.index, "gdrive", "1.0")
	wheel(t, srv.index, "divbast-reader", "1.0", "divbast-nose>=1")
	wheel(t, srv.index, "divbast-nose", "1.0")
	wheel(t, srv.index, "setuptools", "80.0")
	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "python"), 0o750); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "Containerfile", containerfile)
	write(t, dir, "python/sources.toml", strings.ReplaceAll(sources, "BASE", ts.URL))
	log = &bytes.Buffer{}
	host := strings.TrimPrefix(ts.URL, "https://")
	return &pins.Upstream{
		Client: ts.Client(),
		Delays: []time.Duration{time.Millisecond, time.Millisecond},
		Log:    log,
		UV: pins.UV{Runner: execx.OS{Env: []string{
			"UV_DEFAULT_INDEX=" + ts.URL + "/simple", "UV_INSECURE_HOST=" + host,
			"UV_CACHE_DIR=" + t.TempDir(), "UV_PYTHON_DOWNLOADS=never",
		}}, Path: "uv"},
		PyPI: ts.URL + "/pypi",
	}, dir, srv, log
}

// sources is python/sources.toml as an app's names upstream's
// requirements.txt, leaving gdrive out, with BASE for the server's URL.
const sources = `requirements = ["BASE/owner/app/${APP_COMMIT}/requirements.txt"]
extra = []
leave_out = [{ name = "GDrive", reason = "the image does not install Google Drive support" }]
drop = []
build = ["setuptools"]
`

// dropping is sources with nose dropped.
var dropping = strings.Replace(sources, "drop = []", `drop = [{ name = "divbast-nose", reason = "divbast-reader requires it and never imports it" }]`, 1)

func read(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))) //nolint:gosec // G304: the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// runIn runs the command in dir, and returns its exit code, stdout and
// stderr.
func runIn(t *testing.T, up *pins.Upstream, dir string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = run(t.Context(), append([]string{"-C", dir}, args...), up, &out, &errs)
	return code, out.String(), errs.String()
}

// TestGenerateAndCheck writes the project and its lock, then holds them:
// -check passes on what it wrote, names the difference in a
// pyproject.toml edited by hand, and fails, with uv's word, on a uv.lock
// edited by hand; -check writes nothing. The package sources.toml leaves out is
// in neither file.
func TestGenerateAndCheck(t *testing.T) {
	t.Parallel()
	up, dir, _, _ := fixture(t, "demo>=1\nGDrive>=1 ; sys_platform == 'linux'\n", sources)

	if code, out, _ := runIn(t, up, dir, "-check"); code != 1 || !strings.Contains(out, "+++ pyproject.toml") {
		t.Errorf("-check before any project = %d, %q; want 1 and a diff creating pyproject.toml", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "pyproject.toml")); err == nil {
		t.Error("-check wrote pyproject.toml")
	}
	code, out, errs := runIn(t, up, dir)
	if code != 0 || out != "wrote pyproject.toml\nwrote uv.lock\n" || errs != "" {
		t.Fatalf("generate = %d, %q; stderr: %s; want 0, and both written", code, out, errs)
	}
	if read(t, dir, "Containerfile") != containerfile {
		t.Error("the Containerfile was rewritten")
	}
	pyproject, lock := read(t, dir, "pyproject.toml"), read(t, dir, "uv.lock")
	if strings.Contains(pyproject, "gdrive") || strings.Contains(lock, "gdrive") {
		t.Errorf("pyproject.toml =\n%s\nuv.lock =\n%s\nwant neither to name gdrive, which sources.toml leaves out", pyproject, lock)
	}
	if !strings.Contains(lock, "name = \"demo\"\nversion = \"2.0\"") || !strings.Contains(lock, `exclude-newer-span = "P3D"`) {
		t.Errorf("uv.lock =\n%s\nwant demo 2.0, held 3 days", lock)
	}
	if code, out, errs = runIn(t, up, dir, "-check"); code != 0 || out != "" {
		t.Errorf("-check when current = %d, %q (stderr %q); want 0 and nothing", code, out, errs)
	}

	// pyproject.toml edited by hand
	write(t, dir, "pyproject.toml", strings.Replace(pyproject, `"demo>=1"`, `"demo>=1,<2"`, 1))
	code, out, errs = runIn(t, up, dir, "-check")
	if code != 1 || !strings.Contains(out, `-    "demo>=1,<2",`) || !strings.Contains(out, `+    "demo>=1",`) || !strings.Contains(errs, "python/sources.toml") ||
		!strings.HasSuffix(errs, "run "+pins.Regenerate(dir)+", and commit what it writes\n") {
		t.Errorf("-check of an edited pyproject.toml = %d,\n%s\n%s\nwant 1 and a diff naming the change", code, out, errs)
	}
	if read(t, dir, "pyproject.toml") == pyproject {
		t.Error("-check rewrote pyproject.toml")
	}
	write(t, dir, "pyproject.toml", pyproject)

	// uv.lock edited by hand
	write(t, dir, "uv.lock", strings.Replace(lock, `name = "setuptools"`, `name = "setuptool"`, 1))
	if code, _, errs = runIn(t, up, dir, "-check"); code != 1 || !strings.Contains(errs, "uv.lock") || !strings.Contains(errs, "setuptool") {
		t.Errorf("-check of an edited uv.lock = %d, %q; want 1, naming uv.lock and uv's word on it", code, errs)
	}
}

// TestKeepsLockedVersions is upstream widening a range: the version
// uv.lock holds still meets it, so it stays, and only a resolve that
// Renovate's lock maintenance runs moves it.
func TestKeepsLockedVersions(t *testing.T) {
	t.Parallel()
	up, dir, srv, _ := fixture(t, "demo<2\ngdrive\n", sources)
	if code, _, errs := runIn(t, up, dir); code != 0 {
		t.Fatalf("generate = %d; stderr: %s", code, errs)
	}
	srv.set("demo>=1\ngdrive\n")
	if code, out, errs := runIn(t, up, dir); code != 0 || out != "wrote pyproject.toml\nwrote uv.lock\n" {
		t.Fatalf("generate after upstream moved = %d, %q; stderr: %s", code, out, errs)
	}
	if lock := read(t, dir, "uv.lock"); !strings.Contains(lock, "name = \"demo\"\nversion = \"1.0\"") {
		t.Errorf("uv.lock =\n%s\nwant demo 1.0 kept", lock)
	}
}

// TestWritesAllOrNone is each way a run fails after it has begun: a set
// uv cannot resolve, a package left out that upstream no longer names,
// and a server that keeps failing for upstream's requirements.txt. Each
// fails naming why, and writes nothing.
func TestWritesAllOrNone(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, upstream, failing string
		want                    []string
	}{
		{"unsatisfiable", "demo>=3\ngdrive\n", "", []string{"No solution found", "demo"}},
		{"stale-leave-out", "demo\n", "", []string{"leaves out GDrive, which upstream's requirements do not name: remove it"}},
		{"upstream-busy", "demo\ngdrive\n", upstreamPath, []string{"requirements.txt", "503"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			up, dir, srv, log := fixture(t, tt.upstream, sources)
			if tt.failing != "" {
				srv.mu.Lock()
				srv.failing[tt.failing] = 5
				srv.mu.Unlock()
			}
			code, out, errs := runIn(t, up, dir)
			if code != 1 || out != "" {
				t.Errorf("generate = %d, %q; want 1 and nothing written", code, out)
			}
			for _, w := range tt.want {
				if !strings.Contains(errs, w) {
					t.Errorf("stderr = %q; want it to name %q", errs, w)
				}
			}
			if read(t, dir, "Containerfile") != containerfile {
				t.Error("the Containerfile was rewritten")
			}
			for _, f := range []string{"pyproject.toml", "uv.lock"} {
				if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
					t.Errorf("%s was written", f)
				}
			}
			if tt.failing != "" && strings.Count(log.String(), "retrying") != 2 {
				t.Errorf("log = %q; want two retries, for three attempts", log.String())
			}
		})
	}
}

// TestSetChecksumNeverRewritten is a checksum that is set but that its
// download no longer matches: the run fails naming it, and the
// Containerfile keeps it.
func TestSetChecksumNeverRewritten(t *testing.T) {
	t.Parallel()
	up, dir, _, _ := fixture(t, "demo\ngdrive\n", sources+"\n[[checksum]]\narg = \"APP_SHA256\"\nurl = \"BASE"+downloadPath+"\"\n")
	const other = "0000000000000000000000000000000000000000000000000000000000000000"
	cf := "ARG APP_SHA256=" + other + "\n" + containerfile
	write(t, dir, "Containerfile", cf)
	code, _, errs := runIn(t, up, dir)
	if code != 1 || !strings.Contains(errs, "APP_SHA256 pins "+other) {
		t.Errorf("generate = %d, %q; want 1, naming APP_SHA256", code, errs)
	}
	if read(t, dir, "Containerfile") != cf {
		t.Error("the Containerfile was rewritten")
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"extra"}, &pins.Upstream{}, &stdout, &stderr); code != 2 {
		t.Errorf("run(extra) = %d, want 2", code)
	}
}

// TestTyFollowsPython checks ty.toml's python-version is the
// Containerfile's Python, held by -check and written with the project, so
// the pull request that brings a new DHI Python minor moves it too.
func TestTyFollowsPython(t *testing.T) {
	t.Parallel()
	up, dir, _, _ := fixture(t, "demo\ngdrive\n", sources)
	const ty = "[environment]\npython-version = \"3.14\"\n\n[terminal]\nerror-on-warning = true\n"
	write(t, dir, "ty.toml", ty)
	if code, out, _ := runIn(t, up, dir, "-check"); code != 1 || !strings.Contains(out, "--- ty.toml") || !strings.Contains(out, `+python-version = "3.15"`) {
		t.Errorf("-check of ty.toml on 3.14 = %d,\n%s\nwant 1 and a diff moving it to the Containerfile's 3.15", code, out)
	}
	if code, out, errs := runIn(t, up, dir); code != 0 || !strings.Contains(out, "wrote ty.toml") {
		t.Fatalf("generate = %d, %q; stderr: %s; want 0, and ty.toml written", code, out, errs)
	}
	if got, want := read(t, dir, "ty.toml"), strings.Replace(ty, "3.14", "3.15", 1); got != want {
		t.Errorf("ty.toml = %q, want %q", got, want)
	}
}

// TestFeatureNeedsItsFile is a python/sources.toml key whose feature
// turns on only with a file the repository lacks: the run fails, naming
// both, and writes nothing, with or without -check.
func TestFeatureNeedsItsFile(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, sources string
		want          []string
	}{
		{
			name:    "frozen",
			sources: sources + "\n[licences]\nfrozen = \"BASE/owner/app/v${APP_VERSION}/pyproject.toml\"\n",
			want:    []string{"[licences] frozen", pins.LicencesPath},
		},
		{
			name:    "checksum",
			sources: sources + "\n[[checksum]]\narg = \"NOPE_SHA256\"\nurl = \"BASE/download/file\"\n",
			want:    []string{"NOPE_SHA256"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			up, dir, _, _ := fixture(t, "demo\ngdrive\n", tt.sources)
			for _, args := range [][]string{nil, {"-check"}} {
				code, out, errs := runIn(t, up, dir, args...)
				if code != 1 || out != "" {
					t.Errorf("run %v = %d, %q; want 1 and nothing written", args, code, out)
				}
				for _, w := range tt.want {
					if !strings.Contains(errs, w) {
						t.Errorf("run %v: stderr = %q; want it to name %q", args, errs, w)
					}
				}
			}
			for _, f := range []string{"pyproject.toml", "uv.lock"} {
				if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
					t.Errorf("%s was written", f)
				}
			}
		})
	}
}

// TestDrop is a package, divbast-reader, that requires another,
// divbast-nose. With divbast-nose in sources.toml's drop, pyproject.toml
// overrides it with a marker no platform meets, and uv locks
// divbast-reader without it; -check fails, naming the override, once it
// is taken out of pyproject.toml. A drop no package requires any more,
// and one the project's own dependencies name, each fail, and nothing is
// written.
func TestDrop(t *testing.T) {
	t.Parallel()
	up, dir, _, _ := fixture(t, "divbast-reader\ngdrive\n", dropping)
	if code, out, errs := runIn(t, up, dir); code != 0 || !strings.Contains(out, "wrote uv.lock") {
		t.Fatalf("generate = %d, %q; stderr: %s", code, out, errs)
	}
	const override = "override-dependencies = [\n    \"divbast-nose ; sys_platform == 'never'\",\n]\n"
	pyproject, lock := read(t, dir, "pyproject.toml"), read(t, dir, "uv.lock")
	if !strings.Contains(pyproject, override) || !strings.Contains(lock, `name = "divbast-reader"`) || strings.Contains(lock, "[[package]]\nname = \"divbast-nose\"") {
		t.Errorf("pyproject.toml =\n%s\nuv.lock =\n%s\nwant divbast-nose overridden, and divbast-reader locked without it", pyproject, lock)
	}
	if code, out, errs := runIn(t, up, dir, "-check"); code != 0 || out != "" {
		t.Errorf("-check when current = %d, %q (stderr %q); want 0 and nothing", code, out, errs)
	}
	write(t, dir, "pyproject.toml", strings.Replace(pyproject, override, "", 1))
	if code, out, _ := runIn(t, up, dir, "-check"); code != 1 || !strings.Contains(out, "+override-dependencies = [") {
		t.Errorf("-check with the override removed = %d,\n%s\nwant 1 and a diff putting it back", code, out)
	}
	for name, tt := range map[string]struct{ upstream, want string }{
		"no-longer-needed": {"demo\ngdrive\n", "drop divbast-nose is no longer needed"},
		"named-directly":   {"divbast-reader\ndivbast-nose\ngdrive\n", "drop divbast-nose: the project's own dependencies name it"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up, dir, _, _ := fixture(t, tt.upstream, dropping)
			code, out, errs := runIn(t, up, dir)
			if code != 1 || out != "" || !strings.Contains(errs, tt.want) {
				t.Errorf("generate = %d, %q, stderr %q; want 1, nothing written, and %q", code, out, errs, tt.want)
			}
		})
	}
}

// build is the build group pyproject.toml in dir holds, one requirement a
// line.
func build(t *testing.T, dir string) string {
	t.Helper()
	pyproject := read(t, dir, "pyproject.toml")
	_, group, ok := strings.Cut(pyproject, "build = [")
	if !ok {
		t.Fatalf("pyproject.toml =\n%s\nholds no build group", pyproject)
	}
	group, _, _ = strings.Cut(group, "]\n")
	var out []string
	for line := range strings.Lines(group) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, strings.Trim(line, `",`))
		}
	}
	return strings.Join(out, " ")
}

// locked reports whether uv.lock in dir holds name at version.
func locked(t *testing.T, dir, name, version string) bool {
	t.Helper()
	return strings.Contains(read(t, dir, "uv.lock"), "[[package]]\nname = \""+name+"\"\nversion = \""+version+"\"\n")
}

// backendSources is sources with no build backend of its own, and a
// floor of its own on flit-core, so the build group is what the source
// releases ask for, but where python/sources.toml adds to it.
const backendSources = `requirements = ["BASE/owner/app/${APP_COMMIT}/requirements.txt"]
extra = []
leave_out = []
drop = []
build = ["flit-core>=3.0"]
`

// TestBuildBoundsFollowSources is a source release that raises its build
// backend's floor: the build group's bound is what each source release
// the lock takes asks for, met together with python/sources.toml's own,
// and moves, with the backend in uv.lock, when the lock moves to the
// release that raises it, as Renovate's lock update does, which -check
// finds stale until the command runs again. A [build-system] requirement
// whose marker the image's Linux CPython does not meet is left out.
func TestBuildBoundsFollowSources(t *testing.T) {
	t.Parallel()
	up, dir, srv, _ := fixture(t, "native<2\nother\n", backendSources)
	native(t, srv.index, "native", "1.0", []string{"flit_core >=3.2,<3.5", "legacy-only ; python_version < '3.10'", "winbuild ; sys_platform == 'win32'"})
	native(t, srv.index, "native", "2.0", []string{"flit_core>=3.9"})
	native(t, srv.index, "other", "1.0", []string{"flit-core>=3.1,<4"})
	for _, v := range []string{"3.2", "3.4", "3.9"} {
		wheel(t, srv.index, "flit-core", v)
	}
	if code, out, errs := runIn(t, up, dir); code != 0 || out != "wrote pyproject.toml\nwrote uv.lock\n" {
		t.Fatalf("generate = %d, %q; stderr: %s", code, out, errs)
	}
	if got := build(t, dir); got != "flit-core>=3.2,<3.5" || !locked(t, dir, "flit-core", "3.4") {
		t.Errorf("build group = %q, flit-core 3.4 locked: %t; want flit-core>=3.2,<3.5, native 1.0's and other 1.0's met together, and 3.4 locked", got, locked(t, dir, "flit-core", "3.4"))
	}
	if code, out, errs := runIn(t, up, dir, "-check"); code != 0 || out != "" {
		t.Errorf("-check when current = %d, %q (stderr %q); want 0 and nothing", code, out, errs)
	}

	// Upstream lifts its range, and the lock moves native to 2.0 alone, as
	// Renovate's update does, so its build asks for a newer flit-core
	srv.set("native\nother\n")
	if code, _, errs := runIn(t, up, dir); code != 0 || !locked(t, dir, "native", "1.0") {
		t.Fatalf("generate = %d, stderr %s; want native 1.0 kept", code, errs)
	}
	upgrade := exec.CommandContext(t.Context(), "uv", "lock", "--quiet", "--upgrade-package", "native")
	upgrade.Dir, upgrade.Env = dir, append(os.Environ(), up.UV.Runner.(execx.OS).Env...)
	if out, err := upgrade.CombinedOutput(); err != nil || !locked(t, dir, "native", "2.0") {
		t.Fatalf("uv lock --upgrade-package native: %v\n%s; want native 2.0", err, out)
	}
	if code, out, _ := runIn(t, up, dir, "-check"); code != 1 || !strings.Contains(out, `+    "flit-core>=3.9,<4",`) {
		t.Errorf("-check after native 2.0 = %d,\n%s\nwant 1 and a diff raising flit-core's floor", code, out)
	}
	if code, out, errs := runIn(t, up, dir); code != 0 || out != "wrote pyproject.toml\nwrote uv.lock\n" {
		t.Fatalf("generate after native 2.0 = %d, %q; stderr: %s", code, out, errs)
	}
	if got := build(t, dir); got != "flit-core>=3.9,<4" || !locked(t, dir, "flit-core", "3.9") || !locked(t, dir, "native", "2.0") {
		t.Errorf("build group = %q; want flit-core>=3.9,<4, with flit-core 3.9 and native 2.0 locked", got)
	}
	if code, out, errs := runIn(t, up, dir, "-check"); code != 0 || out != "" {
		t.Errorf("-check when current = %d, %q (stderr %q); want 0 and nothing", code, out, errs)
	}
}

// TestBuildBoundsDisjoint is two source releases that ask for build
// backend ranges no release meets together: the command fails, naming
// both packages, their asks and the backend, and writes nothing.
func TestBuildBoundsDisjoint(t *testing.T) {
	t.Parallel()
	up, dir, srv, _ := fixture(t, "native\nother\n", backendSources)
	native(t, srv.index, "native", "1.0", []string{"flit-core<3.5"})
	native(t, srv.index, "other", "1.0", []string{"flit-core>=3.9"})
	for _, v := range []string{"3.2", "3.9"} {
		wheel(t, srv.index, "flit-core", v)
	}
	code, out, errs := runIn(t, up, dir)
	want := "the build backend flit-core: native 1.0 asks for flit-core<3.5, and other 1.0 asks for flit-core>=3.9, and no release meets both"
	if code != 1 || out != "" || !strings.Contains(errs, want) {
		t.Errorf("generate = %d, %q, stderr %q; want 1, nothing written, and %q", code, out, errs, want)
	}
	for _, f := range []string{"pyproject.toml", "uv.lock"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s was written", f)
		}
	}
}

// TestBuildBoundsSettle is a build bound that moves the lock's source
// releases: native 2.0's build asks for pin-me 2, which requires native
// below 2, so the lock takes native 1.0, whose build asks for pin-me 1
// alone. The command locks until the build group stays, and -check then
// holds what it wrote.
func TestBuildBoundsSettle(t *testing.T) {
	t.Parallel()
	up, dir, srv, _ := fixture(t, "native\n", backendSources)
	native(t, srv.index, "native", "1.0", []string{"pin-me>=1"})
	native(t, srv.index, "native", "2.0", []string{"pin-me>=2"})
	wheel(t, srv.index, "pin-me", "1.0")
	wheel(t, srv.index, "pin-me", "2.0", "native<2")
	wheel(t, srv.index, "flit-core", "3.2")
	if code, out, errs := runIn(t, up, dir); code != 0 || out != "wrote pyproject.toml\nwrote uv.lock\n" {
		t.Fatalf("generate = %d, %q; stderr: %s", code, out, errs)
	}
	if got := build(t, dir); got != "flit-core>=3.0 pin-me>=1" || !locked(t, dir, "native", "1.0") || !locked(t, dir, "pin-me", "2.0") {
		t.Errorf("build group = %q; want flit-core>=3.0 pin-me>=1, with native 1.0 and pin-me 2.0 locked", got)
	}
	if code, out, errs := runIn(t, up, dir, "-check"); code != 0 || out != "" {
		t.Errorf("-check when current = %d, %q (stderr %q); want 0 and nothing", code, out, errs)
	}
}

// TestBuildBoundsBuiltFirst is a source release whose build imports
// another package the image builds from source, as cryptography's does
// cffi: that package is never in the build group, since the Containerfile
// builds it into the build venv first, and the release uv.lock holds of
// it must meet the ask.
func TestBuildBoundsBuiltFirst(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		ask, want string
		code      int
	}{
		"met":   {"cffi-like>=1", "flit-core>=3.0", 0},
		"unmet": {"cffi-like>=2", "native 1.0's [build-system] requires cffi-like>=2, and uv.lock holds cffi-like 1.0, which the build makes from its source release first", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up, dir, srv, _ := fixture(t, "native\ncffi-like\n", backendSources)
			native(t, srv.index, "native", "1.0", []string{tt.ask})
			native(t, srv.index, "cffi-like", "1.0", nil)
			wheel(t, srv.index, "flit-core", "3.2")
			code, _, errs := runIn(t, up, dir)
			switch {
			case code != tt.code:
				t.Errorf("generate = %d, stderr %q; want %d", code, errs, tt.code)
			case code == 0 && build(t, dir) != tt.want:
				t.Errorf("build group = %q; want %q, without cffi-like", build(t, dir), tt.want)
			case code == 1 && !strings.Contains(errs, tt.want):
				t.Errorf("stderr = %q; want %q", errs, tt.want)
			}
		})
	}
}

// fromSourceArg is the Containerfile's ARG PYTHON_FROM_SOURCE line.
const fromSourceArg = "ARG PYTHON_FROM_SOURCE="

// withFromSource is containerfile with an ARG PYTHON_FROM_SOURCE line set
// to value.
func withFromSource(value string) string {
	return fromSourceArg + value + "\n" + containerfile
}

// TestWheelsSwitchMatchesContainerfile is python/sources.toml's wheels
// key, which selects the PYTHON_FROM_SOURCE model, against the
// Containerfile's ARG PYTHON_FROM_SOURCE: either one without the other
// fails, naming both, and writes nothing, with or without -check; both
// write the packages built from source into the ARG; neither keeps the
// pure-wheel rule, and the Containerfile as it was.
func TestWheelsSwitchMatchesContainerfile(t *testing.T) {
	t.Parallel()
	const wheels = "wheels = []\n"
	for _, tt := range []struct {
		name, sources, containerfile string
		want                         string
	}{
		{name: "wheels without the ARG", sources: sources + wheels, containerfile: containerfile},
		{name: "the ARG without wheels", sources: sources, containerfile: withFromSource("")},
		{name: "both", sources: sources + wheels, containerfile: withFromSource(""), want: withFromSource("native")},
		{name: "neither", sources: sources, containerfile: containerfile, want: containerfile},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			up, dir, srv, _ := fixture(t, "demo\nnative\ngdrive\n", tt.sources)
			native(t, srv.index, "native", "1.0", []string{"setuptools"})
			write(t, dir, "Containerfile", tt.containerfile)
			if tt.want != "" {
				if code, _, errs := runIn(t, up, dir); code != 0 {
					t.Fatalf("generate = %d; stderr: %s", code, errs)
				}
				if got := read(t, dir, "Containerfile"); got != tt.want {
					t.Errorf("Containerfile =\n%s\nwant\n%s", got, tt.want)
				}
				return
			}
			for _, args := range [][]string{nil, {"-check"}} {
				code, out, errs := runIn(t, up, dir, args...)
				if code != 1 || out != "" || !strings.Contains(errs, "wheels") || !strings.Contains(errs, "ARG PYTHON_FROM_SOURCE") {
					t.Errorf("run %v = %d, %q, stderr %q; want 1, nothing written, and both wheels and ARG PYTHON_FROM_SOURCE named", args, code, out, errs)
				}
			}
			for _, f := range []string{"pyproject.toml", "uv.lock"} {
				if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
					t.Errorf("%s was written", f)
				}
			}
		})
	}
}

// TestRuffFollowsPython checks ruff.toml's target-version is the
// Containerfile's Python, as ruff names it, written with the project; and
// that with no ruff.toml none is written.
func TestRuffFollowsPython(t *testing.T) {
	t.Parallel()
	up, dir, _, _ := fixture(t, "demo\ngdrive\n", sources)
	if code, _, errs := runIn(t, up, dir); code != 0 {
		t.Fatalf("generate = %d; stderr: %s", code, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "ruff.toml")); err == nil {
		t.Error("ruff.toml was written where there was none")
	}
	const ruff = "target-version = \"py314\"\nline-length = 120\n"
	write(t, dir, "ruff.toml", ruff)
	if code, out, errs := runIn(t, up, dir); code != 0 || out != "wrote ruff.toml\n" {
		t.Fatalf("generate = %d, %q; stderr: %s; want 0, and ruff.toml written", code, out, errs)
	}
	if got, want := read(t, dir, "ruff.toml"), strings.Replace(ruff, "py314", "py315", 1); got != want {
		t.Errorf("ruff.toml = %q, want %q", got, want)
	}
}

// fromSources is sources in the PYTHON_FROM_SOURCE model, with jq built
// alone, its build pinning one Cython that build's does not take.
const fromSources = `requirements = ["BASE/owner/app/${APP_COMMIT}/requirements.txt"]
extra = []
leave_out = [{ name = "GDrive", reason = "the image does not install Google Drive support" }]
drop = []
build = ["cython>=3.2.9", "setuptools"]
alone = [{ name = "jq", reason = "it asks for one Cython exactly" }]
wheels = []
`

// fromSourceFixture is fixture with fromSources, or sources as given, an
// ARG PYTHON_FROM_SOURCE in the Containerfile, and an upstream of demo,
// jq, which ships compiled wheels and a source release that pins
// cython==3.2.3, and frozen, whose release ships a pure wheel and a
// source release, and compiled wheels for an older Python alone.
func fromSourceFixture(t *testing.T, sources string) (up *pins.Upstream, dir string, srv *server) {
	t.Helper()
	up, dir, srv, _ = fixture(t, "demo\njq\nfrozen\ngdrive\n", sources)
	native(t, srv.index, "jq", "1.13.0", []string{"cython==3.2.3", "setuptools>=43"})
	wheel(t, srv.index, "frozen", "1.8.0")
	sdist(t, srv.index, "frozen", "1.8.0", []string{"setuptools>=47"})
	srv.compiledElsewhere["frozen"] = true
	wheel(t, srv.index, "cython", "3.2.3")
	wheel(t, srv.index, "cython", "3.2.9")
	write(t, dir, "Containerfile", withFromSource(""))
	return up, dir, srv
}

// TestFromSource writes the project in the PYTHON_FROM_SOURCE model: the
// group alone build-jq holds what jq's source release pins with ==, read
// after a lock, and conflicts with build, which holds what the other
// source releases ask for; uv.lock holds Cython at both versions; jq and
// frozen, whose release ships compiled wheels for an older Python, build
// from source; and -check passes until PYTHON_FROM_SOURCE is edited.
func TestFromSource(t *testing.T) {
	t.Parallel()
	up, dir, _ := fromSourceFixture(t, fromSources)
	if code, _, errs := runIn(t, up, dir); code != 0 {
		t.Fatalf("generate = %d; stderr: %s", code, errs)
	}
	pyproject := read(t, dir, "pyproject.toml")
	for _, want := range []string{
		"# jq builds alone, with what its source release's [build-system] pins with ==: it asks for one Cython exactly\nbuild-jq = [\n    \"cython==3.2.3\",\n]\n",
		"conflicts = [\n    [{ group = \"build\" }, { group = \"build-jq\" }],\n]\n",
	} {
		if !strings.Contains(pyproject, want) {
			t.Errorf("pyproject.toml =\n%s\nwant it to hold\n%s", pyproject, want)
		}
	}
	if got := build(t, dir); got != "cython>=3.2.9 setuptools>=47" {
		t.Errorf("build group = %q; want cython>=3.2.9 setuptools>=47, jq's == pin its own group's", got)
	}
	if !locked(t, dir, "cython", "3.2.3") || !locked(t, dir, "cython", "3.2.9") {
		t.Errorf("uv.lock =\n%s\nwant cython 3.2.3 for build-jq and 3.2.9 for build", read(t, dir, "uv.lock"))
	}
	cf := read(t, dir, "Containerfile")
	if want := withFromSource("frozen,jq"); cf != want {
		t.Errorf("Containerfile =\n%s\nwant\n%s", cf, want)
	}
	if code, out, errs := runIn(t, up, dir, "-check"); code != 0 || out != "" {
		t.Fatalf("-check when current = %d, %q (stderr %q); want 0 and nothing", code, out, errs)
	}
	write(t, dir, "Containerfile", withFromSource("jq"))
	if code, out, _ := runIn(t, up, dir, "-check"); code != 1 || !strings.Contains(out, "+"+fromSourceArg+"frozen,jq") {
		t.Errorf("-check with PYTHON_FROM_SOURCE stale = %d\n%s; want 1 and its diff", code, out)
	}
}

// TestAloneNotFromSource fails a run whose alone names a package the image
// takes the wheel of, which needs no build of its own.
func TestAloneNotFromSource(t *testing.T) {
	t.Parallel()
	up, dir, _ := fromSourceFixture(t, strings.Replace(fromSources, `name = "jq"`, `name = "demo"`, 1))
	if code, _, errs := runIn(t, up, dir); code != 1 || !strings.Contains(errs, "alone demo") {
		t.Errorf("generate with alone naming a pure package = %d, stderr %q; want 1, naming it", code, errs)
	}
}

// TestWheelsNeedCompiledWheels takes jq's compiled wheels when wheels
// names it, and refuses wheels naming a package with no compiled wheel.
func TestWheelsNeedCompiledWheels(t *testing.T) {
	t.Parallel()
	taken := strings.Replace(strings.Replace(fromSources, `wheels = []`, `wheels = [{ name = "jq", reason = "its crates have no lock" }]`, 1),
		`alone = [{ name = "jq", reason = "it asks for one Cython exactly" }]`, `alone = []`, 1)
	up, dir, _ := fromSourceFixture(t, taken)
	if code, _, errs := runIn(t, up, dir); code != 0 {
		t.Fatalf("generate with jq's wheels taken = %d; stderr: %s", code, errs)
	}
	if got, want := read(t, dir, "Containerfile"), withFromSource("frozen"); got != want {
		t.Errorf("Containerfile =\n%s\nwant\n%s", got, want)
	}
	up, dir, _ = fromSourceFixture(t, strings.Replace(fromSources, `wheels = []`, `wheels = [{ name = "demo", reason = "none" }]`, 1))
	if code, _, errs := runIn(t, up, dir); code != 1 || !strings.Contains(errs, "wheels demo") {
		t.Errorf("generate with wheels naming a pure package = %d, stderr %q; want 1, naming it", code, errs)
	}
}

// TestBuildBoundsPip, in the PYTHON_FROM_SOURCE model, leaves out a bare
// ask of pip, which the build venv runs every build with, and refuses one
// with a version.
func TestBuildBoundsPip(t *testing.T) {
	t.Parallel()
	up, dir, srv := fromSourceFixture(t, fromSources)
	sdist(t, srv.index, "frozen", "1.8.0", []string{"setuptools>=47", "pip"})
	if code, _, errs := runIn(t, up, dir); code != 0 {
		t.Fatalf("generate = %d; stderr: %s", code, errs)
	}
	if got := build(t, dir); strings.Contains(got, "pip") {
		t.Errorf("build group = %q; pip is in it", got)
	}
	up, dir, srv = fromSourceFixture(t, fromSources)
	sdist(t, srv.index, "frozen", "1.8.0", []string{"setuptools>=47", "pip>=25"})
	if code, _, errs := runIn(t, up, dir); code != 1 || !strings.Contains(errs, "frozen 1.8.0's [build-system] requires pip>=25") {
		t.Errorf("generate with a pip range = %d, stderr %q; want 1, naming it", code, errs)
	}
}
