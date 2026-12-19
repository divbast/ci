// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/divbast/ci/internal/execx"
)

const commit = "ffc619947b5ba4e6520e3a0bc70680024e184b2f"

// server stands in for GitHub: it serves files by path, and answers each
// path in failing with a 503 that many times first. It returns the
// upstream and the server's URL.
func server(t *testing.T, files map[string]string, failing map[string]int) (up *Upstream, base string, log *bytes.Buffer) {
	t.Helper()
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if failing[r.URL.Path] > 0 {
			failing[r.URL.Path]--
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		text, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(text))
	}))
	t.Cleanup(srv.Close)
	log = &bytes.Buffer{}
	return &Upstream{Client: srv.Client(), Delays: []time.Duration{time.Millisecond, time.Millisecond}, Log: log, UV: UV{Runner: execx.OS{}, Path: "uv"}}, srv.URL, log
}

// repo writes a repository holding containerfile and sources, and
// returns it, opened.
func repo(t *testing.T, sources string) *os.Root {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "python"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{ContainerfilePath: containerfile, SourcesPath: sources} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// TestPrepare is an upstream whose requirements.txt names a second file
// by -r, with an extra, a package left out and build backends:
// pyproject.toml lists upstream's requirements, then the second file's,
// less the one left out, then the extra, each once, with the build group
// apart.
// The first fetch fails once and is retried, and the retry is logged.
func TestPrepare(t *testing.T) {
	t.Parallel()
	dir := "/owner/app/" + commit + "/"
	up, base, log := server(t, map[string]string{
		dir + "requirements.txt": "# upstream\nsix==1.17.0\nCherryPy>=18 ; sys_platform == 'linux'\n-r optional.txt\n",
		dir + "optional.txt":     "six==1.17.0\nAPScheduler\nPyDrive2>=1.15 ; python_version >= '3.8'\n",
	}, map[string]int{dir + "requirements.txt": 1})
	root := repo(t, `requirements = ["`+base+`/owner/app/${APP_COMMIT}/requirements.txt"]
extra = [{ requirement = "psycopg2 >= 2.9.5", reason = "PostgreSQL support the image enables" }]
leave_out = [{ name = "pydrive2", reason = "Google Drive support is not in the image" }]
drop = [{ name = "Nose", reason = "a package requires it and never imports it" }]
build = ["setuptools", "Wheel"]
vendored = ["Certifi", "urllib3 < 3"]
`)
	p, err := Prepare(t.Context(), up, root)
	if err != nil {
		t.Fatal(err)
	}
	pyproject, err := p.pyproject(nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `dependencies = [
    "six==1.17.0",
    "cherrypy>=18 ; sys_platform == 'linux'",
    "apscheduler",
    "psycopg2>=2.9.5",
]
`
	if !strings.Contains(string(pyproject), want) || !strings.Contains(string(pyproject), "build = [\n    \"setuptools\",\n    \"wheel\",\n]\n") ||
		!strings.Contains(string(pyproject), "vendored = [\n    \"certifi\",\n    \"urllib3<3\",\n]\n") {
		t.Errorf("pyproject.toml =\n%s\nwant\n%s\nand the build and vendored groups", pyproject, want)
	}
	if !strings.Contains(string(pyproject), `requires-python = "==3.15.*"`) || !strings.Contains(string(pyproject), `exclude-newer = "3 days"`) {
		t.Errorf("pyproject.toml =\n%s\nwant the Containerfile's Python and the 3-day hold", pyproject)
	}
	if !strings.Contains(string(pyproject), "override-dependencies = [\n    \"nose ; sys_platform == 'never'\",\n]\n") {
		t.Errorf("pyproject.toml =\n%s\nwant nose, which sources.toml drops, overridden by a marker no platform meets", pyproject)
	}
	if got := log.String(); strings.Count(got, "retrying") != 1 || !strings.Contains(got, "attempt 1 of 3") || !strings.Contains(got, "503") {
		t.Errorf("log = %q; want the one retry, naming the attempt and the answer", got)
	}
}

// TestPrepareRefused is each requirements URL the tool will not read,
// and a server that keeps failing: it fails, naming why, after the third
// attempt and no later.
func TestPrepareRefused(t *testing.T) {
	t.Parallel()
	path := "/owner/app/" + commit + "/requirements.txt"
	for _, tt := range []struct{ name, url, want string }{
		{"http", "http://example.com/" + commit + "/requirements.txt", "not https"},
		{"no-commit", "BASE/owner/app/main/requirements.txt", "no full commit"},
		{"undefined-arg", "BASE/owner/app/${APP_REF}/requirements.txt", "APP_REF"},
		{"not-served", "BASE/owner/app/${APP_COMMIT}/other.txt", "404"},
		{"always-busy", "BASE" + path, "503"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			up, base, log := server(t, map[string]string{path: "six\n"}, map[string]int{path: 5})
			root := repo(t, `requirements = ["`+strings.Replace(tt.url, "BASE", base, 1)+`"]
extra = []
leave_out = []
drop = []
build = []
`)
			if _, err := Prepare(t.Context(), up, root); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Prepare() = %v; want an error naming %q", err, tt.want)
			}
			if tt.name == "always-busy" && strings.Count(log.String(), "retrying") != 2 {
				t.Errorf("log = %q; want two retries, for three attempts", log.String())
			}
		})
	}
}

// TestPrepareDropRefused is a drop that build or vendored also names: the
// package is installed there, so it cannot be dropped.
func TestPrepareDropRefused(t *testing.T) {
	t.Parallel()
	for group, other := range map[string]string{"build": "vendored", "vendored": "build"} {
		t.Run(group, func(t *testing.T) {
			t.Parallel()
			up, _, _ := server(t, nil, nil)
			root := repo(t, "requirements = []\nextra = []\nleave_out = []\n"+other+" = []\n"+
				"drop = [{ name = \"Nose\", reason = \"nothing imports it\" }]\n"+group+" = [\"nose>=1\"]\n")
			if _, err := Prepare(t.Context(), up, root); err == nil || !strings.Contains(err.Error(), "drop Nose: build or vendored names it") {
				t.Errorf("Prepare() = %v; want it to refuse a drop that %s names", err, group)
			}
		})
	}
}

// TestLockUnsatisfiable is a set no release satisfies: Lock fails with
// uv's own message, which names the conflict. uv finds it offline.
func TestLockUnsatisfiable(t *testing.T) {
	t.Parallel()
	pyproject, err := Pyproject(&Project{Python: "3.15", Dependencies: []string{"six==1.16.0", "six==1.17.0"}})
	if err != nil {
		t.Fatal(err)
	}
	up := &Upstream{UV: UV{Runner: execx.OS{Env: []string{"UV_OFFLINE=1", "UV_CACHE_DIR=" + t.TempDir()}}, Path: "uv"}}
	_, err = Lock(t.Context(), up, pyproject, nil)
	if err == nil || !strings.Contains(err.Error(), "No solution found") || !strings.Contains(err.Error(), "six==1.16.0 and six==1.17.0") {
		t.Errorf("Lock() = %v; want uv's message naming the conflict", err)
	}
}

// TestRegenerateNamesDirFromCI names the command that rewrites the files
// in a directory as a repository runs it from its .ci checkout: its -C is
// the directory as seen from the nearest .ci above it that has
// divbast-pins, at the repository's root or in a layer of it, and the root
// where no .ci has.
func TestRegenerateNamesDirFromCI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, ci, dir, want string
	}{
		{"root", "repo/.ci/cmd/divbast-pins", "repo", "go -C .ci run ./cmd/divbast-pins -C .."},
		{"layer", "repo/.ci/cmd/divbast-pins", "repo/layers/python", "go -C .ci run ./cmd/divbast-pins -C ../layers/python"},
		{"no .ci", "", "repo", "go -C .ci run ./cmd/divbast-pins -C .."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tree := t.TempDir()
			for _, d := range []string{tt.ci, tt.dir} {
				if d == "" {
					continue
				}
				if err := os.MkdirAll(filepath.Join(tree, filepath.FromSlash(d)), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			if got := Regenerate(filepath.Join(tree, filepath.FromSlash(tt.dir))); got != tt.want {
				t.Errorf("Regenerate(%s) = %q, want %q", tt.dir, got, tt.want)
			}
		})
	}
}
