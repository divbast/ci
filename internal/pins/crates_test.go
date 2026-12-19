// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"bytes"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// registry is crates.io's crates the fixture's lock takes, each one's
// Cargo.toml as cargo publish writes it.
var registry = map[string]string{
	// pyo3, with a Windows-only dependency: every target counts
	"pyo3-0.29.0": "[package]\nname = \"pyo3\"\nversion = \"0.29.0\"\nlicense = \"MIT OR Apache-2.0\"\n\n" +
		"[features]\nextension-module = []\n\n[target.'cfg(windows)'.dependencies.winapi]\nversion = \"0.3\"\n",
	// the old slash form of OR
	"winapi-0.3.9": "[package]\nname = \"winapi\"\nversion = \"0.3.9\"\nlicense = \"MIT/Apache-2.0\"\n",
	// std, a default, takes stdx, which the workspace's default-features
	// = false keeps out; derive, which the workspace asks for, and alloc,
	// which the member adds, take a crate each
	"serde-1.0.0": "[package]\nname = \"serde\"\nversion = \"1.0.0\"\nlicense = \"MIT OR Apache-2.0\"\n\n" +
		"[features]\ndefault = [\"std\"]\nstd = [\"dep:stdx\"]\nderive = [\"dep:serde_derive\"]\nalloc = [\"dep:serde_alloc\"]\n\n" +
		"[dependencies.stdx]\nversion = \"1\"\noptional = true\n\n[dependencies.serde_derive]\nversion = \"1\"\noptional = true\n\n" +
		"[dependencies.serde_alloc]\nversion = \"1\"\noptional = true\n",
	"serde_derive-1.0.0": "[package]\nname = \"serde_derive\"\nversion = \"1.0.0\"\nlicense = \"MIT\"\n",
	"serde_alloc-1.0.0":  "[package]\nname = \"serde_alloc\"\nversion = \"1.0.0\"\nlicense = \"MIT-0\"\n",
	// a default of the extension's crate's own
	"zstd-1.0.0":      "[package]\nname = \"zstd\"\nversion = \"1.0.0\"\nlicense = \"BSD-3-Clause\"\n",
	"jobserver-1.0.0": "[package]\nname = \"jobserver\"\nversion = \"1.0.0\"\nlicense = \"Apache-2.0\"\n",
	// a weak feature turns its dependency on, as Cargo's resolver does;
	// idna only by a feature a member's dev-dependency asks for
	"url-2.5.8": "[package]\nname = \"url\"\nversion = \"2.5.8\"\nlicense = \"MIT OR Apache-2.0\"\n\n" +
		"[features]\ndefault = [\"std\"]\nstd = [\"weakdep?/std\"]\nextra = [\"dep:idna\"]\n\n" +
		"[dependencies.weakdep]\nversion = \"1\"\noptional = true\n\n[dependencies.idna]\nversion = \"1\"\noptional = true\n",
	"weakdep-1.0.0": "[package]\nname = \"weakdep\"\nversion = \"1.0.0\"\nlicense = \"Zlib\"\n\n[features]\nstd = []\n",
	"idna-1.0.0":    "[package]\nname = \"idna\"\nversion = \"1.0.0\"\nlicense = \"Unicode-3.0\"\n",
	"syn-2.0.0":     "[package]\nname = \"syn\"\nversion = \"2.0.0\"\nlicense = \"ISC\"\n",
	"syn-1.0.0":     "[package]\nname = \"syn\"\nversion = \"1.0.0\"\nlicense = \"0BSD\"\n",
	"cc-1.0.0": "[package]\nname = \"cc\"\nversion = \"1.0.0\"\nlicense = \"MIT\"\n\n[features]\njobs = [\"dep:jobserver\"]\n\n" +
		"[dependencies.jobserver]\nversion = \"1\"\noptional = true\n",
	// what only a dev-dependency or a feature nobody asks for takes
	"tester-1.0.0": "[package]\nname = \"tester\"\nversion = \"1.0.0\"\nlicense = \"GPL-3.0-only\"\n\n[dependencies.syn]\nversion = \"1\"\n",
	"opt-1.0.0":    "[package]\nname = \"opt\"\nversion = \"1.0.0\"\nlicense = \"BSL-1.0\"\n",
}

// rustSdist is a maturin source release: a workspace whose py crate is
// the extension, and the lock that holds every crate.
func rustSdist() Sdist {
	return Sdist{
		Project: []byte("[build-system]\nrequires = [\"maturin>=1.9\"]\nbuild-backend = \"maturin\"\n\n" +
			"[tool.maturin]\nmanifest-path = \"crates/py/Cargo.toml\"\nfeatures = [\"pyo3/extension-module\", \"core/opt\"]\n"),
		Files: map[string][]byte{
			"Cargo.toml": []byte("[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.package]\nversion = \"1.0.0\"\nlicense = \"MIT\"\n\n" +
				"[workspace.dependencies]\nserde = { version = \"1\", default-features = false, features = [\"derive\"] }\n"),
			"crates/py/Cargo.toml": []byte("[package]\nname = \"py\"\nversion.workspace = true\nlicense.workspace = true\n\n" +
				"[features]\ndefault = [\"zstd\"]\n\n" +
				"[dependencies]\ncore = { path = \"../core\" }\npyo3 = \"0.29\"\nzstd = { version = \"1\", optional = true }\n\n[dev-dependencies]\ntester = \"1\"\n"),
			"crates/core/Cargo.toml": []byte("[package]\nname = \"core\"\nversion = { workspace = true }\nlicense = \"Apache-2.0\"\n\n" +
				"[dependencies]\nserde = { workspace = true, features = [\"alloc\"] }\nurl = { version = \"2\" }\nsyn = \"2\"\nopt = { version = \"1\", optional = true }\n\n" +
				"[build-dependencies]\ncc = \"1\"\nsyn1 = { package = \"syn\", version = \"1\" }\n\n[dev-dependencies]\nurl = { version = \"2\", features = [\"extra\"], default-features = false }\n"),
			"crates/deep/x/Cargo.lock": []byte("version = 4\n"),
			"A/Cargo.lock":             []byte("version = 4\n"),
			"Cargo.lock": []byte(`version = 4

[[package]]
name = "cc"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "core"
version = "1.0.0"
dependencies = [
 "cc",
 "opt",
 "serde",
 "syn 1.0.0",
 "syn 2.0.0",
 "url",
]

[[package]]
name = "idna"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "opt"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "py"
version = "1.0.0"
dependencies = [
 "core",
 "pyo3",
 "tester",
 "zstd",
]

[[package]]
name = "pyo3"
version = "0.29.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "winapi",
]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "serde_alloc",
 "serde_derive",
]

[[package]]
name = "serde_alloc"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "serde_derive"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tester"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "syn 1.0.0",
]

[[package]]
name = "url"
version = "2.5.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "idna",
 "weakdep",
]

[[package]]
name = "weakdep"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "winapi"
version = "0.3.9"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "zstd"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`),
		},
	}
}

// crateServer serves registry as static.crates.io does, each crate a
// .crate archive with its Cargo.toml after other files, and counts the
// requests.
func crateServer(t *testing.T, crates map[string]string) *Upstream {
	t.Helper()
	archives := map[string][]byte{}
	for nv, manifest := range crates {
		archives[nv] = tarGz(t, map[string]string{nv + "/Cargo.toml": manifest})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /<name>/<name>-<version>.crate
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
		body, ok := archives[strings.TrimSuffix(parts[len(parts)-1], ".crate")]
		if len(parts) != 2 || !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return &Upstream{Client: srv.Client(), Delays: []time.Duration{}, Crates: &CratesIO{Base: srv.URL}}
}

// TestShippedCrates reads the crates a maturin build compiles in, as the
// SBOM maturin writes lists them: from the extension's crate, by the
// lock nearest the release's top, along normal and build dependencies,
// on every target, never dev ones; with the features maturin asks for,
// one of them an optional dependency's own name, the defaults, a weak
// feature's dependency and what a member's dev-dependency asks for
// unified in; one version of two by its requirement, one under another
// name; the workspace's inherited version, licence and dependency, with
// its features and its defaults off, and the member's features added;
// and the old slash form of OR read as OR.
func TestShippedCrates(t *testing.T) {
	t.Parallel()
	c := crateServer(t, registry)
	got, err := ShippedCrates(t.Context(), c, "pkg", rustSdist())
	if err != nil {
		t.Fatal(err)
	}
	want := []Crate{
		{"cc", "1.0.0", "MIT"},
		{"core", "1.0.0", "Apache-2.0"},
		{"idna", "1.0.0", "Unicode-3.0"},
		{"opt", "1.0.0", "BSL-1.0"},
		{"pyo3", "0.29.0", "MIT OR Apache-2.0"},
		{"serde", "1.0.0", "MIT OR Apache-2.0"},
		{"serde_alloc", "1.0.0", "MIT-0"},
		{"serde_derive", "1.0.0", "MIT"},
		{"syn", "1.0.0", "0BSD"},
		{"syn", "2.0.0", "ISC"},
		{"url", "2.5.8", "MIT OR Apache-2.0"},
		{"weakdep", "1.0.0", "Zlib"},
		{"winapi", "0.3.9", "MIT OR Apache-2.0"},
		{"zstd", "1.0.0", "BSD-3-Clause"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("ShippedCrates() =\n%v\nwant\n%v", got, want)
	}

	// The root's own default features off, and pyo3's licence read as
	// the extension's workspace gives it
	s := rustSdist()
	s.Files["crates/core/Cargo.toml"] = []byte(strings.Replace(string(s.Files["crates/core/Cargo.toml"]), "url = { version = \"2\" }", "url = { version = \"2\", default-features = false }", 1))
	if got, err = ShippedCrates(t.Context(), c, "pkg", s); err != nil || slices.ContainsFunc(got, func(c Crate) bool { return c.Name == "weakdep" }) {
		t.Errorf("ShippedCrates() with url's defaults off = %v, %v; want no weakdep, which only url's std asks for", got, err)
	}

	// no-default-features leaves the extension's own default, zstd, out
	s = rustSdist()
	s.Project = append(s.Project, []byte("no-default-features = true\n")...)
	if got, err = ShippedCrates(t.Context(), c, "pkg", s); err != nil || slices.ContainsFunc(got, func(c Crate) bool { return c.Name == "zstd" }) || len(got) != len(want)-1 {
		t.Errorf("ShippedCrates() with no-default-features = %v, %v; want all but zstd", got, err)
	}
}

// TestShippedCratesFails refuses what it cannot read as maturin's build
// reads it, naming it, rather than leaving a crate's licence out.
func TestShippedCratesFails(t *testing.T) {
	t.Parallel()
	noLicence := map[string]string{}
	maps.Copy(noLicence, registry)
	noLicence["cc-1.0.0"] = "[package]\nname = \"cc\"\nversion = \"1.0.0\"\nlicense-file = \"LICENSE\"\n"
	for name, tt := range map[string]struct {
		crates map[string]string
		change func(*Sdist)
		want   string
	}{
		"no licence": {noLicence, func(*Sdist) {}, "cc 1.0.0"},
		"no lock": {registry, func(s *Sdist) {
			delete(s.Files, "Cargo.lock")
			delete(s.Files, "A/Cargo.lock")
		}, "holds no Cargo.lock"},
		"no manifest": {registry, func(s *Sdist) { delete(s.Files, "crates/py/Cargo.toml") }, "crates/py/Cargo.toml"},
		"not served":  {map[string]string{}, func(*Sdist) {}, "crates.io"},
		"all features": {registry, func(s *Sdist) {
			s.Project = append(s.Project, []byte("all-features = true\n")...)
		}, "all-features"},
		"two versions": {registry, func(s *Sdist) {
			s.Files["crates/core/Cargo.toml"] = []byte(strings.Replace(string(s.Files["crates/core/Cargo.toml"]), "syn = \"2\"", "syn = \">=1\"", 1))
			s.Files["Cargo.lock"] = []byte(strings.Replace(string(s.Files["Cargo.lock"]), "\"syn 2.0.0\",", "\"syn 1.0.0\",\n \"syn 2.0.0\",", 1))
		}, "syn"},
	} {
		s := rustSdist()
		tt.change(&s)
		if _, err := ShippedCrates(t.Context(), crateServer(t, tt.crates), "pkg", s); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("ShippedCrates() with %s = %v; want an error naming %s", name, err, tt.want)
		}
	}
}

// TestMaturin tells a release maturin builds from one it does not.
func TestMaturin(t *testing.T) {
	t.Parallel()
	for project, want := range map[string]bool{
		"[build-system]\nrequires = [\"maturin\"]\nbuild-backend = \"maturin\"\n":                            true,
		"[build-system]\nrequires = [\"maturin\"]\nbuild-backend = 'maturin'  # the backend\n":               true,
		"[build-system]\nrequires = [\"setuptools\", \"setuptools-rust\"]\n":                                 false,
		"[build-system]\nrequires = [\"maturin==1.15.0\"]\nbuild-backend = \"build_backend\"\n":              true,
		"[build-system]\nbuild-backend = \"setuptools.build_meta\"\n[tool.x]\nbuild-backend = \"maturin\"\n": false,
		"": false,
	} {
		if got, err := Maturin([]byte(project)); err != nil || got != want {
			t.Errorf("Maturin(%q) = %v, %v; want %v", project, got, err, want)
		}
	}
	if _, err := Maturin([]byte("[build-system\n")); err == nil {
		t.Error("Maturin() of a pyproject.toml that is no TOML = nil; want an error")
	}
}

// TestShippedCratesOutsideWorkspace takes a path crate beside the lock's
// workspace, as tokenizers' bindings take its library: the lock holds
// none of that crate's dev-dependencies, which only a member's would be,
// so they are no error and turn nothing on. The crate at the lock, in no
// workspace, is its own member, whose dev-dependency's features unify.
func TestShippedCratesOutsideWorkspace(t *testing.T) {
	t.Parallel()
	s := Sdist{
		Project: []byte("[build-system]\nbuild-backend = \"maturin\"\n\n[tool.maturin]\nmanifest-path = \"bindings/python/Cargo.toml\"\n"),
		Files: map[string][]byte{
			"bindings/python/Cargo.toml": []byte("[package]\nname = \"binding\"\nversion = \"0.1.0\"\nlicense = \"MIT\"\n\n[dependencies]\nlib = { path = \"../../lib\" }\n\n" +
				"[dev-dependencies]\ncc = { version = \"1\", features = [\"jobs\"] }\n"),
			"lib/Cargo.toml": []byte("[package]\nname = \"lib\"\nversion = \"0.2.0\"\nlicense = \"Apache-2.0\"\n\n" +
				"[dependencies]\ncc = \"1\"\n\n[dev-dependencies]\ntester = \"1\"\nurl = { version = \"2\", features = [\"extra\"] }\n"),
			"bindings/python/Cargo.lock": []byte("version = 4\n\n[[package]]\nname = \"binding\"\nversion = \"0.1.0\"\ndependencies = [\"cc\", \"lib\"]\n\n" +
				"[[package]]\nname = \"cc\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\"jobserver\"]\n\n" +
				"[[package]]\nname = \"jobserver\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n" +
				"[[package]]\nname = \"lib\"\nversion = \"0.2.0\"\ndependencies = [\"cc\"]\n"),
		},
	}
	got, err := ShippedCrates(t.Context(), crateServer(t, registry), "binding", s)
	if want := []Crate{{"cc", "1.0.0", "MIT"}, {"jobserver", "1.0.0", "Apache-2.0"}, {"lib", "0.2.0", "Apache-2.0"}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("ShippedCrates() = %v, %v; want %v", got, err, want)
	}
}

// TestCratesIORetries tries a crate again after a dropped connection and
// a server error, and reads it from crates.io only once.
func TestCratesIORetries(t *testing.T) {
	t.Parallel()
	archive := tarGz(t, map[string]string{"cc-1.0.0/Cargo.toml": registry["cc-1.0.0"]})
	var mu sync.Mutex
	tries := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		tries++
		n := tries
		mu.Unlock()
		switch n {
		case 1:
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = w.Write(archive)
		}
	}))
	t.Cleanup(srv.Close)
	var log bytes.Buffer
	up := &Upstream{Client: srv.Client(), Delays: []time.Duration{0, 0}, Log: &log, Crates: &CratesIO{Base: srv.URL}}
	for range 2 {
		if got, err := up.Crates.Manifest(t.Context(), up, "cc", "1.0.0"); err != nil || string(got) != registry["cc-1.0.0"] {
			t.Fatalf("Manifest() = %q, %v; want cc's Cargo.toml", got, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if tries != 3 {
		t.Errorf("crates.io asked %d times; want 3: two failures, then once", tries)
	}
	if n := strings.Count(log.String(), "retrying"); n != 2 {
		t.Errorf("log =\n%s\nwant each of the 2 retries logged", log.String())
	}
}

// outage is crates.io down: each request for the crate fail answers 503,
// and every other one hangs until its request is called off, as a host
// that drops packets does. It counts the requests that were called off.
type outage struct {
	fail      string
	mu        sync.Mutex
	cancelled int
}

func (o *outage) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.Contains(r.URL.Path, "/"+o.fail+"/") {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable", Body: http.NoBody, Request: r}, nil
	}
	<-r.Context().Done()
	o.mu.Lock()
	o.cancelled++
	o.mu.Unlock()
	return nil, r.Context().Err()
}

// TestShippedCratesOutage fails a run fast when crates.io is down: once
// one crate has used up its tries, every other fetch is called off, and
// the error names that crate and crates.io. With every request hanging,
// the run gives up at the cap on its whole time.
func TestShippedCratesOutage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		o := &outage{fail: "cc"}
		c := &Upstream{Client: &http.Client{Transport: o}, Crates: &CratesIO{Base: CratesBase}}
		start := time.Now()
		_, err := ShippedCrates(t.Context(), c, "pkg", rustSdist())
		took := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "cc 1.0.0") || !strings.Contains(err.Error(), "static.crates.io") || !strings.Contains(err.Error(), "503") {
			t.Fatalf("ShippedCrates() with crates.io down = %v; want an error naming cc 1.0.0, static.crates.io and the 503", err)
		}
		// cc's three waits, and nothing more
		if want := 40 * time.Second; took != want {
			t.Errorf("ShippedCrates() with crates.io down took %s; want %s, cc's tries alone", took, want)
		}
		if strings.Count(err.Error(), "pkg's crate") != 1 {
			t.Errorf("ShippedCrates() error = %v; want cc's alone, not one for each fetch called off", err)
		}
		synctest.Wait()
		if o.cancelled == 0 {
			t.Error("no other fetch was called off")
		}
	})
	synctest.Test(t, func(t *testing.T) {
		c := &Upstream{Client: &http.Client{Transport: &outage{fail: "none"}}, Crates: &CratesIO{Base: CratesBase}}
		start := time.Now()
		_, err := ShippedCrates(t.Context(), c, "pkg", rustSdist())
		if took := time.Since(start); err == nil || took != CratesBudget || !strings.Contains(err.Error(), "static.crates.io") || !strings.Contains(err.Error(), "did not give every crate within 3m0s") {
			t.Errorf("ShippedCrates() with every request hanging = %v after %s; want an error naming static.crates.io and the cap after %s", err, took, CratesBudget)
		}
	})
}
