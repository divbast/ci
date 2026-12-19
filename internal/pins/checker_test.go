// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// checkerPath is the shared build-time check, which a repository's
// Containerfile copies from the divbast-ci build context.
const checkerPath = "../../share/pins/check-licences.py"

// The fixture's non-machine-readable copyright file, and a
// machine-readable one.
const (
	plainCopyright = "This package was debianized by someone.\n\nPermission is hereby granted, free of charge.\n"
	dep5Copyright  = "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\n" +
		"Files: *\nLicense: Expat\n\nFiles: doc/*\nLicense: GPL-2+ or Expat\n\nLicense: Expat\n Permission is hereby granted.\n"
)

// checkerFixture is a tree check-licences.py reads, as a libcheck stage
// lays it out, and the table and label it is checked against.
type checkerFixture struct {
	// dists are the venv's packages: each name's METADATA
	dists map[string]string
	// sboms are the CycloneDX SBOMs a package's dist-info carries
	sboms map[string]string
	// packages are the DHI packages added, each with its copyright file,
	// or none when empty
	packages map[string]string
	table    map[string]any
	expect   string
	// args are more arguments, for a hook's flags
	args []string
}

// goodChecker is a fixture that passes: a package with a
// License-Expression, one the table reads, a crate SBOM, and a
// machine-readable and a plain copyright file.
func goodChecker() checkerFixture {
	return checkerFixture{
		dists: map[string]string{
			"modern": "Metadata-Version: 2.4\nName: Modern\nVersion: 1\nLicense-Expression: MIT OR Apache-2.0\n",
			"old_pkg": "Metadata-Version: 2.1\nName: old_pkg\nVersion: 1\nLicense: BSD\n" +
				"Classifier: License :: OSI Approved :: BSD License\n",
		},
		sboms: map[string]string{"modern": `{"components":[{"name":"a","licenses":[{"expression":"Apache-2.0  OR  MIT"}]},` +
			`{"name":"b","licenses":[{"license":{"id":"Unicode-3.0"}}]},{"name":"c","licenses":[{"license":{"name":"BSD-variant"}}]}]}`},
		packages: map[string]string{"libdep5": dep5Copyright, "libplain": plainCopyright},
		table: map[string]any{
			"own":       map[string]any{"this repository": "BSD-2-Clause", "upstream": "Apache-2.0"},
			"python":    map[string]any{"old-pkg": map[string]any{"metadata": "License: BSD; Classifiers: OSI Approved :: BSD License", "spdx": "BSD-3-Clause"}},
			"debian":    map[string]any{"Expat": "MIT", "GPL-2+ or Expat": "GPL-2.0-or-later OR MIT"},
			"copyright": map[string]any{"libplain": map[string]any{"sha256": checkerSum(plainCopyright), "spdx": "X11"}},
			"sbom":      map[string]any{"BSD-variant": "bzip2-1.0.6"},
			"other":     []any{"MIT", "X11", "(GPL-2.0-or-later OR MIT)"},
		},
		expect: "BSD-2-Clause AND Apache-2.0 AND BSD-3-Clause AND bzip2-1.0.6 AND MIT AND Unicode-3.0 AND X11 " +
			"AND (Apache-2.0 OR MIT) AND (GPL-2.0-or-later OR MIT)",
	}
}

// checkerSum is data's sha256, in hex.
func checkerSum(data string) string {
	s := sha256.Sum256([]byte(data))
	return hex.EncodeToString(s[:])
}

// section replaces f's table section name with a copy, and returns it, to change.
func (f *checkerFixture) section(name string) map[string]any {
	s, ok := f.table[name].(map[string]any)
	if !ok {
		panic(name)
	}
	c := maps.Clone(s)
	f.table[name] = c
	return c
}

// checkerResult is how check-licences.py ended, and what it printed.
type checkerResult struct {
	code           int
	stdout, stderr string
}

// checkerWrite writes text to name, making its directory.
func checkerWrite(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil { //nolint:gosec // G703: name is a path the test builds under its temp dir
		t.Fatal(err)
	}
}

// runChecker writes f and runs script over it, with the host's Python
// under -I, as a libcheck stage runs it.
func runChecker(t *testing.T, script string, f *checkerFixture) checkerResult {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("check-licences.py runs on Python, and there is no python3 on PATH: %v", err)
	}
	dir := t.TempDir()
	site := filepath.Join(dir, "site")
	for name, meta := range f.dists {
		checkerWrite(t, filepath.Join(site, name+"-1.dist-info", "METADATA"), meta)
		if s, ok := f.sboms[name]; ok {
			checkerWrite(t, filepath.Join(site, name+"-1.dist-info", "sboms", name+".cyclonedx.json"), s)
		}
	}
	added := filepath.Join(dir, "added")
	if err = os.MkdirAll(added, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, copyright := range f.packages {
		checkerWrite(t, filepath.Join(added, name), "Package: "+name+"\n")
		checkerWrite(t, filepath.Join(added, name+".md5sums"), "")
		if copyright != "" {
			checkerWrite(t, filepath.Join(dir, "root", "usr", "share", "doc", name, "copyright"), copyright)
		}
	}
	table, err := json.Marshal(f.table)
	if err != nil {
		t.Fatal(err)
	}
	checkerWrite(t, filepath.Join(dir, "licences.json"), string(table))
	args := append([]string{
		"-I", script, "--table", filepath.Join(dir, "licences.json"), "--site", site,
		"--added", added, "--root", filepath.Join(dir, "root"), "--expect", f.expect,
	}, f.args...)
	cmd := exec.CommandContext(t.Context(), python, args...) //nolint:gosec // G204: the script is ci's own, or the test's copy, and the paths the test's fixture
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err = cmd.Run(); err != nil {
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			t.Fatalf("check-licences.py: %v", err)
		}
	}
	return checkerResult{code: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
}

func TestCheckLicencesPasses(t *testing.T) {
	t.Parallel()
	g := goodChecker()
	r := runChecker(t, checkerPath, &g)
	if r.code != 0 || r.stdout != "the licences label names the 9 terms of what the image ships\n" || r.stderr != "" {
		t.Errorf("check-licences = %+v; want 0 and the 9 terms", r)
	}
}

func TestCheckLicencesFails(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		change func(*checkerFixture)
		want   []string
	}{
		{"label-leaves-out", func(f *checkerFixture) { f.expect = strings.Replace(f.expect, " AND X11", "", 1) }, []string{
			"leaves out X11, which the image ships", "set LICENSES in the Containerfile to: " + goodChecker().expect,
		}},
		{"label-names-more", func(f *checkerFixture) { f.expect += " AND Zlib" }, []string{"names Zlib, which nothing the image ships declares"}},
		{"label-out-of-order", func(f *checkerFixture) {
			f.expect = strings.Replace(f.expect, "BSD-2-Clause AND Apache-2.0", "Apache-2.0 AND BSD-2-Clause", 1)
		}, []string{"set LICENSES in the Containerfile to: " + goodChecker().expect}},
		{"label-unreadable", func(f *checkerFixture) { f.expect += " AND (MIT" }, []string{"the licences label: ", "ends too soon"}},
		{"python-unknown", func(f *checkerFixture) {
			f.dists["new_pkg"] = "Metadata-Version: 2.1\nName: New.Pkg\nVersion: 1\nLicense: MIT\n"
		}, []string{"new-pkg declares no License-Expression, and build/licences.json does not name it", "'License: MIT; Classifiers: '"}},
		{"python-license-unknown-is-empty", func(f *checkerFixture) {
			f.dists["legacy"] = "Metadata-Version: 2.1\nName: legacy\nVersion: 1\nLicense: UNKNOWN\n"
		}, []string{"legacy declares no License-Expression", "'License: ; Classifiers: '"}},
		{"python-metadata-changed", func(f *checkerFixture) {
			f.dists["old_pkg"] = strings.Replace(f.dists["old_pkg"], "License: BSD\n", "License: GPL\n", 1)
		}, []string{"old-pkg's metadata now says 'License: GPL; Classifiers: OSI Approved :: BSD License'"}},
		{"python-gone", func(f *checkerFixture) { delete(f.dists, "old_pkg") }, []string{"names old-pkg, which the image no longer ships"}},
		{"python-now-declares", func(f *checkerFixture) {
			f.dists["old_pkg"] += "License-Expression: BSD-2-Clause\n"
		}, []string{"old-pkg now declares License-Expression: BSD-2-Clause"}},
		{"python-bad-expression", func(f *checkerFixture) {
			f.dists["modern"] = strings.Replace(f.dists["modern"], "MIT OR Apache-2.0", "MIT OR / Apache-2.0", 1)
		}, []string{"modern's License-Expression", "no part of an SPDX expression"}},
		{"sbom-name-unknown", func(f *checkerFixture) {
			f.sboms["modern"] = strings.Replace(f.sboms["modern"], "BSD-variant", "BSD-ish", 1)
		}, []string{"gives c the licence 'BSD-ish', which build/licences.json's sbom table has no SPDX name for"}},
		{"crate-expression-unreadable", func(f *checkerFixture) {
			f.sboms["modern"] = strings.Replace(f.sboms["modern"], "Apache-2.0  OR  MIT", "Apache-2.0 OR", 1)
		}, []string{"modern's modern.cyclonedx.json, a", "ends too soon"}},
		{"debian-name-unknown", func(f *checkerFixture) {
			f.packages["libdep5"] = strings.Replace(dep5Copyright, "Files: *\nLicense: Expat", "Files: *\nLicense: Beerware", 1)
		}, []string{"libdep5's copyright file names the licence 'Beerware'"}},
		{"copyright-changed", func(f *checkerFixture) { f.packages["libplain"] += "More.\n" }, []string{
			"libplain's copyright file changed since build/licences.json read it",
		}},
		{"copyright-unknown", func(f *checkerFixture) { f.packages["libother"] = plainCopyright }, []string{
			"libother's copyright file is not machine-readable, and build/licences.json's copyright table does not name it",
		}},
		{"copyright-missing", func(f *checkerFixture) { f.packages["libnodoc"] = "" }, []string{"libnodoc ships no /usr/share/doc/libnodoc/copyright"}},
		{"copyright-gone", func(f *checkerFixture) { delete(f.packages, "libplain") }, []string{"names libplain, which the image no longer ships"}},
		{"other-leaves-out", func(f *checkerFixture) {
			f.section("copyright")["libplain"] = map[string]any{"sha256": checkerSum(plainCopyright), "spdx": "ISC"}
		}, []string{
			"other list leaves out ISC, which the image ships",
			`set build/licences.json's other list to: ["ISC", "MIT", "(GPL-2.0-or-later OR MIT)"]`,
		}},
		{"other-names-crate", func(f *checkerFixture) {
			f.table["other"] = append([]any{"(Apache-2.0 OR MIT)"}, f.table["other"].([]any)...)
		}, []string{
			"other list names (Apache-2.0 OR MIT), which nothing the image ships beside its Python packages and their crates declares",
		}},
		{"other-missing", func(f *checkerFixture) { delete(f.table, "other") }, []string{"set build/licences.json's other list to: "}},
		{"table-expression-unreadable", func(f *checkerFixture) {
			f.section("debian")["Expat"] = "MIT AND"
		}, []string{"build/licences.json's SPDX name for libdep5's 'Expat'", "ends too soon"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := goodChecker()
			f.dists, f.sboms, f.packages = maps.Clone(f.dists), maps.Clone(f.sboms), maps.Clone(f.packages)
			tt.change(&f)
			r := runChecker(t, checkerPath, &f)
			if r.code != 1 || r.stdout != "" {
				t.Errorf("check-licences = %+v; want 1 and nothing on stdout", r)
			}
			for _, w := range tt.want {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("stderr lacks %q:\n%s", w, r.stderr)
				}
			}
		})
	}
}

// labelOf is the label and table divbast-pins writes for f: its packages'
// metadata, read by ParseMetadata, the crates its packages' SBOMs list,
// as ShippedCrates reads them from the packages' source, and its table. A
// component that gives its licence by a name takes the SPDX name the
// table's sbom section gives it.
func labelOf(t *testing.T, f *checkerFixture) (label string, written map[string]any) {
	t.Helper()
	table, err := json.Marshal(f.table)
	if err != nil {
		t.Fatal(err)
	}
	metas := make([]Metadata, 0, len(f.dists))
	for _, text := range f.dists {
		m, perr := ParseMetadata([]byte(text))
		if perr != nil {
			t.Fatal(perr)
		}
		metas = append(metas, m)
	}
	crates := make([]Crate, 0, 3*len(f.sboms))
	for _, sbom := range f.sboms {
		var doc struct {
			Components []struct {
				Name     string `json:"name"`
				Licenses []struct {
					Expression string `json:"expression"`
					License    struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"license"`
				} `json:"licenses"`
			} `json:"components"`
		}
		if err = json.Unmarshal([]byte(sbom), &doc); err != nil {
			t.Fatal(err)
		}
		for _, c := range doc.Components {
			l := c.Licenses[0]
			licence := l.Expression + l.License.ID
			if l.License.Name != "" {
				licence, _ = f.table["sbom"].(map[string]any)[l.License.Name].(string)
			}
			crates = append(crates, Crate{Name: c.Name, Version: "1.0.0", Licence: licence})
		}
	}
	out, label, _, _, err := Licences(table, metas, nil, crates)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(out, &written); err != nil {
		t.Fatal(err)
	}
	return label, written
}

// TestLicencesLabelMatches has divbast-pins write the label, and the
// table, for each fixture it can resolve, and the check pass on them: the
// tool and the check read every expression and order every term alike.
// A package that now declares a License-Expression, whose terms differ
// from its entry's, and one the image no longer ships, each lose their
// entry, and the label follows the expression; License: UNKNOWN is
// empty to both. A crate whose licence changes passes too, with the
// table's other list as it was: the tool reads crates' licences, so no one
// need.
func TestLicencesLabelMatches(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		change func(*checkerFixture)
	}{
		{"as-is", func(*checkerFixture) {}},
		{"now-declares", func(f *checkerFixture) { f.dists["old_pkg"] += "License-Expression: (BSD-3-Clause OR MIT) AND Zlib\n" }},
		{"gone", func(f *checkerFixture) { delete(f.dists, "old_pkg") }},
		{"unknown-is-empty", func(f *checkerFixture) {
			f.dists["old_pkg"] = strings.Replace(f.dists["old_pkg"], "License: BSD\n", "License: UNKNOWN\n", 1)
			f.section("python")["old-pkg"] = map[string]any{"metadata": "License: ; Classifiers: OSI Approved :: BSD License", "spdx": "BSD-3-Clause"}
		}},
		{"crate-licence-changed", func(f *checkerFixture) {
			f.sboms["modern"] = strings.Replace(f.sboms["modern"], `"id":"Unicode-3.0"`, `"id":"Unicode-DFS-2016"`, 1)
		}},
		{"nested", func(f *checkerFixture) {
			f.dists["modern"] = strings.Replace(f.dists["modern"], "MIT OR Apache-2.0", "((MIT OR 0BSD) OR Apache-2.0) AND (LLVM-exception OR Apache-2.0 WITH LLVM-exception) and isc", 1)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := goodChecker()
			f.dists, f.sboms = maps.Clone(f.dists), maps.Clone(f.sboms)
			tt.change(&f)
			f.expect, f.table = labelOf(t, &f)
			if r := runChecker(t, checkerPath, &f); r.code != 0 || r.stderr != "" {
				t.Errorf("check-licences with the label %q = %+v; want 0", f.expect, r)
			}
		})
	}
}

// TestCheckLicencesArch has a copyright entry marked amd64 for a package
// the image does not carry: --arch arm64 skips it, --arch amd64 names it
// as no longer shipped, as does no --arch.
func TestCheckLicencesArch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		args []string
		pass bool
	}{
		{"other-arch", []string{"--arch", "arm64"}, true},
		{"same-arch", []string{"--arch", "amd64"}, false},
		{"no-flag", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := goodChecker()
			f.section("copyright")["libamd64"] = map[string]any{"arch": "amd64", "sha256": checkerSum(plainCopyright), "spdx": "X11"}
			f.args = tt.args
			r := runChecker(t, checkerPath, &f)
			if tt.pass && (r.code != 0 || r.stderr != "") {
				t.Errorf("check-licences %v = %+v; want 0", tt.args, r)
			}
			if !tt.pass && (r.code != 1 || !strings.Contains(r.stderr, "names libamd64, which the image no longer ships")) {
				t.Errorf("check-licences %v = %+v; want 1, naming libamd64", tt.args, r)
			}
		})
	}
}

// localHook is a build/licences_local.py: a flag of its own, a DHI package
// it claims, and a licence it gathers.
const localHook = `"""A test hook."""


def arguments(parser):
    parser.add_argument("--hook", required=True)


def claims(package):
    return package == "libclaimed"


def gather(check, args):
    check.add("MIT", args.hook, other=True)
`

// TestLocalModuleLoadsUnderIsolation copies the check beside a hook, as a
// Containerfile does, and runs it under python3 -I, which leaves the
// script's directory off sys.path: the hook still loads by its path, adds
// its flag, takes the DHI package it claims, which ships no copyright
// file, and its licence must be in the other list. Without a hook, the
// check reads as before.
func TestLocalModuleLoadsUnderIsolation(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile(checkerPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	checkerWrite(t, filepath.Join(dir, "check-licences.py"), string(script))
	checkerWrite(t, filepath.Join(dir, "licences_local.py"), localHook)
	hooked := func(other []any) checkerFixture {
		f := goodChecker()
		f.packages = map[string]string{"libplain": plainCopyright, "libclaimed": ""}
		f.table["other"] = other
		f.expect = "BSD-2-Clause AND Apache-2.0 AND BSD-3-Clause AND bzip2-1.0.6 AND MIT AND Unicode-3.0 AND X11 AND (Apache-2.0 OR MIT)"
		f.args = []string{"--hook", "the hook"}
		return f
	}
	f := hooked([]any{"MIT", "X11"})
	if r := runChecker(t, filepath.Join(dir, "check-licences.py"), &f); r.code != 0 || r.stderr != "" {
		t.Errorf("check-licences with the hook and MIT in other = %+v; want 0", r)
	}
	f = hooked([]any{"X11"})
	if r := runChecker(t, filepath.Join(dir, "check-licences.py"), &f); r.code != 1 || !strings.Contains(r.stderr, "leaves out MIT") {
		t.Errorf("check-licences with the hook and no MIT in other = %+v; want 1, naming MIT", r)
	}
	if err = os.Remove(filepath.Join(dir, "licences_local.py")); err != nil {
		t.Fatal(err)
	}
	g := goodChecker()
	if r := runChecker(t, filepath.Join(dir, "check-licences.py"), &g); r.code != 0 || r.stderr != "" {
		t.Errorf("check-licences with no hook = %+v; want 0", r)
	}
}
