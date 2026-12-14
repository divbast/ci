// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	digest1 = "@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digest2 = "@sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// validIndex is an [index] table every inline config below starts with.
const validIndex = `
[index]
url = "https://dhi.io/deb/debian/main"
suite = "trixie"
date = "20261210052001"
`

// writeConfig writes body to apt.toml in a fresh directory and returns its
// path.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "apt.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfig(t *testing.T) {
	t.Parallel()
	cfg, err := LoadConfig(filepath.Join("testdata", "apt.toml"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	want := &Config{
		Containerfile: "Containerfile",
		Index:         Index{URL: "https://dhi.io/deb/debian/main", Suite: "trixie", Date: "20261210052001"},
		Stages: []Stage{
			{
				Name:           "toolchain",
				Image:          "dhi.io/python:3.13.18-debian13-dev" + digest1,
				Kind:           "install",
				Packages:       []string{"curl=8.14.1-2+deb13u7+dhi1", "libpq-dev=18.7-4+dhi"},
				MatchInstalled: []string{"python3-dev:python3"},
				AllowUnmet:     []string{"ca-certificates:openssl"},
			},
			{
				Name:        "runtimelibs",
				Image:       "dhi.io/python:3.13.18-debian13-dev" + digest1,
				Kind:        "download",
				StatusImage: "dhi.io/python:3.13.18-debian13" + digest2,
				Parent:      "toolchain",
				Packages:    []string{"libpq5=18.7-4+dhi"},
				NoDeps:      []string{"libharfbuzz-dev=12.1.0-1+dhi0"},
				Overlay: &Overlay{
					Image:  "dhi.io/debian-base:trixie@sha256:3333333333333333333333333333333333333333333333333333333333333333",
					Script: "build/closure.sh",
					Args:   []string{"--stage", "runtimelibs"},
					// sha256sum testdata/build/closure.sh
					scriptSum: "sha256:" + testdataSHA256(t, "build/closure.sh"),
				},
			},
		},
		// No directory above testdata has a .ci checkout
		regenerate: regenerate,
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("LoadConfig =\n%+v\nwant\n%+v", cfg, want)
	}
}

func TestLoadConfigStrict(t *testing.T) {
	t.Parallel()
	stage := func(extra string) string {
		return validIndex + `
[[stage]]
name = "toolchain"
image = "dhi.io/python:3` + digest1 + `"
kind = "install"
packages = ["curl=8.14.1"]
` + extra
	}
	tests := []struct {
		name string
		body string
		want string // a substring the error must hold
	}{
		{
			name: "unknown stage key",
			body: stage(`pakages = ["x=1"]`),
			want: `stage.pakages`,
		},
		{
			name: "unknown index key",
			body: strings.Replace(stage(""), `suite = "trixie"`, "suite = \"trixie\"\nmirror = \"x\"", 1),
			want: `index.mirror`,
		},
		{
			name: "unknown top-level table",
			body: stage("[extra]\nkey = 1\n"),
			want: `extra`,
		},
		{
			name: "unknown overlay key",
			body: stage(`overlay = { image = "a` + digest1 + `", script = "s", argv = [] }`),
			want: `stage.overlay.argv`,
		},
		{
			name: "duplicate stage name",
			body: stage("") + `
[[stage]]
name = "toolchain"
image = "dhi.io/python:3` + digest1 + `"
kind = "install"
packages = ["wget=1"]
`,
			want: `stage "toolchain": name: a second stage has this name`,
		},
		{
			name: "image without digest",
			body: strings.Replace(stage(""), digest1, "", 1),
			want: `stage "toolchain": image: "dhi.io/python:3" has no @sha256:`,
		},
		{
			name: "download stage without status_image",
			body: strings.Replace(stage(""), `kind = "install"`, `kind = "download"`, 1),
			want: `stage "toolchain": status_image: missing: a download stage needs the image whose installed packages it counts as present`,
		},
		{
			name: "status_image without digest",
			body: stage(`status_image = "dhi.io/python:3"`),
			want: `stage "toolchain": status_image: "dhi.io/python:3" has no @sha256:`,
		},
		{
			name: "overlay image without digest",
			body: stage(`overlay = { image = "dhi.io/base", script = "s" }`),
			want: `stage "toolchain": overlay.image: "dhi.io/base" has no @sha256:`,
		},
		{
			name: "short digest",
			body: strings.Replace(stage(""), digest1, "@sha256:abc", 1),
			want: `stage "toolchain": image: "dhi.io/python:3@sha256:abc" has no @sha256:`,
		},
		{
			name: "package without version",
			body: strings.Replace(stage(""), `"curl=8.14.1"`, `"curl"`, 1),
			want: `stage "toolchain": packages: "curl" has no =version`,
		},
		{
			name: "package with a blank",
			body: strings.Replace(stage(""), `"curl=8.14.1"`, `"curl=8.14 1"`, 1),
			want: `stage "toolchain": packages: "curl=8.14 1" is not a Debian <name>=<version>`,
		},
		{
			name: "package with a quote",
			body: strings.Replace(stage(""), `"curl=8.14.1"`, `"cu\"rl=8.14.1"`, 1),
			want: `stage "toolchain": packages: "cu\"rl=8.14.1" is not a Debian <name>=<version>`,
		},
		{
			name: "nodeps on an install stage",
			body: stage(`nodeps = ["libharfbuzz-dev=12.1.0-1+dhi0"]`),
			want: `stage "toolchain": nodeps: only a download stage takes nodeps: fetch the package in a download stage of its own`,
		},
		{
			name: "nodeps without version",
			body: stage(`nodeps = ["libfoo"]`),
			want: `stage "toolchain": nodeps: "libfoo" has no =version`,
		},
		{
			name: "parent missing",
			body: stage(`parent = "base"`),
			want: `stage "toolchain": parent: "base" is not a stage above this one`,
		},
		{
			name: "parent later",
			body: stage(`parent = "runtime"`) + `
[[stage]]
name = "runtime"
image = "dhi.io/python:3` + digest1 + `"
kind = "install"
packages = ["wget=1"]
`,
			want: `stage "toolchain": parent: "runtime" is not a stage above this one`,
		},
		{
			name: "parent self",
			body: stage(`parent = "toolchain"`),
			want: `stage "toolchain": parent: "toolchain" is not a stage above this one`,
		},
		{
			name: "bad kind",
			body: strings.Replace(stage(""), `kind = "install"`, `kind = "fetch"`, 1),
			want: `stage "toolchain": kind: "fetch" is neither install nor download`,
		},
		{
			name: "missing name",
			body: strings.Replace(stage(""), `name = "toolchain"`, ``, 1),
			want: `stage 1: name: missing`,
		},
		{
			name: "no packages",
			body: strings.Replace(stage(""), `packages = ["curl=8.14.1"]`, ``, 1),
			want: `stage "toolchain": packages: missing`,
		},
		{
			name: "bad match_installed",
			body: stage(`match_installed = ["nodejs-22-dev"]`),
			want: `stage "toolchain": match_installed: "nodejs-22-dev" is not <package>:<installed package>`,
		},
		{
			name: "bad allow_unmet",
			body: stage(`allow_unmet = ["ca-certificates:"]`),
			want: `stage "toolchain": allow_unmet: "ca-certificates:" is not <package>:<dependency>`,
		},
		{
			name: "index date not a timestamp",
			body: strings.Replace(stage(""), `"20261210052001"`, `"2026-12-10"`, 1),
			want: `index.date: "2026-12-10" is not YYYYMMDDhhmmss`,
		},
		{
			name: "index url missing",
			body: strings.Replace(stage(""), `url = "https://dhi.io/deb/debian/main"`, ``, 1),
			want: `index.url: missing`,
		},
		{
			name: "no stages",
			body: validIndex,
			want: `stage: apt.toml names no stage`,
		},
		{
			name: "containerfile outside the directory",
			body: "containerfile = \"../Containerfile\"\n" + stage(""),
			want: `containerfile: "../Containerfile" is not a path inside apt.toml's directory`,
		},
		{
			name: "containerfile absolute",
			body: "containerfile = \"/Containerfile\"\n" + stage(""),
			want: `containerfile: "/Containerfile" is not a path inside apt.toml's directory`,
		},
		{
			name: "containerfile empty",
			body: "containerfile = \"\"\n" + stage(""),
			want: `containerfile: "" is not a path inside apt.toml's directory`,
		},
		{
			name: "overlay script missing",
			body: stage(`overlay = { image = "a` + digest1 + `", script = "build/closure.sh" }`),
			want: `stage "toolchain": overlay.script: build/closure.sh:`,
		},
		{
			name: "overlay script outside the directory",
			body: stage(`overlay = { image = "a` + digest1 + `", script = "../escape.sh" }`),
			want: `stage "toolchain": overlay.script: ../escape.sh:`,
		},
		{
			name: "not TOML",
			body: "[index\n",
			want: `apt.toml`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := LoadConfig(writeConfig(t, tt.body))
			if err == nil {
				t.Fatalf("LoadConfig = %+v, nil; want an error holding %q", cfg, tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("LoadConfig error = %q; want it to hold %q", err, tt.want)
			}
		})
	}
}

// testdataSHA256 returns the hex sha256 of testdata's file name.
func testdataSHA256(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(os.DirFS("testdata"), name)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestLoadConfigContainerfile(t *testing.T) {
	t.Parallel()
	cfg, err := LoadConfig(writeConfig(t, "containerfile = \"build/Containerfile.app\"\n"+validIndex+`
[[stage]]
name = "toolchain"
image = "dhi.io/python:3`+digest1+`"
kind = "install"
packages = ["curl=8.14.1"]
`))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Containerfile != "build/Containerfile.app" {
		t.Errorf("Containerfile = %q; want build/Containerfile.app", cfg.Containerfile)
	}
}

// TestInputsHashOverlayScript proves an overlay stage's inputs cover its
// script's content, so editing the script makes -check fail, and that
// stages without the overlay do not move with it.
func TestInputsHashOverlayScript(t *testing.T) {
	t.Parallel()
	const body = validIndex + `
[[stage]]
name = "toolchain"
image = "dhi.io/python:3` + digest1 + `"
kind = "install"
packages = ["curl=8.14.1"]

[[stage]]
name = "closure"
image = "dhi.io/python:3` + digest1 + `"
status_image = "dhi.io/python:3-run` + digest2 + `"
kind = "download"
packages = ["libpq5=18.7"]
overlay = { image = "dhi.io/playwright:1` + digest2 + `", script = "build/closure.sh" }

[[stage]]
name = "child"
parent = "closure"
image = "dhi.io/python:3` + digest1 + `"
kind = "install"
packages = ["git=2.47"]
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apt.toml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "build"), 0o750); err != nil {
		t.Fatal(err)
	}
	hashes := func(t *testing.T, script string) map[string]string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "build", "closure.sh"), []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(filepath.Join(dir, "apt.toml"))
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		return map[string]string{
			"toolchain": cfg.InputsHash("toolchain"),
			"closure":   cfg.InputsHash("closure"),
			"child":     cfg.InputsHash("child"),
		}
	}
	// Not parallel: each step rewrites the one script.
	ref := hashes(t, "#!/bin/sh\necho one\n")
	if got := hashes(t, "#!/bin/sh\necho one\n"); !maps.Equal(got, ref) {
		t.Errorf("the same script hashes differently: %v; want %v", got, ref)
	}
	got := hashes(t, "#!/bin/sh\necho two\n")
	for name, want := range map[string]bool{"toolchain": false, "closure": true, "child": true} {
		if moved := got[name] != ref[name]; moved != want {
			t.Errorf("InputsHash(%q) changed with the script = %t; want %t", name, moved, want)
		}
	}
}

func TestLoadConfigMissingFile(t *testing.T) {
	t.Parallel()
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "apt.toml")); err == nil {
		t.Fatal("LoadConfig of a missing file = nil error")
	}
}

func TestInputsHashStable(t *testing.T) {
	t.Parallel()
	base := validIndex + `
[[stage]]
name = "toolchain"
image = "dhi.io/python:3` + digest1 + `"
kind = "install"
packages = ["curl=8.14.1", "libpq-dev=18.7"]

[[stage]]
name = "runtime"
image = "dhi.io/python:3` + digest1 + `"
kind = "download"
status_image = "dhi.io/python:3-run` + digest2 + `"
packages = ["libpq5=18.7"]

[[stage]]
name = "child"
parent = "toolchain"
image = "dhi.io/python:3` + digest1 + `"
kind = "install"
packages = ["git=2.47"]
`
	load := func(t *testing.T, body string) *Config {
		t.Helper()
		cfg, err := LoadConfig(writeConfig(t, body))
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		return cfg
	}
	ref := load(t, base)
	for _, name := range []string{"toolchain", "runtime", "child"} {
		h := ref.InputsHash(name)
		if !strings.HasPrefix(h, "sha256:") || len(h) != len("sha256:")+64 {
			t.Errorf("InputsHash(%q) = %q; want sha256:<64 hex>", name, h)
		}
	}
	if ref.InputsHash("toolchain") == ref.InputsHash("child") {
		t.Error("two different stages hash the same")
	}
	if h := ref.InputsHash("nosuch"); h != "" {
		t.Errorf("InputsHash of an unknown stage = %q; want empty", h)
	}

	same := []struct {
		name string
		body string
	}{
		{
			name: "keys reordered",
			body: strings.Replace(
				strings.Replace(base,
					"url = \"https://dhi.io/deb/debian/main\"\nsuite = \"trixie\"",
					"suite = \"trixie\"\nurl = \"https://dhi.io/deb/debian/main\"", 1),
				"name = \"toolchain\"\nimage = \"dhi.io/python:3"+digest1+"\"\nkind = \"install\"",
				"kind = \"install\"\nimage = \"dhi.io/python:3"+digest1+"\"\nname = \"toolchain\"", 1,
			),
		},
		{
			name: "packages reordered",
			body: strings.Replace(base, `["curl=8.14.1", "libpq-dev=18.7"]`, `["libpq-dev=18.7", "curl=8.14.1"]`, 1),
		},
		{
			name: "comments and layout",
			body: strings.Replace(base, `packages = ["curl=8.14.1", "libpq-dev=18.7"]`,
				"# the build tools\npackages = [\n  \"curl=8.14.1\",\n  \"libpq-dev=18.7\",\n]", 1),
		},
		{
			name: "empty optional lists",
			body: strings.Replace(base, `packages = ["curl=8.14.1", "libpq-dev=18.7"]`,
				"packages = [\"curl=8.14.1\", \"libpq-dev=18.7\"]\nnodeps = []\nallow_unmet = []", 1),
		},
	}
	for _, tt := range same {
		t.Run("same/"+tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := load(t, tt.body)
			for _, name := range []string{"toolchain", "runtime", "child"} {
				if got, want := cfg.InputsHash(name), ref.InputsHash(name); got != want {
					t.Errorf("InputsHash(%q) = %s; want %s", name, got, want)
				}
			}
		})
	}

	changed := []struct {
		name    string
		body    string
		changes []string // the stages whose hash must change; the rest must not
	}{
		{
			name:    "base digest",
			body:    strings.Replace(base, "name = \"toolchain\"\nimage = \"dhi.io/python:3"+digest1, "name = \"toolchain\"\nimage = \"dhi.io/python:3"+digest2, 1),
			changes: []string{"toolchain", "child"},
		},
		{
			name:    "index date",
			body:    strings.Replace(base, "20261210052001", "20261211052003", 1),
			changes: []string{"toolchain", "runtime", "child"},
		},
		{
			name:    "root version",
			body:    strings.Replace(base, `"libpq5=18.7"`, `"libpq5=18.8"`, 1),
			changes: []string{"runtime"},
		},
		{
			// A child installs on top of its parent's locked set, so the
			// parent's inputs are its inputs too; a sibling's are not.
			name:    "parent root",
			body:    strings.Replace(base, `"curl=8.14.1"`, `"curl=8.15.0"`, 1),
			changes: []string{"toolchain", "child"},
		},
		{
			name:    "child root",
			body:    strings.Replace(base, `"git=2.47"`, `"git=2.48"`, 1),
			changes: []string{"child"},
		},
		{
			name:    "status image",
			body:    strings.Replace(base, "3-run"+digest2, "3-run"+digest1, 1),
			changes: []string{"runtime"},
		},
		{
			name:    "nodeps added",
			body:    strings.Replace(base, `packages = ["libpq5=18.7"]`, "packages = [\"libpq5=18.7\"]\nnodeps = [\"libfoo=1\"]", 1),
			changes: []string{"runtime"},
		},
	}
	for _, tt := range changed {
		t.Run("changed/"+tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := load(t, tt.body)
			for _, name := range []string{"toolchain", "runtime", "child"} {
				moved := cfg.InputsHash(name) != ref.InputsHash(name)
				if want := slices.Contains(tt.changes, name); moved != want {
					t.Errorf("InputsHash(%q) changed = %t; want %t", name, moved, want)
				}
			}
		})
	}
}
