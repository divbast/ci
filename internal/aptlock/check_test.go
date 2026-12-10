// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	t.Parallel()
	golden, err := os.ReadFile(goldenLockPath)
	if err != nil {
		t.Fatal(err)
	}
	load := func(t *testing.T) *Config {
		t.Helper()
		cfg, err := LoadConfig(filepath.Join("testdata", "apt.toml"))
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		return cfg
	}
	// edit returns the golden lock with change applied, in the canonical
	// layout, so only the change itself can fail Check.
	edit := func(change func(l *Lock)) func(t *testing.T) []byte {
		return func(t *testing.T) []byte {
			t.Helper()
			l := goldenLock(t)
			change(l)
			return Marshal(l)
		}
	}
	tests := []struct {
		name   string
		config func(c *Config)           // changes apt.toml, if set
		lock   func(t *testing.T) []byte // the lock's bytes; golden if nil
		want   []string                  // substrings the error holds; none means Check passes
	}{
		{
			name: "golden lock passes",
		},
		{
			name: "base digest edited",
			config: func(c *Config) {
				c.Stages[0].Image = strings.Replace(c.Stages[0].Image, "1111", "4444", 1)
			},
			want: []string{
				"stage toolchain: apt.toml or its base image changed since the lock was written: " + regenerate,
				// runtimelibs stacks on toolchain
				"stage runtimelibs: apt.toml, its base image or its overlay script changed since the lock was written: " + regenerate,
			},
		},
		{
			name:   "index date moved",
			config: func(c *Config) { c.Index.Date = "20261211052001" },
			want:   []string{"stage toolchain: apt.toml or its base image changed", "stage runtimelibs: apt.toml, its base image or its overlay script changed"},
		},
		{
			name: "hand-reformatted lock",
			lock: func(t *testing.T) []byte {
				t.Helper()
				var out bytes.Buffer
				if err := json.Indent(&out, golden, "", "\t"); err != nil {
					t.Fatal(err)
				}
				return out.Bytes()
			},
			want: []string{"apt.lock.json is not in the generator's layout: regenerate it"},
		},
		{
			name: "compacted lock",
			lock: func(t *testing.T) []byte {
				t.Helper()
				var out bytes.Buffer
				if err := json.Compact(&out, golden); err != nil {
					t.Fatal(err)
				}
				return out.Bytes()
			},
			want: []string{"apt.lock.json is not in the generator's layout: regenerate it"},
		},
		{
			name: "list hand-sorted out of order",
			lock: func(t *testing.T) []byte {
				t.Helper()
				return mustReplace(t, golden,
					[]byte(`{"package": "libharfbuzz-dev=12.1.0-1+dhi0", "sha256": "`+hex64("2")+`"},
        {"package": "libpq5=18.7-4+dhi", "sha256": "`+hex64("1")+`"}`),
					[]byte(`{"package": "libpq5=18.7-4+dhi", "sha256": "`+hex64("1")+`"},
        {"package": "libharfbuzz-dev=12.1.0-1+dhi0", "sha256": "`+hex64("2")+`"}`))
			},
			want: []string{"apt.lock.json is not in the generator's layout: regenerate it"},
		},
		{
			name: "unknown key",
			lock: func(t *testing.T) []byte {
				t.Helper()
				return mustReplace(t, golden, []byte(`"generator"`), []byte("\"comment\": \"x\",\n  \"generator\""))
			},
			want: []string{"apt.lock.json is not in the generator's layout: regenerate it"},
		},
		{
			name: "trailing newline missing",
			lock: func(*testing.T) []byte { return bytes.TrimSuffix(golden, []byte("\n")) },
			want: []string{"apt.lock.json is not in the generator's layout: regenerate it"},
		},
		{
			name: "not JSON",
			lock: func(*testing.T) []byte { return []byte("not json\n") },
			want: []string{"apt.lock.json is not in the generator's layout: regenerate it"},
		},
		{
			name: "other generator",
			lock: edit(func(l *Lock) { l.Generator = "by-hand" }),
			want: []string{`apt.lock.json was written by "by-hand", not divbast-apt-lock: ` + regenerate},
		},
		{
			name: "missing root",
			lock: edit(func(l *Lock) {
				s := l.Stages["toolchain"]
				s.Arch["amd64"] = drop(s.Arch["amd64"], "curl=8.14.1-2+deb13u7+dhi1")
			}),
			want: []string{"stage toolchain: curl=8.14.1-2+deb13u7+dhi1, a root in apt.toml, is not in the amd64 list: " + regenerate},
		},
		{
			name: "root at another version",
			lock: edit(func(l *Lock) {
				s := l.Stages["runtimelibs"]
				s.Arch["arm64"] = drop(s.Arch["arm64"], "libpq5=18.7-4+dhi")
				s.Arch["arm64"] = append(s.Arch["arm64"], Deb{Package: "libpq5=18.6-1+dhi", SHA256: hex64("5")})
			}),
			want: []string{"stage runtimelibs: libpq5=18.7-4+dhi, a root in apt.toml, is not in the arm64 list: " + regenerate},
		},
		{
			name: "missing nodeps",
			lock: edit(func(l *Lock) {
				s := l.Stages["runtimelibs"]
				s.Arch["arm64"] = drop(s.Arch["arm64"], "libharfbuzz-dev=12.1.0-1+dhi0")
			}),
			want: []string{"stage runtimelibs: libharfbuzz-dev=12.1.0-1+dhi0, a nodeps package in apt.toml, is not in the arm64 list: " + regenerate},
		},
		{
			name: "missing match_installed root",
			lock: edit(func(l *Lock) {
				s := l.Stages["toolchain"]
				s.Arch["amd64"] = drop(s.Arch["amd64"], "python3-dev=3.13.18-1+dhi")
			}),
			want: []string{"stage toolchain: python3-dev, a match_installed root in apt.toml, is not in the amd64 list: " + regenerate},
		},
		{
			name: "missing arm64",
			lock: edit(func(l *Lock) { delete(l.Stages["toolchain"].Arch, "arm64") }),
			want: []string{"stage toolchain: the lock has no arm64 list: " + regenerate},
		},
		{
			name: "missing amd64",
			lock: edit(func(l *Lock) { delete(l.Stages["runtimelibs"].Arch, "amd64") }),
			want: []string{"stage runtimelibs: the lock has no amd64 list: " + regenerate},
		},
		{
			name: "extra arch",
			lock: edit(func(l *Lock) { l.Stages["toolchain"].Arch["riscv64"] = l.Stages["toolchain"].Arch["amd64"] }),
			want: []string{"stage toolchain: the lock has a riscv64 list, but only amd64 and arm64 belong: " + regenerate},
		},
		{
			name: "empty list",
			lock: edit(func(l *Lock) { l.Stages["toolchain"].Arch["amd64"] = nil }),
			want: []string{"stage toolchain: the amd64 list is empty: " + regenerate},
		},
		{
			name: "package twice",
			lock: edit(func(l *Lock) {
				s := l.Stages["toolchain"]
				s.Arch["amd64"] = append(s.Arch["amd64"], Deb{Package: "libquadmath0=14.2.0-19+dhi", SHA256: hex64("7")})
			}),
			want: []string{"stage toolchain: libquadmath0 is in the amd64 list more than once: " + regenerate},
		},
		{
			name: "bad sha256",
			lock: edit(func(l *Lock) { l.Stages["toolchain"].Arch["arm64"][0].SHA256 = "abc" }),
			want: []string{`stage toolchain: libpq-dev=18.7-4+dhi in the arm64 list has sha256 "abc", not 64 hex digits: ` + regenerate},
		},
		{
			name: "package not name=version",
			lock: edit(func(l *Lock) { l.Stages["toolchain"].Arch["arm64"][0].Package = `libpq-dev 18` }),
			want: []string{`stage toolchain: "libpq-dev 18" in the arm64 list is not a Debian <name>=<version>: ` + regenerate},
		},
		{
			name: "missing stage",
			lock: edit(func(l *Lock) { delete(l.Stages, "runtimelibs") }),
			want: []string{"apt.lock.json has no stage runtimelibs: " + regenerate},
		},
		{
			name: "extra stage",
			lock: edit(func(l *Lock) { l.Stages["old"] = l.Stages["toolchain"] }),
			want: []string{"apt.lock.json has a stage old, which apt.toml does not name: " + regenerate},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := load(t)
			if tt.config != nil {
				tt.config(cfg)
			}
			lock := golden
			if tt.lock != nil {
				lock = tt.lock(t)
			}
			err := Check(cfg, lock)
			if len(tt.want) == 0 {
				if err != nil {
					t.Fatalf("Check = %v; want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Check = nil; want an error holding %q", tt.want)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Check error =\n%v\nwant it to hold %q", err, w)
				}
			}
		})
	}
}

// drop returns debs without the entry for pkg.
func drop(debs []Deb, pkg string) []Deb {
	var out []Deb
	for _, d := range debs {
		if d.Package != pkg {
			out = append(out, d)
		}
	}
	return out
}

// mustReplace replaces the first old in b with replacement, and fails the
// test if b has no old.
func mustReplace(t *testing.T, b, old, replacement []byte) []byte {
	t.Helper()
	if !bytes.Contains(b, old) {
		t.Fatalf("the golden lock has no %q", old)
	}
	return bytes.Replace(b, old, replacement, 1)
}
