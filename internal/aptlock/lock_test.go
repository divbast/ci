// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// goldenLockPath is the golden lock, which TestCheck checks too.
const goldenLockPath = "testdata/apt.lock.json"

var update = flag.Bool("update", false, "rewrite testdata/apt.lock.json from goldenLock")

// hex64 returns a fake sha256 made of 64 copies of c.
func hex64(c string) string { return strings.Repeat(c, 64) }

// goldenLock is the lock testdata/apt.lock.json holds: a lock for
// testdata/apt.toml as the generator would write it, with the per-arch
// differences a real closure has. Its lists are out of order on purpose:
// Marshal sorts them.
func goldenLock(t *testing.T) *Lock {
	t.Helper()
	cfg, err := LoadConfig(filepath.Join("testdata", "apt.toml"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return &Lock{
		Generator: Generator,
		Stages: map[string]StageLock{
			"toolchain": {
				Inputs: cfg.InputsHash("toolchain"),
				Arch: map[string][]Deb{
					"arm64": {
						{Package: "libpq-dev=18.7-4+dhi", SHA256: hex64("d")},
						{Package: "curl=8.14.1-2+deb13u7+dhi1", SHA256: hex64("c")},
						{Package: "python3-dev=3.13.18-1+dhi", SHA256: hex64("9")},
						{Package: "binutils-aarch64-linux-gnu=2.44-3+dhi", SHA256: hex64("e")},
					},
					"amd64": {
						{Package: "python3-dev=3.13.18-1+dhi", SHA256: hex64("8")},
						{Package: "curl=8.14.1-2+deb13u7+dhi1", SHA256: hex64("a")},
						{Package: "libpq-dev=18.7-4+dhi", SHA256: hex64("b")},
						{Package: "binutils-x86-64-linux-gnu=2.44-3+dhi", SHA256: hex64("f")},
						{Package: "libquadmath0=14.2.0-19+dhi", SHA256: hex64("0")},
					},
				},
			},
			"runtimelibs": {
				Inputs: cfg.InputsHash("runtimelibs"),
				Arch: map[string][]Deb{
					"amd64": {
						{Package: "libpq5=18.7-4+dhi", SHA256: hex64("1")},
						{Package: "libharfbuzz-dev=12.1.0-1+dhi0", SHA256: hex64("2")},
					},
					"arm64": {
						{Package: "libpq5=18.7-4+dhi", SHA256: hex64("3")},
						{Package: "libharfbuzz-dev=12.1.0-1+dhi0", SHA256: hex64("4")},
					},
				},
			},
		},
	}
}

func TestMarshalCanonical(t *testing.T) {
	t.Parallel()
	got := Marshal(goldenLock(t))
	if *update {
		if err := os.WriteFile(goldenLockPath, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenLockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Marshal =\n%s\nwant (%s)\n%s", got, goldenLockPath, want)
	}
}

// TestMarshalLayout pins the line shapes the apt-locked snippet's sed
// relies on: every list element is a whole line of its own.
func TestMarshalLayout(t *testing.T) {
	t.Parallel()
	out := string(Marshal(goldenLock(t)))
	if !strings.HasSuffix(out, "}\n") || strings.HasSuffix(out, "\n\n") {
		t.Errorf("Marshal does not end in exactly one newline: %q", out[max(0, len(out)-8):])
	}
	element := regexp.MustCompile(`^        \{"package": "[^"\\]+", "sha256": "[0-9a-f]{64}"\},?$`)
	elements := 0
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		if strings.Contains(line, `"package"`) {
			elements++
			if !element.MatchString(line) {
				t.Errorf("element line %q is not in the snippet's shape", line)
			}
		}
	}
	if elements != 13 {
		t.Errorf("Marshal wrote %d element lines; want 13", elements)
	}
}

func TestMarshalEmpty(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		lock *Lock
		want string
	}{
		{
			name: "no stages",
			lock: &Lock{Generator: Generator},
			want: "{\n  \"generator\": \"divbast-apt-lock\",\n  \"stages\": {}\n}\n",
		},
		{
			name: "empty list",
			lock: &Lock{Generator: Generator, Stages: map[string]StageLock{
				"s": {Inputs: "sha256:00", Arch: map[string][]Deb{"amd64": nil}},
			}},
			want: "{\n  \"generator\": \"divbast-apt-lock\",\n  \"stages\": {\n" +
				"    \"s\": {\n      \"amd64\": [],\n      \"inputs\": \"sha256:00\"\n    }\n  }\n}\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := string(Marshal(tt.lock)); got != tt.want {
				t.Errorf("Marshal =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestUnmarshalRoundTrip(t *testing.T) {
	t.Parallel()
	b := Marshal(goldenLock(t))
	l, err := Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if again := Marshal(l); !bytes.Equal(again, b) {
		t.Errorf("Marshal(Unmarshal(b)) =\n%s\nwant\n%s", again, b)
	}
	if l.Generator != Generator {
		t.Errorf("Generator = %q; want %q", l.Generator, Generator)
	}
	want := []Deb{
		{Package: "libharfbuzz-dev=12.1.0-1+dhi0", SHA256: hex64("2")},
		{Package: "libpq5=18.7-4+dhi", SHA256: hex64("1")},
	}
	if got := l.Stages["runtimelibs"].Arch["amd64"]; !reflect.DeepEqual(got, want) {
		t.Errorf("runtimelibs amd64 = %+v; want %+v", got, want)
	}
}

func TestUnmarshalRefuses(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		``,
		`[]`,
		`{"generator": "divbast-apt-lock", "stages": {"s": []}}`,
		`{"generator": "divbast-apt-lock", "stages": {"s": {"inputs": 1}}}`,
		`{"generator": "divbast-apt-lock", "stages": {"s": {"amd64": "x"}}}`,
	} {
		if _, err := Unmarshal([]byte(body)); err == nil {
			t.Errorf("Unmarshal(%q) = nil error", body)
		}
	}
}
