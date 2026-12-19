// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"strings"
	"testing"
)

// sum is a sha256 for the fixtures, in uv.lock's form.
var sum = "sha256:" + strings.Repeat("ab", 32)

// lockFixture is a uv.lock holding the project itself, a release with a
// source release and compiled wheels, a pure one, and one package at two
// versions.
var lockFixture = `version = 1

[[package]]
name = "image"
version = "0"
source = { virtual = "." }

[[package]]
name = "jq"
version = "1.13.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.example/jq-1.13.0.tar.gz", hash = "` + sum + `", size = 1 }
wheels = [
    { url = "https://files.example/jq-1.13.0-cp315-cp315-manylinux_2_28_x86_64.whl", hash = "` + sum + `", size = 1 },
    { url = "https://files.example/jq-1.13.0-cp315-cp315-manylinux_2_28_aarch64.whl", hash = "` + sum + `", size = 1 },
]

[[package]]
name = "Demo_Pkg"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.example/demo_pkg-1.0-py3-none-any.whl", hash = "` + sum + `", size = 1 },
]

[[package]]
name = "cython"
version = "3.2.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "cython"
version = "3.2.9"
source = { registry = "https://pypi.org/simple" }
`

// TestReadLock reads each release from the index by its normalised name
// and version, a package at two versions twice, and not the project
// itself; and refuses a file that is not https or has no sha256.
func TestReadLock(t *testing.T) {
	t.Parallel()
	got, err := ReadLock([]byte(lockFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Errorf("ReadLock() = %d releases, want 4: %v", len(got), got)
	}
	jq := got["jq==1.13.0"]
	if jq.Sdist == nil || jq.Sdist.Name != "jq-1.13.0.tar.gz" || jq.Sdist.SHA256 != strings.Repeat("ab", 32) || len(jq.Wheels) != 2 {
		t.Errorf("jq = %+v", jq)
	}
	if _, ok := got["demo-pkg==1.0"]; !ok {
		t.Errorf("ReadLock() has no demo-pkg==1.0, by its normalised name: %v", got)
	}
	if _, ok := got["cython==3.2.3"]; !ok {
		t.Error("ReadLock() lost cython 3.2.3 beside 3.2.9")
	}
	for name, bad := range map[string]string{
		"http":     strings.Replace(lockFixture, "https://files.example/jq-1.13.0.tar.gz", "http://files.example/jq-1.13.0.tar.gz", 1),
		"no-sha":   strings.Replace(lockFixture, `hash = "`+sum+`", size = 1 }`+"\nwheels", `hash = "md5:00", size = 1 }`+"\nwheels", 1),
		"not-toml": "[[package]\n",
	} {
		if _, err := ReadLock([]byte(bad)); err == nil {
			t.Errorf("ReadLock() of a lock with %s = nil error", name)
		}
	}
}

// TestPureWheel reads a release as taking its pure wheel, tagged py, none
// and any, whenever it has one, beside compiled wheels too, as the
// Containerfile's pip download takes it; a release with no wheel, compiled
// wheels alone, or a wheel for any platform built for one CPython, the
// build compiles from its source release.
func TestPureWheel(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		wheels []string
		want   bool
	}{
		"pure":          {[]string{"a-1.0-py3-none-any.whl"}, true},
		"py2.py3":       {[]string{"a-1.0-py2.py3-none-any.whl"}, true},
		"beside-native": {[]string{"a-1.0-cp315-cp315-manylinux_2_28_x86_64.whl", "a-1.0-py3-none-any.whl"}, true},
		"native-only":   {[]string{"a-1.0-cp315-cp315-manylinux_2_28_x86_64.whl"}, false},
		"cpython-any":   {[]string{"a-1.0-cp315-none-any.whl"}, false},
		"none":          {nil, false},
	} {
		l := Locked{}
		for _, w := range tt.wheels {
			l.Wheels = append(l.Wheels, File{Name: w})
		}
		if got := l.PureWheel(); got != tt.want {
			t.Errorf("%s: PureWheel() of %q = %t, want %t", name, tt.wheels, got, tt.want)
		}
	}
}
