// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestParseUpstream reads testdata/requirements.txt, an upstream's
// requirements of every kind the tool meets: each requirement comes back
// normalised, in the file's order, with its marker kept, whatever
// platform it names, since uv resolves the markers; comments and blank
// lines go; a continued line is one; and -r names the file to read next.
func TestParseUpstream(t *testing.T) {
	t.Parallel()
	text, err := os.ReadFile("testdata/requirements.txt")
	if err != nil {
		t.Fatal(err)
	}
	reqs, includes, err := ParseRequirements(text)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"sabctools==10.0.0",
		"httptools==0.9.0",
		"ct3==3.4.0.post5",
		"cryptography>=3.0",
		"six==1.17.0",
		"python-dateutil==3.0.0",
		"pycparser ; python_version >= '3.10'",
		"pycparser==3.12",
		"more-itertools",
		"more-itertools==11.2.1",
		"notify2==0.3.1 ; sys_platform == 'linux'",
		"dbus-python==1.4.0 ; sys_platform == 'linux' and python_version < '3.10'",
		"pygobject==3.50.0 ; platform_system == 'Linux' and python_version < '3.10'",
		"pywin32==312 ; sys_platform == 'win32'",
		"winrt-runtime==3.2.1 ; sys_platform == 'win32'",
		"pyobjc-core==12.1 ; sys_platform == 'darwin'",
		`requests[security,socks]>=2.31,<3 ; python_version >= "3.8"`,
	}
	if !slices.Equal(reqs, want) {
		t.Errorf("requirements =\n%s\nwant\n%s", strings.Join(reqs, "\n"), strings.Join(want, "\n"))
	}
	if !slices.Equal(includes, []string{"optional.txt"}) {
		t.Errorf("includes = %q, want [optional.txt]", includes)
	}
}

// TestNormalizeRequirement is each way a requirement is written, and the
// ones the tool refuses, each with an error naming why.
func TestNormalizeRequirement(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Flask_Login":                         "flask-login",
		"zope.interface >= 5":                 "zope-interface>=5",
		"lxml (>=4.9, <6)":                    "lxml>=4.9,<6",
		"apprise ~= 1.9":                      "apprise~=1.9",
		"Foo[Bar_Baz,bar-baz]==1.*":           "foo[bar-baz]==1.*",
		"psycopg2>=2.9.5;   os_name=='posix'": "psycopg2>=2.9.5 ; os_name=='posix'",
	} {
		if got, err := NormalizeRequirement(in); err != nil || got != want {
			t.Errorf("NormalizeRequirement(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for in, want := range map[string]string{
		"pkg @ https://example.com/pkg.whl": "direct reference",
		"pkg >= ":                           "specifier",
		"pkg ==1 ;":                         "no marker",
		"-pkg":                              "no requirement",
		"pkg[bad name]":                     "extra",
	} {
		if _, err := NormalizeRequirement(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("NormalizeRequirement(%q) = %v; want an error naming %q", in, err, want)
		}
	}
}

// TestCommentsAndContinuations is pip's order: a whole-line comment that
// ends in a backslash is a comment alone, so the requirement after it
// stays its own, and a comment that comes inside a continuation ends the
// line there.
func TestCommentsAndContinuations(t *testing.T) {
	t.Parallel()
	text := strings.Join([]string{
		`# optional extras \`,
		`six==1.17.0`,
		`  # indented \`,
		`idna>=3`,
		`requests>=2 \`,
		`  # the comment ends it \`,
		`urllib3<3`,
		"",
	}, "\n")
	reqs, _, err := ParseRequirements([]byte(text))
	if want := []string{"six==1.17.0", "idna>=3", "requests>=2", "urllib3<3"}; err != nil || !slices.Equal(reqs, want) {
		t.Errorf("ParseRequirements() = %q, %v; want %q", reqs, err, want)
	}
}

// TestParseOnlyBinary is Bazarr's Pillow line: a per-line
// --only-binary=<names> is dropped, and the requirement before it is read.
func TestParseOnlyBinary(t *testing.T) {
	t.Parallel()
	reqs, _, err := ParseRequirements([]byte("Pillow>=9.0.0 --only-binary=Pillow\n"))
	if want := []string{"pillow>=9.0.0"}; err != nil || !slices.Equal(reqs, want) {
		t.Errorf("ParseRequirements() = %q, %v; want %q", reqs, err, want)
	}
}

// TestParseRequirementsRefused is each line pyproject.toml has no place
// for: an option other than -r, a per-line option other than
// --only-binary=<names>, and a file that ends mid-line. Each error names
// the line.
func TestParseRequirementsRefused(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"six==1\n--index-url https://example.com/simple\n": "line 2",
		"-c constraints.txt\n":                             "only -r",
		"-e git+https://example.com/x.git\n":               "only -r",
		"six==1 --hash=sha256:00\n":                        "--hash",
		"six==1 --only-binary=six --hash=sha256:00\n":      "--hash",
		"foo --index-url x\n":                              "--index-url",
		"six==1 --only-binary\n":                           "--only-binary",
		"six==1 \\\n":                                      "continued line",
	} {
		if _, _, err := ParseRequirements([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseRequirements(%q) = %v; want an error naming %q", in, err, want)
		}
	}
}
