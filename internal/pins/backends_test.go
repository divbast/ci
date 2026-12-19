// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/divbast/ci/internal/execx"
)

// TestIntersect meets every ask of a backend in one specifier: the
// tightest lower and upper bounds, then each other comparison once, and
// fails, naming the two asks, where no release is left.
func TestIntersect(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		specs []string
		want  string
		err   string
	}{
		{"none", []string{"", ""}, "", ""},
		{"one", []string{">=3.2.9,<3.3"}, ">=3.2.9,<3.3", ""},
		{"tightest", []string{">=77.0.3", ">77.0.3", ">=66.1", "<84.3", "<=82.0.1", ""}, ">77.0.3,<=82.0.1", ""},
		{"!= outside the bounds", []string{">=80.9.0,<=82.0.1", "!=74.1.0,!=81.0.0,!=2.*"}, ">=80.9.0,<=82.0.1,!=2.*,!=81.0.0", ""},
		{"exclusive at a tie", []string{">=80", ">80", "<=90", "<90"}, ">80,<90", ""},
		{"others kept", []string{">=1.16", "~=1.16.0", "!=1.16.2", "~=1.16.0"}, ">=1.16,!=1.16.2,~=1.16.0", ""},
		{"compatible past an upper", []string{"~=2.2", "<2.1"}, "", "b asks for x<2.1"},
		{"wildcard", []string{"==1.4.*", ">=1.5"}, "", "a asks for x==1.4.*, and b asks for x>=1.5"},
		{"disjoint", []string{"<3.3", ">=3.3.2"}, "", "a asks for x<3.3, and b asks for x>=3.3.2, and no release meets both"},
		{"touching, one exclusive", []string{"<3.3", ">=3.3"}, "", "no release meets both"},
		{"one version", []string{"<=3.3", ">=3.3"}, ">=3.3,<=3.3", ""},
		{"exact", []string{"==3.3", ">=3.0"}, ">=3.0,==3.3", ""},
		{"exact excluded", []string{"==3.3", "!=3.3"}, "", "a asks for x==3.3, and b asks for x!=3.3"},
		{"own ask", []string{">2,<1"}, "", "a asks for x>2,<1, which no release meets"},
		{"unread", []string{"===1.0"}, "", "no comparison this tool reads"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			be := &backend{name: "x"}
			for i, s := range tt.specs {
				be.asks = append(be.asks, asked{who: string(rune('a' + i)), spec: s})
			}
			got, err := intersect(be)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Errorf("intersect(%q) = %q, %v; want an error naming %q", tt.specs, got, err, tt.err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("intersect(%q) = %q, %v; want %q", tt.specs, got, err, tt.want)
			}
		})
	}
}

// TestApplies judges a [build-system] requirement's marker for the
// image's Linux CPython on both architectures: one that holds on one
// alone is an error.
func TestApplies(t *testing.T) {
	t.Parallel()
	b := &Backends{p: &Plan{Args: Args{PythonFullVersion: "3.15.2"}}}
	for _, tt := range []struct {
		req, want string
		keep      bool
		err       string
	}{
		{"Cython>=3.0", "cython>=3.0", true, ""},
		{"Cython>=3.0; python_version >= '3.13'", "cython>=3.0", true, ""},
		{"oldest-supported-numpy; python_version < '3.9'", "oldest-supported-numpy", false, ""},
		{"cffi>=1.0; platform_python_implementation != 'PyPy'", "cffi>=1.0", true, ""},
		{"patchelf; platform_machine == 'x86_64'", "", false, "one architecture"},
		{"ninja; sys_platform == 'linux' and platform_machine != 'riscv64'", "ninja", true, ""},
		{"x @ https://example.com/x.tar.gz", "", false, "direct reference"},
	} {
		got, keep, err := b.applies(tt.req)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("applies(%q) = %v; want an error naming %q", tt.req, err, tt.err)
			}
			continue
		}
		if err != nil || got != tt.want || keep != tt.keep {
			t.Errorf("applies(%q) = %q, %t, %v; want %q, %t", tt.req, got, keep, err, tt.want, tt.keep)
		}
	}
}

func TestBuildRequires(t *testing.T) {
	t.Parallel()
	for project, want := range map[string]string{
		"":                                legacyBuild,
		"[project]\nname = \"x\"\n":       legacyBuild,
		"[build-system]\nrequires = []\n": "",
		"[build-system]\nrequires = [\"a\", \"b>=1\"]\n": "a b>=1",
	} {
		got, err := buildRequires([]byte(project))
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("buildRequires(%q) = %q, %v; want %q", project, got, err, want)
		}
	}
}

// exports stands in for uv export: it answers each call with the
// requirements of the group its last argument names.
type exports map[string]string

func (e exports) Run(_ context.Context, _ string, args ...string) (execx.Result, error) {
	return execx.Result{Stdout: []byte(e[args[len(args)-1]])}, nil
}

// TestFromSourceTakesVendored is a project whose vendored group holds a
// release with no pure wheel: its source release is read for the build
// group as the app's own are, since the build builds it too.
func TestFromSourceTakesVendored(t *testing.T) {
	t.Parallel()
	lock := `
[[package]]
name = "app-dep"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.example/app_dep-1.0.tar.gz", hash = "sha256:` + strings.Repeat("a", 64) + `" }

[[package]]
name = "vendored-dep"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.example/vendored_dep-2.0.tar.gz", hash = "sha256:` + strings.Repeat("b", 64) + `" }
`
	b := &Backends{
		up: &Upstream{UV: UV{Runner: exports{"--no-dev": "app-dep==1.0\n", "vendored": "vendored-dep==2.0\n"}, Path: "uv"}},
		p:  &Plan{Args: Args{PythonFullVersion: "3.15.2"}, Project: Project{Vendored: []string{"vendored-dep>1"}}},
	}
	got, err := b.fromSource(t.Context(), []byte("[project]\n"), []byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(got))
	for _, l := range got {
		names = append(names, l.Name)
	}
	if want := []string{"app-dep", "vendored-dep"}; !slices.Equal(names, want) {
		t.Errorf("fromSource() = %v; want %v", names, want)
	}
}
