// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"slices"
	"strings"
	"testing"
)

func TestParseSources(t *testing.T) {
	t.Parallel()
	const text = `requirements = ["https://example.com/${APP_COMMIT}/requirements.txt"]
extra = [{ requirement = "psycopg2>=2.9.5", reason = "PostgreSQL support the image enables" }]
leave_out = [{ name = "PyDrive2", reason = "Google Drive support is not in the image" }]
drop = [{ name = "nose", reason = "a package requires it and never imports it" }]
build = ["setuptools", "wheel"]
vendored = ["certifi", "urllib3<3"]
alone = [{ name = "jq", reason = "asks for one Cython exactly" }]
wheels = [{ name = "tiktoken", reason = "its source release has no Cargo.lock" }]
[[ranged]]
name = "opencv-python-headless"
url = "https://example.com/${APP_COMMIT}/Dockerfile"
reason = "upstream's Dockerfile installs it"
[[tagged]]
name = "playwright"
repository = "microsoft/playwright-python"
version_arg = "PLAYWRIGHT_VERSION"
commit_arg = "PLAYWRIGHT_COMMIT"
range_url = "https://example.com/${APP_COMMIT}/Dockerfile"
reason = "built from its tag"
`
	s, err := ParseSources([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Requirements) != 1 || len(s.Extra) != 1 || s.Extra[0].Requirement != "psycopg2>=2.9.5" ||
		len(s.LeaveOut) != 1 || s.LeaveOut[0].Name != "PyDrive2" || len(s.Drop) != 1 || s.Drop[0].Name != "nose" || !slices.Equal(s.Build, []string{"setuptools", "wheel"}) ||
		!slices.Equal(s.Vendored, []string{"certifi", "urllib3<3"}) || len(s.Alone) != 1 || s.Alone[0].Name != "jq" ||
		len(s.Wheels) != 1 || s.Wheels[0].Name != "tiktoken" || !s.FromSource ||
		len(s.Ranged) != 1 || s.Ranged[0].Name != "opencv-python-headless" ||
		len(s.Tagged) != 1 || s.Tagged[0] != (Tagged{
		Name: "playwright", Repository: "microsoft/playwright-python", VersionArg: "PLAYWRIGHT_VERSION",
		CommitArg: "PLAYWRIGHT_COMMIT", RangeURL: "https://example.com/${APP_COMMIT}/Dockerfile", Reason: "built from its tag",
	}) {
		t.Errorf("ParseSources() = %+v", s)
	}
	// Each mistake that would drop a requirement without a word is refused
	for name, tt := range map[string]struct{ text, want string }{
		"unknown-field": {"requirements = []\nbuild = []\nleave_out = []\ndrop = []\nextra = [{ requirement = \"x\", reason = \"y\", why = \"z\" }]\n", "extra.why"},
		"no-leave-out":  {"requirements = []\nextra = []\nbuild = []\ndrop = []\n", "no leave_out"},
		"no-drop":       {"requirements = []\nextra = []\nbuild = []\nleave_out = []\n", "no drop"},
		"no-reason":     {"requirements = []\nbuild = []\nleave_out = []\ndrop = []\nextra = [{ requirement = \"x\" }]\n", "reason"},
		"leave-out-why": {"requirements = []\nbuild = []\nextra = []\ndrop = []\nleave_out = [{ name = \"x\" }]\n", "leave_out 1 needs"},
		"leave-out-bad": {"requirements = []\nbuild = []\nextra = []\ndrop = []\nleave_out = [{ name = \"x>=1\", reason = \"y\" }]\n", "leave_out 1 needs"},
		"alone-why":     {"requirements = []\nbuild = []\nextra = []\ndrop = []\nleave_out = []\nalone = [{ name = \"jq\" }]\n", "alone 1 needs"},
		"wheels-why":    {"requirements = []\nbuild = []\nextra = []\ndrop = []\nleave_out = []\nwheels = [{ name = \"tiktoken\", reason = \" \" }]\n", "wheels 1 needs"},
		"not-toml":      {"requirements = [\n", "sources.toml"},
		"ranged-url":    {"requirements = []\nbuild = []\nextra = []\ndrop = []\nleave_out = []\nranged = [{ name = \"x\", reason = \"y\" }]\n", "ranged 1 needs"},
		"tagged-repo": {"requirements = []\nbuild = []\nextra = []\ndrop = []\nleave_out = []\n" +
			"tagged = [{ name = \"x\", repository = \"x\", version_arg = \"V\", commit_arg = \"C\", range_url = \"u\", reason = \"y\" }]\n", "tagged 1 needs"},
	} {
		if _, err := ParseSources([]byte(tt.text)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: ParseSources() = %v; want an error naming %q", name, err, tt.want)
		}
	}
}

// TestSourcesRefuses is each mistake in python/sources.toml that would
// otherwise change what the image installs without a word: a mistyped key,
// named with every key the file may hold; a base key left out; and a drop
// with no reason. Each is refused, naming what is wrong.
func TestSourcesRefuses(t *testing.T) {
	t.Parallel()
	const base = "requirements = []\nextra = []\nleave_out = []\ndrop = []\nbuild = []\n"
	for _, tt := range []struct {
		name, text string
		want       []string
	}{
		{
			name: "unknown key",
			text: base + "extras = []\n",
			want: append([]string{"unknown key(s) extras"}, sourcesKeys...),
		},
		{
			name: "missing base key",
			text: strings.Replace(base, "build = []\n", "", 1),
			want: []string{"no build: write build = [] when there is none"},
		},
		{
			name: "drop with no reason",
			text: strings.Replace(base, "drop = []", `drop = [{ name = "nose" }]`, 1),
			want: []string{"drop 1 needs both a package's name and the reason"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseSources([]byte(tt.text))
			if err == nil {
				t.Fatalf("ParseSources() = nil error; want one naming %q", tt.want)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("ParseSources() = %v; want it to name %q", err, w)
				}
			}
		})
	}
}

// TestSourcesVendoredOptional is a sources.toml with no vendored key: it
// reads, and holds no vendored releases, so there is no vendored group.
// The key is Bazarr's, moved from bazarr-oci-image's
// internal/pins/sources_test.go, where it is required. With no wheels key
// it selects the pure-wheel rule; wheels = [] selects PYTHON_FROM_SOURCE.
func TestSourcesVendoredOptional(t *testing.T) {
	t.Parallel()
	const base = "requirements = []\nextra = []\nleave_out = []\ndrop = []\nbuild = []\n"
	s, err := ParseSources([]byte(base))
	if err != nil || len(s.Vendored) != 0 || s.FromSource {
		t.Errorf("ParseSources() = %+v, %v; want no error, no vendored releases and the pure-wheel rule", s, err)
	}
	if s, err = ParseSources([]byte(base + "wheels = []\n")); err != nil || !s.FromSource {
		t.Errorf("ParseSources() with wheels = [] = %+v, %v; want PYTHON_FROM_SOURCE", s, err)
	}
}
