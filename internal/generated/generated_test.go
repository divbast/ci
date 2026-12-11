// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package generated

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCompilePattern(t *testing.T) {
	t.Parallel()

	tests := []struct {
		pattern string
		match   []string
		miss    []string
	}{
		{pattern: "/^Containerfile$/", match: []string{"Containerfile"}, miss: []string{"layers/python/Containerfile"}},
		{pattern: "/(^|/)containerfile$/i", match: []string{"Containerfile", "layers/python/Containerfile"}},
		{pattern: "Containerfile", match: []string{"Containerfile"}, miss: []string{"xContainerfile", "a/Containerfile"}},
		{pattern: "python/**", match: []string{"python/build.lock", "python/a/b.lock"}, miss: []string{"layers/python/x"}},
		{pattern: "**/*.lock", match: []string{"a.lock", "python/a.lock"}, miss: []string{"a.locks"}},
		{pattern: "ty.toml", match: []string{"ty.toml"}, miss: []string{"tyxtoml"}},
		{pattern: "python/?.txt", match: []string{"python/a.txt"}, miss: []string{"python/ab.txt"}},
		{pattern: "!python/**", miss: []string{"python/build.lock"}},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			t.Parallel()
			for _, f := range tt.match {
				if ok, err := matchAny([]string{tt.pattern}, f); err != nil || !ok {
					t.Errorf("%s does not match %s (%v)", tt.pattern, f, err)
				}
			}
			for _, f := range tt.miss {
				if ok, err := matchAny([]string{tt.pattern}, f); err != nil || ok {
					t.Errorf("%s matches %s (%v)", tt.pattern, f, err)
				}
			}
		})
	}

	// Braces and brackets are glob syntax this reader does not take: it
	// refuses them, rather than match nothing.
	for _, bad := range []string{"/(/", "/x/g", "python/*.{lock,txt}", "{Containerfile,Dockerfile}", "python/[ab].lock"} {
		if _, err := compilePattern(bad); err == nil {
			t.Errorf("compilePattern(%q) succeeded", bad)
		}
	}
}

// TestCheck covers what calibre's renovate.json does not: a manager whose
// dependency no rule names, a file no rule writes, a manager in a file
// beside the root's, and a pattern that is not one.
func TestCheck(t *testing.T) {
	t.Parallel()

	const cfg = `{
  "customManagers": [
    {"managerFilePatterns": ["/(^|/)Containerfile$/"], "depNameTemplate": "a/a",
     "autoReplaceStringTemplate": "ARG A_VERSION={{{newValue}}}\nARG A_SHA256=\n"},
    {"managerFilePatterns": ["/^other\\.txt$/"], "depNameTemplate": "b/b",
     "autoReplaceStringTemplate": "ARG B_SHA256=\n"}
  ],
  "packageRules": [
    {"matchDepNames": ["x/x"], "postUpgradeTasks": {"commands": ["go run ./cmd/one"], "fileFilters": ["Containerfile"]}},
    {"matchDatasources": ["pypi"], "postUpgradeTasks": {"commands": ["go run ./cmd/two", "go run ./cmd/one"], "fileFilters": ["**/Containerfile"]}}
  ]
}`
	tests := []struct {
		name    string
		cfg     string
		files   map[string]string
		want    []string
		wantErr bool
	}{
		{
			// No rule names a/a: every rule that writes the file is named.
			name:  "no-own-rule",
			cfg:   cfg,
			files: map[string]string{"Containerfile": "ARG A_VERSION=1\nARG A_SHA256=\n"},
			want:  []string{`ARG A_SHA256 is empty: the post-upgrade commands "go run ./cmd/one" and "go run ./cmd/two" did not finish; read Renovate's artifact comment on the PR`},
		},
		{
			name:  "beside-the-root",
			cfg:   cfg,
			files: map[string]string{"layers/python/Containerfile": "ARG A_SHA256=\n"},
			want:  []string{`ARG A_SHA256 in layers/python/Containerfile is empty: the post-upgrade commands "go run ./cmd/two" and "go run ./cmd/one" did not finish; read Renovate's artifact comment on the PR`},
		},
		{
			name:  "no-rule-writes-it",
			cfg:   cfg,
			files: map[string]string{"other.txt": "ARG B_SHA256=\n"},
			want:  []string{`ARG B_SHA256 in other.txt is empty, and no packageRule's postUpgradeTasks fills it in: none has fileFilters that cover other.txt`},
		},
		{
			name:    "not-a-pattern",
			cfg:     `{"customManagers": [{"managerFilePatterns": ["/(/"], "autoReplaceStringTemplate": "ARG A=\n"}]}`,
			files:   map[string]string{"Containerfile": "ARG A=\n"},
			wantErr: true,
		},
		{
			name:    "not-json",
			cfg:     `{`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			files := maps.Clone(tt.files)
			if files == nil {
				files = map[string]string{}
			}
			files["renovate.json"] = tt.cfg
			for n, body := range files {
				p := filepath.Join(dir, filepath.FromSlash(n))
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			got, err := Check(root)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Check: %v, want an error: %t", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Check:\n%q\nwant:\n%q", got, tt.want)
			}
		})
	}
}

func TestCheckNoConfig(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if _, err = Check(root); !errors.Is(err, ErrNoConfig) {
		t.Errorf("Check: %v, want ErrNoConfig", err)
	}
}
