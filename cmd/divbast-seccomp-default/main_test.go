// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/divbast/ci/contract"
)

var profile = []byte("{\n\t\"defaultAction\": \"SCMP_ACT_ERRNO\"\n}\n")

// moby stands in for raw.githubusercontent.com/moby/profiles: it serves
// body at the pinned commit's seccomp/default.json, and status anywhere
// else, as it serves nothing at a commit that is not there.
func moby(t *testing.T, body []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+contract.DockerDefaultSeccompCommit+"/seccomp/default.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func copyPath(dir string) string {
	return filepath.Join(dir, "contract", "seccomp", "docker-default.json")
}

func TestRun(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		args       []string
		existing   []byte // the copy before the run; nil for none
		served     []byte // nil for a server that answers 404
		wantCode   int
		wantCopy   []byte // the copy after the run
		wantStdout string
		wantStderr string
	}{
		{
			name:       "writes the copy",
			served:     profile,
			wantCopy:   profile,
			wantStdout: "divbast-seccomp-default: wrote contract/seccomp/docker-default.json from moby/profiles " + contract.DockerDefaultSeccompTag,
		},
		{
			name:       "rewrites a stale copy",
			existing:   []byte("{}\n"),
			served:     profile,
			wantCopy:   profile,
			wantStdout: "wrote contract/seccomp/docker-default.json",
		},
		{
			name:       "check, the copy matches",
			args:       []string{"-check"},
			existing:   profile,
			served:     profile,
			wantCopy:   profile,
			wantStdout: "divbast-seccomp-default: contract/seccomp/docker-default.json is moby/profiles " + contract.DockerDefaultSeccompTag,
		},
		{
			name:       "check, the copy differs",
			args:       []string{"-check"},
			existing:   []byte("{}\n"),
			served:     profile,
			wantCode:   1,
			wantCopy:   []byte("{}\n"),
			wantStderr: "contract/seccomp/docker-default.json is not moby/profiles " + contract.DockerDefaultSeccompTag,
		},
		{
			name:       "check, no copy",
			args:       []string{"-check"},
			served:     profile,
			wantCode:   1,
			wantStderr: "contract/seccomp/docker-default.json",
		},
		{
			name:       "not served",
			existing:   profile,
			wantCode:   1,
			wantCopy:   profile,
			wantStderr: "404",
		},
		{
			name:       "an argument",
			args:       []string{"extra"},
			served:     profile,
			wantCode:   2,
			wantStderr: `unexpected argument "extra"`,
		},
		{
			name:     "an unknown flag",
			args:     []string{"-force"},
			served:   profile,
			wantCode: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if tt.existing != nil {
				if err := os.MkdirAll(filepath.Dir(copyPath(dir)), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(copyPath(dir), tt.existing, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var source string
			if tt.served != nil {
				source = moby(t, tt.served)
			} else {
				source = moby(t, nil) + "/gone"
			}
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), append([]string{"-C", dir}, tt.args...), &stdout, &stderr, source)
			if code != tt.wantCode {
				t.Errorf("run() = %d, want %d; stderr %q", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to hold %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to hold %q", stderr.String(), tt.wantStderr)
			}
			got, err := os.ReadFile(copyPath(dir))
			switch {
			case tt.wantCopy == nil && err == nil:
				t.Errorf("the copy holds %q, want none", got)
			case tt.wantCopy != nil && !bytes.Equal(got, tt.wantCopy):
				t.Errorf("the copy holds %q (%v), want %q", got, err, tt.wantCopy)
			}
		})
	}
}
