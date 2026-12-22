// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/divbast/ci/internal/execx"
)

// inDir runs every command with git's -C dir.
type inDir struct{ dir string }

func (r inDir) Run(ctx context.Context, name string, args ...string) (execx.Result, error) {
	return execx.OS{}.Run(ctx, name, append([]string{"-C", r.dir}, args...)...)
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	argv := append([]string{
		"-c", "user.name=divbast test", "-c", "user.email=test@divbast.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
	}, args...)
	res, err := inDir{dir}.Run(t.Context(), "git", argv...)
	if err != nil || res.Code != 0 {
		t.Fatalf("git %q: %v, exit %d: %s", args, err, res.Code, res.Stderr)
	}
	return strings.TrimSpace(string(res.Stdout))
}

// history is a clone with an origin: a, tagged v1.0.0, then b, which
// breaks something, then c, all pushed, and side, a commit on a branch
// from a that main does not hold. It returns the clone and the commits.
func history(t *testing.T) (dir string, h commits) {
	t.Helper()
	base := t.TempDir()
	dir, origin := filepath.Join(base, "work"), filepath.Join(base, "origin.git")
	gitIn(t, base, "init", "--quiet", "--bare", "--initial-branch=main", origin)
	gitIn(t, base, "init", "--quiet", "--initial-branch=main", dir)
	gitIn(t, dir, "remote", "add", "origin", origin)
	commit := func(msg string) string {
		gitIn(t, dir, "commit", "--quiet", "--allow-empty", "--message", msg)
		return gitIn(t, dir, "rev-parse", "HEAD")
	}
	h.a = commit("lint: share the recipes\n\nWhy.\n\nDeveloped-by: X <x@x.invalid>")
	gitIn(t, dir, "tag", "v1.0.0")
	h.b = commit("scan: rename -layout\n\nWhy.\n\nBreaking-change: divbast-scan's -layout is now -oci-layout\nDeveloped-by: X <x@x.invalid>")
	h.c = commit("docs: say so\n\nWhy.\n\nDeveloped-by: X <x@x.invalid>")
	gitIn(t, dir, "push", "--quiet", "origin", "main", "v1.0.0")
	gitIn(t, dir, "checkout", "--quiet", "-b", "side", h.a)
	h.side = commit("side: not on main\n\nDeveloped-by: X <x@x.invalid>")
	gitIn(t, dir, "checkout", "--quiet", "main")
	return dir, h
}

// releasedAtC releases c, as v2.0.0, on origin and in the clone.
func releasedAtC(t *testing.T, dir string, h *commits) {
	t.Helper()
	gitIn(t, dir, "tag", "v2.0.0", h.c)
	gitIn(t, dir, "push", "--quiet", "origin", "v2.0.0")
}

// selfOnlyAfterC releases c, as v2.0.0, then pushes d, which changes
// only README.md, a file of ci's own that no caller uses.
func selfOnlyAfterC(t *testing.T, dir string, h *commits) {
	t.Helper()
	releasedAtC(t, dir, h)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := root.WriteFile("README.md", []byte("# ci\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "--", "README.md")
	gitIn(t, dir, "commit", "--quiet", "--message", "docs: say more\n\nWhy.\n\nDeveloped-by: X <x@x.invalid>")
	h.d = gitIn(t, dir, "rev-parse", "HEAD")
	gitIn(t, dir, "push", "--quiet", "origin", "main")
}

// laterMergeAfterC pushes d, a commit after c, to a branch of origin, for
// tipAt to move main to while gh runs.
func laterMergeAfterC(t *testing.T, dir string, h *commits) {
	t.Helper()
	h.d = gitIn(t, dir, "commit-tree", "-p", h.c, "-m", "later", h.c+"^{tree}")
	gitIn(t, dir, "push", "--quiet", "origin", h.d+":refs/heads/later")
}

// commits are history's, and d, a commit after c, when a setup makes one.
type commits struct{ a, b, c, d, side string }

const (
	notes  = "## Breaking changes\n\n- divbast-scan's -layout is now -oci-layout\n\n## Changes\n\n- scan: rename -layout\n- docs: say so\n"
	notesB = "## Breaking changes\n\n- divbast-scan's -layout is now -oci-layout\n\n## Changes\n\n- scan: rename -layout\n"
)

// github stands in for gh: it answers as fake does, and once gh release
// create has succeeded, makes the release's tag on origin as GitHub does,
// at the --target commit, or at at when set, as when the tag was already
// there. When tip is set, origin's main moves to it while gh runs.
type github struct {
	t      *testing.T
	fake   *execx.Fake
	origin string
	at     string
	tip    string
}

func (g github) RunStdin(ctx context.Context, stdin io.Reader, name string, args ...string) (execx.Result, error) {
	res, err := g.fake.RunStdin(ctx, stdin, name, args...)
	if g.tip != "" {
		if moved, moveErr := (inDir{g.origin}).Run(ctx, "git", "update-ref", "refs/heads/main", g.tip); moveErr != nil || moved.Code != 0 {
			g.t.Fatalf("git update-ref on origin: %v, exit %d: %s", moveErr, moved.Code, moved.Stderr)
		}
	}
	if err != nil || res.Code != 0 || len(args) < 5 || args[0] != "release" || args[1] != "create" {
		return res, err
	}
	at := args[4]
	if g.at != "" {
		at = g.at
	}
	if made, err := (inDir{g.origin}).Run(ctx, "git", "tag", args[2], at); err != nil || made.Code != 0 {
		g.t.Fatalf("git tag %s %s on origin: %v, exit %d: %s", args[2], at, err, made.Code, made.Stderr)
	}
	return res, nil
}

func create(c string) []string {
	return []string{"gh", "release", "create", "v2.0.0", "--target", c, "--title", "v2.0.0", "--notes-file", "-"}
}

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args func(h commits) []string
		// gh is what gh is scripted to be asked; anything else fails.
		gh       func(h commits) []execx.Call
		wantCode int
		stdout   func(h commits) string
		// wantStderr lists what stderr must contain.
		wantStderr []string
		// setup, when set, changes the history before the run.
		setup func(t *testing.T, dir string, h *commits)
		// tagAt, when set, is the commit gh's release finds its tag at.
		tagAt func(h commits) string
		// tipAt, when set, is the commit a merge moves main to while gh runs.
		tipAt func(h commits) string
	}{
		{
			name:   "dry-run",
			args:   func(h commits) []string { return []string{"-sha", h.c, "-dry-run"} },
			stdout: func(commits) string { return "v2.0.0\n\n" + notes },
		},
		// A dry run says what a real one would do, and still shows the
		// release.
		{
			name:       "dry-run-superseded",
			args:       func(h commits) []string { return []string{"-sha", h.b, "-dry-run"} },
			stdout:     func(commits) string { return "v2.0.0\n\n" + notesB },
			wantStderr: []string{"no longer main's tip", "would skip it: the run for ", " decides its release"},
		},
		{
			name:       "dry-run-not-on-main",
			args:       func(h commits) []string { return []string{"-sha", h.side, "-dry-run"} },
			stdout:     func(commits) string { return "v1.1.0\n\n## Changes\n\n- side: not on main\n" },
			wantStderr: []string{"not on origin's main", "would refuse it"},
		},
		{
			name: "releases",
			args: func(h commits) []string { return []string{"-sha", h.c} },
			gh: func(h commits) []execx.Call {
				return []execx.Call{{
					Argv:   create(h.c),
					Stdin:  []byte(notes),
					Result: execx.Result{Stdout: []byte("https://github.com/divbast/ci/releases/tag/v2.0.0\n")},
				}}
			},
			stdout: func(h commits) string {
				return "https://github.com/divbast/ci/releases/tag/v2.0.0\nreleased v2.0.0 at " + h.c + "\n"
			},
		},
		{
			name: "already-released",
			args: func(h commits) []string { return []string{"-sha", h.a} },
			stdout: func(h commits) string {
				return h.a + " is already released as v1.0.0: nothing to do\n"
			},
		},
		// Ruling R29: a later merge landed first, and its run decides
		// whether to release this commit with it.
		{
			name: "superseded",
			args: func(h commits) []string { return []string{"-sha", h.b} },
			stdout: func(h commits) string {
				return h.b + " is no longer main's tip (" + h.c + "); the run for " + h.c + " decides its release\n"
			},
		},
		// Nothing a caller uses changed since the last release, so neither
		// run releases it, and gh is never asked.
		{
			name:  "self-only",
			args:  func(h commits) []string { return []string{"-sha", h.d} },
			setup: selfOnlyAfterC,
			stdout: func(commits) string {
				return "nothing a caller uses changed since v2.0.0: no release\n"
			},
		},
		{
			name:  "self-only-dry-run",
			args:  func(h commits) []string { return []string{"-sha", h.d, "-dry-run"} },
			setup: selfOnlyAfterC,
			stdout: func(commits) string {
				return "nothing a caller uses changed since v2.0.0: no release\n"
			},
		},
		// CI-36: re-run once the later merge's release is out, which holds
		// this commit too.
		{
			name:  "superseded-and-released-since",
			args:  func(h commits) []string { return []string{"-sha", h.b} },
			setup: releasedAtC,
			stdout: func(h commits) string {
				return h.b + " is no longer main's tip (" + h.c + "), and v2.0.0, a later release, holds it: nothing to do\n"
			},
		},
		{
			name:  "dry-run-superseded-and-released-since",
			args:  func(h commits) []string { return []string{"-sha", h.b, "-dry-run"} },
			setup: releasedAtC,
			stdout: func(h commits) string {
				return h.b + " is no longer main's tip (" + h.c + "), and v2.0.0, a later release, holds it: nothing to do\n"
			},
		},
		// CI-37: a tag already at another commit takes the release, which
		// the run must not call done.
		{
			name: "tag-at-another-commit",
			args: func(h commits) []string { return []string{"-sha", h.c} },
			gh: func(h commits) []execx.Call {
				return []execx.Call{{
					Argv:   create(h.c),
					Stdin:  []byte(notes),
					Result: execx.Result{Stdout: []byte("https://github.com/divbast/ci/releases/tag/v2.0.0\n")},
				}}
			},
			tagAt:      func(h commits) string { return h.b },
			wantCode:   1,
			wantStderr: []string{"v2.0.0 points at "},
		},
		{
			name:       "not-on-main",
			args:       func(h commits) []string { return []string{"-sha", h.side} },
			wantCode:   1,
			wantStderr: []string{"is not on origin's main"},
		},
		{
			name: "gh-fails",
			args: func(h commits) []string { return []string{"-sha", h.c} },
			gh: func(h commits) []execx.Call {
				return []execx.Call{{
					Argv:   create(h.c),
					Stdin:  []byte(notes),
					Result: execx.Result{Code: 1, Stderr: []byte("HTTP 403: Resource not accessible by integration\n")},
				}}
			},
			wantCode:   1,
			wantStderr: []string{"Resource not accessible"},
		},
		// A later merge landed between the tip check and the create, which
		// GitHub then refuses.
		{
			name: "gh-fails-superseded",
			args: func(h commits) []string { return []string{"-sha", h.c} },
			gh: func(h commits) []execx.Call {
				return []execx.Call{{
					Argv:   create(h.c),
					Stdin:  []byte(notes),
					Result: execx.Result{Code: 1, Stderr: []byte("HTTP 403: Resource not accessible by integration\n")},
				}}
			},
			setup: laterMergeAfterC,
			tipAt: func(h commits) string { return h.d },
			stdout: func(h commits) string {
				return h.c + " is no longer main's tip (" + h.d + "); the run for " + h.d + " decides its release\n"
			},
			wantStderr: []string{"Resource not accessible"},
		},
		{
			name: "not-a-commit",
			args: func(commits) []string {
				return []string{"-sha", "0000000000000000000000000000000000000000", "-dry-run"}
			},
			wantCode:   1,
			wantStderr: []string{"not a commit"},
		},
		{
			name:       "no-sha",
			args:       func(commits) []string { return []string{"-dry-run"} },
			wantCode:   2,
			wantStderr: []string{"-sha is required"},
		},
		{
			name:       "short-sha",
			args:       func(h commits) []string { return []string{"-sha", h.c[:7]} },
			wantCode:   2,
			wantStderr: []string{"full 40-character commit SHA"},
		},
		{
			name:       "stray-argument",
			args:       func(h commits) []string { return []string{"-sha", h.c, "now"} },
			wantCode:   2,
			wantStderr: []string{`unexpected argument "now"`},
		},
		{
			name:       "help",
			args:       func(commits) []string { return []string{"-h"} },
			wantStderr: []string{"-dry-run"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir, h := history(t)
			if tt.setup != nil {
				tt.setup(t, dir, &h)
			}
			var calls []execx.Call
			if tt.gh != nil {
				calls = tt.gh(h)
			}
			gh := github{t: t, fake: execx.NewFake(t, calls...), origin: filepath.Join(filepath.Dir(dir), "origin.git")}
			if tt.tagAt != nil {
				gh.at = tt.tagAt(h)
			}
			if tt.tipAt != nil {
				gh.tip = tt.tipAt(h)
			}
			args := tt.args(h)
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), args, inDir{dir}, gh, &stdout, &stderr)

			if code != tt.wantCode {
				t.Errorf("run(%q) = %d, want %d; stderr:\n%s", args, code, tt.wantCode, stderr.String())
			}
			want := ""
			if tt.stdout != nil {
				want = tt.stdout(h)
			}
			if got := stdout.String(); got != want {
				t.Errorf("run(%q) stdout = %q, want %q", args, got, want)
			}
			for _, s := range tt.wantStderr {
				if !strings.Contains(stderr.String(), s) {
					t.Errorf("run(%q) stderr = %q, want it to contain %q", args, stderr.String(), s)
				}
			}
		})
	}
}
