// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	shaA = "1c947f6094da13ce5ed4e26122ed2e010cd6fb45"
	shaB = "2c947f6094da13ce5ed4e26122ed2e010cd6fb45"
)

// workflows writes each of files into a new repository's
// .github/workflows, and returns the repository.
func workflows(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	wf := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(wf, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestPin takes the one SHA the workflows call divbast/ci at, in any
// case and either YAML extension, and refuses none, two, or a ref that
// is not a full SHA.
func TestPin(t *testing.T) {
	t.Parallel()
	good := map[string]map[string]string{
		"one file": {"build.yml": "jobs:\n  check:\n    uses: divbast/ci/.github/workflows/app-check.yml@" + shaA + " # v5.13.0\n"},
		"several, both extensions, quoted, in a list, any case": {
			"build.yml":  "    uses: divbast/ci/.github/workflows/app-check.yml@" + shaA + "\n",
			"stall.yaml": "  - uses: 'DivBast/CI/.github/workflows/stall.yml@" + shaA + "'\n",
			"other.yml":  "    uses: actions/checkout@" + shaB + "\n",
		},
	}
	for name, files := range good {
		got, err := pin(workflows(t, files))
		if err != nil || got != shaA {
			t.Errorf("%s: pin = %q, %v; want %s", name, got, err, shaA)
		}
	}
	bad := map[string]map[string]string{
		"none":         {"build.yml": "    uses: actions/checkout@" + shaA + "\n"},
		"two":          {"a.yml": "uses: divbast/ci/x.yml@" + shaA + "\n", "b.yml": "uses: divbast/ci/x.yml@" + shaB + "\n"},
		"a tag":        {"a.yml": "uses: divbast/ci/x.yml@v5.13.0\n"},
		"a short SHA":  {"a.yml": "uses: divbast/ci/x.yml@1c947f6\n"},
		"upper case":   {"a.yml": "uses: divbast/ci/x.yml@" + strings.ToUpper(shaA) + "\n"},
		"no workflows": {},
	}
	for name, files := range bad {
		if got, err := pin(workflows(t, files)); err == nil {
			t.Errorf("%s: pin = %q, want an error", name, got)
		}
	}
}

// gitIn runs git in dir, failing the test on an error.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // G204: git, with the test's own arguments
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestCheckout fetches the pinned commit of a stand-in for divbast/ci
// into .ci and deletes .ci/bin; does nothing more when .ci is there
// already; moves .ci when the pin moves; and refuses a .ci with changes
// of its own. It is not parallel: it sets ciURL, which run reads, and
// moves into the repository, as Renovate runs the command.
func TestCheckout(t *testing.T) {
	upstream := t.TempDir()
	gitIn(t, upstream, "init", "-q")
	commit := func(file string) string {
		if err := os.WriteFile(filepath.Join(upstream, file), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		gitIn(t, upstream, "add", file)
		gitIn(t, upstream, "-c", "commit.gpgsign=false", "commit", "-q", "-m", file)
		return gitIn(t, upstream, "rev-parse", "HEAD")
	}
	first := commit("first")
	second := commit("second")
	old := ciURL
	ciURL = "file://" + upstream
	t.Cleanup(func() { ciURL = old })

	repo := workflows(t, map[string]string{"build.yml": "    uses: divbast/ci/.github/workflows/app-check.yml@" + first + "\n"})
	checkout := func(want int, wantOut string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"-C", repo}, &stdout, &stderr)
		if code != want || !strings.Contains(stdout.String()+stderr.String(), wantOut) {
			t.Fatalf("exit %d, want %d; output %q, want it to hold %q", code, want, stdout.String()+stderr.String(), wantOut)
		}
	}
	ci := filepath.Join(repo, ciDir)

	checkout(0, "checked divbast/ci out into .ci at "+first)
	if got := gitIn(t, ci, "rev-parse", "HEAD"); got != first {
		t.Fatalf(".ci is at %s, want %s", got, first)
	}
	if _, err := os.Stat(filepath.Join(ci, "second")); !os.IsNotExist(err) {
		t.Fatalf(".ci holds a file of the later commit: %v", err)
	}
	checkout(0, ".ci is already at "+first)
	// From the repository's root, as Renovate runs it, with no -C
	t.Chdir(repo)
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), nil, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), ".ci is already at "+first) {
		t.Fatalf("from the root: exit %d, %q %q", code, stdout.String(), stderr.String())
	}

	if err := os.MkdirAll(filepath.Join(ci, "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	repoWF := filepath.Join(repo, ".github", "workflows", "build.yml")
	if err := os.WriteFile(repoWF, []byte("    uses: divbast/ci/.github/workflows/app-check.yml@"+second+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkout(0, "checked divbast/ci out into .ci at "+second)
	if got := gitIn(t, ci, "rev-parse", "HEAD"); got != second {
		t.Fatalf(".ci is at %s, want %s", got, second)
	}
	if _, err := os.Stat(filepath.Join(ci, "bin")); !os.IsNotExist(err) {
		t.Fatalf(".ci/bin is still there: %v", err)
	}

	if err := os.WriteFile(filepath.Join(ci, "first"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(repoWF, []byte("    uses: divbast/ci/.github/workflows/app-check.yml@"+first+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkout(1, "would carry its own changes across")
}

// TestUsage refuses an argument, and an unknown flag.
func TestUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"extra"}, {"-x"}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// pinnedRepo is a repository whose workflows call divbast/ci at a SHA.
func pinnedRepo(t *testing.T) string {
	t.Helper()
	return workflows(t, map[string]string{"build.yml": "    uses: divbast/ci/.github/workflows/app-check.yml@" + shaA + "\n"})
}

// TestRefusesSymlink refuses a .ci that is a symlink, and leaves what it
// points at as it was: bin there is not deleted, and nothing is fetched
// into it.
func TestRefusesSymlink(t *testing.T) {
	t.Parallel()
	repo := pinnedRepo(t)
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(outside, "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, ciDir)); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-C", repo}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "not a directory") {
		t.Errorf("exit %d, %q; want 1, refusing the symlink", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(outside, "bin")); err != nil {
		t.Errorf("the symlink's target lost bin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, ".git")); !os.IsNotExist(err) {
		t.Errorf("a repository was made in the symlink's target: %v", err)
	}
}

// TestRefusesForeignCI refuses a .ci directory that is not a git
// repository of its own: inside the repository's own checkout, git would
// take the parent's repository for it, and a checkout there would move
// the repository itself.
func TestRefusesForeignCI(t *testing.T) {
	t.Parallel()
	repo := pinnedRepo(t)
	gitIn(t, repo, "init", "-q")
	if err := os.MkdirAll(filepath.Join(repo, ciDir, "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-C", repo}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "not a git repository of its own") {
		t.Errorf("exit %d, %q; want 1, refusing .ci", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(repo, ciDir, "bin")); err != nil {
		t.Errorf(".ci/bin was deleted: %v", err)
	}
}

// TestVerifyHead takes a checkout at the pinned commit, and refuses one
// at any other.
func TestVerifyHead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("f"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "f")
	gitIn(t, dir, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "f")
	head := gitIn(t, dir, "rev-parse", "HEAD")
	if err := verifyHead(t.Context(), dir, head); err != nil {
		t.Errorf("at the pinned commit: %v", err)
	}
	if err := verifyHead(t.Context(), dir, shaB); err == nil || !strings.Contains(err.Error(), "not at "+shaB) {
		t.Errorf("at another commit: %v, want an error naming %s", err, shaB)
	}
}

// TestTimeout gives up, with one plain line, once its time is up.
//
//nolint:paralleltest // it sets within, which run reads
func TestTimeout(t *testing.T) {
	old := within
	within = time.Nanosecond
	t.Cleanup(func() { within = old })
	repo := pinnedRepo(t)
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-C", repo}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "did not finish within 1ns") {
		t.Errorf("exit %d, %q; want 1, saying it ran out of time", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(repo, ciDir)); !os.IsNotExist(err) {
		t.Errorf(".ci was made: %v", err)
	}
}
