// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Command divbast-ci-checkout checks divbast/ci out into .ci at the one
// commit the workflows call it at, as `just ci-checkout` does, for where
// just is not installed: a repository's Renovate postUpgradeTasks run it
// first, so the commands after it that read .ci run divbast/ci's code at
// the pin the pull request moved to. It imports nothing from divbast/ci,
// so it builds before .ci exists. divbast/ci holds the one source: each
// repository that runs it keeps a byte-for-byte copy at
// cmd/divbast-ci-checkout/main.go, which `just go-lint` checks.
//
// Usage:
//
//	divbast-ci-checkout [-C DIR]
//
// It runs from the repository's root, or the one -C names. It reads
// every workflow in .github/workflows, takes the ref of each `uses:` of
// one of divbast/ci's workflows, and requires one ref in all, a full
// commit SHA. When .ci is a checkout at that commit already, it does
// nothing more. Otherwise it fetches that one commit with git, at depth
// 1, into .ci, checks .ci is then at that commit, and deletes .ci/bin,
// which holds tools built from the commit before. It refuses a .ci that
// is not a directory, such as a symlink, or not a git repository of its
// own, and one with changes of its own; and gives up after 5 minutes.
//
// Exit codes:
//
//	0  .ci is at the pinned commit; or -h or -help asked for the usage,
//	   which goes to stderr
//	1  the workflows do not call divbast/ci at one full commit SHA; .ci
//	   is not a directory, not a git repository of its own, or holds
//	   changes of its own; git failed, or did not finish in time; or .ci
//	   is not at the pinned commit after the checkout
//	2  the command line is wrong
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const name = "divbast-ci-checkout"

// ciURL is where divbast/ci is fetched from.
var ciURL = "https://github.com/divbast/ci"

// ciDir is the checkout, relative to the repository's root.
const ciDir = ".ci"

// within bounds a whole run: the fetch is one commit at depth 1, which
// takes seconds.
var within = 5 * time.Minute

// usesRE matches a `uses:` of one of divbast/ci's workflows, in any case,
// as the justfile's ci-checkout does, and captures its ref.
var usesRE = regexp.MustCompile(`(?im)^[ \t]*(?:-[ \t]+)?uses:[ \t]*["']?divbast/ci/[^@\s"']+@([^\s"'#]+)`)

// shaRE is a full commit SHA, as git writes one.
var shaRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("C", ".", "the repository's `directory`")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		complain(stderr, "unexpected argument %q", flags.Arg(0))
		return 2
	}

	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	if err := checkout(ctx, *dir, stdout); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			complain(stderr, "the checkout did not finish within %s: %v", within, err)
		} else {
			complain(stderr, "%v", err)
		}
		return 1
	}
	return 0
}

// checkout checks divbast/ci out into dir's .ci at the pinned commit,
// and says what it did on stdout.
func checkout(ctx context.Context, dir string, stdout io.Writer) error {
	sha, err := pin(dir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	ci := filepath.Join(dir, ciDir)
	fi, err := root.Lstat(ciDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case !fi.IsDir():
		return fmt.Errorf("%s is not a directory of its own, but %s: remove it, and run again", ciDir, fi.Mode().Type())
	default:
		var at bool
		if at, err = existing(ctx, ci, sha); err != nil {
			return err
		}
		if at {
			_, err = fmt.Fprintf(stdout, "%s: %s is already at %s\n", name, ciDir, sha)
			return err
		}
	}
	for _, step := range [][]string{
		{"init", "-q", ci},
		{"-C", ci, "fetch", "-q", "--depth", "1", ciURL, sha},
		{"-C", ci, "checkout", "-q", "FETCH_HEAD"},
	} {
		if _, err = git(ctx, "", step...); err != nil {
			return err
		}
	}
	err = verifyHead(ctx, ci, sha)
	if err != nil {
		return err
	}
	err = root.RemoveAll(filepath.Join(ciDir, "bin"))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s: checked divbast/ci out into %s at %s\n", name, ciDir, sha)
	return err
}

// existing checks a .ci that is already there: it must be a git
// repository of its own, and it reports whether that is at sha already.
// When it is not, it must hold no changes of its own.
func existing(ctx context.Context, ci, sha string) (at bool, err error) {
	err = ownRepository(ctx, ci)
	if err != nil {
		return false, err
	}
	if head, herr := git(ctx, ci, "rev-parse", "HEAD"); herr == nil && head == sha {
		return true, nil
	}
	changed, err := git(ctx, ci, "status", "--porcelain")
	if err != nil {
		return false, err
	}
	if changed != "" {
		return false, fmt.Errorf("moving %s to %s would carry its own changes across, or stop on them; save or discard them first:\n%s",
			ciDir, sha, changed)
	}
	return false, nil
}

// ownRepository returns nil when ci is the top of a git repository of
// its own, and an error when it is no repository, or a folder inside
// another one, such as the repository's own checkout, which git would
// take for it.
func ownRepository(ctx context.Context, ci string) error {
	refuse := fmt.Errorf("%s is not a git repository of its own: remove it, and run again", ciDir)
	top, err := git(ctx, ci, "rev-parse", "--show-toplevel")
	if err != nil {
		return refuse
	}
	abs, err := filepath.Abs(ci)
	if err != nil {
		return err
	}
	want, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return err
	}
	got, err := filepath.EvalSymlinks(top)
	if err != nil || got != want {
		return refuse
	}
	return nil
}

// verifyHead returns nil when the checkout in ci is at sha.
func verifyHead(ctx context.Context, ci, sha string) error {
	head, err := git(ctx, ci, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if head != sha {
		return fmt.Errorf("%s is at %s after the checkout, not at %s, the pinned commit", ciDir, head, sha)
	}
	return nil
}

// pin returns the one ref the workflows under dir call divbast/ci at,
// which must be a full commit SHA.
func pin(dir string) (string, error) {
	var refs []string
	for _, pattern := range []string{"*.yml", "*.yaml"} {
		files, err := filepath.Glob(filepath.Join(dir, ".github", "workflows", pattern))
		if err != nil {
			return "", err
		}
		for _, f := range files {
			b, err := os.ReadFile(f) //nolint:gosec // G304: the repository's own workflows
			if err != nil {
				return "", err
			}
			for _, m := range usesRE.FindAllStringSubmatch(string(b), -1) {
				refs = append(refs, m[1])
			}
		}
	}
	slices.Sort(refs)
	refs = slices.Compact(refs)
	if len(refs) != 1 || !shaRE.MatchString(refs[0]) {
		found := strings.Join(refs, " ")
		if found == "" {
			found = "none"
		}
		return "", fmt.Errorf("the workflows must call divbast/ci at one full commit SHA, not at: %s", found)
	}
	return refs[0], nil
}

// git runs git with args, in dir when it is not empty, and returns its
// output, trimmed. Its error holds what git wrote to stderr.
func git(ctx context.Context, dir string, args ...string) (string, error) {
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // G204: git alone, with the arguments run builds from the pinned SHA and fixed paths
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// complain writes one line to stderr, after the command's name. A failed
// write has nowhere better to go.
func complain(stderr io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(stderr, name+": "+format+"\n", args...)
}
