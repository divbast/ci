// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Command divbast-pins writes an image's Python project, pyproject.toml,
// has uv lock it into uv.lock, and writes what follows from the lock.
//
// Usage:
//
//	divbast-pins [-C DIR] [-check]
//
// DIR, the current directory by default, holds the Containerfile and
// python/sources.toml. A repository runs it from its .ci checkout as
//
//	go -C .ci run ./cmd/divbast-pins [-C DIR] [-check]
//
// with DIR as seen from .ci: .. for the repository's root, or
// ../layers/python for a layer.
//
// It reads, in DIR:
//   - the Containerfile's dhi.io/python images, which must be one Python;
//   - python/sources.toml: requirements, the URLs of upstream's own
//     requirements.txt, https at a full commit, written with the
//     Containerfile's ARGs as ${NAME}; extra, the requirements the image
//     adds, each with its reason; leave_out, the packages of upstream's
//     the image does not install, each with its reason; drop, packages
//     another requires that nothing imports, each with its reason; and
//     build, the build backends no source release names, or bounds the
//     image adds to those they do; and, optionally, [licences] frozen,
//     the URL, with ARGs as ${NAME}, of a pyproject.toml whose [project]
//     dependencies, each name == version, are packages the app freezes
//     into a bundle of its own, which needs build/licences.json; alone,
//     packages built from source whose [build-system] pins a backend with
//     == at a version build does not take, each with its reason; and
//     wheels, packages whose compiled wheels the image takes, each with
//     its reason. The wheels key, even empty, selects the
//     PYTHON_FROM_SOURCE model, and the Containerfile must then hold
//     ARG PYTHON_FROM_SOURCE=, which it must not hold otherwise;
//     vendored, the requirements of releases that replace copies of
//     packages the app carries in its own source, the dependency group
//     vendored; [[checksum]], each an empty checksum ARG, named by arg,
//     filled from the file at url, or from the publisher's checksum file
//     that sums names; and [image_pair], the ARG IMAGE_PAIR, which names
//     the versions of both apps of a paired image, by version and commit;
//     [[ranged]], each a package upstream installs beside its
//     requirements, by name, the url, with ARGs as ${NAME}, of the file
//     that asks one version range of it, and its reason; and [[tagged]],
//     each a package the image builds from a tag of its GitHub
//     repository: its name, repository as owner/name, version_arg and
//     commit_arg, the Containerfile's ARGs of its version and the tag's
//     commit, range_url, the file that asks its range, which the version
//     must meet, and its reason, the comment above its group. A key it
//     does not know is an error.
//
// It fetches each requirements file, and each its -r lines name, and each
// source release uv.lock takes, each with three attempts, then, for a
// file raw.githubusercontent.com failed all three with no answer, a 429
// or a 5xx, from GitHub's API through gh, with GH_TOKEN, GITHUB_TOKEN or
// gh's own login; and writes:
//   - pyproject.toml: upstream's requirements, normalised, less
//     leave_out's, then extra's, then each ranged package in its range,
//     then what each tagged package's pyproject.toml, at its commit,
//     requires, as the project's dependencies; as the
//     dependency group build, one requirement for each build backend
//     that build names, or that a source release of the app's packages
//     or vendored's that the image builds asks for in its
//     pyproject.toml's [build-system] requires, under a marker the
//     image's Linux CPython meets: its range the one that meets every
//     ask, and asks no release meets together an error naming both; a
//     backend the image itself builds from source is left out, and the
//     release uv.lock holds must meet its asks; for each of alone, the
//     group build-<name>, what its source release pins with ==, which
//     build then leaves out, and a uv conflict between it and build, and
//     for each of tagged, the same from its pyproject.toml's
//     [build-system];
//     requires-python the Containerfile's Python; and [tool.uv]
//     override-dependencies, each of drop's packages under the marker
//     sys_platform == 'never', so uv never resolves it. A drop the
//     dependencies name themselves is an error;
//   - uv.lock, which uv lock resolves from it, keeping every version the
//     uv.lock already there allows; then, while the build group the new
//     lock's source releases ask for differs from the one it was locked
//     with, or a group alone differs, it locks again with those groups,
//     four times at most. A set uv cannot resolve fails with uv's own
//     message, and nothing is written.
//     Each drop must still be needed: uv resolves the set without the
//     overrides too, and a drop that resolve does not hold is an error;
//   - ty.toml, when DIR has one: its python-version, set to that Python;
//   - ruff.toml, when DIR has one: its target-version, set to that
//     Python, as py3<minor>;
//   - in the PYTHON_FROM_SOURCE model, the Containerfile's
//     ARG PYTHON_FROM_SOURCE: the packages of the venv with C or Rust
//     code, any with a compiled wheel or no wheel in uv.lock or on PyPI,
//     but those wheels names, which must each have a manylinux wheel for
//     both architectures. Otherwise the image builds each package with
//     no pure wheel from source. A package of alone the image does not
//     build from source is an error;
//   - when DIR has build/licences.json: the Containerfile's LICENSES
//     label, as share/pins/check-licences.py computes it, from the table's own
//     and other terms and each package's licence: the License-Expression
//     of the metadata of each package the venv installs, its source
//     release's PKG-INFO when the image builds it, else its wheel's, the
//     [project] license string of each tagged package's pyproject.toml,
//     and of each frozen package, from PyPI, or else the table's entry
//     for it, which holds while the entry's metadata is the package's;
//     the table, with each entry a package's own License-Expression, or
//     its absence, no longer needs taken out; and, with [licences] frozen,
//     sbom/frozen.json, the licence of each frozen package. A package it
//     cannot resolve is a note, and its terms are left out;
//   - when DIR has python/renovate-bounds.json: a Renovate preset holding
//     each tagged package's repository tags to the range its range_url
//     asks; leaving to lock file maintenance the backends build and a
//     group alone both take; and holding each of pyproject.toml's packages to the releases the Requires-Dist
//     of the venv's locked packages allow, so Renovate proposes none uv
//     could not lock.
//
// uv comes from PATH, as mise.toml pins it, and needs that Python, which
// mise.toml pins too; uv lock downloads one where none is found.
//
// It writes every file or none: a fetch or uv that fails leaves each as
// it was.
//
// With -check it locks nothing and writes nothing: it prints a unified
// diff of each file that differs from what it would write from the
// uv.lock there is, then has uv check, offline, that uv.lock is what
// pyproject.toml resolves to. Its messages end with the command that
// rewrites the files, as a repository runs it from its .ci.
//
// Exit codes:
//
//	0  the files written, or, with -check, already current; or -h or
//	   -help asked for the usage, which goes to stderr
//	1  a file is stale, with -check; or the sources, a requirements
//	   file's server or uv refused what the files need, or a file could
//	   not be read or written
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
	"maps"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/divbast/ci/internal/pins"
)

const name = "divbast-pins"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], pins.DefaultUpstream(os.Stderr), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run is the command, reading upstream through up.
func run(ctx context.Context, args []string, up *pins.Upstream, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("C", ".", "the `directory` holding the Containerfile and python/sources.toml")
	check := flags.Bool("check", false, "write nothing; print a diff of each stale file, have uv check uv.lock, and exit 1 if any is stale")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		complain(stderr, "unexpected argument %q", flags.Arg(0))
		flags.Usage()
		return 2
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	defer func() { _ = root.Close() }() // every write is checked where it is made
	regenerate := pins.Regenerate(*dir)
	files, notes, err := generate(ctx, up, root, *check)
	if err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	for _, n := range notes {
		complain(stderr, "note: %s", n)
	}
	if *check {
		return checkFiles(ctx, up, root, *dir, regenerate, files, stdout, stderr)
	}
	return writeFiles(root, files, stdout, stderr)
}

// generate returns every file the command writes, by its path, and the
// notes for the person running it. In check, it locks nothing, and reads
// what follows from the uv.lock there is, or, with none, gives no
// uv.lock, which checkFiles names once each other file's diff is printed.
func generate(ctx context.Context, up *pins.Upstream, root *os.Root, check bool) (files map[string][]byte, notes []string, err error) {
	plan, err := pins.Prepare(ctx, up, root)
	if err != nil {
		return nil, nil, err
	}
	lock, err := root.ReadFile(pins.LockPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		lock = nil
	case err != nil:
		return nil, nil, err
	}
	pyproject, lock, alone, err := plan.Settle(ctx, up, pins.NewBackends(up, plan), lock, check)
	if err != nil {
		return nil, nil, err
	}
	if !check {
		if dropErr := plan.CheckDrops(ctx, up, alone, lock); dropErr != nil {
			return nil, nil, dropErr
		}
	}
	return plan.Finish(ctx, up, root, pyproject, lock, alone)
}

// writeFiles writes each of files that differs from what root holds, and
// names each it writes. uv has resolved the set by now, so every file is
// written, or the first write that fails is named.
func writeFiles(root *os.Root, files map[string][]byte, stdout, stderr io.Writer) int {
	for _, p := range slices.Sorted(maps.Keys(files)) {
		old, err := root.ReadFile(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			complain(stderr, "%v", err)
			return 1
		}
		if bytes.Equal(old, files[p]) {
			continue
		}
		if err = root.WriteFile(p, files[p], 0o644); err != nil {
			complain(stderr, "%v", err)
			return 1
		}
		if _, err = fmt.Fprintf(stdout, "wrote %s\n", p); err != nil {
			complain(stderr, "write what was written: %v", err)
			return 1
		}
	}
	return 0
}

// checkFiles prints a diff of each of files that differs from what root
// holds, and when none does, has uv check uv.lock in dir; it returns 1 if
// anything is stale, naming regenerate, the command that rewrites them.
func checkFiles(ctx context.Context, up *pins.Upstream, root *os.Root, dir, regenerate string, files map[string][]byte, stdout, stderr io.Writer) int {
	stale := 0
	for _, p := range slices.Sorted(maps.Keys(files)) {
		old, err := root.ReadFile(p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			complain(stderr, "%v", err)
			return 1
		}
		if bytes.Equal(old, files[p]) {
			continue
		}
		stale++
		if _, err = io.WriteString(stdout, pins.Diff(p, old, files[p])); err != nil {
			complain(stderr, "write the diff: %v", err)
			return 1
		}
	}
	switch {
	case stale > 0:
		complain(stderr, "%d file(s) do not match python/sources.toml, uv.lock and the Containerfile: run %s, and commit what it writes", stale, regenerate)
		return 1
	case files[pins.LockPath] == nil:
		complain(stderr, "there is no %s: run %s, and commit what it writes", pins.LockPath, regenerate)
		return 1
	}
	if err := up.UV.Check(ctx, dir); err != nil {
		complain(stderr, "%s is not what %s resolves to: run %s, and commit what it writes\n%v", pins.LockPath, pins.PyprojectPath, regenerate, err)
		return 1
	}
	return 0
}

// complain writes one line to stderr, after the command's name.
func complain(stderr io.Writer, format string, args ...any) {
	// A failed write to stderr leaves nowhere better to report it.
	_, _ = fmt.Fprintln(stderr, name+":", fmt.Sprintf(format, args...))
}
