// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package closure tests prune and libcheck, the bash scripts a Containerfile
// stage runs to ship only the packages an image uses, and to check that no
// library is missing from what is left. These tests run them on the host
// against fixture trees, with stubs for readelf and chroot, so the loader
// answers what each fixture says.
package closure

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// stubs are the programs the tests put first on PATH. readelf -lW names a
// loader. readelf -d prints a NEEDED entry, then far more than a pipe holds,
// as it does for a large library, so a script that stopped reading at the
// first match would leave it to die writing. chroot ROOT ... FILE prints
// what ROOT/.trace/FILE holds, the loader's output for FILE. It fails when
// there is no such file, as the loader can, and when it is not called with
// the env in ROOT and the loader readelf named.
var stubs = map[string]string{
	"readelf": `#!/usr/bin/env bash
case "$1" in
-lW) echo "      [Requesting program interpreter: /lib/ld-linux.so.2]" ;;
-d) printf ' 0x0000000000000001 (NEEDED)  Shared library: [libfoo.so.1]\n%1048576s\n' "" ;;
esac
`,
	"chroot": `#!/usr/bin/env bash
[[ -x "$1/tmp/env" && "$2 $3 $4" == "/tmp/env LD_TRACE_LOADED_OBJECTS=1 /lib/ld-linux.so.2" ]] && cat "$1/.trace$5"
`,
}

// result is how a script ended, and what it wrote.
type result struct {
	code           int
	stdout, stderr string
}

// run runs a script of this folder with args, under the stubs.
func run(t *testing.T, script string, args ...string) result {
	t.Helper()
	bin := t.TempDir()
	for name, body := range stubs {
		write(t, filepath.Join(bin, name), body)
		if err := os.Chmod(filepath.Join(bin, name), 0o700); err != nil { //nolint:gosec // G302: the stub must be executable, and only by its owner
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(t.Context(), "./"+script, args...) //nolint:gosec // G204: the script is this package's own, and the arguments the test's
	cmd.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			t.Fatalf("%s: %v", script, err)
		}
	}
	return result{code: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
}

// write writes data to path, making its directories.
func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// exists reports whether path is in the tree at root.
func exists(root, path string) bool {
	_, err := os.Lstat(filepath.Join(root, path))
	return err == nil
}

// image is a fixture: the trees and lists, and what each file loads.
type image struct {
	check, out, lists string
}

// loads has the loader find libs for file, each at its path, but for one
// with no path, which it does not find.
func (img image) loads(t *testing.T, file string, libs ...string) {
	t.Helper()
	var b strings.Builder
	for _, lib := range libs {
		if strings.HasPrefix(lib, "/") {
			b.WriteString("\t" + filepath.Base(lib) + " => " + lib + " (0x0000ffff00000000)\n")
		} else {
			b.WriteString("\t" + lib + " => not found\n")
		}
	}
	write(t, filepath.Join(img.check, ".trace", file), b.String())
}

// fails has the loader fail on file.
func (img image) fails(t *testing.T, file string) {
	t.Helper()
	if err := os.Remove(filepath.Join(img.check, ".trace", file)); err != nil {
		t.Fatal(err)
	}
}

// layout lays out an image whose packages are:
//
//   - app: /usr/bin/app, which loads libfoo and the runtime's libc;
//   - libfoo1: libfoo, which loads libbar, and a plugin, which loads
//     libgpu;
//   - libbar0, loaded by libfoo; libgpu1, loaded only by the plugin;
//   - data: a data file nothing loads; tool: a binary nothing runs,
//     which loads libunused0's library;
//   - shared: a file tool lists too.
//
// Only the files that load something are ELF files. /lib links to usr/lib,
// as on a merged-/usr system, and the loader names libfoo by its /lib path.
func layout(t *testing.T) image {
	t.Helper()
	root := t.TempDir()
	img := image{filepath.Join(root, "check"), filepath.Join(root, "out"), filepath.Join(root, "lists")}
	for pkg, files := range map[string][]string{
		"app":        {"/usr/bin/app", "/usr/share/app/shared"},
		"libfoo1":    {"/usr/lib/libfoo.so.1", "/usr/lib/foo/plugin.so"},
		"libbar0":    {"/usr/lib/libbar.so.0"},
		"libgpu1":    {"/usr/lib/libgpu.so.1"},
		"data":       {"/usr/share/data/file"},
		"tool":       {"/usr/bin/tool", "/usr/share/app/shared"},
		"libunused0": {"/usr/lib/libunused.so.0"},
	} {
		write(t, filepath.Join(img.lists, pkg), strings.Join(files, "\n")+"\n")
		write(t, filepath.Join(img.out, "var", "lib", "dpkg", "status.d", pkg), "Package: "+pkg+"\n")
		write(t, filepath.Join(img.out, "var", "lib", "dpkg", "status.d", pkg+".md5sums"), pkg+"\n")
		for _, f := range files {
			write(t, filepath.Join(img.out, f), pkg)
			write(t, filepath.Join(img.check, f), pkg)
		}
	}
	write(t, filepath.Join(img.check, "usr", "lib", "libc.so.6"), "runtime")
	if err := errors.Join(
		os.Mkdir(filepath.Join(img.check, "tmp"), 0o750),
		os.Symlink("usr/lib", filepath.Join(img.check, "lib")),
	); err != nil {
		t.Fatal(err)
	}
	for file, libs := range map[string][]string{
		"/usr/bin/app":           {"/lib/libfoo.so.1", "/usr/lib/libc.so.6", "/usr/lib/libbar.so.0"},
		"/usr/lib/libfoo.so.1":   {"/usr/lib/libbar.so.0", "/usr/lib/libc.so.6"},
		"/usr/lib/foo/plugin.so": {"/usr/lib/libgpu.so.1"},
		"/usr/bin/tool":          {"/usr/lib/libunused.so.0"},
	} {
		write(t, filepath.Join(img.out, file), "\x7fELF")
		write(t, filepath.Join(img.check, file), "\x7fELF")
		img.loads(t, file, libs...)
	}
	return img
}

// TestPruneKeepsWhatLoads keeps app and the data, the libraries app
// loads, and the one the plugin loads, and drops the rest, files and
// status.d entries alike, but for a file a kept package lists too.
func TestPruneKeepsWhatLoads(t *testing.T) {
	t.Parallel()
	img := layout(t)
	r := run(t, "prune", img.check, img.out, img.lists, "app", "data")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if want := "keep app\nkeep data\nkeep libbar0\nkeep libfoo1\nkeep libgpu1\ndrop libunused0\ndrop tool\n"; r.stdout != want {
		t.Errorf("stdout:\n%s\nwant:\n%s", r.stdout, want)
	}
	for path, want := range map[string]bool{
		"/usr/bin/app":                              true,
		"/usr/share/app/shared":                     true,
		"/usr/lib/libfoo.so.1":                      true,
		"/usr/lib/foo/plugin.so":                    true,
		"/usr/lib/libgpu.so.1":                      true,
		"/usr/share/data/file":                      true,
		"/var/lib/dpkg/status.d/libgpu1":            true,
		"/var/lib/dpkg/status.d/libgpu1.md5sums":    true,
		"/usr/bin/tool":                             false,
		"/usr/lib/libunused.so.0":                   false,
		"/var/lib/dpkg/status.d/tool":               false,
		"/var/lib/dpkg/status.d/tool.md5sums":       false,
		"/var/lib/dpkg/status.d/libunused0":         false,
		"/var/lib/dpkg/status.d/libunused0.md5sums": false,
	} {
		if got := exists(img.out, path); got != want {
			t.Errorf("%s there: %v, want %v", path, got, want)
		}
	}
	if exists(img.check, "/tmp/env") {
		t.Error("prune left its env in CHECK")
	}
}

// TestPruneWithout deletes a file named after -x, follows none of its
// libraries, and leaves no empty directory behind.
func TestPruneWithout(t *testing.T) {
	t.Parallel()
	img := layout(t)
	r := run(t, "prune", img.check, img.out, img.lists, "-x", "/usr/lib/foo/plugin.so", "app")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "drop libgpu1\n") || !strings.Contains(r.stdout, "keep libfoo1\n") {
		t.Errorf("stdout %q, want libgpu1 dropped and libfoo1 kept", r.stdout)
	}
	if exists(img.out, "/usr/lib/foo") || exists(img.out, "/usr/lib/libgpu.so.1") {
		t.Error("the plugin's directory or libgpu is still there")
	}
	if !exists(img.out, "/usr/lib/libfoo.so.1") {
		t.Error("libfoo went with its plugin")
	}
}

// TestPruneFails sees each fault fail the run, with its ERROR line, and
// nothing deleted.
func TestPruneFails(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, img image)
		args  []string
		want  string
	}{
		{name: "a package with no list", args: []string{"app", "nope"}, want: "nope is not a package"},
		{name: "a library the loader cannot find", setup: func(t *testing.T, img image) {
			t.Helper()
			img.loads(t, "/usr/bin/app", "libgone.so.2")
		}, args: []string{"app"}, want: "/usr/bin/app, of app, needs libgone.so.2, which the loader cannot find"},
		{name: "a library no package lists", setup: func(t *testing.T, img image) {
			t.Helper()
			write(t, filepath.Join(img.out, "usr", "lib", "libstray.so"), "stray")
			img.loads(t, "/usr/bin/app", "/usr/lib/libstray.so")
		}, args: []string{"app"}, want: "loads /usr/lib/libstray.so, which no package lists"},
		{name: "a file the loader fails on", setup: func(t *testing.T, img image) {
			t.Helper()
			img.fails(t, "/usr/bin/app")
		}, args: []string{"app"}, want: "/usr/bin/app, of app: the loader failed on it"},
		{name: "no lists", setup: func(t *testing.T, img image) {
			t.Helper()
			if err := os.RemoveAll(img.lists); err != nil {
				t.Fatal(err)
			}
		}, args: []string{"app"}, want: "lists is not a directory"},
		{name: "-x of a file no package lists", args: []string{"-x", "/usr/lib/none.so", "app"}, want: "/usr/lib/none.so, after -x, is not a file any package lists"},
		{name: "-x of a file of a dropped package", args: []string{"-x", "/usr/bin/tool", "app"}, want: "/usr/bin/tool, after -x, belongs to no package kept"},
		{name: "-x of a library a kept file loads", args: []string{"-x", "/usr/lib/libbar.so.0", "app"}, want: "loads /usr/lib/libbar.so.0, which -x deletes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			img := layout(t)
			if c.setup != nil {
				c.setup(t, img)
			}
			r := run(t, "prune", slices.Concat([]string{img.check, img.out, img.lists}, c.args)...)
			if r.code != 1 || !strings.Contains(r.stderr, "ERROR: ") || !strings.Contains(r.stderr, c.want) {
				t.Errorf("exit %d, stderr %q, want an ERROR line naming %q", r.code, r.stderr, c.want)
			}
			if r.stdout != "" {
				t.Errorf("stdout %q, want none", r.stdout)
			}
			for _, path := range []string{"/usr/bin/tool", "/usr/lib/libunused.so.0", "/usr/lib/libbar.so.0", "/var/lib/dpkg/status.d/tool"} {
				if !exists(img.out, path) {
					t.Errorf("%s was deleted", path)
				}
			}
		})
	}
}

// TestLibcheck passes a tree whose every library is found, and sees each
// fault fail the run and be named.
func TestLibcheck(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, img image)
		code  int
		want  string
	}{
		{name: "nothing missing", want: "4 ELF files find every library they need"},
		{name: "a library the loader cannot find", setup: func(t *testing.T, img image) {
			t.Helper()
			img.loads(t, "/usr/bin/tool", "libgone.so.2")
		}, code: 1, want: "/usr/bin/tool: \tlibgone.so.2 => not found"},
		{name: "a file the loader fails on", setup: func(t *testing.T, img image) {
			t.Helper()
			img.fails(t, "/usr/bin/tool")
		}, code: 1, want: "/usr/bin/tool: the loader failed on it"},
		{name: "no file to check", setup: func(t *testing.T, img image) {
			t.Helper()
			if err := os.RemoveAll(filepath.Join(img.out, "usr")); err != nil {
				t.Fatal(err)
			}
		}, code: 1, want: "nothing was checked"},
		{name: "a setuid file of the runtime's", setup: func(t *testing.T, img image) {
			t.Helper()
			if err := os.Chmod(filepath.Join(img.check, "usr", "lib", "libc.so.6"), 0o700|os.ModeSetuid); err != nil { //nolint:gosec // G302: the mode is the fault under test
				t.Fatal(err)
			}
		}, code: 1, want: "/usr/lib/libc.so.6\nERROR: these files or directories are setuid or setgid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			img := layout(t)
			if c.setup != nil {
				c.setup(t, img)
			}
			r := run(t, "libcheck", img.check, img.out)
			if r.code != c.code || !strings.Contains(r.stdout+r.stderr, c.want) {
				t.Errorf("exit %d, stdout %q, stderr %q, want exit %d naming %q", r.code, r.stdout, r.stderr, c.code, c.want)
			}
			if exists(img.check, "/tmp/env") {
				t.Error("libcheck left its env in CHECK")
			}
		})
	}
}

// TestUsage refuses, for prune, too few arguments, a -x with no file and a
// run with no package, and for libcheck any but two arguments.
func TestUsage(t *testing.T) {
	t.Parallel()
	img := layout(t)
	for _, args := range [][]string{
		{"prune", img.check, img.out, img.lists},
		{"prune", img.check, img.out, img.lists, "-x"},
		{"prune", img.check, img.out, img.lists, "-x", "/usr/bin/tool"},
		{"libcheck", img.check},
		{"libcheck", img.check, img.out, img.lists},
	} {
		if r := run(t, args[0], args[1:]...); r.code != 2 || !strings.Contains(r.stderr, "usage") {
			t.Errorf("%q: exit %d, %q", args, r.code, r.stderr)
		}
	}
}
