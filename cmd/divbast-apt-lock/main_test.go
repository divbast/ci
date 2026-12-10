// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/divbast/ci/internal/aptlock"
	"github.com/divbast/ci/internal/execx"
)

// copyTestdata copies aptlock's valid apt.toml and its golden lock to a
// fresh directory and returns it.
func copyTestdata(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	testdata := os.DirFS(filepath.Join("..", "..", "internal", "aptlock", "testdata"))
	for _, name := range []string{"apt.toml", "apt.lock.json"} {
		b, err := fs.ReadFile(testdata, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// env returns a getenv over vars.
func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

// noEngine fails the test if the command asks for Docker.
func noEngine(t *testing.T) func(func(string) string) (aptlock.Engine, error) {
	t.Helper()
	return func(func(string) string) (aptlock.Engine, error) {
		t.Error("the command asked for Docker")
		return nil, errors.New("no Docker in this test")
	}
}

func TestCheckIsOffline(t *testing.T) {
	t.Parallel()

	dir := copyTestdata(t)
	missing := "unix://" + filepath.Join(t.TempDir(), "no-docker.sock")
	var stderr bytes.Buffer
	vars := env(map[string]string{"DOCKER_HOST": missing})
	if code := run(t.Context(), []string{"-C", dir, "-check"}, &stderr, vars, newDocker); code != 0 {
		t.Errorf("-check = %d, want 0; stderr:\n%s", code, &stderr)
	}
	if code := run(t.Context(), []string{"-check", "-C", dir}, &stderr, vars, noEngine(t)); code != 0 {
		t.Errorf("-check = %d, want 0; stderr:\n%s", code, &stderr)
	}
}

func TestCheckFails(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		edit func(t *testing.T, dir string)
		want string
	}{
		{
			name: "root-moved",
			edit: func(t *testing.T, dir string) {
				t.Helper()
				replaceIn(t, dir, "apt.toml", "libpq-dev=18.7-4+dhi", "libpq-dev=18.7-5+dhi")
			},
			want: "stage toolchain: apt.toml or its base image changed since the lock was written: run go -C .ci run ./cmd/divbast-apt-lock -C ..",
		},
		{
			name: "no-lock",
			edit: func(t *testing.T, dir string) {
				t.Helper()
				if err := os.Remove(filepath.Join(dir, "apt.lock.json")); err != nil {
					t.Fatal(err)
				}
			},
			want: "apt.lock.json",
		},
		{
			name: "bad-config",
			edit: func(t *testing.T, dir string) {
				t.Helper()
				replaceIn(t, dir, "apt.toml", `kind = "install"`, `kind = "fetch"`)
			},
			want: `kind: "fetch" is neither install nor download`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := copyTestdata(t)
			tt.edit(t, dir)
			var stderr bytes.Buffer
			if code := run(t.Context(), []string{"-C", dir, "-check"}, &stderr, env(nil), noEngine(t)); code != 1 {
				t.Errorf("-check = %d, want 1", code)
			}
			if !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("stderr = %q, want it to contain %q", &stderr, tt.want)
			}
		})
	}
}

// replaceIn replaces old in dir's file name.
func replaceIn(t *testing.T, dir, name, old, replacement string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(old)) {
		t.Fatalf("%s has no %q", name, old)
	}
	if err := root.WriteFile(name, bytes.Replace(b, []byte(old), []byte(replacement), 1), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want int
	}{
		{name: "unknown-flag", args: []string{"-nope"}, want: 2},
		{name: "argument", args: []string{"extra"}, want: 2},
		{name: "argument-after-check", args: []string{"-check", "extra"}, want: 2},
		{name: "help", args: []string{"-h"}, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer
			if code := run(t.Context(), tt.args, &stderr, env(nil), noEngine(t)); code != tt.want {
				t.Errorf("run(%q) = %d, want %d", tt.args, code, tt.want)
			}
		})
	}
}

func TestDHILoginRequired(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		vars map[string]string
	}{
		{name: "neither"},
		{name: "username-alone", vars: map[string]string{"DHI_USERNAME": "someone"}},
		{name: "token-alone", vars: map[string]string{"DHI_TOKEN": "x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := copyTestdata(t)
			var stderr bytes.Buffer
			if code := run(t.Context(), []string{"-C", dir}, &stderr, env(tt.vars), noEngine(t)); code != 2 {
				t.Errorf("run() = %d, want 2", code)
			}
			if !strings.Contains(stderr.String(), "DHI_USERNAME and DHI_TOKEN") {
				t.Errorf("stderr = %q, want it to name DHI_USERNAME and DHI_TOKEN", &stderr)
			}
		})
	}
}

// fakeEngine resolves every root to itself and nothing else, and fails
// the simulation of failStage's roots.
type fakeEngine struct {
	failRoot string
}

func (e *fakeEngine) Pull(context.Context, string, string) error { return nil }

func (e *fakeEngine) Start(context.Context, string, string) (aptlock.Container, error) {
	return &fakeContainer{failRoot: e.failRoot}, nil
}

func (e *fakeEngine) Create(context.Context, string, string) (aptlock.Snapshot, error) {
	return &fakeContainer{}, nil
}

type fakeContainer struct {
	failRoot string
}

func (c *fakeContainer) Archive(_ context.Context, path string) (io.ReadCloser, error) {
	if path == "/var/lib/dpkg/status" {
		return emptyStatusTar(), nil
	}
	return nil, fs.ErrNotExist
}

func (c *fakeContainer) Remove(context.Context) error { return nil }

func (c *fakeContainer) Extract(context.Context, string, io.Reader) error { return nil }

func archOf(argv []string) string {
	for _, a := range argv {
		if v, ok := strings.CutPrefix(a, "APT::Architecture="); ok {
			return v
		}
	}
	return ""
}

func (c *fakeContainer) Exec(_ context.Context, argv ...string) (execx.Result, error) {
	arch := archOf(argv)
	var pkgs []string
	for _, a := range argv {
		if strings.Contains(a, "=") && !strings.Contains(a, "::") {
			pkgs = append(pkgs, a)
		}
	}
	var out strings.Builder
	switch {
	case slices.Contains(argv, "install"):
		if slices.Contains(pkgs, c.failRoot) {
			return execx.Result{Code: 100, Stderr: []byte("E: Version '9' for 'libpq5' was not found\n")}, nil
		}
		for _, p := range pkgs {
			name, version, _ := strings.Cut(p, "=")
			fmt.Fprintf(&out, "Inst %s (%s DHI:trixie [%s])\n", name, version, arch)
		}
	case slices.Contains(argv, "show"):
		for _, p := range pkgs {
			name, version, _ := strings.Cut(p, "=")
			fmt.Fprintf(&out, "Package: %s\nArchitecture: %s\nVersion: %s\nSHA256: %s\n\n", name, arch, version, strings.Repeat("a", 64))
		}
	}
	return execx.Result{Stdout: []byte(out.String())}, nil
}

const writeConfig = `[index]
url = "https://dhi.io/deb/debian/main"
suite = "trixie"
date = "20261210052001"

[[stage]]
name = "toolchain"
image = "dhi.io/python:3.13.18-debian13-dev@sha256:1111111111111111111111111111111111111111111111111111111111111111"
kind = "install"
packages = ["libpq-dev=18.7-4+dhi"]

[[stage]]
name = "runtimelibs"
image = "dhi.io/python:3.13.18-debian13-dev@sha256:1111111111111111111111111111111111111111111111111111111111111111"
status_image = "dhi.io/python:3.13.18-debian13@sha256:2222222222222222222222222222222222222222222222222222222222222222"
kind = "download"
packages = ["libpq5=%s"]
`

func TestWrite(t *testing.T) {
	t.Parallel()

	dhi := env(map[string]string{"DHI_USERNAME": "someone", "DHI_TOKEN": "s3cret-token"})
	engine := func(e *fakeEngine) func(func(string) string) (aptlock.Engine, error) {
		return func(func(string) string) (aptlock.Engine, error) { return e, nil }
	}

	t.Run("written", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "apt.toml"), fmt.Appendf(nil, writeConfig, "18.7-4+dhi"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if code := run(t.Context(), []string{"-C", dir}, &stderr, dhi, engine(&fakeEngine{})); code != 0 {
			t.Fatalf("run() = %d, want 0; stderr:\n%s", code, &stderr)
		}
		if code := run(t.Context(), []string{"-C", dir, "-check"}, &stderr, dhi, noEngine(t)); code != 0 {
			t.Errorf("-check of the lock written = %d, want 0; stderr:\n%s", code, &stderr)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 2 {
			t.Errorf("the directory holds %d files, want apt.toml and apt.lock.json alone", len(entries))
		}
		if strings.Contains(stderr.String(), "s3cret-token") {
			t.Error("stderr holds the token")
		}
	})

	t.Run("all-or-nothing", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "apt.toml"), fmt.Appendf(nil, writeConfig, "9"), 0o600); err != nil {
			t.Fatal(err)
		}
		old := []byte("the old lock\n")
		if err := os.WriteFile(filepath.Join(dir, "apt.lock.json"), old, 0o600); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if code := run(t.Context(), []string{"-C", dir}, &stderr, dhi, engine(&fakeEngine{failRoot: "libpq5=9"})); code != 2 {
			t.Errorf("run() = %d, want 2", code)
		}
		for _, want := range []string{"stage runtimelibs/amd64: apt cannot install the roots:", "E: Version '9' for 'libpq5' was not found"} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr = %q, want it to contain %q", &stderr, want)
			}
		}
		got, _ := fs.ReadFile(os.DirFS(dir), "apt.lock.json")
		if !bytes.Equal(got, old) {
			t.Errorf("apt.lock.json = %q after a failure, want it untouched", got)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 2 {
			t.Errorf("the directory holds %d files after a failure, want 2", len(entries))
		}
	})
}

func TestNewDocker(t *testing.T) {
	t.Parallel()

	if _, err := newDocker(env(map[string]string{"DOCKER_HOST": "tcp://127.0.0.1:2375"})); err == nil {
		t.Error("newDocker(tcp://) error = nil, want only unix sockets")
	}
}

// emptyStatusTar is the tar stream of an empty /var/lib/dpkg/status.
func emptyStatusTar() io.ReadCloser {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	_ = tw.WriteHeader(&tar.Header{Name: "status", Typeflag: tar.TypeReg, Mode: 0o644})
	_ = tw.Close()
	return io.NopCloser(&b)
}
