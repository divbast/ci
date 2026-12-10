// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Command divbast-apt-lock writes apt.lock.json from apt.toml: for each
// stage apt.toml names, and for amd64 and arm64, every Debian package
// the stage installs or downloads from DHI's index, at the exact build,
// with the sha256 of its .deb.
//
// Usage:
//
//	divbast-apt-lock [-C DIR] [-check]
//
// DIR, the current directory by default, holds apt.toml and
// apt.lock.json. A repository runs it from its .ci checkout as
//
//	go -C .ci run ./cmd/divbast-apt-lock -C ..
//
// It resolves with apt itself, through the Docker daemon at DOCKER_HOST
// (a unix:// socket; /var/run/docker.sock when unset): one amd64
// container of each stage's image runs apt for both architectures, as
// internal/aptlock's Resolver says. It pulls dhi.io images with
// DHI_USERNAME and DHI_TOKEN, which must be set, and logs every step and
// every retry of a pull or of apt-get update to stderr. It writes
// apt.lock.json only once every stage has resolved on both
// architectures, and replaces it whole.
//
// With -check, it uses neither Docker nor the network: it fails unless
// apt.lock.json is in the generator's layout and was written for
// apt.toml as it is, naming each stage that differs.
//
// Exit codes:
//
//	0  the lock was written, or with -check it is apt.toml's; or -h or
//	   -help asked for the usage, which goes to stderr
//	1  with -check: apt.toml or apt.lock.json cannot be read, apt.toml
//	   is not valid, or the lock is not apt.toml's
//	2  the command line is wrong; or, writing the lock: apt.toml cannot
//	   be read or is not valid, DHI_USERNAME or DHI_TOKEN is unset,
//	   Docker, a pull or DHI's index failed, apt cannot install a
//	   stage's packages, or the lock cannot be written
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/divbast/ci/internal/aptlock"
	"github.com/divbast/ci/internal/dockerapi"
)

const (
	name     = "divbast-apt-lock"
	toml     = "apt.toml"
	lockFile = "apt.lock.json"
	// dhiRegistry is the registry DHI_USERNAME and DHI_TOKEN log in to.
	dhiRegistry = "dhi.io"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr, os.Getenv, newDocker)
	stop()
	os.Exit(code)
}

// newDocker returns the Engine of the daemon DOCKER_HOST names, logging
// in to dhi.io with DHI_USERNAME and DHI_TOKEN. It connects only when
// the engine is used.
func newDocker(getenv func(string) string) (aptlock.Engine, error) {
	socket, err := dockerapi.SocketPath(getenv("DOCKER_HOST"))
	if err != nil {
		return nil, err
	}
	return &aptlock.Docker{
		Client: dockerapi.New(socket),
		Auth:   &dockerapi.Auth{Username: getenv("DHI_USERNAME"), Password: getenv("DHI_TOKEN"), ServerAddress: dhiRegistry},
	}, nil
}

func complain(stderr io.Writer, format string, args ...any) {
	// Nothing is left to report a failed write of a report to
	_, _ = fmt.Fprintf(stderr, name+": "+format+"\n", args...)
}

func run(ctx context.Context, args []string, stderr io.Writer, getenv func(string) string, engine func(func(string) string) (aptlock.Engine, error)) int {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("C", ".", "the `directory` holding apt.toml and apt.lock.json")
	check := flags.Bool("check", false, "use no network, and fail unless apt.lock.json is apt.toml's")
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
	if *check {
		if err := checkLock(*dir); err != nil {
			complain(stderr, "%v", err)
			return 1
		}
		return 0
	}
	if err := write(ctx, *dir, stderr, getenv, engine); err != nil {
		complain(stderr, "%v", err)
		return 2
	}
	return 0
}

// checkLock runs aptlock.Check on dir's files.
func checkLock(dir string) error {
	cfg, err := aptlock.LoadConfig(filepath.Join(dir, toml))
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile(lockFile)
	if err != nil {
		return err
	}
	return aptlock.Check(cfg, b)
}

// write resolves dir's apt.toml and replaces its apt.lock.json.
func write(ctx context.Context, dir string, log io.Writer, getenv func(string) string, engine func(func(string) string) (aptlock.Engine, error)) error {
	cfg, err := aptlock.LoadConfig(filepath.Join(dir, toml))
	if err != nil {
		return err
	}
	if getenv("DHI_USERNAME") == "" || getenv("DHI_TOKEN") == "" {
		return errors.New("DHI_USERNAME and DHI_TOKEN must both be set: they log in to dhi.io, where the stages' images are")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	e, err := engine(getenv)
	if err != nil {
		return err
	}
	r := &aptlock.Resolver{Engine: e, Repo: root, Log: log}
	lock, err := r.Resolve(ctx, cfg)
	if err != nil {
		return err
	}
	b := aptlock.Marshal(lock)
	// The lock must pass the check lint runs on it.
	if err := aptlock.Check(cfg, b); err != nil {
		return fmt.Errorf("the lock resolved does not pass its own check: %w", err)
	}
	return replace(root, lockFile, b)
}

// replace writes b to name in root whole: to a temporary file first,
// renamed over name once it is complete.
func replace(root *os.Root, name string, b []byte) (err error) {
	tmp := "." + name + ".tmp"
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = root.Remove(tmp) // the write's error says what matters
		}
	}()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return root.Rename(tmp, name)
}
