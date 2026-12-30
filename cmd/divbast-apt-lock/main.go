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
// internal/aptlock's Resolver says. It pulls dhi.io images with a login
// that must be given: each of DHI_USERNAME and DHI_TOKEN is read from the
// file DHI_USERNAME_FILE or DHI_TOKEN_FILE names, less one trailing
// newline, when that is set, and from the variable itself otherwise. It
// logs every step and
// every retry of a pull or of apt-get update to stderr. It writes
// apt.lock.json only once every stage has resolved on both
// architectures, and replaces it whole.
//
// A package apt.toml's packages or nodeps give as name=, with no version,
// takes the newest version that the amd64 and the arm64 index both have,
// which is written into apt.toml together with the lock. Nothing else in
// apt.toml changes. It is a failure when they have no version in common.
//
// With -check, it uses neither Docker nor the network: it fails unless
// apt.lock.json is in the generator's layout and was written for
// apt.toml as it is, overlay scripts included, naming each stage that
// differs, and unless the Containerfile apt.toml names (Containerfile in
// DIR unless its top-level containerfile key names another path in DIR)
// pins, in a FROM line or an ARG default, every image apt.toml pins,
// naming each stage and key whose image it lacks. Its messages end with
// the command that regenerates the lock, its -C naming DIR as seen from
// the repository's .ci, such as ../layers/python.
//
// Exit codes:
//
//	0  the lock was written, or with -check it is apt.toml's and the
//	   Containerfile pins apt.toml's images; or -h or -help asked for
//	   the usage, which goes to stderr
//	1  with -check: apt.toml, apt.lock.json, the Containerfile or an
//	   overlay script cannot be read, apt.toml is not valid, the lock is
//	   not apt.toml's, which it never is while a package has no version,
//	   or the Containerfile lacks an image apt.toml pins
//	2  the command line is wrong; or, writing the lock: apt.toml or an
//	   overlay script cannot be read, apt.toml is not valid,
//	   DHI_USERNAME or DHI_TOKEN is unset, or its _FILE names a file
//	   that cannot be read or is empty,
//	   Docker, a pull or DHI's index failed, a package without a version
//	   has none that both architectures share, apt cannot install a
//	   stage's packages, an install stage would downgrade a package its
//	   image has, or the lock or apt.toml cannot be written
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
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

// login is the dhi.io login the images are pulled with.
type login struct {
	username, token string
}

// engineFunc returns the Engine that resolves, given the environment and
// the dhi.io login.
type engineFunc func(getenv func(string) string, l login) (aptlock.Engine, error)

// newDocker returns the Engine of the daemon DOCKER_HOST names, logging
// in to dhi.io with l. It connects only when the engine is used.
func newDocker(getenv func(string) string, l login) (aptlock.Engine, error) {
	socket, err := dockerapi.SocketPath(getenv("DOCKER_HOST"))
	if err != nil {
		return nil, err
	}
	return &aptlock.Docker{
		Client: dockerapi.New(socket),
		Auth:   &dockerapi.Auth{Username: l.username, Password: l.token, ServerAddress: dhiRegistry},
	}, nil
}

func complain(stderr io.Writer, format string, args ...any) {
	// Nothing is left to report a failed write of a report to
	_, _ = fmt.Fprintf(stderr, name+": "+format+"\n", args...)
}

func run(ctx context.Context, args []string, stderr io.Writer, getenv func(string) string, engine engineFunc) int {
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

// checkLock runs aptlock.Check on dir's apt.toml and apt.lock.json, and
// aptlock.CheckImages on the Containerfile apt.toml names.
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
	// One run reports every problem: an unreadable Containerfile joins
	// the lock's own.
	errs := []error{aptlock.Check(cfg, b)}
	if cf, err := root.ReadFile(cfg.Containerfile); err != nil {
		errs = append(errs, fmt.Errorf("apt.toml's containerfile: %w", err))
	} else {
		errs = append(errs, aptlock.CheckImages(cfg, cf))
	}
	return errors.Join(errs...)
}

// write resolves dir's apt.toml and replaces its apt.lock.json, and
// apt.toml when it had a package without a version.
func write(ctx context.Context, dir string, log io.Writer, getenv func(string) string, engine engineFunc) error {
	cfg, err := aptlock.LoadConfig(filepath.Join(dir, toml))
	if err != nil {
		return err
	}
	l, err := dhiLogin(getenv)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	e, err := engine(getenv, l)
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
	if err = aptlock.Check(cfg, b); err != nil {
		return fmt.Errorf("the lock resolved does not pass its own check: %w", err)
	}
	text, err := root.ReadFile(toml)
	if err != nil {
		return err
	}
	if filled := cfg.FillVersions(text); !bytes.Equal(filled, text) {
		if err := replace(root, toml, filled); err != nil {
			return err
		}
	}
	return replace(root, lockFile, b)
}

// dhiLogin returns the dhi.io login: each part from the file its _FILE
// variable names, less one trailing newline, when that is set, and from
// the variable otherwise. Its errors name the variable, never what the
// file holds.
func dhiLogin(getenv func(string) string) (login, error) {
	var l login
	for _, part := range []struct {
		name string
		dst  *string
	}{{"DHI_USERNAME", &l.username}, {"DHI_TOKEN", &l.token}} {
		file := getenv(part.name + "_FILE")
		if file == "" {
			*part.dst = getenv(part.name)
			continue
		}
		b, err := os.ReadFile(file) //nolint:gosec // G304: the file the operator named for this credential
		if err != nil {
			return login{}, fmt.Errorf("%s_FILE names a file that cannot be read: %w", part.name, err)
		}
		v := strings.TrimSuffix(string(b), "\n")
		if v == "" {
			return login{}, fmt.Errorf("%s_FILE names an empty file", part.name)
		}
		*part.dst = v
	}
	if l.username == "" || l.token == "" {
		return login{}, errors.New("DHI_USERNAME and DHI_TOKEN, or DHI_USERNAME_FILE and DHI_TOKEN_FILE, must both be set: they log in to dhi.io, where the stages' images are")
	}
	return l, nil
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
