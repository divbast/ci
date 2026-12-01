// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Command divbast-seccomp-default writes ci's copy of Docker's default
// seccomp profile, contract/seccomp/docker-default.json, from
// moby/profiles at the commit contract.DockerDefaultSeccompCommit pins,
// byte for byte, and its sha256 into contract.DockerDefaultSeccompSHA256,
// in contract/seccomp.go, which a test holds the copy to.
//
// Usage:
//
//	divbast-seccomp-default [-C DIR] [-check]
//
// It runs from the root of ci's repository, or of the one -C names.
// Renovate runs it after it moves the pin, so the copy moves with it.
// With -check, it writes nothing, and fails unless the copy already is
// the pinned file and the pinned sum is that file's.
//
// Exit codes:
//
//	0  the copy and its sum were written, or with -check both are the
//	   pinned file's; or -h or -help asked for the usage, which goes to
//	   stderr
//	1  the file could not be fetched, the copy or the sum could not be
//	   written or read, contract/seccomp.go does not hold the sum once,
//	   or with -check the copy or the sum is not the pinned file's
//	2  the command line is wrong
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/divbast/ci/contract"
	"github.com/divbast/ci/internal/seccompdefault"
)

const name = "divbast-seccomp-default"

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, seccompdefault.Source)
	cancel()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, source string) int {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("C", ".", "the `directory` of ci's repository")
	check := flags.Bool("check", false, "write nothing, and fail unless the copy is the pinned file")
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

	root, err := os.OpenRoot(*dir)
	if err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	defer func() { _ = root.Close() }()

	pinned := "moby/profiles " + contract.DockerDefaultSeccompTag
	profile, err := seccompdefault.Fetch(ctx, http.DefaultClient, seccompdefault.URL(source, contract.DockerDefaultSeccompCommit))
	if err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	sum := seccompdefault.Sum(profile)
	pinnedSum, err := seccompdefault.PinnedSum(root)
	if err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	if *check {
		if err := seccompdefault.Compare(root, profile); err != nil {
			complain(stderr, "%s is not %s: %v", seccompdefault.Copy, pinned, err)
			return 1
		}
		if pinnedSum != sum {
			complain(stderr, "%s pins DockerDefaultSeccompSHA256 %s, but %s has sha256 %s", seccompdefault.Pin, pinnedSum, pinned, sum)
			return 1
		}
		return say(stdout, stderr, "%s is %s\n", seccompdefault.Copy, pinned)
	}
	// The pin was read above, so a pin file that cannot take the sum fails
	// before the copy is written.
	if err := seccompdefault.Write(root, profile); err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	if err := seccompdefault.WriteSum(root, sum); err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	return say(stdout, stderr, "wrote %s from %s (%s)\n", seccompdefault.Copy, pinned, contract.DockerDefaultSeccompCommit)
}

// say writes one line to stdout after the command's name, and returns 0,
// or 1 when the write fails.
func say(stdout, stderr io.Writer, format string, args ...any) int {
	if _, err := fmt.Fprintf(stdout, name+": "+format, args...); err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	return 0
}

// complain writes one line to stderr, after the command's name. A failed
// write has nowhere better to go.
func complain(stderr io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(stderr, name+": "+format+"\n", args...)
}
