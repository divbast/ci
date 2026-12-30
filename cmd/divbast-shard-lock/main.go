// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Command divbast-shard-lock writes the shard.lock an image installs its
// Crystal libraries from: upstream's own, with each library held to the
// commit its version's tag points to.
//
// Usage:
//
//	divbast-shard-lock [-C DIR] [-check]
//
// DIR, the current directory by default, holds the Containerfile and
// shard.lock. A repository runs it from its .ci checkout as
//
//	go -C .ci run ./cmd/divbast-shard-lock -C ..
//
// The Containerfile names upstream's repository on GitHub in a comment
// right above the ARG that pins its commit:
//
//	# divbast-shard-lock: <owner>/<repository>
//	ARG <NAME>=<full commit>
//
// A library whose version has not changed must still be at the commit
// shard.lock holds it to: a tag that has moved since fails the run, and
// deleting the library's entry from shard.lock accepts its new commit.
//
// With -check it uses no network and writes nothing.
//
// Exit codes:
//
//	0  shard.lock written, or, with -check, written for the commit the
//	   Containerfile pins and holding every library to a commit; or -h or
//	   -help asked for the usage, which goes to stderr
//	1  a tag has moved or does not exist, a line of either shard.lock or
//	   of the Containerfile is not what it must be, or a file could not be
//	   fetched, read or written, and nothing was written; or, with -check,
//	   shard.lock is not the Containerfile's or names no commit for a
//	   library
//	2  the command line is wrong
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/divbast/ci/internal/pins"
	"github.com/divbast/ci/internal/shardlock"
)

const name = "divbast-shard-lock"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], pins.DefaultUpstream(os.Stderr), os.Stderr)
	stop()
	os.Exit(code)
}

// run is the command, reading GitHub through up.
func run(ctx context.Context, args []string, up *pins.Upstream, stderr io.Writer) int {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("C", ".", "the `directory` holding the Containerfile and shard.lock")
	check := flags.Bool("check", false, "use no network, and fail unless shard.lock is the Containerfile's")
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
	defer func() { _ = root.Close() }() // the write is checked where it is made
	if *check {
		err = shardlock.Check(root)
	} else {
		err = shardlock.Write(ctx, up, root)
	}
	if err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	return 0
}

// complain writes one line to stderr, after the command's name.
func complain(stderr io.Writer, format string, args ...any) {
	// A failed write to stderr leaves nowhere better to report it.
	_, _ = fmt.Fprintf(stderr, name+": "+format+"\n", args...)
}
