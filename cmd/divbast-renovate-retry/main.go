// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Command divbast-renovate-retry rebuilds a Renovate pull request that
// failed, up to 3 times in 7 days, by ticking its rebase checkbox for
// Renovate to act on in the same run.
//
// Usage:
//
//	divbast-renovate-retry
//
// On a scheduled run, it reads the repository's open pull requests by
// divbast-renovate[bot]. One has failed when, on its head commit,
//
//   - the post-upgrade step failed: it has Renovate's "Artifact update
//     problem" comment, written at or after that commit or with the
//     commit's renovate/artifacts status failed;
//   - a check run ended in failure, the newest of its name, and no check
//     run is unfinished; or
//   - the merge-queue status is a failure, and no check run is
//     unfinished.
//
// Each that has, with fewer than 3 comments of this command's made in the
// last 7 days, gets one that says what failed and links the run, such as
// "Rebasing because the check `required` failed (attempt N of 3).", then its
// rebase checkbox ticked. At 3 it is left alone, for divbast-stall stuck
// to name. A tick has Renovate make the branch anew, so a pull request
// whose head commit a person made or changed, its author not
// divbast-renovate[bot] or its committer not GitHub's web-flow, is left
// alone, and the output says so. A pull request that cannot be read does
// not stop the others. A run any other event started does nothing,
// so retries come one per scheduled run, not each time a merge or a
// finished check starts Renovate. It prints what it did to each. Only
// divbast-renovate[bot]'s comments count, Renovate's and its own, made
// with the App's token: anyone can comment on a public repository's pull
// request. A request GitHub answers with a server error, or not at all,
// is made again after 10 s and then 30 s, 3 times in all, each retry
// printed.
//
// The environment:
//
//	GITHUB_EVENT_NAME  what started the run, which GitHub Actions sets;
//	                   only "schedule" retries
//	GH_TOKEN           a token that can read and write the repository's
//	                   pull requests and issues and read its checks and
//	                   commit statuses: in Renovate's workflow, the App token
//	GH_REPO            the repository, as owner/name
//	GITHUB_API_URL     GitHub's API, https://api.github.com if unset
//
// Exit codes:
//
//	0  done, or nothing to do
//	1  GitHub failed a request 3 times, or refused one, or a list was too
//	   long to read whole; stderr says which
//	2  the command line or the environment is wrong
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/divbast/ci/internal/renovateretry"
)

const name = "divbast-renovate-retry"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Getenv, &http.Client{Timeout: time.Minute}, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, getenv func(string) string, client *http.Client, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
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

	var envErr error
	required := func(key string) string {
		v := getenv(key)
		if v == "" {
			envErr = errors.Join(envErr, fmt.Errorf("%s is not set", key))
		}
		return v
	}
	event := required("GITHUB_EVENT_NAME")
	if event != "" && event != "schedule" {
		if _, err := fmt.Fprintf(stdout, "a %s run, not a scheduled one: nothing retried\n", event); err != nil {
			complain(stderr, "write the verdict: %v", err)
			return 1
		}
		return 0
	}
	gh := renovateretry.REST{
		BaseURL: getenv("GITHUB_API_URL"),
		Token:   required("GH_TOKEN"),
		Repo:    required("GH_REPO"),
		HTTP:    client,
		Log:     stdout,
	}
	if gh.BaseURL == "" {
		gh.BaseURL = "https://api.github.com"
	}
	if envErr != nil {
		complain(stderr, "%v", envErr)
		return 2
	}

	if err := renovateretry.Retry(ctx, &gh, stdout); err != nil {
		complain(stderr, "%v", err)
		return 1
	}
	return 0
}

// complain writes to stderr, after the command's name.
func complain(stderr io.Writer, format string, args ...any) {
	// A failed write to stderr leaves nowhere better to report it.
	_, _ = fmt.Fprintln(stderr, name+":", fmt.Sprintf(format, args...))
}
