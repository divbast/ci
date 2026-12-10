// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package renovateretry reruns a Renovate post-upgrade step that failed,
// up to [Attempts] times, by ticking the pull request's rebase checkbox.
//
// When a postUpgradeTask's command fails, Renovate commits what it has,
// leaves an "Artifact update problem" comment and a failed
// renovate/artifacts status, and tries again only when the branch must
// change anyway or someone ticks the checkbox. Most such failures are a
// network fetch that failed once. [Retry] ticks the checkbox for Renovate
// to act on in the same run, and leaves a comment that counts the
// attempt; once [Attempts] are made, it leaves the pull request alone,
// and the stall check names it.
package renovateretry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Attempts is how many retries a pull request gets.
const Attempts = 3

// Marker is hidden in every comment [Retry] leaves, by which the
// attempts made are counted.
const Marker = "<!-- divbast-renovate-retry -->"

// ArtifactsContext is the commit status Renovate sets to failure on a
// commit whose artifacts it failed to update.
const ArtifactsContext = "renovate/artifacts"

// artifactTopic ends the heading of Renovate's comment on a failed
// artifact update, "### ⚠️ Artifact update problem".
const artifactTopic = "Artifact update problem"

// The rebase checkbox in the body of Renovate's pull requests, before and
// after a tick.
const (
	unticked = "- [ ] <!-- rebase-check -->"
	ticked   = "- [x] <!-- rebase-check -->"
)

// botName is the divbast org's divbast-renovate GitHub App's bot user,
// as gh names it. GitHub's REST API adds [bot]: [Bot].
const botName = "divbast-renovate"

// Bot is the login of Renovate's pull requests and comments, as GitHub's
// REST API gives it: the App's bot user. Comments this package leaves are
// made with the App's token, so they are by Bot too.
const Bot = botName + "[bot]"

// ByRenovate says whether login is Renovate's App: [Bot], or the same
// without [bot], as gh gives it. Anyone can comment on a public
// repository's pull request, so only these comments count.
func ByRenovate(login string) bool {
	return login == Bot || login == botName
}

// Comment is a comment on a pull request.
type Comment struct {
	// Author is its author's login.
	Author string
	Body   string
	// Updated is when it was last written: when it was edited, or made.
	Updated time.Time
}

// PR is an open Renovate pull request, as far as [Retry] reads it.
type PR struct {
	Number int
	Title  string
	// Body is its description, in Markdown, which holds the rebase
	// checkbox.
	Body string
	// Pushed is the committer date of its head commit.
	Pushed time.Time
	// Comments are its comments.
	Comments []Comment
	// ArtifactsFailed says its head commit's [ArtifactsContext] status is
	// a failure.
	ArtifactsFailed bool
}

// Retries returns how many retries the pull request has had: Renovate's
// comments, by [ByRenovate], that carry [Marker].
func (pr *PR) Retries() int {
	n := 0
	for _, c := range pr.Comments {
		if ByRenovate(c.Author) && strings.Contains(c.Body, Marker) {
			n++
		}
	}
	return n
}

// Failed says whether the head commit's post-upgrade step failed: the
// pull request has Renovate's artifact comment, by [ByRenovate], and
// either its head
// commit's [ArtifactsContext] status failed or the comment was written at
// or after that commit. Renovate edits the comment only when its words
// change, so a step that fails again the same way leaves it older than
// the commit, and only the status says so; and it does not always remove
// the comment once a later commit succeeds, which then leaves no failed
// status on the head.
func (pr *PR) Failed() bool {
	for _, c := range pr.Comments {
		if ByRenovate(c.Author) && IsArtifactProblem(c.Body) && (pr.ArtifactsFailed || !c.Updated.Before(pr.Pushed)) {
			return true
		}
	}
	return false
}

// IsArtifactProblem says whether body is Renovate's comment on a failed
// artifact update: its first line a heading that ends "Artifact update
// problem".
func IsArtifactProblem(body string) bool {
	first, _, _ := strings.Cut(body, "\n")
	first = strings.TrimSpace(first)
	return strings.HasPrefix(first, "### ") && strings.HasSuffix(first, artifactTopic)
}

// CommentFor returns the comment [Retry] leaves for its attempt numbered
// n, counted from 1.
func CommentFor(n int) string {
	return fmt.Sprintf("%s\nRebasing to rerun the post-upgrade step (attempt %d of %d).", Marker, n, Attempts)
}

// GitHub is what [Retry] asks of GitHub.
type GitHub interface {
	// RenovatePRs returns Renovate's open pull requests, each with its
	// comments and its head commit's state when it has Renovate's
	// artifact comment.
	RenovatePRs(ctx context.Context) ([]PR, error)
	// Comment adds a comment with body to the pull request numbered n.
	Comment(ctx context.Context, n int, body string) error
	// SetBody replaces the description of the pull request numbered n.
	SetBody(ctx context.Context, n int, body string) error
}

// Retry ticks the rebase checkbox of each of Renovate's pull requests
// whose head commit's post-upgrade step [PR.Failed], after a comment that
// counts the attempt, until it has had [Attempts]. The comment comes
// first, so that a tick no comment counts is never made. A pull request
// whose checkbox is already ticked waits for Renovate's rebase, and one
// with no checkbox is left alone; log says what was done to each. An
// error for one pull request does not stop the others, and every one is
// returned.
func Retry(ctx context.Context, gh GitHub, log io.Writer) error {
	prs, err := gh.RenovatePRs(ctx)
	if err != nil {
		return err
	}
	var errs []error
	acted := false
	for i := range prs {
		pr := &prs[i]
		if !pr.Failed() {
			continue
		}
		acted = true
		n := pr.Retries()
		switch {
		case n >= Attempts:
			say(log, "#%d %s: the post-upgrade step failed after %d retries; the stall check names it", pr.Number, pr.Title, n)
		case strings.Contains(pr.Body, ticked):
			say(log, "#%d %s: a rebase is already asked for", pr.Number, pr.Title)
		case !strings.Contains(pr.Body, unticked):
			say(log, "#%d %s: no rebase checkbox to tick", pr.Number, pr.Title)
		default:
			if err = gh.Comment(ctx, pr.Number, CommentFor(n+1)); err != nil {
				errs = append(errs, fmt.Errorf("#%d: %w", pr.Number, err))
				continue
			}
			if err = gh.SetBody(ctx, pr.Number, strings.Replace(pr.Body, unticked, ticked, 1)); err != nil {
				errs = append(errs, fmt.Errorf("#%d: %w", pr.Number, err))
				continue
			}
			say(log, "#%d %s: ticked the rebase checkbox, attempt %d of %d", pr.Number, pr.Title, n+1, Attempts)
		}
	}
	if !acted {
		say(log, "no Renovate pull request has a failed post-upgrade step")
	}
	return errors.Join(errs...)
}

// say writes one line to log. A log that cannot be written leaves
// nowhere better to say so.
func say(log io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(log, format+"\n", args...)
}
