// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package renovateretry rebuilds a Renovate pull request that failed, up
// to [Attempts] times in [Window], by ticking its rebase checkbox.
//
// Renovate leaves a red pull request as it is until its branch must change
// anyway or someone ticks the checkbox: one with a failed check run, one
// that failed in the merge queue, and one whose postUpgradeTask's command
// failed, on which it commits what it has and leaves an "Artifact
// update problem" comment and a failed renovate/artifacts status. Most
// such failures are a network fetch that failed once. [Retry] ticks the
// checkbox for Renovate to act on in the same run, and leaves a comment
// that counts the attempt; once [Attempts] are made, it leaves the pull
// request alone, and the stall check names it.
package renovateretry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
)

// Attempts is how many retries a pull request gets in any [Window].
const Attempts = 3

// Window is how long a retry counts for, from when its comment was made.
const Window = 7 * 24 * time.Hour

// Marker is hidden in every comment [Retry] leaves, by which the
// attempts made are counted.
const Marker = "<!-- divbast-renovate-retry -->"

// ArtifactsContext is the commit status Renovate sets to failure on a
// commit whose artifacts it failed to update.
const ArtifactsContext = "renovate/artifacts"

// QueueContext is the commit status merge-queue.yml sets to failure on the
// head commit of a pull request that failed in the merge queue.
const QueueContext = "merge-queue"

// Required is the name of the caller's own required job, which sums up the
// jobs it needs and which main's ruleset requires.
const Required = "required"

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
	// Created is when it was made.
	Created time.Time
	// Updated is when it was last written: when it was edited, or made.
	Updated time.Time
}

// CheckRun is a check run on a pull request's head commit.
type CheckRun struct {
	Name string
	// Conclusion is how it ended, as GitHub's REST API puts it, such as
	// "failure" or "cancelled", and "" until it has finished.
	Conclusion string
	Started    time.Time
	// URL is its page.
	URL string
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
	// HeadAuthor is the login of its head commit's author, or "" when
	// GitHub knows none, and HeadCommitter that of its committer.
	HeadAuthor, HeadCommitter string
	// Comments are its comments.
	Comments []Comment
	// ArtifactsFailed says its head commit's [ArtifactsContext] status is
	// a failure.
	ArtifactsFailed bool
	// QueueFailed says its head commit's [QueueContext] status is a
	// failure, and QueueURL is the run that status links.
	QueueFailed bool
	QueueURL    string
	// CheckRuns are the check runs on its head commit.
	CheckRuns []CheckRun
}

// Retries returns how many retries the pull request has had in the last
// [Window]: Renovate's comments, by [ByRenovate], that carry [Marker].
func (pr *PR) Retries() int {
	n := 0
	for _, c := range pr.Comments {
		if ByRenovate(c.Author) && strings.Contains(c.Body, Marker) && time.Since(c.Created) <= Window {
			n++
		}
	}
	return n
}

// PostUpgrade is the [Failure.What] of a failed post-upgrade step.
const PostUpgrade = "the post-upgrade step failed"

// Failure is what failed on a pull request's head commit.
type Failure struct {
	// What says it in words, such as [PostUpgrade].
	What string
	// URL is the run that failed, or "" when GitHub gives none.
	URL string
}

// Failure returns what failed on the head commit, and false when nothing
// did that a rebuild could fix: its post-upgrade step; any of its check
// runs, by the newest of each name, which must have ended in failure, not
// cancelled; or its run in the merge queue. Renovate merges a pull request
// only once all its checks are green, so each one counts, whether main's
// ruleset requires it or not. While any check run is unfinished, only the
// post-upgrade step counts: a run still going makes some of its check runs
// only later, so those an earlier run of the same commit left say nothing
// yet. The URL is a failed check run's other than [Required]'s, if any,
// since that one only sums up the others.
func (pr *PR) Failure() (Failure, bool) {
	if pr.postUpgradeFailed() {
		return Failure{What: PostUpgrade}, true
	}
	newest := make(map[string]CheckRun)
	for _, r := range pr.CheckRuns {
		if r.Conclusion == "" {
			return Failure{}, false
		}
		if !r.Started.Before(newest[r.Name].Started) {
			newest[r.Name] = r
		}
	}
	failed := slices.DeleteFunc(slices.Collect(maps.Values(newest)), func(r CheckRun) bool { return r.Conclusion != "failure" })
	slices.SortFunc(failed, func(a, b CheckRun) int {
		switch Required {
		case a.Name:
			return 1
		case b.Name:
			return -1
		default:
			return strings.Compare(a.Name, b.Name)
		}
	})
	var names []string
	for _, r := range failed {
		names = append(names, "`"+r.Name+"`")
	}
	switch {
	case len(failed) == 1:
		return Failure{What: "the check " + names[0] + " failed", URL: failed[0].URL}, true
	case len(failed) > 1:
		return Failure{What: "the checks " + strings.Join(names, ", ") + " failed", URL: failed[0].URL}, true
	case pr.QueueFailed:
		return Failure{What: "the merge queue run failed", URL: pr.QueueURL}, true
	default:
		return Failure{}, false
	}
}

// postUpgradeFailed says whether the head commit's post-upgrade step
// failed: the pull request has Renovate's artifact comment, by
// [ByRenovate], and either its head commit's [ArtifactsContext] status
// failed or the comment was written at or after that commit. Renovate
// edits the comment only when its words change, so a step that fails again
// the same way leaves it older than the commit, and only the status says
// so; and it does not always remove the comment once a later commit
// succeeds, which then leaves no failed status on the head.
func (pr *PR) postUpgradeFailed() bool {
	for _, c := range pr.Comments {
		if ByRenovate(c.Author) && IsArtifactProblem(c.Body) && (pr.ArtifactsFailed || !c.Updated.Before(pr.Pushed)) {
			return true
		}
	}
	return false
}

// WebFlow is the committer of every commit GitHub itself makes and signs,
// as it does Renovate's.
const WebFlow = "web-flow"

// Edited says whether a person made or changed the head commit: its author
// is not Renovate's App ([ByRenovate]), or its committer is not GitHub, as
// after an amend or a local rebase, which keep the author. A rebuild would
// make the branch anew and lose their work.
func (pr *PR) Edited() bool { return !ByRenovate(pr.HeadAuthor) || pr.HeadCommitter != WebFlow }

// IsArtifactProblem says whether body is Renovate's comment on a failed
// artifact update: its first line a heading that ends "Artifact update
// problem".
func IsArtifactProblem(body string) bool {
	first, _, _ := strings.Cut(body, "\n")
	first = strings.TrimSpace(first)
	return strings.HasPrefix(first, "### ") && strings.HasSuffix(first, artifactTopic)
}

// CommentFor returns the comment [Retry] leaves for its attempt numbered
// n, counted from 1, at what f says failed.
func CommentFor(f Failure, n int) string {
	what := f.What
	if f.URL != "" {
		what = fmt.Sprintf("[%s](%s)", f.What, f.URL)
	}
	return fmt.Sprintf("%s\nRebasing because %s (attempt %d of %d).", Marker, what, n, Attempts)
}

// GitHub is what [Retry] asks of GitHub.
type GitHub interface {
	// RenovatePRs returns Renovate's open pull requests, each with its
	// comments and its head commit's state. Beside an error, it returns
	// those it could read.
	RenovatePRs(ctx context.Context) ([]PR, error)
	// Comment adds a comment with body to the pull request numbered n.
	Comment(ctx context.Context, n int, body string) error
	// SetBody replaces the description of the pull request numbered n.
	SetBody(ctx context.Context, n int, body string) error
}

// Retry ticks the rebase checkbox of each of Renovate's pull requests
// with a [PR.Failure], after a comment that says what failed and counts
// the attempt, until it has had [Attempts] in the last [Window]. The
// comment comes first, so that a tick no comment counts is never made. A
// pull request whose checkbox is already ticked waits for Renovate's
// rebase, and one with no checkbox, or [PR.Edited], is left alone; log says
// what was done to each. An error for one pull request, in reading it or
// writing to it, does not stop the others, and every one is returned.
func Retry(ctx context.Context, gh GitHub, log io.Writer) error {
	prs, readErr := gh.RenovatePRs(ctx)
	errs := []error{readErr}
	acted := false
	for i := range prs {
		pr := &prs[i]
		failure, failed := pr.Failure()
		if !failed {
			continue
		}
		acted = true
		n := pr.Retries()
		switch {
		case pr.Edited():
			say(log, "#%d %s: %s, but a person's commit is on the branch, which a rebuild would lose: left alone", pr.Number, pr.Title, failure.What)
		case n >= Attempts:
			say(log, "#%d %s: %s after %d retries; the stall check names it", pr.Number, pr.Title, failure.What, n)
		case strings.Contains(pr.Body, ticked):
			say(log, "#%d %s: a rebase is already asked for", pr.Number, pr.Title)
		case !strings.Contains(pr.Body, unticked):
			say(log, "#%d %s: no rebase checkbox to tick", pr.Number, pr.Title)
		default:
			if err := gh.Comment(ctx, pr.Number, CommentFor(failure, n+1)); err != nil {
				errs = append(errs, fmt.Errorf("#%d: %w", pr.Number, err))
				continue
			}
			if err := gh.SetBody(ctx, pr.Number, strings.Replace(pr.Body, unticked, ticked, 1)); err != nil {
				errs = append(errs, fmt.Errorf("#%d: %w", pr.Number, err))
				continue
			}
			say(log, "#%d %s: %s; ticked the rebase checkbox, attempt %d of %d", pr.Number, pr.Title, failure.What, n+1, Attempts)
		}
	}
	if !acted && readErr == nil {
		say(log, "no Renovate pull request has failed")
	}
	return errors.Join(errs...)
}

// say writes one line to log. A log that cannot be written leaves
// nowhere better to say so.
func say(log io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(log, format+"\n", args...)
}
