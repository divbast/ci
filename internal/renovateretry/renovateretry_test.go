// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package renovateretry

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestIsArtifactProblem(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{
		"### ⚠️ Artifact update problem\n\nRenovate failed": true,
		"### :warning: Artifact update problem\n":           true,
		"### ⚠️ Artifact update problem":                    true,
		"Artifact update problem\n":                         false,
		"### ⚠️ Artifact update notice\n":                   false,
		"quoting: ### ⚠️ Artifact update problem\n":         false,
		CommentFor(Failure{What: PostUpgrade}, 1):           false,
	} {
		if got := IsArtifactProblem(body); got != want {
			t.Errorf("IsArtifactProblem(%q) = %t, want %t", body, got, want)
		}
	}
}

func TestFailure(t *testing.T) {
	t.Parallel()
	pushed := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
	problem := func(at time.Time) Comment {
		return Comment{Author: Bot, Body: "### ⚠️ Artifact update problem\n", Updated: at}
	}
	run := func(name, conclusion string, started time.Duration) CheckRun {
		return CheckRun{Name: name, Conclusion: conclusion, Started: pushed.Add(started), URL: "https://x.test/" + started.String()}
	}
	postUpgrade := Failure{What: PostUpgrade}
	required := Failure{What: "the check `required` failed", URL: "https://x.test/2m0s"}
	both := Failure{What: "the checks `test`, `required` failed", URL: "https://x.test/0s"}
	plan := Failure{What: "the check `plan` failed", URL: "https://x.test/0s"}
	queue := Failure{What: "the merge queue run failed", URL: "https://x.test/queue"}
	tests := []struct {
		name string
		pr   PR
		// want is what failed, or none for the zero value.
		want Failure
	}{
		{name: "comment-after-push", pr: PR{Pushed: pushed, Comments: []Comment{problem(pushed.Add(time.Minute))}}, want: postUpgrade},
		{name: "comment-at-push", pr: PR{Pushed: pushed, Comments: []Comment{problem(pushed)}}, want: postUpgrade},
		{name: "stale-comment", pr: PR{Pushed: pushed, Comments: []Comment{problem(pushed.Add(-time.Hour))}}},
		{name: "stale-comment-status-failed", pr: PR{Pushed: pushed, ArtifactsFailed: true, Comments: []Comment{problem(pushed.Add(-time.Hour))}}, want: postUpgrade},
		// The status alone, with no comment, is not the problem Renovate
		// tells of: the brief's rule needs its comment.
		{name: "status-alone", pr: PR{Pushed: pushed, ArtifactsFailed: true}},
		{name: "comment-by-someone-else", pr: PR{Pushed: pushed, ArtifactsFailed: true, Comments: []Comment{{Author: "someone", Body: "### ⚠️ Artifact update problem\n", Updated: pushed}}}},
		{name: "required-failed", pr: PR{CheckRuns: []CheckRun{run(Required, "failure", 2*time.Minute), run("test", "failure", 0)}}, want: both},
		{name: "other-failed", pr: PR{CheckRuns: []CheckRun{run("plan", "failure", 0), run("skipped", "skipped", 0), run(Required, "success", 2*time.Minute)}}, want: plan},
		{name: "required-cancelled", pr: PR{CheckRuns: []CheckRun{run(Required, "cancelled", 2*time.Minute)}}},
		{name: "required-failed-newest", pr: PR{CheckRuns: []CheckRun{run(Required, "failure", 2*time.Minute), run(Required, "success", time.Minute)}}, want: required},
		{name: "required-failed-superseded", pr: PR{CheckRuns: []CheckRun{run(Required, "success", 2*time.Minute), run(Required, "failure", time.Minute)}}},
		{name: "required-running", pr: PR{QueueFailed: true, CheckRuns: []CheckRun{run(Required, "failure", time.Minute), run(Required, "", 2*time.Minute)}}},
		// A newer run of the same commit, whose required has yet to start.
		{name: "newer-run-going", pr: PR{CheckRuns: []CheckRun{run(Required, "failure", time.Minute), run("test", "", 2*time.Minute)}}},
		{name: "running-post-upgrade-failed", pr: PR{Pushed: pushed, Comments: []Comment{problem(pushed)}, CheckRuns: []CheckRun{run(Required, "", 0)}}, want: postUpgrade},
		{name: "queue-failed", pr: PR{QueueFailed: true, QueueURL: queue.URL, CheckRuns: []CheckRun{run(Required, "success", 0)}}, want: queue},
	}
	for _, tt := range tests {
		if got, failed := tt.pr.Failure(); got != tt.want || failed != (tt.want != Failure{}) {
			t.Errorf("%s: Failure() = %+v, %t, want %+v", tt.name, got, failed, tt.want)
		}
	}
}

// fake is a GitHub whose writes fail for the pull requests it names.
type fake struct {
	prs      []PR
	failFor  map[int]bool
	comments map[int][]string
	bodies   map[int][]string
}

func (f *fake) RenovatePRs(context.Context) ([]PR, error) { return f.prs, nil }

func (f *fake) Comment(_ context.Context, n int, body string) error {
	if f.failFor[n] {
		return errors.New("HTTP 502")
	}
	f.comments[n] = append(f.comments[n], body)
	return nil
}

func (f *fake) SetBody(_ context.Context, n int, body string) error {
	f.bodies[n] = append(f.bodies[n], body)
	return nil
}

// TestRetryGoesOn: a pull request whose comment fails is not ticked, and
// the others still are; one with no checkbox is left alone.
func TestRetryGoesOn(t *testing.T) {
	t.Parallel()
	pushed := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
	problem := []Comment{{Author: Bot, Body: "### ⚠️ Artifact update problem\n", Updated: pushed}}
	f := &fake{
		prs: []PR{
			{Number: 1, HeadAuthor: Bot, HeadCommitter: WebFlow, Body: unticked, Pushed: pushed, Comments: problem},
			{Number: 2, HeadAuthor: Bot, HeadCommitter: WebFlow, Body: unticked, Pushed: pushed, Comments: problem},
			{Number: 3, HeadAuthor: Bot, HeadCommitter: WebFlow, Body: "no box", Pushed: pushed, Comments: problem},
		},
		failFor:  map[int]bool{1: true},
		comments: map[int][]string{},
		bodies:   map[int][]string{},
	}
	var log bytes.Buffer
	err := Retry(t.Context(), f, &log)
	if err == nil || !strings.Contains(err.Error(), "#1: HTTP 502") {
		t.Errorf("Retry: %v, want #1's failure", err)
	}
	if len(f.bodies[1]) != 0 || len(f.bodies[2]) != 1 || len(f.bodies[3]) != 0 {
		t.Errorf("bodies written: %v", f.bodies)
	}
	if !strings.Contains(log.String(), "#3 : no rebase checkbox to tick") {
		t.Errorf("log:\n%s", log.String())
	}
}

func TestByRenovate(t *testing.T) {
	t.Parallel()
	for login, want := range map[string]bool{
		"divbast-renovate[bot]": true, // the REST API's login
		"divbast-renovate":      true, // gh's, which drops [bot]
		"app/divbast-renovate":  false,
		"divbast-renovate-x":    false,
		"someone":               false,
		"":                      false,
	} {
		if got := ByRenovate(login); got != want {
			t.Errorf("ByRenovate(%q) = %t, want %t", login, got, want)
		}
	}
}

// TestRetries counts only Renovate's own comments, made in the last 7 days
// whenever they were edited.
func TestRetries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		body := CommentFor(Failure{What: PostUpgrade}, 1)
		pr := PR{Comments: []Comment{
			{Author: Bot, Body: body, Created: now.Add(-Window - time.Second), Updated: now},
			{Author: Bot, Body: body, Created: now.Add(-Window)},
			{Author: "someone", Body: body, Created: now},
			{Author: "divbast-renovate", Body: body, Created: now},
		}}
		if got := pr.Retries(); got != 2 {
			t.Errorf("Retries() = %d, want 2", got)
		}
	})
}
