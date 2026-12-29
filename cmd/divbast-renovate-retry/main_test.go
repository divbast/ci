// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	repo  = "divbast/calibre-oci-image"
	token = "ghs_test-token-never-printed" //nolint:gosec // G101: a made-up value the fake server checks, no credential
	bot   = "divbast-renovate[bot]"
)

// The rebase checkbox as Renovate writes it in a pull request's body,
// before and after a tick, from calibre-oci-image#29.
const (
	unticked = " - [ ] <!-- rebase-check -->If you want to rebase/retry this PR, check this box\n"
	ticked   = " - [x] <!-- rebase-check -->If you want to rebase/retry this PR, check this box\n"
)

// artifactProblem is the comment Renovate leaves when a post-upgrade
// command fails, as it left it on calibre-oci-image#29.
const artifactProblem = "### ⚠️ Artifact update problem\n\nRenovate failed to update an artifact related to this branch. " +
	"You probably do not want to merge this PR as-is.\n\n♻ Renovate will retry this branch, including artifacts, only when one of the following happens:\n\n" +
	" - any of the package files in this branch needs updating, or \n - the branch becomes conflicted, or\n" +
	" - you click the rebase/retry checkbox if found above, or\n" +
	" - you rename this PR's title to start with \"rebase!\" to trigger it manually\n\n" +
	"The artifact failure details are included below:\n\n##### File name: undefined\n\n```\nCommand failed: go run ./cmd/divbast-pins\nexit status 1\n\n```\n\n"

// runURL is the run the fake GitHub links from each failure.
const runURL = "https://github.com/" + repo + "/actions/runs/1"

// retried is the comment the command leaves on its nth retry of a
// post-upgrade step, and retriedFor on its first of what failed.
func retried(n int) string {
	return fmt.Sprintf("<!-- divbast-renovate-retry -->\nRebasing because the post-upgrade step failed (attempt %d of 3).", n)
}

func retriedFor(what string) string {
	return "<!-- divbast-renovate-retry -->\nRebasing because [" + what + "](" + runURL + ") (attempt 1 of 3)."
}

// comment is a comment as GitHub's REST API lists one.
type comment struct {
	User struct {
		Login string `json:"login"`
	} `json:"user"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// pull is an open pull request on the fake GitHub.
type pull struct {
	number   int
	author   string
	body     string
	sha      string
	pushed   time.Time
	comments []comment
	// artifacts is the state of the head commit's renovate/artifacts
	// status, or "" for none.
	artifacts string
	// queue is the same of its merge-queue status, and required the
	// conclusion of its required check run, "running" for none yet.
	queue, required string
	// headAuthor is the head commit's author, or "" for Renovate's App,
	// and headCommitter its committer, or "" for GitHub.
	headAuthor, headCommitter string
}

// fakeGitHub is the part of GitHub's REST API the command uses, for one
// repository, recording every request.
type fakeGitHub struct {
	mu       sync.Mutex
	pulls    []*pull
	requests []string
	// edits are the bodies PATCHed, and posts the comments POSTed, by
	// pull request.
	edits map[int][]string
	posts map[int][]string
}

func (f *fakeGitHub) find(n int) *pull {
	for _, p := range f.pulls {
		if p.number == n {
			return p
		}
	}
	return nil
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	if r.Header.Get("Authorization") != "Bearer "+token {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	prefix := "/repos/" + repo + "/"
	path, ok := strings.CutPrefix(r.URL.Path, prefix)
	if !ok {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(path, "/")
	write := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case r.Method == http.MethodGet && path == "pulls":
		if r.URL.Query().Get("state") != "open" {
			http.Error(w, "want state=open", http.StatusBadRequest)
			return
		}
		var out []map[string]any
		for _, p := range f.pulls {
			out = append(out, map[string]any{
				"number": p.number, "title": "update " + strconv.Itoa(p.number), "body": p.body,
				"user": map[string]any{"login": p.author}, "head": map[string]any{"sha": p.sha},
			})
		}
		write(out)
	case len(parts) == 3 && parts[0] == "issues" && parts[2] == "comments":
		n, _ := strconv.Atoi(parts[1])
		p := f.find(n)
		if p == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost {
			var c struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&c)
			f.posts[n] = append(f.posts[n], c.Body)
			w.WriteHeader(http.StatusCreated)
			write(map[string]any{"id": 1})
			return
		}
		write(p.comments)
	case r.Method == http.MethodPatch && len(parts) == 2 && parts[0] == "pulls":
		n, _ := strconv.Atoi(parts[1])
		p := f.find(n)
		var b struct {
			Body string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.edits[n] = append(f.edits[n], b.Body)
		p.body = b.Body
		write(map[string]any{"number": n})
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "commits":
		for _, p := range f.pulls {
			if p.sha == parts[1] {
				write(map[string]any{"sha": p.sha, "author": map[string]any{"login": cmp.Or(p.headAuthor, bot)}, "committer": map[string]any{"login": cmp.Or(p.headCommitter, "web-flow")}, "commit": map[string]any{"committer": map[string]any{"date": p.pushed}}})
				return
			}
		}
		http.NotFound(w, r)
	case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "commits" && parts[2] == "status":
		for _, p := range f.pulls {
			if p.sha != parts[1] {
				continue
			}
			statuses := []map[string]any{{"context": "renovate/stability-days", "state": "success"}}
			if p.artifacts != "" {
				statuses = append(statuses, map[string]any{"context": "renovate/artifacts", "state": p.artifacts})
			}
			if p.queue != "" {
				statuses = append(statuses, map[string]any{"context": "merge-queue", "state": p.queue, "target_url": runURL})
			}
			write(map[string]any{"sha": p.sha, "statuses": statuses})
			return
		}
		http.NotFound(w, r)
	case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "commits" && parts[2] == "check-runs":
		for _, p := range f.pulls {
			if p.sha != parts[1] {
				continue
			}
			runs := []map[string]any{}
			if p.required != "" {
				run := map[string]any{"name": "required", "conclusion": p.required, "started_at": p.pushed, "html_url": runURL}
				if p.required == "running" {
					run["conclusion"] = nil
				}
				runs = append(runs, run)
			}
			write(map[string]any{"total_count": len(runs), "check_runs": runs})
			return
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

// start is a day ago, so that a retry made after it counts.
var start = time.Now().Add(-24 * time.Hour).UTC().Truncate(time.Second)

// at is the time hour hours after start.
func at(hour int) time.Time { return start.Add(time.Duration(hour) * time.Hour) }

// by is a comment by login, made at created and last edited at updated.
func by(login, body string, created, updated time.Time) comment {
	c := comment{Body: body, CreatedAt: created, UpdatedAt: updated}
	c.User.Login = login
	return c
}

func sha(n int) string { return fmt.Sprintf("%040d", n) }

// problemAfterPush is the artifact comment, edited after the push at
// hour 2.
var problemAfterPush = by(bot, artifactProblem, at(1), at(3))

func newFake() *fakeGitHub {
	retries := func(n int) []comment {
		out := []comment{problemAfterPush}
		for i := 1; i <= n; i++ {
			out = append(out, by(bot, retried(i), at(0), at(0)))
		}
		return out
	}
	return &fakeGitHub{
		edits: map[int][]string{},
		posts: map[int][]string{},
		pulls: []*pull{
			// The three the brief names: 0, 2 and 3 retries made.
			{number: 10, author: bot, body: "intro\n" + unticked, sha: sha(10), pushed: at(2), comments: retries(0), artifacts: "failure"},
			{number: 12, author: bot, body: unticked, sha: sha(12), pushed: at(2), comments: retries(2), artifacts: "failure"},
			{number: 13, author: bot, body: unticked, sha: sha(13), pushed: at(2), comments: retries(3), artifacts: "failure"},
			// No artifact problem at all.
			{number: 20, author: bot, body: unticked, sha: sha(20), pushed: at(2)},
			// A comment left from an older commit, which the last push
			// fixed: Renovate does not always remove it.
			{number: 21, author: bot, body: unticked, sha: sha(21), pushed: at(5), comments: []comment{problemAfterPush}},
			// The same comment, but the head commit failed again with the
			// same words, which Renovate does not edit into it: its
			// renovate/artifacts status says so.
			{number: 22, author: bot, body: unticked, sha: sha(22), pushed: at(5), comments: []comment{problemAfterPush}, artifacts: "failure"},
			// A rebase already asked for, and not yet made.
			{number: 23, author: bot, body: ticked, sha: sha(23), pushed: at(2), comments: retries(1), artifacts: "failure"},
			// Not Renovate's.
			{number: 30, author: "someone", body: unticked, sha: sha(30), pushed: at(2), comments: []comment{problemAfterPush}, artifacts: "failure"},
			// Anyone can comment on a public repository's pull request.
			// An artifact comment not by Renovate is no failure, even
			// beside a failed status...
			{
				number: 40, author: bot, body: unticked, sha: sha(40), pushed: at(2), artifacts: "failure",
				comments: []comment{by("someone", artifactProblem, at(3), at(3))},
			},
			// ...and the marker not in Renovate's own comments is no
			// retry: this is the first.
			{
				number: 41, author: bot, body: unticked, sha: sha(41), pushed: at(2), artifacts: "failure",
				comments: []comment{problemAfterPush, by("someone", retried(1), at(0), at(0)), by("someone", retried(2), at(0), at(0)), by("someone", retried(3), at(0), at(0))},
			},
			// A failed required check, one still running, and a failure in
			// the merge queue.
			{number: 50, author: bot, body: unticked, sha: sha(50), pushed: at(2), required: "failure"},
			{number: 51, author: bot, body: unticked, sha: sha(51), pushed: at(2), required: "running", queue: "failure"},
			{number: 52, author: bot, body: unticked, sha: sha(52), pushed: at(2), required: "success", queue: "failure"},
			// A person's commit on the branch, which a rebuild would lose.
			{number: 54, author: bot, body: unticked, sha: sha(54), pushed: at(2), required: "failure", headAuthor: "someone"},
			// Renovate's own commit, amended by a person.
			{number: 55, author: bot, body: unticked, sha: sha(55), pushed: at(2), required: "failure", headCommitter: "someone"},
			// Its 3 retries are older than 7 days.
			{
				number: 53, author: bot, body: unticked, sha: sha(53), pushed: at(2), required: "failure",
				comments: slices.Repeat([]comment{by(bot, retried(1), at(-7*24), at(-7*24))}, 3),
			},
		},
	}
}

func env(url, event string) func(string) string {
	return func(key string) string {
		return map[string]string{
			"GH_TOKEN":          token,
			"GH_REPO":           repo,
			"GITHUB_API_URL":    url,
			"GITHUB_EVENT_NAME": event,
		}[key]
	}
}

func TestScheduled(t *testing.T) {
	t.Parallel()
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := run(t.Context(), nil, env(srv.URL, "schedule"), srv.Client(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code %d, want 0; stderr:\n%s", code, stderr.String())
	}

	wantPosts := map[int][]string{
		10: {retried(1)}, 12: {retried(3)}, 22: {retried(1)}, 41: {retried(1)},
		50: {retriedFor("the check `required` failed")}, 52: {retriedFor("the merge queue run failed")}, 53: {retriedFor("the check `required` failed")},
	}
	wantEdits := map[int][]string{10: {"intro\n" + ticked}, 12: {ticked}, 22: {ticked}, 41: {ticked}, 50: {ticked}, 52: {ticked}, 53: {ticked}}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range []int{10, 12, 13, 20, 21, 22, 23, 30, 40, 41, 50, 51, 52, 53, 54, 55} {
		if !slices.Equal(f.posts[n], wantPosts[n]) {
			t.Errorf("#%d: comments posted %q, want %q", n, f.posts[n], wantPosts[n])
		}
		if !slices.Equal(f.edits[n], wantEdits[n]) {
			t.Errorf("#%d: bodies written %q, want %q", n, f.edits[n], wantEdits[n])
		}
	}
	// Each comment is posted before its tick, so a tick is never made
	// that no comment counts.
	for _, n := range []int{10, 12, 22} {
		post := slices.Index(f.requests, fmt.Sprintf("POST /repos/%s/issues/%d/comments", repo, n))
		patch := slices.Index(f.requests, fmt.Sprintf("PATCH /repos/%s/pulls/%d", repo, n))
		if post < 0 || patch < post {
			t.Errorf("#%d: comment at request %d, tick at %d: want the comment first", n, post, patch)
		}
	}

	out := stdout.String()
	for _, want := range []string{
		"#10 update 10: the post-upgrade step failed; ticked the rebase checkbox, attempt 1 of 3",
		"#12 update 12: the post-upgrade step failed; ticked the rebase checkbox, attempt 3 of 3",
		"#13 update 13: the post-upgrade step failed after 3 retries; the stall check names it",
		"#22 update 22: the post-upgrade step failed; ticked the rebase checkbox, attempt 1 of 3",
		"#50 update 50: the check `required` failed; ticked the rebase checkbox, attempt 1 of 3",
		"#54 update 54: the check `required` failed, but a person's commit is on the branch",
		"#23 update 23: a rebase is already asked for",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out+stderr.String(), token) {
		t.Error("the token was printed")
	}
}

// TestNotScheduled does nothing at all, not even a read, for a run no
// schedule started.
func TestNotScheduled(t *testing.T) {
	t.Parallel()
	for _, event := range []string{"push", "workflow_run", "issues", "workflow_dispatch"} {
		t.Run(event, func(t *testing.T) {
			t.Parallel()
			f := newFake()
			srv := httptest.NewServer(f)
			defer srv.Close()
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), nil, env(srv.URL, event), srv.Client(), &stdout, &stderr); code != 0 {
				t.Fatalf("exit code %d, want 0; stderr:\n%s", code, stderr.String())
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.requests) > 0 {
				t.Errorf("requests made: %q", f.requests)
			}
			if want := "a " + event + " run, not a scheduled one: nothing retried\n"; stdout.String() != want {
				t.Errorf("stdout %q, want %q", stdout.String(), want)
			}
		})
	}
}

// TestFailures are the environment and GitHub failing.
func TestFailures(t *testing.T) {
	t.Parallel()

	t.Run("environment", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), nil, func(string) string { return "" }, http.DefaultClient, &stdout, &stderr)
		if code != 2 {
			t.Errorf("exit code %d, want 2", code)
		}
		for _, want := range []string{"GITHUB_EVENT_NAME is not set", "GH_TOKEN is not set", "GH_REPO is not set"} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
			}
		}
	})

	t.Run("arguments", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{"extra"}, env("http://127.0.0.1:1", "schedule"), http.DefaultClient, &stdout, &stderr); code != 2 {
			t.Errorf("exit code %d, want 2", code)
		}
	})

	t.Run("github-refuses", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"message":"Resource not accessible by integration"}`, http.StatusForbidden)
		}))
		defer srv.Close()
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), nil, env(srv.URL, "schedule"), srv.Client(), &stdout, &stderr); code != 1 {
			t.Errorf("exit code %d, want 1", code)
		}
		want := "GET /repos/divbast/calibre-oci-image/pulls?state=open&per_page=100: GitHub answered HTTP 403: Resource not accessible by integration"
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
		}
		if strings.Contains(stdout.String()+stderr.String(), token) {
			t.Error("the token was printed")
		}
	})

	// One pull request's reads fail, one of them a list too long, and the
	// others are still retried.
	t.Run("some-unreadable", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		f.find(10).comments = slices.Repeat(f.find(10).comments, 100)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, sha(50)+"/check-runs") {
				http.Error(w, `{"message":"refused"}`, http.StatusForbidden)
				return
			}
			f.ServeHTTP(w, r)
		}))
		defer srv.Close()
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), nil, env(srv.URL, "schedule"), srv.Client(), &stdout, &stderr); code != 1 {
			t.Errorf("exit code %d, want 1", code)
		}
		for _, want := range []string{"#10: pull request #10 has 100 comments, as many as one read returns", "#50: GET ", "HTTP 403: refused"} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.edits[10]) != 0 || len(f.edits[12]) != 1 || len(f.edits[50]) != 0 || len(f.edits[52]) != 1 {
			t.Errorf("bodies written: %v, want #12's and #52's, not #10's or #50's", f.edits)
		}
	})

	t.Run("too-many-open", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			out := make([]map[string]any, 0, 100)
			for i := range 100 {
				out = append(out, map[string]any{"number": i, "user": map[string]any{"login": "x"}, "head": map[string]any{"sha": sha(i)}})
			}
			_ = json.NewEncoder(w).Encode(out)
		}))
		defer srv.Close()
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), nil, env(srv.URL, "schedule"), srv.Client(), &stdout, &stderr); code != 1 {
			t.Errorf("exit code %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "as many as one read returns") {
			t.Errorf("stderr:\n%s", stderr.String())
		}
	})
}
