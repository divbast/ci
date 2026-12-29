// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package renovateretry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// perPage is how many items one read of a list returns, the most GitHub
// gives.
const perPage = 100

// attempts is how many times a request is made in all while GitHub
// answers it with a server error or not at all, and retryDelays the waits
// before the second and the third.
const attempts = 3

var retryDelays = [attempts - 1]time.Duration{10 * time.Second, 30 * time.Second}

// REST is the [GitHub] that calls GitHub's REST API for one repository,
// with a token: in Renovate's workflow, the App token Renovate itself
// runs with, which can write pull requests and issues.
type REST struct {
	// BaseURL is the API's root, such as https://api.github.com.
	BaseURL string
	// Token authenticates every request. It is never printed.
	Token string
	// Repo is the repository, as owner/name.
	Repo string
	// HTTP sends the requests; its Timeout bounds each.
	HTTP *http.Client
	// Log is where each retry is said; nil says nothing.
	Log io.Writer
	// Sleep waits before a retry, until ctx is done; nil waits on the
	// clock. A test records the waits instead.
	Sleep func(ctx context.Context, d time.Duration) error
}

// RenovatePRs implements [GitHub]. It fails, rather than read part of a
// list, when a list holds as many as one read returns: for that pull
// request alone, when the list is one of its own.
func (g *REST) RenovatePRs(ctx context.Context) ([]PR, error) {
	var raw []struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
		Body   string `json:"body"`
		User   struct {
			Login string `json:"login"`
		} `json:"user"`
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	path := g.repoPath("pulls?state=open&per_page=" + strconv.Itoa(perPage))
	if err := g.do(ctx, http.MethodGet, path, nil, &raw); err != nil {
		return nil, err
	}
	if len(raw) >= perPage {
		return nil, fmt.Errorf("%d pull requests are open in %s, as many as one read returns, so any beyond them would go unchecked", len(raw), g.Repo)
	}
	var prs []PR
	var errs []error
	for _, r := range raw {
		if r.User.Login != Bot {
			continue
		}
		pr := PR{Number: r.Number, Title: r.Title, Body: r.Body}
		if err := g.read(ctx, &pr, r.Head.SHA); err != nil {
			errs = append(errs, fmt.Errorf("#%d: %w", r.Number, err))
			continue
		}
		prs = append(prs, pr)
	}
	return prs, errors.Join(errs...)
}

// read sets on pr its comments and the state of its head commit, sha.
func (g *REST) read(ctx context.Context, pr *PR, sha string) error {
	comments, err := g.comments(ctx, pr.Number)
	if err != nil {
		return err
	}
	runs, err := g.checkRuns(ctx, sha)
	if err != nil {
		return err
	}
	pr.Comments, pr.CheckRuns = comments, runs
	return errors.Join(g.commit(ctx, sha, pr), g.statuses(ctx, sha, pr))
}

// comments returns the comments on the pull request numbered n.
func (g *REST) comments(ctx context.Context, n int) ([]Comment, error) {
	var raw []struct {
		User struct {
			Login string `json:"login"`
		} `json:"user"`
		Body      string    `json:"body"`
		CreatedAt time.Time `json:"created_at"`
		UpdatedAt time.Time `json:"updated_at"`
	}
	path := g.repoPath("issues/" + strconv.Itoa(n) + "/comments?per_page=" + strconv.Itoa(perPage))
	if err := g.do(ctx, http.MethodGet, path, nil, &raw); err != nil {
		return nil, err
	}
	if len(raw) >= perPage {
		return nil, fmt.Errorf("pull request #%d has %d comments, as many as one read returns, so any beyond them would go uncounted", n, len(raw))
	}
	out := make([]Comment, 0, len(raw))
	for _, c := range raw {
		updated := c.UpdatedAt
		if updated.IsZero() {
			updated = c.CreatedAt
		}
		out = append(out, Comment{Author: c.User.Login, Body: c.Body, Created: c.CreatedAt, Updated: updated})
	}
	return out, nil
}

// commit sets on pr the committer date of the commit sha, and the logins of
// its author and committer, "" for one GitHub matches to no account.
func (g *REST) commit(ctx context.Context, sha string, pr *PR) error {
	type user struct {
		Login string `json:"login"`
	}
	var c struct {
		Author    user `json:"author"`
		Committer user `json:"committer"`
		Commit    struct {
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	path := g.repoPath("commits/" + url.PathEscape(sha))
	if err := g.do(ctx, http.MethodGet, path, nil, &c); err != nil {
		return err
	}
	if c.Commit.Committer.Date.IsZero() {
		return fmt.Errorf("GET %s: GitHub gives no committer date", path)
	}
	pr.Pushed, pr.HeadAuthor, pr.HeadCommitter = c.Commit.Committer.Date, c.Author.Login, c.Committer.Login
	return nil
}

// statuses sets on pr whether the commit sha's latest [ArtifactsContext]
// and [QueueContext] statuses are a failure or an error.
func (g *REST) statuses(ctx context.Context, sha string, pr *PR) error {
	var s struct {
		Statuses []struct {
			Context   string `json:"context"`
			State     string `json:"state"`
			TargetURL string `json:"target_url"`
		} `json:"statuses"`
	}
	path := g.repoPath("commits/" + url.PathEscape(sha) + "/status?per_page=" + strconv.Itoa(perPage))
	if err := g.do(ctx, http.MethodGet, path, nil, &s); err != nil {
		return err
	}
	if len(s.Statuses) >= perPage {
		return fmt.Errorf("commit %s has %d statuses, as many as one read returns, so any beyond them would go unread", sha, len(s.Statuses))
	}
	for _, st := range s.Statuses {
		failed := st.State == "failure" || st.State == "error"
		switch st.Context {
		case ArtifactsContext:
			pr.ArtifactsFailed = failed
		case QueueContext:
			pr.QueueFailed, pr.QueueURL = failed, st.TargetURL
		}
	}
	return nil
}

// checkRuns returns the check runs on the commit sha.
func (g *REST) checkRuns(ctx context.Context, sha string) ([]CheckRun, error) {
	var c struct {
		CheckRuns []struct {
			Name       string    `json:"name"`
			Conclusion string    `json:"conclusion"`
			StartedAt  time.Time `json:"started_at"`
			HTMLURL    string    `json:"html_url"`
		} `json:"check_runs"`
	}
	path := g.repoPath("commits/" + url.PathEscape(sha) + "/check-runs?per_page=" + strconv.Itoa(perPage))
	if err := g.do(ctx, http.MethodGet, path, nil, &c); err != nil {
		return nil, err
	}
	if len(c.CheckRuns) >= perPage {
		return nil, fmt.Errorf("commit %s has %d check runs, as many as one read returns, so any beyond them would go unread", sha, len(c.CheckRuns))
	}
	out := make([]CheckRun, 0, len(c.CheckRuns))
	for _, r := range c.CheckRuns {
		out = append(out, CheckRun{Name: r.Name, Conclusion: r.Conclusion, Started: r.StartedAt, URL: r.HTMLURL})
	}
	return out, nil
}

// Comment implements [GitHub].
func (g *REST) Comment(ctx context.Context, n int, body string) error {
	return g.do(ctx, http.MethodPost, g.repoPath("issues/"+strconv.Itoa(n)+"/comments"), map[string]string{"body": body}, nil)
}

// SetBody implements [GitHub].
func (g *REST) SetBody(ctx context.Context, n int, body string) error {
	return g.do(ctx, http.MethodPatch, g.repoPath("pulls/"+strconv.Itoa(n)), map[string]string{"body": body}, nil)
}

// repoPath is rest under the repository's path.
func (g *REST) repoPath(rest string) string {
	return "/repos/" + g.Repo + "/" + rest
}

// do sends a request for path with in, if not nil, as its JSON body, and
// decodes a 2xx answer into out, if not nil. While GitHub answers with a
// server error, or not at all, it asks again, up to attempts times in
// all, retryDelays apart, saying so on g.Log. Anything else is an error
// that names the method, the path and GitHub's message, and never the
// token.
func (g *REST) do(ctx context.Context, method, path string, in, out any) error {
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	for attempt := 1; ; attempt++ {
		again, err := g.once(ctx, method, path, payload, out)
		if err == nil || !again {
			return err
		}
		if attempt == attempts {
			return fmt.Errorf("attempt %d of %d: %w", attempt, attempts, err)
		}
		d := retryDelays[attempt-1]
		if g.Log != nil {
			_, _ = fmt.Fprintf(g.Log, "attempt %d of %d failed, trying again in %s: %v\n", attempt, attempts, d, err)
		}
		sleep := g.Sleep
		if sleep == nil {
			sleep = wait
		}
		if serr := sleep(ctx, d); serr != nil {
			return fmt.Errorf("%w; then %w", err, serr)
		}
	}
}

// wait waits d, or until ctx is done.
func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// once makes one attempt at the request do makes, and says whether a
// failure is worth another: no answer, or a server error.
func (g *REST) once(ctx context.Context, method, path string, payload []byte, out any) (again bool, err error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(g.BaseURL, "/")+path, body)
	if err != nil {
		return false, fmt.Errorf("%s %s: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.HTTP.Do(req)
	if err != nil {
		// The URL in a *url.Error is the request's, which holds no token.
		// A context done is no passing fault.
		return ctx.Err() == nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return ctx.Err() == nil, fmt.Errorf("%s %s: read the HTTP %d answer: %w", method, path, resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Message string `json:"message"`
		}
		msg := ""
		if json.Unmarshal(data, &e) == nil && e.Message != "" {
			msg = ": " + e.Message
		}
		return resp.StatusCode >= 500, fmt.Errorf("%s %s: GitHub answered HTTP %d%s", method, path, resp.StatusCode, msg)
	}
	if out == nil {
		return false, nil
	}
	if err = json.Unmarshal(data, out); err != nil {
		return false, fmt.Errorf("%s %s: decode the HTTP %d answer: %w", method, path, resp.StatusCode, err)
	}
	return false, nil
}
