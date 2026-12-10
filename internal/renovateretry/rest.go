// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package renovateretry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Bot is the login of Renovate's pull requests and comments: the divbast
// org's divbast-renovate GitHub App's bot user.
const Bot = "divbast-renovate[bot]"

// perPage is how many items one read of a list returns, the most GitHub
// gives.
const perPage = 100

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
}

// RenovatePRs implements [GitHub]. It fails, rather than read part of a
// list, when a list holds as many as one read returns.
func (g REST) RenovatePRs(ctx context.Context) ([]PR, error) {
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
	for _, r := range raw {
		if r.User.Login != Bot {
			continue
		}
		pr := PR{Number: r.Number, Title: r.Title, Body: r.Body}
		var err error
		if pr.Comments, err = g.comments(ctx, r.Number); err != nil {
			return nil, err
		}
		if !hasArtifactProblem(pr.Comments) {
			prs = append(prs, pr)
			continue
		}
		if pr.Pushed, err = g.committed(ctx, r.Head.SHA); err != nil {
			return nil, err
		}
		if pr.ArtifactsFailed, err = g.artifactsFailed(ctx, r.Head.SHA); err != nil {
			return nil, err
		}
		prs = append(prs, pr)
	}
	return prs, nil
}

func hasArtifactProblem(cs []Comment) bool {
	for _, c := range cs {
		if IsArtifactProblem(c.Body) {
			return true
		}
	}
	return false
}

// comments returns the comments on the pull request numbered n.
func (g REST) comments(ctx context.Context, n int) ([]Comment, error) {
	var raw []struct {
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
		out = append(out, Comment{Body: c.Body, Updated: updated})
	}
	return out, nil
}

// committed returns the committer date of the commit sha.
func (g REST) committed(ctx context.Context, sha string) (time.Time, error) {
	var c struct {
		Commit struct {
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	path := g.repoPath("commits/" + url.PathEscape(sha))
	if err := g.do(ctx, http.MethodGet, path, nil, &c); err != nil {
		return time.Time{}, err
	}
	if c.Commit.Committer.Date.IsZero() {
		return time.Time{}, fmt.Errorf("GET %s: GitHub gives no committer date", path)
	}
	return c.Commit.Committer.Date, nil
}

// artifactsFailed says whether the commit sha's latest
// [ArtifactsContext] status is a failure or an error.
func (g REST) artifactsFailed(ctx context.Context, sha string) (bool, error) {
	var s struct {
		Statuses []struct {
			Context string `json:"context"`
			State   string `json:"state"`
		} `json:"statuses"`
	}
	if err := g.do(ctx, http.MethodGet, g.repoPath("commits/"+url.PathEscape(sha)+"/status"), nil, &s); err != nil {
		return false, err
	}
	for _, st := range s.Statuses {
		if st.Context == ArtifactsContext {
			return st.State == "failure" || st.State == "error", nil
		}
	}
	return false, nil
}

// Comment implements [GitHub].
func (g REST) Comment(ctx context.Context, n int, body string) error {
	return g.do(ctx, http.MethodPost, g.repoPath("issues/"+strconv.Itoa(n)+"/comments"), map[string]string{"body": body}, nil)
}

// SetBody implements [GitHub].
func (g REST) SetBody(ctx context.Context, n int, body string) error {
	return g.do(ctx, http.MethodPatch, g.repoPath("pulls/"+strconv.Itoa(n)), map[string]string{"body": body}, nil)
}

// repoPath is rest under the repository's path.
func (g REST) repoPath(rest string) string {
	return "/repos/" + g.Repo + "/" + rest
}

// do sends a request for path with in, if not nil, as its JSON body, and
// decodes a 2xx answer into out, if not nil. Anything else is an error
// that names the method, the path and GitHub's message, and never the
// token.
func (g REST) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(g.BaseURL, "/")+path, body)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.HTTP.Do(req)
	if err != nil {
		// The URL in a *url.Error is the request's, which holds no token.
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("%s %s: read the HTTP %d answer: %w", method, path, resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Message string `json:"message"`
		}
		msg := ""
		if json.Unmarshal(data, &e) == nil && e.Message != "" {
			msg = ": " + e.Message
		}
		return fmt.Errorf("%s %s: GitHub answered HTTP %d%s", method, path, resp.StatusCode, msg)
	}
	if out == nil {
		return nil
	}
	if err = json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: decode the HTTP %d answer: %w", method, path, resp.StatusCode, err)
	}
	return nil
}
