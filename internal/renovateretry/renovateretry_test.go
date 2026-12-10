// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package renovateretry

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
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
		CommentFor(1): false,
	} {
		if got := IsArtifactProblem(body); got != want {
			t.Errorf("IsArtifactProblem(%q) = %t, want %t", body, got, want)
		}
	}
}

func TestFailed(t *testing.T) {
	t.Parallel()
	pushed := time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC)
	problem := func(at time.Time) Comment { return Comment{Body: "### ⚠️ Artifact update problem\n", Updated: at} }
	tests := []struct {
		name string
		pr   PR
		want bool
	}{
		{name: "comment-after-push", pr: PR{Pushed: pushed, Comments: []Comment{problem(pushed.Add(time.Minute))}}, want: true},
		{name: "comment-at-push", pr: PR{Pushed: pushed, Comments: []Comment{problem(pushed)}}, want: true},
		{name: "stale-comment", pr: PR{Pushed: pushed, Comments: []Comment{problem(pushed.Add(-time.Hour))}}},
		{name: "stale-comment-status-failed", pr: PR{Pushed: pushed, ArtifactsFailed: true, Comments: []Comment{problem(pushed.Add(-time.Hour))}}, want: true},
		// The status alone, with no comment, is not the problem Renovate
		// tells of: the brief's rule needs its comment.
		{name: "status-alone", pr: PR{Pushed: pushed, ArtifactsFailed: true}},
	}
	for _, tt := range tests {
		if got := tt.pr.Failed(); got != tt.want {
			t.Errorf("%s: Failed() = %t, want %t", tt.name, got, tt.want)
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
	problem := []Comment{{Body: "### ⚠️ Artifact update problem\n", Updated: pushed}}
	f := &fake{
		prs: []PR{
			{Number: 1, Body: unticked, Pushed: pushed, Comments: problem},
			{Number: 2, Body: unticked, Pushed: pushed, Comments: problem},
			{Number: 3, Body: "no box", Pushed: pushed, Comments: problem},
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
