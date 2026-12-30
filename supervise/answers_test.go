// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// roundTrip is a client's transport: a server, as the client sees it.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// silent takes the request and answers nothing, as a server does whose
// port takes connections before it serves them.
func silent(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func refused(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

func unauthorized(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody}, nil
}

// TestAnswers: Answers' Serves makes its first try one every after it is
// called, since a server that acted on a SIGTERM may still answer for a
// moment, and one more each every after a try has failed. No answer within
// every is a failure, as a refused connection is. Any answer ends it, a 401
// too.
func TestAnswers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const every = time.Second
		called := time.Now()
		var tries []time.Duration
		server := []roundTrip{silent, refused, unauthorized}
		client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			tries = append(tries, time.Since(called))
			return server[min(len(tries), len(server))-1](r)
		})}
		ctx, cancel := context.WithTimeout(t.Context(), 10*every) // for a Serves that takes no answer
		defer cancel()
		if err := Answers(client, "http://a/", every)(ctx); err != nil {
			t.Errorf("Serves = %v, want nil: a 401 is an answer", err)
		}
		// The silent try takes one every itself
		if want := []time.Duration{every, 3 * every, 4 * every}; !slices.Equal(tries, want) {
			t.Errorf("the tries came %v after the call, want %v", tries, want)
		}
	})
}

// TestAnswersEndsWithContext: Serves returns ctx's error once ctx ends,
// between two tries or during one.
func TestAnswersEndsWithContext(t *testing.T) {
	t.Parallel()
	for name, server := range map[string]roundTrip{"refused": refused, "silent": silent} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				const every = time.Second
				const limit = 3 * every / 2
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				called := time.Now()
				err := Answers(&http.Client{Transport: server}, "http://a/", every)(ctx)
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(called) != limit {
					t.Errorf("Serves = %v after %s, want ctx's error after %s", err, time.Since(called), limit)
				}
			})
		})
	}
}
