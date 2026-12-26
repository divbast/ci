// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/divbast/ci/internal/execx"
	"github.com/divbast/ci/internal/ghapi"
)

// answering is an http.RoundTripper that answers every request with the
// status it is, and counts them in asked.
type answering struct {
	status int
	asked  *int
}

func (a answering) RoundTrip(*http.Request) (*http.Response, error) {
	*a.asked++
	rec := httptest.NewRecorder()
	rec.WriteHeader(a.status)
	return rec.Result(), nil
}

// TestGetThroughGH has GitHub's raw site fail: a file is asked of the API
// once every attempt at the site failed, and the next file at once, while
// a 404 is final and asks the API nothing.
func TestGetThroughGH(t *testing.T) {
	t.Parallel()
	inAPI := func(file, response string) execx.Call {
		return execx.Call{
			Argv:   []string{"gh", "api", "-i", "-H", "Accept: application/vnd.github.raw+json", "repos/owner/app/contents/" + file + "?ref=" + commit},
			Result: execx.Result{Stdout: []byte(response)},
		}
	}
	for _, tt := range []struct {
		name      string
		status    int
		gh        []execx.Call
		wantAsked int
		wantErr   []string
	}{
		{"unavailable", http.StatusServiceUnavailable, []execx.Call{
			inAPI("a.txt", "HTTP/2.0 200 OK\r\n\r\na.txt"), inAPI("dir/b.txt", "HTTP/2.0 200 OK\r\n\r\ndir/b.txt"),
		}, 3, nil},
		{"refused-by-both", http.StatusServiceUnavailable, []execx.Call{
			inAPI("a.txt", "HTTP/2.0 401 Unauthorized\r\n\r\n{\"message\":\"Bad credentials\"}"),
		}, 3, []string{"503 Service Unavailable", "401 Bad credentials"}},
		{"not-found", http.StatusNotFound, nil, 1, []string{"404 Not Found"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var asked int
			up := &Upstream{Client: &http.Client{Transport: answering{tt.status, &asked}}, Delays: []time.Duration{0, 0}, GH: execx.NewFake(t, tt.gh...)}
			var err error
			for _, file := range []string{"a.txt", "dir/b.txt"} {
				var body []byte
				if body, err = up.get(t.Context(), ghapi.RawSite+"owner/app/"+commit+"/"+file); err != nil {
					break
				}
				if string(body) != file {
					t.Errorf("get(%s) = %q, want %q", file, body, file)
				}
			}
			if asked != tt.wantAsked {
				t.Errorf("asked the raw site %d times, want %d", asked, tt.wantAsked)
			}
			if (err != nil) != (tt.wantErr != nil) {
				t.Fatalf("get() error = %v, want one saying %q", err, tt.wantErr)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("get() error = %v, want it to say %q", err, want)
				}
			}
		})
	}
}
