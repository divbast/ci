// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package renovateretry

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestRESTRetries asks again, after 10 s and then 30 s, each said on the
// log, while GitHub answers with a server error or not at all, up to 3
// attempts in all; and never after any other answer.
func TestRESTRetries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// answers are the statuses GitHub gives, one per request; 0
		// drops the connection.
		answers   []int
		wantCalls int
		wantWaits []time.Duration
		wantErr   string
	}{
		{name: "ok", answers: []int{200}, wantCalls: 1},
		{name: "502-then-ok", answers: []int{502, 200}, wantCalls: 2, wantWaits: []time.Duration{10 * time.Second}},
		{name: "two-5xx-then-ok", answers: []int{503, 500, 200}, wantCalls: 3, wantWaits: []time.Duration{10 * time.Second, 30 * time.Second}},
		{name: "dropped-then-ok", answers: []int{0, 200}, wantCalls: 2, wantWaits: []time.Duration{10 * time.Second}},
		{
			name: "three-5xx", answers: []int{502, 502, 504}, wantCalls: 3,
			wantWaits: []time.Duration{10 * time.Second, 30 * time.Second},
			wantErr:   "attempt 3 of 3: GET /repos/divbast/ci/pulls?state=open&per_page=100: GitHub answered HTTP 504: try later",
		},
		{name: "404", answers: []int{404}, wantCalls: 1, wantErr: "GitHub answered HTTP 404"},
		{name: "403", answers: []int{403}, wantCalls: 1, wantErr: "GitHub answered HTTP 403"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				n := int(calls.Add(1)) - 1
				switch code := tt.answers[min(n, len(tt.answers)-1)]; code {
				case 0:
					hj, ok := w.(http.Hijacker)
					if !ok {
						t.Error("cannot drop the connection")
						return
					}
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
					}
				case 200:
					_, _ = w.Write([]byte("[]"))
				default:
					http.Error(w, `{"message":"try later"}`, code)
				}
			}))
			defer srv.Close()

			var waits []time.Duration
			var log bytes.Buffer
			g := REST{
				BaseURL: srv.URL, Token: "t", Repo: "divbast/ci", HTTP: srv.Client(), Log: &log,
				Sleep: func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil },
			}
			_, err := g.RenovatePRs(t.Context())
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("RenovatePRs: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("RenovatePRs: %v, want %q", err, tt.wantErr)
			}
			if got := int(calls.Load()); got != tt.wantCalls {
				t.Errorf("%d requests, want %d", got, tt.wantCalls)
			}
			if !slices.Equal(waits, tt.wantWaits) {
				t.Errorf("waited %v, want %v", waits, tt.wantWaits)
			}
			if got := strings.Count(log.String(), "trying again in"); got != len(tt.wantWaits) {
				t.Errorf("log says %d retries, want %d:\n%s", got, len(tt.wantWaits), log.String())
			}
		})
	}
}
