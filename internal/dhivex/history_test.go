// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package dhivex_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/divbast/ci/internal/dhivex"
	"github.com/divbast/ci/internal/execx"
)

// sha is a commit's full SHA-1, made of c.
func sha(c byte) string { return strings.Repeat(string(c), 40) }

// atCommit is where the advisories keep the file at path, as served at
// the commit sha.
func atCommit(sha, path string) string { return "/at/" + sha + path }

// listed is the GitHub API's answer listing commits, each a SHA and the
// day it was committed, as days before synctest's epoch,
// 2000-01-01T00:00:00Z.
func listed(t *testing.T, commits ...listedCommit) string {
	t.Helper()
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	type person struct {
		Date string `json:"date"`
	}
	type commit struct {
		SHA    string `json:"sha"`
		Commit struct {
			Author    person `json:"author"`
			Committer person `json:"committer"`
		} `json:"commit"`
	}
	out := make([]commit, 0, len(commits))
	for _, c := range commits {
		var l commit
		l.SHA = c.sha
		date := epoch.Add(-c.ago).Format(time.RFC3339)
		l.Commit.Author.Date, l.Commit.Committer.Date = date, date
		out = append(out, l)
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

type listedCommit struct {
	sha string
	ago time.Duration
}

// older is a document of aspnetcore's, signed at an older commit, that
// differs from main's, so that which one was passed on shows.
var older = vexWith(statement("CVE-2026-9", "pkg:deb/debian/openssl", "pkg:docker/dhi/aspnetcore"))

// TestDocumentHistory checks what happens when main's document does not
// verify: the commits that last changed it are listed, at most 20, and
// tried newest first, each document with the bundle of the same commit,
// until one verifies, which is passed on with its commit and how old it
// is; a commit missing either file is passed over; when none verifies,
// the error names the path, how many commits were tried, and cosign's
// last word; anything else fails at once; and when main's verifies,
// nothing is listed.
func TestDocumentHistory(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour
	doc, sig := documentPath("aspnetcore"), bundlePath("aspnetcore")
	commitsURL := "/commits?" + url.Values{
		"path": {"vex/aspnetcore/dhi-aspnetcore.vex.json"}, "per_page": {"20"}, "sha": {"main"},
	}.Encode()
	bad := func(dir, said string) execx.Call { return verifyBlob(dir, "aspnetcore", 1, said+"\n") }
	good := func(dir string) execx.Call { return verifyBlob(dir, "aspnetcore", 0, "Verified OK\n") }

	// twentyFive are 25 commits, a day apart, none of whose pairs
	// verify.
	twentyFive := make([]listedCommit, 0, 25)
	for i := range 25 {
		twentyFive = append(twentyFive, listedCommit{strings.Repeat(fmt.Sprintf("%02x", i+1), 20), time.Duration(i+1) * day})
	}

	for _, tt := range []struct {
		name string
		// files and status are what the advisories answer at each path,
		// on top of main's pair, whose document is document(aspnetcore).
		files  map[string]string
		status map[string]int
		cosign func(dir string) []execx.Call
		// wantAsked is every request made, path and query, in order.
		wantAsked []string
		// wantDoc is the document passed on, and wantSHA and wantDays
		// its commit; "" for main's.
		wantDoc  string
		wantSHA  string
		wantDate string
		wantDays int
		wantErr  []error
		// wantErrText is what the error must say.
		wantErrText []string
	}{
		{
			name:  "main-verifies",
			files: map[string]string{"/commits": listed(t, listedCommit{sha('a'), day})},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{good(dir)}
			},
			wantAsked: []string{doc, sig},
			wantDoc:   document("aspnetcore"),
		},
		{
			// The newest commit is main's own pair, which fails again;
			// the one before it verifies
			name: "an-older-pair",
			files: map[string]string{
				"/commits":              listed(t, listedCommit{sha('a'), 2 * day}, listedCommit{sha('b'), 7*day + time.Hour}, listedCommit{sha('c'), 30 * day}),
				atCommit(sha('a'), doc): document("aspnetcore"),
				atCommit(sha('a'), sig): bundle("aspnetcore"),
				atCommit(sha('b'), doc): older,
				atCommit(sha('b'), sig): bundle("aspnetcore"),
				atCommit(sha('c'), doc): document("aspnetcore"),
				atCommit(sha('c'), sig): bundle("aspnetcore"),
			},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{bad(dir, "Error: main"), bad(dir, "Error: a"), good(dir)}
			},
			wantAsked: []string{doc, sig, commitsURL, atCommit(sha('a'), doc), atCommit(sha('a'), sig), atCommit(sha('b'), doc), atCommit(sha('b'), sig)},
			wantDoc:   older,
			wantSHA:   sha('b'),
			wantDate:  "1999-12-24T23:00:00Z",
			wantDays:  7,
		},
		{
			// A commit from before the bundle was there
			name: "a-commit-without-a-bundle",
			files: map[string]string{
				"/commits":              listed(t, listedCommit{sha('a'), day}, listedCommit{sha('b'), 3 * day}),
				atCommit(sha('a'), doc): document("aspnetcore"),
				atCommit(sha('b'), doc): older,
				atCommit(sha('b'), sig): bundle("aspnetcore"),
			},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{bad(dir, "Error: main"), good(dir)}
			},
			wantAsked: []string{doc, sig, commitsURL, atCommit(sha('a'), doc), atCommit(sha('a'), sig), atCommit(sha('b'), doc), atCommit(sha('b'), sig)},
			wantDoc:   older,
			wantSHA:   sha('b'),
			wantDate:  "1999-12-29T00:00:00Z",
			wantDays:  3,
		},
		{
			name: "none-verifies",
			files: map[string]string{
				"/commits":              listed(t, listedCommit{sha('a'), day}, listedCommit{sha('b'), 3 * day}),
				atCommit(sha('a'), doc): document("aspnetcore"),
				atCommit(sha('a'), sig): bundle("aspnetcore"),
				atCommit(sha('b'), doc): older,
				atCommit(sha('b'), sig): bundle("aspnetcore"),
			},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{bad(dir, "Error: main"), bad(dir, "Error: a"), bad(dir, "Error: invalid signature at b")}
			},
			wantAsked: []string{doc, sig, commitsURL, atCommit(sha('a'), doc), atCommit(sha('a'), sig), atCommit(sha('b'), doc), atCommit(sha('b'), sig)},
			wantErr:   []error{dhivex.ErrNotVerified},
			wantErrText: []string{
				"dhi.io/aspnetcore: dhi-aspnetcore.vex.json not verified against dhi-2.pub, at main, " +
					"nor at any of the 2 commits that last changed vex/aspnetcore/dhi-aspnetcore.vex.json; " +
					"at bbbbbbb: dhi-aspnetcore.vex.json not verified against dhi-2.pub: cosign verify-blob exited 1: Error: invalid signature at b",
			},
		},
		{
			// 25 listed, though 20 were asked for: 20 are tried
			name: "at-most-twenty",
			files: func() map[string]string {
				files := map[string]string{"/commits": listed(t, twentyFive...)}
				for _, c := range twentyFive {
					files[atCommit(c.sha, doc)] = document("aspnetcore")
					files[atCommit(c.sha, sig)] = bundle("aspnetcore")
				}
				return files
			}(),
			cosign: func(dir string) []execx.Call {
				calls := make([]execx.Call, 0, 21)
				calls = append(calls, bad(dir, "Error: main"))
				for range 20 {
					calls = append(calls, bad(dir, "Error: older"))
				}
				return calls
			},
			wantAsked: func() []string {
				asked := make([]string, 0, 43)
				asked = append(asked, doc, sig, commitsURL)
				for _, c := range twentyFive[:20] {
					asked = append(asked, atCommit(c.sha, doc), atCommit(c.sha, sig))
				}
				return asked
			}(),
			wantErr:     []error{dhivex.ErrNotVerified},
			wantErrText: []string{"nor at any of the 20 commits", "at 1414141: "},
		},
		{
			name:   "history-unavailable",
			status: map[string]int{"/commits": http.StatusServiceUnavailable},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{bad(dir, "Error: main")}
			},
			wantAsked: []string{doc, sig, commitsURL, commitsURL, commitsURL},
			wantErr:   []error{dhivex.ErrNotVerified, dhivex.ErrFetch},
			wantErrText: []string{
				"at main, and its history could not be listed",
				"503 Service Unavailable, 3 times",
				"exited 1: Error: main",
			},
		},
		{
			name:  "history-not-a-list",
			files: map[string]string{"/commits": `{"message":"API rate limit exceeded"}`},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{bad(dir, "Error: main")}
			},
			wantAsked:   []string{doc, sig, commitsURL},
			wantErr:     []error{dhivex.ErrNotVerified},
			wantErrText: []string{"not as GitHub's API answers it"},
		},
		{
			// Never put in a URL
			name:  "not-a-sha",
			files: map[string]string{"/commits": listed(t, listedCommit{"../../main", day})},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{bad(dir, "Error: main")}
			},
			wantAsked:   []string{doc, sig, commitsURL},
			wantErr:     []error{dhivex.ErrNotVerified},
			wantErrText: []string{`names "../../main", not a commit's SHA`},
		},
		{
			// Not a pair that failed to verify: stop there
			name: "a-commit-refused",
			files: map[string]string{
				"/commits":              listed(t, listedCommit{sha('a'), day}, listedCommit{sha('b'), 3 * day}),
				atCommit(sha('b'), doc): older,
				atCommit(sha('b'), sig): bundle("aspnetcore"),
			},
			status: map[string]int{atCommit(sha('a'), doc): http.StatusForbidden},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{bad(dir, "Error: main")}
			},
			wantAsked:   []string{doc, sig, commitsURL, atCommit(sha('a'), doc)},
			wantErr:     []error{dhivex.ErrFetch},
			wantErrText: []string{"vex/aspnetcore/dhi-aspnetcore.vex.json at aaaaaaa", "403"},
		},
		{
			// Docker's signature, but not for this image: refused, not
			// passed over
			name: "an-older-pair-for-another-image",
			files: map[string]string{
				"/commits":              listed(t, listedCommit{sha('a'), day}),
				atCommit(sha('a'), doc): document("node"),
				atCommit(sha('a'), sig): bundle("aspnetcore"),
			},
			cosign: func(dir string) []execx.Call {
				return []execx.Call{bad(dir, "Error: main"), good(dir)}
			},
			wantAsked:   []string{doc, sig, commitsURL, atCommit(sha('a'), doc), atCommit(sha('a'), sig)},
			wantErr:     []error{dhivex.ErrWrongImage},
			wantErrText: []string{"statement 1 is for dhi.io/node"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := serving(t, "aspnetcore")
				maps.Copy(a.files, tt.files)
				maps.Copy(a.status, tt.status)
				var asked []string
				client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.URL.Host != "advisories.test" {
						t.Errorf("fetched %s, want only advisories.test", r.URL)
					}
					asked = append(asked, r.URL.RequestURI())
					rec := httptest.NewRecorder()
					a.ServeHTTP(rec, r)
					return rec.Result(), nil
				})}
				dir := t.TempDir()
				cosign := &seeing{t: t, fake: execx.NewFake(t, tt.cosign(dir)...), saw: map[string]string{}}
				src := dhivex.Source{
					Client:   client,
					Base:     "https://advisories.test/vex/",
					History:  "https://advisories.test/commits",
					AtCommit: "https://advisories.test/at/",
				}
				got, at, err := dhivex.Document(t.Context(), src, dhivex.Verifier{Cosign: cosign, Key: key, Log: io.Discard}, dir, "aspnetcore")

				if !slices.Equal(asked, tt.wantAsked) {
					t.Errorf("asked for\n%q\nwant\n%q", asked, tt.wantAsked)
				}
				if tt.wantErr != nil {
					for _, want := range tt.wantErr {
						if !errors.Is(err, want) {
							t.Errorf("Document() error = %v, want one wrapping %v", err, want)
						}
					}
					for _, want := range tt.wantErrText {
						if err == nil || !strings.Contains(err.Error(), want) {
							t.Errorf("Document() error = %v, want it to say %q", err, want)
						}
					}
					if got != "" || at != nil {
						t.Errorf("Document() = %q, %+v with its error, want nothing to apply", got, at)
					}
					return
				}
				if err != nil {
					t.Fatalf("Document() error = %v", err)
				}
				switch {
				case tt.wantSHA == "" && at != nil:
					t.Errorf("Document() used commit %+v, want main's document", at)
				case tt.wantSHA != "" && at == nil:
					t.Errorf("Document() used main's document, want commit %s", tt.wantSHA)
				case tt.wantSHA != "" && (at.SHA != tt.wantSHA || at.Date.UTC().Format(time.RFC3339) != tt.wantDate || at.Days != tt.wantDays):
					t.Errorf("Document() used %s of %s, %d days old; want %s of %s, %d days old",
						at.SHA, at.Date.UTC().Format(time.RFC3339), at.Days, tt.wantSHA, tt.wantDate, tt.wantDays)
				}
				// What is passed on is what cosign verified last, and
				// what the winning commit served
				base := "dhi-aspnetcore.vex.json"
				if want := filepath.Join(dir, base); got != want {
					t.Errorf("Document() = %q, want %q", got, want)
				}
				data, err := os.ReadFile(got) //nolint:gosec // G304: a path in the test's own directory
				if err != nil {
					t.Fatal(err)
				}
				if string(data) != tt.wantDoc || cosign.saw[base] != tt.wantDoc {
					t.Errorf("%s holds %q, and cosign verified %q last; want %q", base, data, cosign.saw[base], tt.wantDoc)
				}
			})
		})
	}
}
