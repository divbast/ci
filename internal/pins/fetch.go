// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/divbast/ci/internal/execx"
	"github.com/divbast/ci/internal/ghapi"
)

// DefaultDelays are the waits before the second and third of a fetch's
// three attempts.
var DefaultDelays = []time.Duration{10 * time.Second, 30 * time.Second}

// maxBody bounds what one fetch reads, but a source release's.
const maxBody = 64 << 20

// tryTimeout bounds one attempt.
const tryTimeout = 2 * time.Minute

// Upstream is where the tool reads from, and how.
type Upstream struct {
	// Client fetches the requirements files sources.toml names, and the
	// source releases uv.lock holds, whose build backends Backends reads.
	Client *http.Client
	// Delays are the waits between the three attempts: DefaultDelays when
	// nil. Each retry is logged to Log.
	Delays []time.Duration
	Log    io.Writer
	// UV runs uv.
	UV UV
	// PyPI is the base of PyPI's JSON API, which lists a release's files:
	// defaultPyPI when empty.
	PyPI string
	// GitHub is where GitHub serves a repository's files by commit, under
	// which a tagged package's pyproject.toml is read: defaultGitHub when
	// empty.
	GitHub string
	// Crates is where crates.io serves each crate's .crate archive,
	// which ShippedCrates reads each crate's Cargo.toml from: CratesBase
	// when nil.
	Crates *CratesIO
	// GH, when set, runs gh, which is asked for a file of GitHub's raw
	// site when that site fails every attempt at one, and for every such
	// file after it.
	GH execx.Runner
	// rawDown is what the raw site's last attempt failed with, once GH was
	// asked instead.
	rawDown atomic.Pointer[error]
}

// defaultPyPI is the base of PyPI's JSON API.
const defaultPyPI = "https://pypi.org/pypi"

// defaultGitHub is where GitHub serves a repository's raw files.
const defaultGitHub = "https://raw.githubusercontent.com"

// github is the base of GitHub's raw files.
func (up *Upstream) github() string {
	if up.GitHub == "" {
		return defaultGitHub
	}
	return up.GitHub
}

// release is where PyPI's JSON API lists the files of name at version.
func (up *Upstream) release(name, version string) string {
	base := up.PyPI
	if base == "" {
		base = defaultPyPI
	}
	return base + "/" + url.PathEscape(name) + "/" + url.PathEscape(version) + "/json"
}

// DefaultUpstream fetches from the public servers and runs the uv on
// PATH, writing retries to log.
func DefaultUpstream(log io.Writer) *Upstream {
	return &Upstream{Client: &http.Client{}, Log: log, UV: UV{Runner: execx.OS{}, Path: "uv"}, Crates: &CratesIO{Base: CratesBase}, GH: execx.OS{}}
}

// get fetches u, with up's attempts.
func (up *Upstream) get(ctx context.Context, u string) ([]byte, error) {
	return up.getUpTo(ctx, u, maxBody)
}

// getUpTo fetches u, reading at most limit bytes, with up's attempts: a
// file of GitHub's raw site through up.GH, once that site failed them all.
func (up *Upstream) getUpTo(ctx context.Context, u string, limit int64) ([]byte, error) {
	viaGH := up.GH != nil && strings.HasPrefix(u, ghapi.RawSite)
	if !viaGH || up.rawDown.Load() == nil {
		var body []byte
		var again bool
		err := up.attempt(ctx, func() (retry bool, err error) {
			body, again, err = getOnce(ctx, up.Client, u, limit)
			return again, err
		})
		if err == nil || !again || !viaGH || ctx.Err() != nil {
			return body, err
		}
		up.rawDown.Store(&err)
		if up.Log != nil {
			// A log that cannot be written leaves nowhere better to say so
			_, _ = fmt.Fprintf(up.Log, "divbast-pins: every attempt failed, asking GitHub's API instead: %v\n", err)
		}
	}
	var body []byte
	err := up.attempt(ctx, func() (retry bool, err error) {
		body, retry, err = getGH(ctx, up.GH, u, limit)
		return retry, err
	})
	if err != nil {
		return nil, fmt.Errorf("%w; and %w", *up.rawDown.Load(), err)
	}
	return body, nil
}

// getGH is [getOnce] for the file GitHub's raw site serves at u, through
// gh api.
func getGH(ctx context.Context, gh execx.Runner, u string, limit int64) (body []byte, retry bool, err error) {
	resp, body, err := ghapi.Client{Run: gh}.File(ctx, u)
	switch {
	case err != nil:
		return nil, resp.Status == 0, fmt.Errorf("fetch %s through gh: %w", u, err)
	case resp.Status != http.StatusOK:
		retry = resp.Status >= 500 || resp.Status == http.StatusTooManyRequests
		return nil, retry, fmt.Errorf("fetch %s through gh: GitHub answered %d %s", u, resp.Status, resp.Message)
	case int64(len(body)) > limit:
		return nil, false, fmt.Errorf("fetch %s through gh: more than %d bytes", u, limit)
	}
	return body, false, nil
}

// attempt runs once: three attempts at most, the second and third after
// up.Delays, each retry logged, while once fails and says to retry, for an
// attempt that failed to connect or that the server answered with a 5xx
// or a 429. Any other failure is returned at once.
func (up *Upstream) attempt(ctx context.Context, once func() (retry bool, err error)) error {
	delays := up.Delays
	if delays == nil {
		delays = DefaultDelays
	}
	for n := 0; ; n++ {
		retry, err := once()
		if err == nil || !retry || n == len(delays) {
			return err
		}
		if up.Log != nil {
			// A log that cannot be written leaves nowhere better to say so
			_, _ = fmt.Fprintf(up.Log, "divbast-pins: attempt %d of %d failed, retrying in %s: %v\n", n+1, len(delays)+1, delays[n], err)
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(delays[n]):
		}
	}
}

func getOnce(ctx context.Context, client *http.Client, u string, limit int64) (body []byte, retry bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("fetch %s: %w", u, err)
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	if resp.StatusCode != http.StatusOK {
		retry = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return nil, retry, fmt.Errorf("fetch %s: %s", u, resp.Status)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(body)) > limit {
		return nil, false, fmt.Errorf("fetch %s: more than %d bytes", u, limit)
	}
	if err != nil {
		return nil, true, fmt.Errorf("fetch %s: %w", u, err)
	}
	return body, false, nil
}
