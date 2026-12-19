// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// FillHashes returns the Containerfile cf with each sum's Arg set to the
// sha256 of the file at its URL, when the ARG is empty, and a note saying
// so. An ARG that is set must be what the URL serves now: when it is not,
// that is an error naming the ARG, and nothing is rewritten, since the
// file under a name must not change unseen. Moving a version means
// emptying its checksum ARGs and running the tool again.
//
// Each file is read once, whatever its size. It returns every value or
// none: when one fails, out is nil, so no checksum is written, not
// even one already filled in, and every failure is in err.
func (up *Upstream) FillHashes(ctx context.Context, cf []byte, sums []Checksum) (out []byte, notes []string, err error) {
	out = cf
	var errs []error
	for _, c := range sums {
		have, err := arg(out, c.Arg)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if have != "" && !checksumHex.MatchString(have) {
			errs = append(errs, fmt.Errorf("the Containerfile's %s is %q, which is neither empty nor a sha256", c.Arg, have))
			continue
		}
		url, err := Expand(out, c.URL)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.Arg, err))
			continue
		}
		sum, err := up.hashURL(ctx, url)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.Arg, err))
			continue
		}
		switch have {
		case "":
			if out, err = SetArg(out, c.Arg, sum); err != nil {
				errs = append(errs, err)
				continue
			}
			notes = append(notes, fmt.Sprintf("%s was empty: set to %s, the sha256 of %s", c.Arg, sum, url))
		case sum:
		default:
			errs = append(errs, fmt.Errorf("%s pins %s, but %s now serves a file whose sha256 is %s: the file has changed under the same name. "+
				"Check it by hand before changing the pin. If you moved the version, empty %s and run again",
				c.Arg, have, url, sum, c.Arg))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, nil, err
	}
	return out, notes, nil
}

// downloadTimeout bounds one try of a download: the bundles are hundreds
// of megabytes.
const downloadTimeout = 15 * time.Minute

// hashURL downloads u, which may be large, and returns its sha256, with
// up's attempts: an attempt that fails to connect or to finish, or that
// the server answers with a 5xx or a 429, is retried, and logged.
func (up *Upstream) hashURL(ctx context.Context, u string) (string, error) {
	var sum string
	err := up.attempt(ctx, func() (retry bool, err error) {
		sum, retry, err = hashOnce(ctx, up.Client, u)
		return retry, err
	})
	return sum, err
}

func hashOnce(ctx context.Context, client *http.Client, u string) (sum string, retry bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return "", false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", true, fmt.Errorf("fetch %s: %w", u, err)
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	if resp.StatusCode != http.StatusOK {
		retry = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return "", retry, fmt.Errorf("fetch %s: %s", u, resp.Status)
	}
	h := sha256.New()
	if _, err = io.Copy(h, resp.Body); err != nil {
		return "", true, fmt.Errorf("fetch %s: %w", u, err)
	}
	return hex.EncodeToString(h.Sum(nil)), false, nil
}

// ImagePairArg is the Containerfile's ARG that holds the tag naming the
// versions of both apps of a paired image.
const ImagePairArg = "IMAGE_PAIR"

// Value is the tag that names both apps' versions: the ARG ip.Version,
// ip.Join, and the first seven characters of the commit in the ARG
// ip.Commit.
func (ip *ImagePair) Value(cf []byte) (string, error) {
	for _, f := range []struct{ key, value string }{{"version", ip.Version}, {"commit", ip.Commit}, {"join", ip.Join}} {
		if f.value == "" {
			return "", fmt.Errorf("%s: [image_pair] %s is empty", SourcesPath, f.key)
		}
	}
	version, err := arg(cf, ip.Version)
	if err != nil {
		return "", err
	}
	commit, err := arg(cf, ip.Commit)
	if err != nil {
		return "", err
	}
	switch {
	case version == "" || strings.ContainsAny(version, " \t/:"):
		return "", fmt.Errorf("the Containerfile's %s is %q, which is not a version", ip.Version, version)
	case !pinnedCommit.MatchString(commit):
		return "", fmt.Errorf("the Containerfile's %s is %q, which is not a full commit", ip.Commit, commit)
	}
	return version + ip.Join + commit[:7], nil
}

// checksumHex is a sha256, as a checksum ARG holds it.
var checksumHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// pinnedCommit is a full commit SHA.
var pinnedCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
