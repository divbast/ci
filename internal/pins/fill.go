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
// sha256 of the file at its URL, or, when it names Sums, to the digest the
// publisher's checksum file there gives, when the ARG is empty, and a note
// saying so. An ARG that is set must be what the URL serves now: when it
// is not, that is an error naming the ARG, and nothing is rewritten, since
// the file under a name must not change unseen. Moving a version means
// emptying its checksum ARGs and running the tool again.
//
// Each file is read once, whatever its size, and one with Sums is never
// read. It returns every value or none: when one fails, out is nil, so no
// checksum is written, not even one already filled in, and every failure
// is in err.
func (up *Upstream) FillHashes(ctx context.Context, cf []byte, sums []Checksum) (out []byte, notes []string, err error) {
	out = cf
	var errs []error
	for _, c := range sums {
		have, err := arg(out, c.Arg)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		form, source := checksumHex, c.URL
		if c.Sums != "" {
			form, source = publishedHex, c.Sums
		}
		if have != "" && !form.MatchString(have) {
			errs = append(errs, fmt.Errorf("the Containerfile's %s is %q, which is neither empty nor a checksum", c.Arg, have))
			continue
		}
		url, err := Expand(out, source)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.Arg, err))
			continue
		}
		var sum, what string
		if c.Sums != "" {
			what = "the checksum " + url + " gives"
			sum, err = up.publishedSum(ctx, url)
		} else {
			what = "the sha256 of the file " + url + " serves"
			sum, err = up.hashURL(ctx, url)
		}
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
			notes = append(notes, fmt.Sprintf("%s was empty: set to %s, %s", c.Arg, sum, what))
		case sum:
		default:
			errs = append(errs, fmt.Errorf("%s pins %s, but %s is now %s: the file has changed under the same name. "+
				"Check it by hand before changing the pin. If you moved the version, empty %s and run again",
				c.Arg, have, what, sum, c.Arg))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, nil, err
	}
	return out, notes, nil
}

// publishedSum reads the publisher's checksum file at u, which must be
// https, with up's attempts, and returns its first field, which must be a
// sha256 or a sha512 in lowercase hex.
func (up *Upstream) publishedSum(ctx context.Context, u string) (string, error) {
	if !strings.HasPrefix(u, "https://") {
		return "", fmt.Errorf("%s names %s, which is not https", SourcesPath, u)
	}
	body, err := up.get(ctx, u)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(body))
	if len(fields) == 0 || !publishedHex.MatchString(fields[0]) {
		return "", fmt.Errorf("%s gives no sha256 or sha512 in lowercase hex", u)
	}
	return fields[0], nil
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

// checksumHex is a sha256, as a checksum ARG holds it, and publishedHex a
// sha256 or a sha512, as a publisher's checksum file gives it.
var (
	checksumHex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	publishedHex = regexp.MustCompile(`^(?:[0-9a-f]{64}|[0-9a-f]{128})$`)
)

// pinnedCommit is a full commit SHA.
var pinnedCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
