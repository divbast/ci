// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package seccompdefault keeps ci's copy of Docker's default seccomp
// profile, [Copy], the same bytes as seccomp/default.json in
// moby/profiles at the commit the contract package pins, and the copy's
// sha256 beside that pin, in [Pin]. The contract checks a declared
// profile against that copy, so the copy must be the file itself, not a
// reformatted or edited version of it, and a test holds it to the sum.
package seccompdefault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
)

// Copy is where the copy is, from the root of ci's repository.
const Copy = "contract/seccomp/docker-default.json"

// Pin is the file, from the root of ci's repository, whose
// DockerDefaultSeccompSHA256 constant holds the copy's sha256.
const Pin = "contract/seccomp.go"

// sumLine finds each definition of the sum in Pin, in a const block or
// on a line of its own, and its quoted value: the first submatch.
var sumLine = regexp.MustCompile(`(?m)^\s*(?:const\s+)?DockerDefaultSeccompSHA256\s*=\s*"([^"\n]*)"`)

// sumValue is a sha256 as Sum writes it.
var sumValue = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Source is where moby/profiles' files are served from, by commit.
const Source = "https://raw.githubusercontent.com/moby/profiles"

// MaxSize bounds the file Fetch accepts. Docker's default profile is some
// 18 kB; anything near this size is not that file.
const MaxSize = 1 << 20

// ErrStale is the error Compare returns when the copy is not the file.
var ErrStale = errors.New("the copy is not the pinned file")

// URL is where source serves seccomp/default.json at commit.
func URL(source, commit string) string {
	return source + "/" + commit + "/seccomp/default.json"
}

// Fetch returns the file served at url. Any answer but 200, an empty
// body, or one over MaxSize bytes is an error naming url.
func Fetch(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSize+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("GET %s: %w", url, err)
	case len(body) > MaxSize:
		return nil, fmt.Errorf("GET %s: the file is over %d bytes, which no seccomp profile is", url, MaxSize)
	case len(body) == 0:
		return nil, fmt.Errorf("GET %s: the file is empty", url)
	}
	return body, nil
}

// Write writes profile to Copy inside root, replacing what is there.
func Write(root *os.Root, profile []byte) error {
	if err := root.MkdirAll(path.Dir(Copy), 0o750); err != nil {
		return err
	}
	return root.WriteFile(Copy, profile, 0o644)
}

// Compare returns nil when Copy inside root holds profile, byte for byte,
// an error wrapping ErrStale when it holds anything else, and the read's
// error when it cannot be read.
func Compare(root *os.Root, profile []byte) error {
	got, err := root.ReadFile(Copy)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, profile) {
		return fmt.Errorf("%s: %w (%d bytes, want %d)", Copy, ErrStale, len(got), len(profile))
	}
	return nil
}

// Sum is profile's sha256, in lower-case hex.
func Sum(profile []byte) string {
	sum := sha256.Sum256(profile)
	return hex.EncodeToString(sum[:])
}

// pinnedSum returns Pin's content and where its one sum is in it.
func pinnedSum(root *os.Root) (body []byte, at []int, err error) {
	body, err = root.ReadFile(Pin)
	if err != nil {
		return nil, nil, err
	}
	found := sumLine.FindAllSubmatchIndex(body, -1)
	if len(found) != 1 {
		return nil, nil, fmt.Errorf("%s holds DockerDefaultSeccompSHA256 %d times, want once", Pin, len(found))
	}
	at = found[0]
	if v := body[at[2]:at[3]]; !sumValue.Match(v) {
		return nil, nil, fmt.Errorf("%s: DockerDefaultSeccompSHA256 is %q, not a sha256 in lower-case hex", Pin, v)
	}
	return body, at, nil
}

// PinnedSum returns the sum Pin inside root holds.
func PinnedSum(root *os.Root) (string, error) {
	body, at, err := pinnedSum(root)
	if err != nil {
		return "", err
	}
	return string(body[at[2]:at[3]]), nil
}

// WriteSum rewrites the sum Pin inside root holds as sum, and nothing
// else of the file. A Pin that does not hold one sum, as a sha256, is an
// error, and is left as it was.
func WriteSum(root *os.Root, sum string) error {
	body, at, err := pinnedSum(root)
	if err != nil {
		return err
	}
	out := slices.Concat(body[:at[2]], []byte(sum), body[at[3]:])
	return root.WriteFile(Pin, out, 0o644)
}
