// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package seccompdefault keeps ci's copy of Docker's default seccomp
// profile, [Copy], the same bytes as seccomp/default.json in
// moby/profiles at the commit the contract package pins. The contract
// checks a declared profile against that copy, so the copy must be the
// file itself, not a reformatted or edited version of it.
package seccompdefault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
)

// Copy is where the copy is, from the root of ci's repository.
const Copy = "contract/seccomp/docker-default.json"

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
