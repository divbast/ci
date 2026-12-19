// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// maxProject bounds the pyproject.toml ReadSdist reads.
const maxProject = 1 << 20

// maxSdist bounds a source release ReadSdist fetches: OpenCV's is over
// 80 MB.
const maxSdist = 512 << 20

// ReadSdist fetches f, a source release the lock takes, checks it against
// its sha256, and returns the pyproject.toml at its top, or nil when it
// has none. Only the archive is read: nothing in it runs.
func ReadSdist(ctx context.Context, up *Upstream, f File) ([]byte, error) {
	if !strings.HasSuffix(f.Name, ".tar.gz") {
		return nil, fmt.Errorf("%s is no .tar.gz source release, whose pyproject.toml this tool reads", f.Name)
	}
	body, err := up.getUpTo(ctx, f.URL, maxSdist)
	if err != nil {
		return nil, err
	}
	if h := sha256.Sum256(body); hex.EncodeToString(h[:]) != f.SHA256 {
		return nil, fmt.Errorf("%s does not match the sha256 given for it, %s", f.URL, f.SHA256)
	}
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	tr := tar.NewReader(gz)
	for {
		h, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			return nil, nil
		}
		if nextErr != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, nextErr)
		}
		// <top>/pyproject.toml, and no deeper one
		clean := path.Clean(h.Name)
		if h.Typeflag != tar.TypeReg || strings.Count(clean, "/") != 1 || path.Base(clean) != "pyproject.toml" {
			continue
		}
		text, readErr := io.ReadAll(io.LimitReader(tr, maxProject+1))
		if readErr != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, readErr)
		}
		if len(text) > maxProject {
			return nil, fmt.Errorf("%s's pyproject.toml is more than %d bytes", f.Name, maxProject)
		}
		return text, nil
	}
}
