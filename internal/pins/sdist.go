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

// maxProject bounds the pyproject.toml and PKG-INFO ReadSdist reads.
const maxProject = 1 << 20

// maxSdist bounds a source release ReadSdist fetches: OpenCV's is over
// 80 MB.
const maxSdist = 512 << 20

// Sdist is what ReadSdist reads from a source release: the pyproject.toml
// at its top, or nil when it has none, and its PKG-INFO, the metadata the
// wheel built from it carries.
type Sdist struct {
	Project, Metadata []byte
}

// ReadSdist fetches f, a source release the lock takes, checks it against
// its sha256, and returns the pyproject.toml and PKG-INFO at its top. Only
// the archive is read: nothing in it runs. One with no PKG-INFO at its top
// is an error.
func ReadSdist(ctx context.Context, up *Upstream, f File) (Sdist, error) {
	var out Sdist
	if !strings.HasSuffix(f.Name, ".tar.gz") {
		return out, fmt.Errorf("%s is no .tar.gz source release, whose pyproject.toml this tool reads", f.Name)
	}
	body, err := up.getUpTo(ctx, f.URL, maxSdist)
	if err != nil {
		return out, err
	}
	if h := sha256.Sum256(body); hex.EncodeToString(h[:]) != f.SHA256 {
		return out, fmt.Errorf("%s does not match the sha256 given for it, %s", f.URL, f.SHA256)
	}
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return out, fmt.Errorf("%s: %w", f.Name, err)
	}
	tr := tar.NewReader(gz)
	for {
		h, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return out, fmt.Errorf("%s: %w", f.Name, nextErr)
		}
		// <top>/pyproject.toml and <top>/PKG-INFO, and no deeper one
		clean := path.Clean(h.Name)
		base := path.Base(clean)
		if h.Typeflag != tar.TypeReg || strings.Count(clean, "/") != 1 || (base != "pyproject.toml" && base != "PKG-INFO") {
			continue
		}
		text, readErr := io.ReadAll(io.LimitReader(tr, maxProject+1))
		if readErr != nil {
			return out, fmt.Errorf("%s: %w", f.Name, readErr)
		}
		if len(text) > maxProject {
			return out, fmt.Errorf("%s's %s is more than %d bytes", f.Name, base, maxProject)
		}
		if base == "pyproject.toml" {
			out.Project = text
		} else {
			out.Metadata = text
		}
	}
	if out.Metadata == nil {
		return out, fmt.Errorf("%s holds no PKG-INFO at its top", f.Name)
	}
	return out, nil
}
