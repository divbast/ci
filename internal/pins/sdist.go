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
// wheel built from it carries; and each Cargo.toml and Cargo.lock, by its
// path below its top.
type Sdist struct {
	Project, Metadata []byte
	Files             map[string][]byte
}

// ReadSdist fetches f, a source release the lock takes, checks it against
// its sha256, and returns the pyproject.toml and PKG-INFO at its top, and
// each Cargo.toml and Cargo.lock it holds, by its path below the top. Only
// the archive is read: nothing in it runs. One with no PKG-INFO at its top
// is an error.
func ReadSdist(ctx context.Context, up *Upstream, f File) (Sdist, error) {
	out := Sdist{Files: map[string][]byte{}}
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
		// <top>/pyproject.toml and <top>/PKG-INFO, and no deeper one; and
		// every Cargo.toml and Cargo.lock, which ShippedCrates reads
		clean := path.Clean(h.Name)
		_, below, _ := strings.Cut(clean, "/")
		base := path.Base(clean)
		top := strings.Count(clean, "/") == 1 && (base == "pyproject.toml" || base == "PKG-INFO")
		cargo := base == "Cargo.toml" || base == "Cargo.lock"
		if h.Typeflag != tar.TypeReg || (!top && !cargo) {
			continue
		}
		limit := int64(maxProject)
		if cargo {
			limit = maxManifest
		}
		text, readErr := io.ReadAll(io.LimitReader(tr, limit+1))
		if readErr != nil {
			return out, fmt.Errorf("%s: %w", f.Name, readErr)
		}
		if int64(len(text)) > limit {
			return out, fmt.Errorf("%s's %s is more than %d bytes", f.Name, below, limit)
		}
		switch {
		case !top:
			out.Files[below] = text
		case base == "pyproject.toml":
			out.Project = text
		default:
			out.Metadata = text
		}
	}
	if out.Metadata == nil {
		return out, fmt.Errorf("%s holds no PKG-INFO at its top", f.Name)
	}
	return out, nil
}
