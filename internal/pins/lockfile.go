// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// File is one file uv.lock names: its name, the URL it is served at, and
// its sha256, in hex.
type File struct {
	Name, URL, SHA256 string
}

// Locked is one release uv.lock holds, with its source release, nil when
// it has none, and its wheels.
type Locked struct {
	Name, Version string
	Sdist         *File
	Wheels        []File
}

// uvFile is a file as uv.lock writes it.
type uvFile struct {
	URL  string `toml:"url"`
	Hash string `toml:"hash"`
}

// ReadLock reads uv.lock's releases from a package index, by their
// normalised names and versions, as lockKey writes them.
func ReadLock(data []byte) (map[string]Locked, error) {
	var l struct {
		Package []struct {
			Name    string            `toml:"name"`
			Version string            `toml:"version"`
			Source  map[string]string `toml:"source"`
			Sdist   *uvFile           `toml:"sdist"`
			Wheels  []uvFile          `toml:"wheels"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(data), &l); err != nil {
		return nil, fmt.Errorf("%s: %w", LockPath, err)
	}
	out := map[string]Locked{}
	for _, p := range l.Package {
		if _, ok := p.Source["registry"]; !ok {
			continue
		}
		got := Locked{Name: Normalize(p.Name), Version: p.Version}
		if p.Sdist != nil {
			f, err := lockFile(*p.Sdist)
			if err != nil {
				return nil, fmt.Errorf("%s: %s %s: %w", LockPath, p.Name, p.Version, err)
			}
			got.Sdist = &f
		}
		for _, w := range p.Wheels {
			f, err := lockFile(w)
			if err != nil {
				return nil, fmt.Errorf("%s: %s %s: %w", LockPath, p.Name, p.Version, err)
			}
			got.Wheels = append(got.Wheels, f)
		}
		out[lockKey(got.Name, got.Version)] = got
	}
	return out, nil
}

// lockKey is how ReadLock keys a release.
func lockKey(name, version string) string { return Normalize(name) + "==" + version }

// sha256Hex is a sha256, as uv.lock writes it.
var sha256Hex = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)

// lockFile reads f, which must be https and carry its sha256.
func lockFile(f uvFile) (File, error) {
	u, err := url.Parse(f.URL)
	if err != nil || u.Scheme != "https" {
		return File{}, fmt.Errorf("%s is no https URL", f.URL)
	}
	m := sha256Hex.FindStringSubmatch(f.Hash)
	if m == nil {
		return File{}, fmt.Errorf("%s has no sha256, but %q", f.URL, f.Hash)
	}
	return File{Name: path.Base(u.Path), URL: f.URL, SHA256: m[1]}, nil
}

// PureWheel reports whether l has a pure wheel, tagged py, none and any,
// which the Containerfile's pip download takes over its source release;
// a release without one the build compiles from its source release.
func (l *Locked) PureWheel() bool {
	for _, w := range l.Wheels {
		py, abi, platform := wheelTags(w.Name)
		if abi == "none" && platform == "any" && strings.HasPrefix(py, "py") {
			return true
		}
	}
	return false
}

// wheelTags returns a wheel's python, abi and platform tags, from its
// file name.
func wheelTags(name string) (python, abi, platform string) {
	parts := strings.Split(strings.TrimSuffix(name, ".whl"), "-")
	if len(parts) < 5 {
		return "", "", ""
	}
	n := len(parts)
	return parts[n-3], parts[n-2], parts[n-1]
}
