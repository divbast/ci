// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// SourcesPath is where the app's Python requirements come from, by its
// path in the repository.
const SourcesPath = "python/sources.toml"

// Sources is python/sources.toml: what the image's Python packages are
// resolved from.
type Sources struct {
	// Requirements are the URLs of upstream's own requirements files, each
	// https, at a full commit, with the Containerfile's ARGs as ${NAME}.
	Requirements []string `toml:"requirements"`
	// Extra are the requirements the app adds to upstream's, each with the
	// reason it is there.
	Extra []Extra `toml:"extra"`
	// LeaveOut are the packages upstream's requirements name that the
	// image does not install, each with the reason.
	LeaveOut []Named `toml:"leave_out"`
	// Drop are the packages a package of the set requires but never
	// imports, which the image does not install, each with the reason. uv
	// never resolves them: pyproject.toml overrides each with a marker no
	// platform meets.
	Drop []Named `toml:"drop"`
	// Build are the build backends the source releases need, which never
	// ship: the dependency group build.
	Build []string `toml:"build"`
	// Vendored are the releases that replace the copies of packages the
	// app carries in its own source, each a requirement: the dependency
	// group vendored, which the build installs over those copies, never
	// into the venv. Optional: with none there is no group.
	Vendored []string `toml:"vendored"`
	// Licences is [licences]: what the licences the tool writes, when the
	// repository has build/licences.json, take in beside the venv's.
	// Optional.
	Licences LicencesConfig `toml:"licences"`
	// Checksums are the [[checksum]] entries: each fills an empty checksum
	// ARG from the file at its URL, or from the publisher's checksum file
	// its sums names. Optional.
	Checksums []Checksum `toml:"checksum"`
	// ImagePair is [image_pair]: the ARG IMAGE_PAIR, which names the
	// versions of both apps of a paired image. Optional.
	ImagePair *ImagePair `toml:"image_pair"`
	// Alone are the packages whose source release asks, in its
	// [build-system], for a backend at a version no other build takes,
	// each with the reason: each builds in a venv of its own, build's
	// backends with those it pins with == over them, the dependency group
	// build-<name>. Optional.
	Alone []Named `toml:"alone"`
	// Wheels are the packages the image takes PyPI's compiled wheels of,
	// one for each architecture, rather than building their source
	// releases, each with the reason. Optional: the key, even empty,
	// selects the PYTHON_FROM_SOURCE model, FromSource.
	Wheels []Named `toml:"wheels"`
	// FromSource is set when the wheels key is there: the image builds
	// every package with C or Rust code from its source release, but
	// those wheels names, and the Containerfile's ARG PYTHON_FROM_SOURCE
	// names them. Without it, the pure-wheel rule holds: the build takes
	// each package's pure wheel, and compiles one with none.
	FromSource bool `toml:"-"`
	// Ranged are the [[ranged]] entries: each package the project
	// requires in the one version range the file at its URL asks of it.
	// Optional.
	Ranged []Ranged `toml:"ranged"`
	// Tagged are the [[tagged]] entries: each package the image builds
	// from its repository's tag. Optional.
	Tagged []Tagged `toml:"tagged"`
}

// Ranged is a [[ranged]] entry: a package upstream installs beside its
// requirements, the URL, with the Containerfile's ARGs as ${NAME}, of the
// file that asks one version range of it, such as upstream's Dockerfile,
// and why. The project requires the package in that range.
type Ranged struct {
	Name   string `toml:"name"`
	URL    string `toml:"url"`
	Reason string `toml:"reason"`
}

// Tagged is a [[tagged]] entry: a package the image builds from a tag of
// its GitHub repository, owner/name, whose version and commit the
// Containerfile's ARGs version_arg and commit_arg hold; range_url, with
// the Containerfile's ARGs as ${NAME}, is the file that asks one version
// range of it, which the version must meet and Renovate's proposals of
// the repository's tags are held to. Its pyproject.toml, at that commit,
// gives what the project requires beside upstream's, and the backends its
// [build-system] pins with ==, the group build-<name>, whose comment in
// pyproject.toml is Reason.
type Tagged struct {
	Name       string `toml:"name"`
	Repository string `toml:"repository"`
	VersionArg string `toml:"version_arg"`
	CommitArg  string `toml:"commit_arg"`
	RangeURL   string `toml:"range_url"`
	Reason     string `toml:"reason"`
}

// Checksum is a [[checksum]] entry: the Containerfile's checksum ARG, and
// the URL, with the Containerfile's ARGs as ${NAME}, of the file the build
// is held to. Where the publisher gives no checksum of its own, the ARG is
// that file's sha256, downloaded and summed. Where it does, Sums is the
// https URL, written the same way, of the publisher's checksum file for
// that one file, not a list of several, since only its first field is read, and
// the ARG is the sha256 or sha512 that file gives: the file itself is
// never downloaded.
type Checksum struct {
	Arg  string `toml:"arg"`
	URL  string `toml:"url"`
	Sums string `toml:"sums"`
}

// ImagePair is [image_pair]: the names of the ARGs holding the two
// versions, and the text between them in the ARG IMAGE_PAIR.
type ImagePair struct {
	Version string `toml:"version"`
	Commit  string `toml:"commit"`
	Join    string `toml:"join"`
}

// LicencesConfig is python/sources.toml's [licences].
type LicencesConfig struct {
	// Frozen is the URL, with the Containerfile's ARGs as ${NAME}, of the
	// pyproject.toml whose [project] dependencies, each name == version,
	// are the packages the app freezes into a bundle of its own: their
	// licences join the label, and go to sbom/frozen.json. It needs
	// build/licences.json.
	Frozen string `toml:"frozen"`
}

// Extra is one requirement the app adds, and why.
type Extra struct {
	Requirement string `toml:"requirement"`
	Reason      string `toml:"reason"`
}

// Named is one package, by its name, and why it is listed.
type Named struct {
	Name   string `toml:"name"`
	Reason string `toml:"reason"`
}

// packageName is a package's name, as a requirement starts with it.
var packageName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// repositoryName is a GitHub repository, as owner/name.
var repositoryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)

// argName is the name of a Containerfile's ARG.
var argName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// requiredKeys are sources.toml's keys that must be there, and optionalKeys
// those that may be left out.
var (
	requiredKeys = []string{"requirements", "extra", "leave_out", "drop", "build"}
	optionalKeys = []string{"vendored", "licences", "checksum", "image_pair", "alone", "wheels", "ranged", "tagged"}
	// sourcesKeys are every key it holds, in the order an error names them.
	sourcesKeys = slices.Concat(requiredKeys, optionalKeys)
)

// ParseSources reads python/sources.toml. A key it does not know, a
// missing base list, or an extra, a leave_out, a drop, an alone, a
// wheels, a ranged or a tagged entry with no reason, or a field of one
// left out, is an error, since a typo would otherwise
// drop, keep or build a requirement another way without a word.
func ParseSources(data []byte) (Sources, error) {
	var s Sources
	md, err := toml.Decode(string(data), &s)
	if err != nil {
		return Sources{}, fmt.Errorf("%s: %w", SourcesPath, err)
	}
	var errs []error
	if keys := md.Undecoded(); len(keys) > 0 {
		names := make([]string, 0, len(keys))
		for _, k := range keys {
			names = append(names, k.String())
		}
		errs = append(errs, fmt.Errorf("%s: unknown key(s) %s: it holds %s alone", SourcesPath, strings.Join(names, ", "), strings.Join(sourcesKeys, ", ")))
	}
	for _, key := range requiredKeys {
		if !md.IsDefined(key) {
			errs = append(errs, fmt.Errorf("%s: no %s: write %s = [] when there is none", SourcesPath, key, key))
		}
	}
	for i, e := range s.Extra {
		if strings.TrimSpace(e.Requirement) == "" || strings.TrimSpace(e.Reason) == "" {
			errs = append(errs, fmt.Errorf("%s: extra %d needs both a requirement and the reason it is there", SourcesPath, i+1))
		}
	}
	for _, list := range []struct {
		key   string
		named []Named
	}{{"leave_out", s.LeaveOut}, {"drop", s.Drop}, {"alone", s.Alone}, {"wheels", s.Wheels}} {
		for i, n := range list.named {
			if !packageName.MatchString(n.Name) || strings.TrimSpace(n.Reason) == "" {
				errs = append(errs, fmt.Errorf("%s: %s %d needs both a package's name and the reason it is there", SourcesPath, list.key, i+1))
			}
		}
	}
	for i, r := range s.Ranged {
		if !packageName.MatchString(r.Name) || strings.TrimSpace(r.URL) == "" || strings.TrimSpace(r.Reason) == "" {
			errs = append(errs, fmt.Errorf("%s: ranged %d needs a package's name, the url of the file that asks its range, and the reason it is there", SourcesPath, i+1))
		}
	}
	for i, t := range s.Tagged {
		if !packageName.MatchString(t.Name) || !repositoryName.MatchString(t.Repository) || !argName.MatchString(t.VersionArg) ||
			!argName.MatchString(t.CommitArg) || strings.TrimSpace(t.RangeURL) == "" || strings.TrimSpace(t.Reason) == "" {
			errs = append(errs, fmt.Errorf("%s: tagged %d needs a package's name, its GitHub repository as owner/name, "+
				"the ARGs of its version and commit, the range_url of the file that asks its range, and the reason it is there", SourcesPath, i+1))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return Sources{}, err
	}
	s.FromSource = md.IsDefined("wheels")
	return s, nil
}
