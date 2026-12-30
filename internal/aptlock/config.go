// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package aptlock reads a repository's apt.toml, the Debian packages each
// Containerfile stage installs from DHI's apt index, and writes and checks
// apt.lock.json, the exact builds and file hashes those packages resolve
// to on each architecture.
//
// apt.toml is what people and Renovate edit; apt.lock.json is generated
// from it and never edited by hand. [Check] proves, offline, that the lock
// is in the generator's layout and was written for the apt.toml beside it.
package aptlock

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/divbast/ci/internal/cirun"
)

// Config is apt.toml: the Containerfile its stages are built by, the
// index every stage resolves against, and the stages, in the order the
// file lists them.
type Config struct {
	// Containerfile is the path, relative to apt.toml's directory, of the
	// Containerfile that pins the images apt.toml pins:
	// [DefaultContainerfile] unless apt.toml's top-level containerfile key
	// names another.
	Containerfile string  `toml:"containerfile"`
	Index         Index   `toml:"index"`
	Stages        []Stage `toml:"stage"`

	// regenerate is the command that rewrites the lock, which [Check]'s
	// messages end with: [regenerate]'s unless LoadConfig found the
	// repository apt.toml is in.
	regenerate string

	// filled maps each package apt.toml gives as name= to the version
	// [Resolver.Resolve] gave it.
	filled map[string]string
}

// DefaultContainerfile is the Containerfile beside apt.toml, which
// [Config.Containerfile] names when apt.toml does not.
const DefaultContainerfile = "Containerfile"

// Index is apt.toml's [index] table: the apt repository and the snapshot
// of it the lock was resolved against.
type Index struct {
	// URL is the repository's base, as a sources.list entry names it.
	URL string `json:"url" toml:"url"`
	// Suite is the distribution, such as trixie.
	Suite string `json:"suite" toml:"suite"`
	// Date is the day of the InRelease file's Date, as YYYYMMDDhhmmss with
	// the time 000000: the shared Renovate preset moves it once a day, and a
	// new value makes the lock resolve again.
	Date string `json:"date" toml:"date"`
}

// Stage is one [[stage]] table: the packages one Containerfile stage
// installs or downloads.
type Stage struct {
	// Name is the Containerfile stage's name.
	Name string `json:"name" toml:"name"`
	// Image is the stage's FROM, pinned by digest: where apt runs.
	Image string `json:"image" toml:"image"`
	// Kind is install or download.
	Kind string `json:"kind" toml:"kind"`
	// StatusImage is the image whose installed packages count as
	// present, pinned by digest. A download stage must set it.
	StatusImage string `json:"status_image,omitempty" toml:"status_image"`
	// Parent names an earlier stage whose locked packages, and those of
	// its own parent in turn, count as installed under this one.
	Parent string `json:"parent,omitempty" toml:"parent"`
	// Packages are the roots, each name=version, or name= for the newest
	// version both architectures have, which [Resolver.Resolve] fills in.
	Packages []string `json:"packages,omitempty" toml:"packages"`
	// NoDeps are packages fetched without resolving their Depends, each
	// name=version or name=, as in Packages: a download stage's alone,
	// since apt would install their Depends too.
	NoDeps []string `json:"nodeps,omitempty" toml:"nodeps"`
	// MatchInstalled entries are <package>:<installed package>: the root
	// takes the version the base image has installed of the second.
	MatchInstalled []string `json:"match_installed,omitempty" toml:"match_installed"`
	// AllowUnmet entries are <package>:<dependency> pairs whose unmet
	// dependency the stage's apt-get check already allows.
	AllowUnmet []string `json:"allow_unmet,omitempty" toml:"allow_unmet"`
	// Overlay, if set, runs a script whose status.d output counts as
	// installed.
	Overlay *Overlay `json:"overlay,omitempty" toml:"overlay"`
}

// Overlay is a stage's overlay table: a script run in an image, whose
// status.d output counts as installed when resolving the stage.
type Overlay struct {
	// Image is where the script runs, pinned by digest.
	Image string `json:"image" toml:"image"`
	// Script is the script's path in the repository: relative to
	// apt.toml's directory, and inside it.
	Script string `json:"script" toml:"script"`
	// Args are the script's arguments.
	Args []string `json:"args,omitempty" toml:"args"`
	// scriptSum is "sha256:<hex>" of the script's content when
	// [LoadConfig] read it, which [Config.InputsHash] covers.
	scriptSum string
}

// Stage kinds.
const (
	KindInstall  = "install"
	KindDownload = "download"
)

var (
	pinnedImage = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	indexDate   = regexp.MustCompile(`^\d{14}$`)
	// debianPackage is name=version as Debian policy allows each (5.6.1,
	// 5.6.12). The apt-locked snippet's sed relies on it: no quote,
	// backslash or blank can reach a lock line.
	debianPackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+=[A-Za-z0-9.+~:-]+$`)
)

// LoadConfig reads and validates the apt.toml at path, and reads each
// overlay script it names, whose content the stage's inputs cover. It
// refuses keys it does not know, duplicate stage names, an image not
// pinned by digest, a package without =, a parent that is not an
// earlier stage, a containerfile or overlay script that is not a path
// inside apt.toml's directory, and an overlay script it cannot read,
// naming the offending key.
func LoadConfig(path string) (*Config, error) {
	var cfg Config
	md, err := toml.DecodeFile(path, &cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("%s: apt.toml has no key %s", path, strings.Join(keys, ", "))
	}
	if !md.IsDefined("containerfile") {
		cfg.Containerfile = DefaultContainerfile
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := cfg.readScripts(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.regenerate = regenerateIn(filepath.Dir(path))
	return &cfg, nil
}

// regenerateIn returns the command that rewrites the lock in dir, as a
// repository runs it from its .ci checkout: its -C names dir from .ci in
// the nearest directory, dir or above, whose .ci has
// cmd/divbast-apt-lock, such as ../layers/python for a template layer.
// Where none has, it is [regenerate].
func regenerateIn(dir string) string {
	return "run " + cirun.Command("divbast-apt-lock", dir)
}

// readScripts sets each overlay's scriptSum from its script, read from
// dir, and returns every script it cannot read.
func (c *Config) readScripts(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	var errs []error
	for i := range c.Stages {
		ov := c.Stages[i].Overlay
		if ov == nil {
			continue
		}
		b, err := root.ReadFile(ov.Script)
		if err != nil {
			errs = append(errs, fmt.Errorf("stage %q: overlay.script: %s: %w", c.Stages[i].Name, ov.Script, err))
			continue
		}
		ov.scriptSum = sha256Of(b)
	}
	return errors.Join(errs...)
}

// sha256Of returns "sha256:<hex>" of b.
func sha256Of(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// validate checks everything decoding alone does not, and returns every
// problem it finds.
func (c *Config) validate() error {
	var errs []error
	if !filepath.IsLocal(c.Containerfile) {
		errs = append(errs, fmt.Errorf("containerfile: %q is not a path inside apt.toml's directory", c.Containerfile))
	}
	for _, f := range []struct{ key, value string }{{"url", c.Index.URL}, {"suite", c.Index.Suite}, {"date", c.Index.Date}} {
		if f.value == "" {
			errs = append(errs, fmt.Errorf("index.%s: missing", f.key))
		}
	}
	if c.Index.Date != "" && !indexDate.MatchString(c.Index.Date) {
		errs = append(errs, fmt.Errorf("index.date: %q is not YYYYMMDDhhmmss", c.Index.Date))
	}
	if len(c.Stages) == 0 {
		errs = append(errs, errors.New("stage: apt.toml names no stage"))
	}
	seen := map[string]bool{}
	for i := range c.Stages {
		s := &c.Stages[i]
		errs = append(errs, s.validate(i, seen)...)
		if s.Name != "" {
			seen[s.Name] = true
		}
	}
	return errors.Join(errs...)
}

// validate checks the stage at position i, given the names of the stages
// above it.
func (s *Stage) validate(i int, above map[string]bool) []error {
	var errs []error
	where := fmt.Sprintf("stage %q", s.Name)
	if s.Name == "" {
		where = fmt.Sprintf("stage %d", i+1)
		errs = append(errs, fmt.Errorf("%s: name: missing", where))
	}
	fail := func(key, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s: %s", where, key, fmt.Sprintf(format, args...)))
	}
	if above[s.Name] {
		fail("name", "a second stage has this name")
	}
	pinned := func(key, ref string) {
		if !pinnedImage.MatchString(ref) {
			fail(key, "%q has no @sha256: digest of 64 hex digits", ref)
		}
	}
	pinned("image", s.Image)
	switch {
	case s.StatusImage != "":
		pinned("status_image", s.StatusImage)
	case s.Kind == KindDownload:
		fail("status_image", "missing: a download stage needs the image whose installed packages it counts as present")
	}
	if s.Overlay != nil {
		pinned("overlay.image", s.Overlay.Image)
		if s.Overlay.Script == "" {
			fail("overlay.script", "missing")
		}
	}
	switch s.Kind {
	case KindInstall, KindDownload:
	default:
		fail("kind", "%q is neither install nor download", s.Kind)
	}
	if len(s.Packages)+len(s.NoDeps)+len(s.MatchInstalled) == 0 {
		fail("packages", "missing: the stage names no package")
	}
	versioned := func(key string, list []string) {
		for _, p := range list {
			switch name, version, ok := strings.Cut(p, "="); {
			case !ok || name == "":
				fail(key, "%q has no =version", p)
			// An empty version is valid: Resolve fills it in.
			case !debianPackage.MatchString(name + "=" + cmp.Or(version, "0")):
				fail(key, "%q is not a Debian <name>=<version>", p)
			}
		}
	}
	versioned("packages", s.Packages)
	versioned("nodeps", s.NoDeps)
	// A package installed without its Depends would be installed with
	// them by apt, so only a download stage, which fetches files, takes
	// nodeps.
	if len(s.NoDeps) > 0 && s.Kind != KindDownload {
		fail("nodeps", "only a download stage takes nodeps: fetch the package in a download stage of its own")
	}
	pairs := func(key, shape string, list []string) {
		for _, p := range list {
			if a, b, ok := strings.Cut(p, ":"); !ok || a == "" || b == "" {
				fail(key, "%q is not %s", p, shape)
			}
		}
	}
	pairs("match_installed", "<package>:<installed package>", s.MatchInstalled)
	pairs("allow_unmet", "<package>:<dependency>", s.AllowUnmet)
	if s.Parent != "" && !above[s.Parent] {
		fail("parent", "%q is not a stage above this one", s.Parent)
	}
	return errs
}

// tomlToken is a comment or a one-line string of a TOML file.
var tomlToken = regexp.MustCompile(`#[^\n]*|"(?:[^"\\\n]|\\.)*"|'[^'\n]*'`)

// Filled reports whether [Resolver.Resolve] filled in an empty version.
func (c *Config) Filled() bool { return len(c.filled) > 0 }

// FillVersions returns apt.toml's text with each "name=" string as
// "name=version", at the version [Resolver.Resolve] gave the package, and
// every other byte, comments included, as it was.
func (c *Config) FillVersions(text []byte) []byte {
	return tomlToken.ReplaceAllFunc(text, func(tok []byte) []byte {
		if tok[0] == '#' {
			return tok
		}
		quote, value := tok[:1], string(tok[1:len(tok)-1])
		name, empty := strings.CutSuffix(value, "=")
		version, ok := c.filled[name]
		if !empty || !ok {
			return tok
		}
		return slices.Concat(quote, []byte(value+version), quote)
	})
}

// stage returns the stage called name, or nil.
func (c *Config) stage(name string) *Stage {
	for i := range c.Stages {
		if c.Stages[i].Name == name {
			return &c.Stages[i]
		}
	}
	return nil
}

// hashInput is what InputsHash hashes, encoded as JSON: encoding/json
// writes struct fields in declaration order, so the encoding is the same
// however apt.toml orders its keys.
type hashInput struct {
	Index  Index  `json:"index"`
	Stage  Stage  `json:"stage"`
	Parent string `json:"parent_inputs,omitempty"`
	// Script is the overlay script's scriptSum: the script's content
	// changes what the overlay leaves installed.
	Script string `json:"overlay_script,omitempty"`
}

// InputsHash returns "sha256:<hex>" over the canonical encoding of stage's
// table and the index table, or "" when there is no such stage. The order
// of keys and of the package lists does not count; every value does. A
// stage with an overlay also covers its script's content, as
// [LoadConfig] read it. A stage with a parent also covers the parent's
// InputsHash, since its resolution starts from the parent's locked set;
// other stages do not count.
func (c *Config) InputsHash(stage string) string {
	return c.inputsHash(stage, map[string]bool{})
}

func (c *Config) inputsHash(name string, visiting map[string]bool) string {
	s := c.stage(name)
	if s == nil || visiting[name] {
		return ""
	}
	visiting[name] = true
	in := hashInput{Index: c.Index, Stage: *s}
	// The package lists are sets to apt; Overlay.Args keeps its order.
	for _, list := range []*[]string{&in.Stage.Packages, &in.Stage.NoDeps, &in.Stage.MatchInstalled, &in.Stage.AllowUnmet} {
		*list = slices.Sorted(slices.Values(*list))
	}
	if s.Parent != "" {
		in.Parent = c.inputsHash(s.Parent, visiting)
	}
	if s.Overlay != nil {
		in.Script = s.Overlay.scriptSum
	}
	b, err := json.Marshal(in)
	if err != nil {
		// Strings and string slices always encode.
		panic(fmt.Sprintf("aptlock: encoding stage %s: %v", name, err))
	}
	return sha256Of(b)
}
