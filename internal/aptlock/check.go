// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Arches are the architectures every stage is locked for.
var Arches = []string{"amd64", "arm64"}

// regenerate ends every message that a new lock fixes. A caller's .ci is
// a module of its own, so go runs the command there (go run ./.ci/cmd/...
// from the caller's root names no package of the caller's module), and
// the trailing -C .. points the tool back at the caller's root, the
// directory holding apt.toml.
const regenerate = "run go -C .ci run ./cmd/divbast-apt-lock -C .."

// ErrLayout is the error Check returns, wrapped, for a lock that is not in
// Marshal's layout.
var ErrLayout = errors.New("apt.lock.json is not in the generator's layout: regenerate it")

var debSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Check proves, without the network, that lockBytes is an apt.lock.json
// the generator wrote for cfg: in [Marshal]'s layout, with exactly cfg's
// stages, each stage's inputs equal to its [Config.InputsHash] (which
// covers an overlay script's content), a
// non-empty list for amd64 and for arm64 and no other, each list holding
// every root and nodeps package at its version and every match_installed
// root by name, each package once. It returns every
// problem it finds, each naming the stage and architecture.
func Check(cfg *Config, lockBytes []byte) error {
	lock, err := Unmarshal(lockBytes)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLayout, err)
	}
	if !bytes.Equal(Marshal(lock), lockBytes) {
		return ErrLayout
	}
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format+": "+regenerate, args...))
	}
	if lock.Generator != Generator {
		fail("apt.lock.json was written by %q, not %s", lock.Generator, Generator)
	}
	for i := range cfg.Stages {
		s := &cfg.Stages[i]
		sl, ok := lock.Stages[s.Name]
		if !ok {
			fail("apt.lock.json has no stage %s", s.Name)
			continue
		}
		if sl.Inputs != cfg.InputsHash(s.Name) {
			what := "apt.toml or its base image"
			if s.Overlay != nil {
				what = "apt.toml, its base image or its overlay script"
			}
			fail("stage %s: %s changed since the lock was written", s.Name, what)
		}
		for _, arch := range slices.Sorted(maps.Keys(sl.Arch)) {
			if !slices.Contains(Arches, arch) {
				fail("stage %s: the lock has a %s list, but only %s belong", s.Name, arch, strings.Join(Arches, " and "))
			}
		}
		for _, arch := range Arches {
			debs, ok := sl.Arch[arch]
			switch {
			case !ok:
				fail("stage %s: the lock has no %s list", s.Name, arch)
				continue
			case len(debs) == 0:
				fail("stage %s: the %s list is empty", s.Name, arch)
				continue
			}
			have := map[string]bool{}
			names := map[string]bool{}
			for _, d := range debs {
				have[d.Package] = true
				name, _, _ := strings.Cut(d.Package, "=")
				if names[name] {
					fail("stage %s: %s is in the %s list more than once", s.Name, name, arch)
				}
				names[name] = true
				if !debianPackage.MatchString(d.Package) {
					fail("stage %s: %q in the %s list is not a Debian <name>=<version>", s.Name, d.Package, arch)
				}
				if !debSHA256.MatchString(d.SHA256) {
					fail("stage %s: %s in the %s list has sha256 %q, not 64 hex digits", s.Name, d.Package, arch, d.SHA256)
				}
			}
			for _, p := range s.Packages {
				if !have[p] {
					fail("stage %s: %s, a root in apt.toml, is not in the %s list", s.Name, p, arch)
				}
			}
			for _, p := range s.NoDeps {
				if !have[p] {
					fail("stage %s: %s, a nodeps package in apt.toml, is not in the %s list", s.Name, p, arch)
				}
			}
			// Its version comes from the base image, so only its name is
			// known offline.
			for _, m := range s.MatchInstalled {
				if name, _, _ := strings.Cut(m, ":"); !names[name] {
					fail("stage %s: %s, a match_installed root in apt.toml, is not in the %s list", s.Name, name, arch)
				}
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(lock.Stages)) {
		if cfg.stage(name) == nil {
			fail("apt.lock.json has a stage %s, which apt.toml does not name", name)
		}
	}
	return errors.Join(errs...)
}
