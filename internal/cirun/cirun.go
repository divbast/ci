// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package cirun names a ci command as a repository runs it from its .ci
// checkout, for the messages and generated headers that tell a person
// what to run.
package cirun

import (
	"os"
	"path/filepath"
)

// Command returns go -C .ci run ./cmd/<tool> -C <dir>, with dir as seen
// from .ci in the nearest directory, dir or above, whose .ci has
// cmd/<tool>, such as ../layers/python for a template layer. Where none
// has, as in a repository whose .ci is not checked out yet, the -C is ..,
// the repository's root.
func Command(tool, dir string) string {
	command := "go -C .ci run ./cmd/" + tool + " -C "
	abs, err := filepath.Abs(dir)
	if err != nil {
		return command + ".."
	}
	for d := abs; ; d = filepath.Dir(d) {
		ci := filepath.Join(d, ".ci")
		if fi, statErr := os.Stat(filepath.Join(ci, "cmd", tool)); statErr == nil && fi.IsDir() {
			if rel, relErr := filepath.Rel(ci, abs); relErr == nil {
				return command + filepath.ToSlash(rel)
			}
			return command + ".."
		}
		if filepath.Dir(d) == d {
			return command + ".."
		}
	}
}
