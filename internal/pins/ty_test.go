// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"strings"
	"testing"
)

// TestTyConfig checks ty.toml's python-version is set to the image's
// Python, and nothing else in it changes, so a new DHI Python minor moves
// the Python ty checks the app's code against with it.
func TestTyConfig(t *testing.T) {
	t.Parallel()
	const toml = "# ty, for the app's own code.\n[environment]\npython-version = \"3.15\"\n\n[terminal]\nerror-on-warning = true\n"
	got, err := TyConfig([]byte(toml), "3.16")
	if want := strings.Replace(toml, `"3.15"`, `"3.16"`, 1); err != nil || string(got) != want {
		t.Errorf("TyConfig(3.16) = %q, %v; want %q", got, err, want)
	}
	if got, err = TyConfig([]byte(toml), "3.15"); err != nil || string(got) != toml {
		t.Errorf("TyConfig(3.15) = %q, %v; want it unchanged", got, err)
	}
	for name, bad := range map[string]string{
		"none":     "[environment]\n",
		"twice":    "python-version = \"3.15\"\npython-version = \"3.15\"\n",
		"indented": "  python-version = \"3.15\"\n",
	} {
		if _, err := TyConfig([]byte(bad), "3.16"); err == nil || !strings.Contains(err.Error(), "python-version") {
			t.Errorf("TyConfig(%s) = %v, want an error naming python-version", name, err)
		}
	}
}

// TestRuffConfig checks ruff.toml's target-version is set to the image's
// Python, as ruff names it, and nothing else in it changes, so ruff and
// ty read the build's own code as one Python.
func TestRuffConfig(t *testing.T) {
	t.Parallel()
	const toml = "# ruff\ntarget-version = \"py315\"\nline-length = 120\n"
	got, err := RuffConfig([]byte(toml), "3.16")
	if want := strings.Replace(toml, `"py315"`, `"py316"`, 1); err != nil || string(got) != want {
		t.Errorf("RuffConfig(3.16) = %q, %v; want %q", got, err, want)
	}
	for name, bad := range map[string]string{
		"none":  "line-length = 120\n",
		"twice": "target-version = \"py315\"\ntarget-version = \"py315\"\n",
	} {
		if _, err := RuffConfig([]byte(bad), "3.16"); err == nil || !strings.Contains(err.Error(), "target-version") {
			t.Errorf("RuffConfig(%s) = %v, want an error naming target-version", name, err)
		}
	}
}
