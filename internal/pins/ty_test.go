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
