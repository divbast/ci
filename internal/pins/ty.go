// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"fmt"
	"regexp"
)

// TyPath is ty's configuration, by its path in the repository. Its
// python-version is the Python ty checks the app's own code against,
// which is the image's.
const TyPath = "ty.toml"

// tyPython is ty.toml's python-version line.
var tyPython = regexp.MustCompile(`(?m)^python-version = "[^"\n]*"$`)

// TyConfig returns toml, ty.toml's contents, with its python-version set
// to python, the image's major.minor, and nothing else changed. toml must
// set python-version once, on a line of its own.
func TyConfig(toml []byte, python string) ([]byte, error) {
	if n := len(tyPython.FindAllIndex(toml, -1)); n != 1 {
		return nil, fmt.Errorf("%s sets python-version %d times, not once, as python-version = \"3.<minor>\" on a line of its own", TyPath, n)
	}
	return tyPython.ReplaceAllLiteral(toml, []byte(`python-version = "`+python+`"`)), nil
}
