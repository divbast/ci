// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlocked

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// hadolintIgnore is the line that must stand directly above the COPY
// from divbast-ci: hadolint takes divbast-ci, a named build context, for a
// stage alias the Containerfile never defines (DL3022).
const hadolintIgnore = "# hadolint ignore=DL3022"

// readmeExample returns the dockerfile block of README.md's apt-locked
// section, which callers copy.
func readmeExample(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(b), "\n### apt-locked\n")
	if !ok {
		t.Fatal("README.md has no apt-locked section")
	}
	_, block, ok := strings.Cut(section, "```dockerfile\n")
	if !ok {
		t.Fatal("README.md's apt-locked section has no dockerfile block")
	}
	block, _, ok = strings.Cut(block, "```\n")
	if !ok {
		t.Fatal("README.md's apt-locked dockerfile block does not end")
	}
	return block
}

// hadolint runs ci's hadolint over a Containerfile holding body and
// returns its output and whether it passed.
func hadolint(t *testing.T, body string) (string, bool) {
	t.Helper()
	if _, err := exec.LookPath("hadolint"); err != nil {
		t.Fatal("hadolint is not on PATH: run these tests through `just ci`, which runs them with ci's toolchain")
	}
	file := filepath.Join(t.TempDir(), "Containerfile")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "hadolint", file).CombinedOutput() //nolint:gosec // G204: the test's own file
	return string(out), err == nil
}

// TestReadmeExamplePassesHadolint checks that the Containerfile lines
// README.md tells callers to use pass app-lint's hadolint, and that they
// pass only because of the per-line ignore above the COPY from divbast-ci.
func TestReadmeExamplePassesHadolint(t *testing.T) {
	t.Parallel()
	example := readmeExample(t)
	if !strings.Contains(example, hadolintIgnore+"\nCOPY --from=divbast-ci share/apt-lock/apt-locked /usr/local/bin/\n") {
		t.Fatalf("README.md's example does not put %q directly above the COPY from divbast-ci:\n%s", hadolintIgnore, example)
	}
	if out, ok := hadolint(t, example); !ok {
		t.Errorf("hadolint fails README.md's example:\n%s\n%s", out, example)
	}
	without := strings.Replace(example, hadolintIgnore+"\n", "", 1)
	if out, ok := hadolint(t, without); ok || !strings.Contains(out, "DL3022") {
		t.Errorf("hadolint passes the example without the ignore, or not for DL3022:\n%s", out)
	}
}

// TestSnippetHeaderShowsTheIgnore checks that apt-locked's own header,
// the other place a caller reads how to copy it, shows the same ignore.
func TestSnippetHeaderShowsTheIgnore(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("apt-locked")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "#   "+hadolintIgnore+"\n#   COPY --from=divbast-ci share/apt-lock/apt-locked /usr/local/bin/\n") {
		t.Errorf("apt-locked's header does not put %q directly above the COPY from divbast-ci", hadolintIgnore)
	}
}
