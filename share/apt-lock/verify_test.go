// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlocked

import (
	"strings"
	"testing"

	"github.com/divbast/ci/internal/verify"
)

// TestReadmeExamplePassesVerify checks that the Containerfile lines
// README.md tells callers to use pass divbast-verify-images, which
// app-check.yml runs on the Containerfile before it builds: the COPY from
// the named build context ci's builds pass is read as that context, not
// as an image to pin.
func TestReadmeExamplePassesVerify(t *testing.T) {
	t.Parallel()
	example := readmeExample(t)
	if !strings.Contains(example, "COPY --from="+verify.CIContext+" ") {
		t.Fatalf("README.md's example copies apt-locked from no %s:\n%s", verify.CIContext, example)
	}
	if _, err := verify.Refs(strings.NewReader(example)); err != nil {
		t.Errorf("divbast-verify-images refuses README.md's example: %v\n%s", err, example)
	}
}
