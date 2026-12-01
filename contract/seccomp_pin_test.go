// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package contract

import (
	"regexp"
	"testing"
)

// TestDockerDefaultSeccompPin holds the pin to the shape Renovate's
// manager reads and cmd/divbast-seccomp-default fetches by: a seccomp/
// tag of moby/profiles, and the full commit it names.
func TestDockerDefaultSeccompPin(t *testing.T) {
	t.Parallel()
	if !regexp.MustCompile(`^seccomp/v\d+\.\d+\.\d+$`).MatchString(DockerDefaultSeccompTag) {
		t.Errorf("DockerDefaultSeccompTag = %q, want seccomp/vX.Y.Z", DockerDefaultSeccompTag)
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(DockerDefaultSeccompCommit) {
		t.Errorf("DockerDefaultSeccompCommit = %q, want a full commit", DockerDefaultSeccompCommit)
	}
}
