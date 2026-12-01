// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package contract

// DockerDefaultSeccompTag and DockerDefaultSeccompCommit pin Docker's
// default seccomp profile: seccomp/default.json in moby/profiles at that
// tag, and the commit it names. seccomp/docker-default.json, beside this
// file, is that file byte for byte; cmd/divbast-seccomp-default writes it
// from the commit, and Renovate moves both and runs it. Keep the two
// constants together and in this order: Renovate reads them as one.
const (
	DockerDefaultSeccompTag    = "seccomp/v0.3.0"
	DockerDefaultSeccompCommit = "4b8214fc4971e06172938a1f1554ccff6647ee80"
)
