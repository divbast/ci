// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package supervise starts the processes a container's PID 1 runs, and
// collects the exit status of every process that ends in the container:
// those it started, and the orphans passed to it because their own parent
// ended first.
//
// A process can have only one reaper: two goroutines calling Wait4(-1)
// would each collect the other's children. So a program that uses this
// package starts every process through it, never through os/exec, whose
// Wait would race the reaper for the status.
package supervise
