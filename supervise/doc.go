// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package supervise starts the processes a container's PID 1 runs, and
// collects the exit status of every process that ends in the container:
// those it started, and the orphans passed to it because their own parent
// ended first.
//
// Run runs one program, whose end ends the run. A Supervisor keeps several
// running, restarts them one by one with Restart or on a schedule with
// RestartEvery, and runs one-off programs beside them with Exec. Start
// starts one process, and leaves what to do at its end to the caller.
//
// A process can have only one reaper: two goroutines calling Wait4(-1)
// would each collect the other's children. So a program that uses this
// package starts every process through it, never through os/exec, whose
// Wait would race the reaper for the status. The reaper starts with the
// first call of Start, Run, Exec or a Supervisor's Run, and the rule with
// it: before that a program may use os/exec, for a process it has waited
// for by then, and orphans are collected only from then on.
//
// PID 1 gets the orphans by itself. Where the program may run as PID 1's
// child instead, BecomeSubreaper has them passed to it: Run calls it, and
// a caller of Start or of a Supervisor calls it itself.
package supervise
