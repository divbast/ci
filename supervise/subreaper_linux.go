// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import "syscall"

// prSetChildSubreaper is PR_SET_CHILD_SUBREAPER, from linux/prctl.h.
const prSetChildSubreaper = 36

// BecomeSubreaper makes this process the one the processes it starts are
// passed to when their own parent ends first, as they are to PID 1. In a
// container's PID 1 that changes nothing. Run as PID 1's child instead,
// under an engine's --init, the orphans come here, where the reaper
// collects them, rather than to an init that may not.
func BecomeSubreaper() {
	// It fails only on a kernel before 3.4, where orphans go to PID 1
	// as before
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0)
}
