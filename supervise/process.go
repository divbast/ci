// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Process is a process Start started, and the process group it leads.
type Process struct {
	pid    int
	status <-chan syscall.WaitStatus // the reaper's, read once, by Start's goroutine
	done   chan struct{}
	ws     syscall.WaitStatus // set before done is closed
}

// Pid is the process's PID, which is also its process group's ID.
func (p *Process) Pid() int { return p.pid }

// Done is closed once the process has ended and been collected, and what
// is left of its process group has been sent SIGKILL.
func (p *Process) Done() <-chan struct{} { return p.done }

// Status is how the process ended. It waits for Done.
func (p *Process) Status() syscall.WaitStatus {
	<-p.done
	return p.ws
}

// Signal sends sig to the process's whole group, unless the process has
// been collected already: what is left of the group then gets SIGKILL,
// and needs nothing more.
func (p *Process) Signal(sig syscall.Signal) {
	reap.signal(p.pid, p.status, -p.pid, sig)
}

// Start starts argv in a process group of its own, so that a signal from a
// terminal reaches PID 1 alone and Signal reaches everything the process
// starts. argv[0] is the program's path, which is not looked up in PATH.
// The process's environment is env and nothing else, or PID 1's own when
// env is nil. Its stdin is /dev/null, and its stdout and stderr are the
// files given, or /dev/null for nil.
//
// When the process ends, whether by itself, by a crash or by a signal,
// what is left of its group is sent SIGKILL, so nothing it started runs on
// without it.
func Start(argv, env []string, stdout, stderr *os.File) (*Process, error) {
	pid, status, err := launch(argv, env, stdout, stderr)
	if err != nil {
		return nil, err
	}
	p := &Process{pid: pid, status: status, done: make(chan struct{})}
	go p.end()
	return p, nil
}

// launch starts argv as Start says, and claims it from the reaper: status
// receives its exit status.
func launch(argv, env []string, stdout, stderr *os.File) (pid int, status <-chan syscall.WaitStatus, err error) {
	op, status, err := reap.start(func() (*os.Process, error) { return startGroup(argv, env, "", stdout, stderr) })
	if err != nil {
		return 0, nil, err
	}
	pid = op.Pid
	// The reaper, not os.Process, collects it
	_ = op.Release()
	return pid, status, nil
}

// startGroup starts argv as Start says, in the folder dir, or PID 1's own
// when dir is empty, for a caller that claims it from the reaper.
func startGroup(argv, env []string, dir string, stdout, stderr *os.File) (*os.Process, error) {
	if len(argv) == 0 {
		return nil, errors.New("supervise: no command")
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	defer func() { _ = null.Close() }()
	if stdout == nil {
		stdout = null
	}
	if stderr == nil {
		stderr = null
	}
	p, err := os.StartProcess(argv[0], argv, &os.ProcAttr{
		Dir:   dir,
		Env:   env,
		Files: []*os.File{null, stdout, stderr},
		Sys:   &syscall.SysProcAttr{Setpgid: true},
	})
	if err != nil && dir != "" {
		// The kernel's error for a missing folder is the one for a missing
		// program, and os names the program alone
		return nil, fmt.Errorf("in the folder %s: %w", dir, err)
	}
	return p, err
}

// end waits for the reaper to collect the process, and ends its group.
func (p *Process) end() {
	p.ws = <-p.status
	sweep(p.pid)
	close(p.done)
}

// sweep sends SIGKILL to what is left of the group pid led, once pid has
// been collected.
func sweep(pid int) {
	// While a member of the group is left, the kernel gives no process its
	// ID. With none left, the ID is very unlikely to name another group
	// already: the kernel hands out PIDs in rising order, so it would have
	// to come round to this one in the moment since the collection
	_ = syscall.Kill(-pid, syscall.SIGKILL) // ESRCH: nothing was left
}
