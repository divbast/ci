// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"
)

// killedCode is the exit status of a process ended by SIGKILL, as shells
// and engines write it: what Run returns when it had to kill the program.
const killedCode = 128 + int(syscall.SIGKILL)

// Program is one program whose end ends the run. It leads a process group
// of its own, which holds what it starts too.
type Program struct {
	Name       string         // in Run's error: "<Name> did not stop within <StopBound>"
	Argv, Env  []string       // as Start takes them
	StopSignal syscall.Signal // sent once, at the stop
	StopGroup  bool           // the stop signal goes to the program's group, not to the program alone
	KillGroup  bool           // the SIGKILL at StopBound goes to the group, not to the program alone
	SweepGroup bool           // once the program has ended, SIGKILL what is left of its group

	// StopBound is how long the program has to end after the stop signal.
	// It has to be under the engine's own stop timeout, 10 s by default,
	// since the engine's SIGKILL would leave Run nothing to say.
	StopBound time.Duration

	StopCodes []int // codes that mean 0 when the program ends with one in a stop Run began
}

// Run starts p, with this process's stdout and stderr, and returns once it
// has ended. On the first SIGTERM or SIGINT this process gets, or once ctx
// ends, it sends p its StopSignal, once. It collects the exit status of
// every child of this process meanwhile, the processes passed to it
// because their parent ended first among them.
//
// It returns p's own code, which is its exit status, or 128 plus the
// signal that ended it. In a stop that Run began, one of p's StopCodes
// gives 0 instead. If p has not ended StopBound after the StopSignal, Run
// sends it SIGKILL, and returns 137 and an error saying so. A start that
// fails returns 1 and the error. A p with no StopSignal, or with a
// StopBound of 0 or less, is not started, and returns 1 and an error too.
// Run never starts p again.
func Run(ctx context.Context, p *Program) (exitCode int, err error) {
	if p.StopSignal == 0 {
		return 1, errors.New("supervise: no StopSignal")
	}
	if p.StopBound <= 0 {
		return 1, fmt.Errorf("supervise: StopBound is %s, want more than 0", p.StopBound)
	}
	// Before the start, so no stop that comes after it is missed
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigs)
	BecomeSubreaper()

	pid, status, err := launch(p.Argv, p.Env, os.Stdout, os.Stderr)
	if err != nil {
		return 1, err
	}
	return p.wait(ctx, sigs, pid, status)
}

// wait is Run once p runs as pid: it stops p on the first of sigs, or once
// ctx ends, and returns what Run does once status says how p ended.
func (p *Program) wait(ctx context.Context, sigs <-chan os.Signal, pid int, status <-chan syscall.WaitStatus) (exitCode int, err error) {
	done := ctx.Done()
	stopping := false
	var bound <-chan time.Time // set at the stop
	for {
		select {
		case <-sigs:
		case <-done:
			done = nil
		case ws := <-status:
			p.sweep(pid)
			return p.code(ws, stopping), nil
		case <-bound:
			reap.signal(pid, status, target(pid, p.KillGroup), syscall.SIGKILL)
			<-status
			p.sweep(pid)
			return killedCode, fmt.Errorf("%s did not stop within %s", p.Name, p.StopBound)
		}
		if !stopping {
			stopping = true
			reap.signal(pid, status, target(pid, p.StopGroup), p.StopSignal)
			bound = time.After(p.StopBound)
		}
	}
}

// sweep ends what p left of its group, if p asks for that.
func (p *Program) sweep(pid int) {
	if p.SweepGroup {
		sweep(pid)
	}
}

// target is what kill(2) calls pid's group, or pid alone.
func target(pid int, group bool) int {
	if group {
		return -pid
	}
	return pid
}

// code is Run's code for a p that ended with ws, in a stop Run began when
// stopping is true.
func (p *Program) code(ws syscall.WaitStatus, stopping bool) int {
	var c int
	switch {
	case ws.Exited():
		c = ws.ExitStatus()
	case ws.Signaled():
		c = 128 + int(ws.Signal())
	default:
		c = 1
	}
	if stopping && slices.Contains(p.StopCodes, c) {
		return 0
	}
	return c
}
