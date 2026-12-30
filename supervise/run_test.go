// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// The tests that signal this process do not run in parallel: every Run in
// it would catch the signal. Those that do run once all of these are over.

// The programs the tests run, one for each way in use to stop one. Their
// StopBound is below waitFor, so a stop that goes wrong ends in Run's own
// SIGKILL.

// stopsAlone gets each signal alone.
func stopsAlone() Program {
	return Program{
		Name: "alone", StopSignal: syscall.SIGTERM,
		StopBound: waitFor / 2, StopCodes: []int{143, 130},
	}
}

// killsGroup gets the stop signal alone, and SIGKILL with its group.
func killsGroup() Program {
	p := stopsAlone()
	p.Name, p.KillGroup = "kills group", true
	return p
}

// stopsGroup gets each signal with its group, and leaves none of it.
func stopsGroup() Program {
	return Program{
		Name: "stops group", StopSignal: syscall.SIGINT, StopGroup: true, KillGroup: true, SweepGroup: true,
		StopBound: waitFor / 2, StopCodes: []int{0, 156},
	}
}

// result is what Run returned.
type result struct {
	code int
	err  error
}

// run calls Run on a goroutine of its own, for p as a fake in mode, with a
// folder of the test's own.
func run(ctx context.Context, t *testing.T, p Program, mode string) (done <-chan result, dir string) { //nolint:gocritic // hugeParam: a copy, which each call changes
	t.Helper()
	dir = t.TempDir()
	p.Argv, p.Env = fakeArgv(mode), fakeEnv(dir)
	c := make(chan result, 1)
	go func() {
		code, err := Run(ctx, &p)
		c <- result{code, err}
	}()
	return c, dir
}

// finish waits for Run to return code, and an error that reads wantErr, or
// none when that is empty.
func finish(t *testing.T, done <-chan result, code int, wantErr string) {
	t.Helper()
	select {
	case r := <-done:
		got := ""
		if r.err != nil {
			got = r.err.Error()
		}
		if r.code != code || got != wantErr {
			t.Errorf("Run() = %d, %v, want %d and the error %q", r.code, r.err, code, wantErr)
		}
	case <-time.After(waitFor):
		t.Fatal("Run did not return")
	}
}

// signalPID1 sends sig to this process, which stands for a container's
// PID 1: Run, which has registered for it, catches it.
func signalPID1(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), sig); err != nil {
		t.Fatal(err)
	}
}

// wakeUp sends wake to the fake pid.
func wakeUp(t *testing.T, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, wake); err != nil {
		t.Fatalf("the fake %d has ended: %v", pid, err)
	}
}

// wantFile checks what a fake wrote to dir's file name.
func wantFile(t *testing.T, dir, name, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: a file in the test's own temporary folder
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("the fake's %s is %q, want %q", name, got, want)
	}
}

// killAtEnd ends pid with the test, for a Run that failed to.
func killAtEnd(t *testing.T, pid int) {
	t.Helper()
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
}

// TestStopIsZero: a stop, as SIGTERM, as SIGINT or as the end of ctx,
// which the program ends with one of its StopCodes, or by dying of a
// signal that gives one, is a clean stop, and Run returns 0.
func TestStopIsZero(t *testing.T) { //nolint:paralleltest // signals this process, which every Run in it would catch
	for _, tt := range []struct { //nolint:paralleltest // each case signals this process, as the test does
		p    Program
		mode string
	}{
		{stopsAlone(), "stop"},
		{stopsAlone(), "default"},
		{killsGroup(), "stop"},
		{killsGroup(), "default"},
		{stopsGroup(), "stop"},
	} {
		for _, stop := range []string{"SIGTERM", "SIGINT", "ctx"} {
			t.Run(tt.p.Name+", "+tt.mode+", "+stop, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done, dir := run(ctx, t, tt.p, tt.mode)
				childPID(t, dir, "ready")
				switch stop {
				case "SIGTERM":
					signalPID1(t, syscall.SIGTERM)
				case "SIGINT":
					signalPID1(t, syscall.SIGINT)
				case "ctx":
					cancel()
				}
				finish(t, done, 0, "")
			})
		}
	}
}

// TestForwardsStop: whichever stop PID 1 gets, the program gets its
// StopSignal, and not the signal PID 1 got.
func TestForwardsStop(t *testing.T) { //nolint:paralleltest // signals this process, which every Run in it would catch
	for _, p := range []Program{stopsAlone(), killsGroup()} { //nolint:paralleltest // each case signals this process, as the test does
		for _, stop := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
			t.Run(p.Name+", "+stop.String(), func(t *testing.T) {
				done, dir := run(t.Context(), t, p, "stop")
				childPID(t, dir, "ready")
				signalPID1(t, stop)
				finish(t, done, 0, "")
				wantFile(t, dir, "signal", p.StopSignal.String())
			})
		}
	}
}

// TestStopGoesToGroup: the stop signal reaches what the program started
// too with StopGroup, and the program alone without it. The child records
// the first signal it gets, which without StopGroup is the test's own, sent
// once the program has its stop signal.
func TestStopGoesToGroup(t *testing.T) { //nolint:paralleltest // signals this process, which every Run in it would catch
	for _, p := range []Program{stopsAlone(), killsGroup(), stopsGroup()} { //nolint:paralleltest // each case signals this process, as the test does
		t.Run(p.Name, func(t *testing.T) {
			done, dir := run(t.Context(), t, p, "group")
			child := childPID(t, dir, "ready")
			killAtEnd(t, child)
			signalPID1(t, syscall.SIGTERM)
			childPID(t, dir, "stopped")
			want := p.StopSignal
			if !p.StopGroup {
				want = wake
				wakeUp(t, child)
			}
			finish(t, done, 0, "")
			wantFile(t, dir, "signal", want.String())
		})
	}
}

// TestStopBeforeReady: a stop that comes as soon as the program runs,
// before it has handlers of its own, still ends as a stop, since Run
// listens before it starts the program. With SIGINT ignored here until Run
// listens, a program started too early would start with it ignored, which
// the fake refuses.
func TestStopBeforeReady(t *testing.T) { //nolint:paralleltest // signals this process, which every Run in it would catch
	for _, p := range []Program{stopsAlone(), killsGroup()} { //nolint:paralleltest // each case signals this process, as the test does
		t.Run(p.Name, func(t *testing.T) {
			signal.Ignore(syscall.SIGINT)
			defer signal.Reset(syscall.SIGINT)
			done, dir := run(t.Context(), t, p, "default")
			childPID(t, dir, "ready")
			signalPID1(t, syscall.SIGTERM)
			finish(t, done, 0, "")
		})
	}
}

// TestSecondStopIgnored: a second stop, of either kind, sends the program
// nothing more. On a slow machine Run may have returned before the second
// stop is sent, which would then end this process, so the test listens for
// the stops too, until all three have come.
func TestSecondStopIgnored(t *testing.T) { //nolint:paralleltest // signals this process, which every Run in it would catch
	for _, p := range []Program{stopsAlone(), killsGroup(), stopsGroup()} { //nolint:paralleltest // each case signals this process, as the test does
		t.Run(p.Name, func(t *testing.T) {
			stops := make(chan os.Signal, 3)
			signal.Notify(stops, syscall.SIGTERM, syscall.SIGINT)
			defer signal.Stop(stops)
			done, dir := run(t.Context(), t, p, "count")
			childPID(t, dir, "ready")
			signalPID1(t, syscall.SIGTERM)
			childPID(t, dir, "first")
			signalPID1(t, syscall.SIGTERM)
			signalPID1(t, syscall.SIGINT)
			for range 3 {
				select {
				case <-stops:
				case <-time.After(waitFor):
					t.Fatal("a stop never came")
				}
			}
			finish(t, done, 0, "")
			wantFile(t, dir, "signals", p.StopSignal.String())
		})
	}
}

// TestOwnExitPassesCode: a program that exits by itself passes its code on.
func TestOwnExitPassesCode(t *testing.T) {
	t.Parallel()
	for _, p := range []Program{stopsAlone(), killsGroup(), stopsGroup()} {
		for mode, code := range map[string]int{"exit0": 0, "exit3": 3} {
			t.Run(p.Name+", "+mode, func(t *testing.T) {
				t.Parallel()
				done, _ := run(t.Context(), t, p, mode)
				finish(t, done, code, "")
			})
		}
	}
}

// TestRunFails: what cannot be run returns 1 and an error.
func TestRunFails(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing")
	for _, tt := range []struct {
		name    string
		argv    []string
		sig     syscall.Signal
		bound   time.Duration
		wantErr string
	}{
		{"no command", nil, syscall.SIGTERM, waitFor, "supervise: no command"},
		{"no such file", []string{missing}, syscall.SIGTERM, waitFor, "fork/exec " + missing + ": no such file or directory"},
		{"no stop signal", fakeArgv("exit0"), 0, waitFor, "supervise: no StopSignal"},
		{"no bound", fakeArgv("exit0"), syscall.SIGTERM, 0, "supervise: StopBound is 0s, want more than 0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, err := Run(t.Context(), &Program{Argv: tt.argv, Env: fakeEnv(""), StopSignal: tt.sig, StopBound: tt.bound})
			if code != 1 || err == nil || err.Error() != tt.wantErr {
				t.Errorf("Run() = %d, %v, want 1 and the error %q", code, err, tt.wantErr)
			}
		})
	}
}

// TestStopBound: a program that has not ended StopBound after the stop
// signal is killed, and Run says so, with 137.
func TestStopBound(t *testing.T) { //nolint:paralleltest // signals this process, which every Run in it would catch
	for _, p := range []Program{stopsAlone(), killsGroup(), stopsGroup()} { //nolint:paralleltest // each case signals this process, as the test does
		t.Run(p.Name, func(t *testing.T) {
			p.StopBound = 300 * time.Millisecond
			done, dir := run(t.Context(), t, p, "deaf")
			pid := childPID(t, dir, "ready")
			killAtEnd(t, pid)
			at := time.Now()
			signalPID1(t, syscall.SIGTERM)
			finish(t, done, 137, p.Name+" did not stop within 300ms")
			if took := time.Since(at); took < p.StopBound {
				t.Errorf("Run returned %v after the stop, before the bound of %v", took, p.StopBound)
			}
			// Run has waited for its end, so it has been collected too
			if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
				t.Errorf("the program %d is still there: %v", pid, err)
			}
		})
	}
}

// TestStopBoundKillsGroup: the SIGKILL at the bound reaches what the
// program started too with KillGroup, and the program alone without it: the
// child then still answers the test.
func TestStopBoundKillsGroup(t *testing.T) { //nolint:paralleltest // signals this process, which every Run in it would catch
	for _, p := range []Program{stopsAlone(), killsGroup(), stopsGroup()} { //nolint:paralleltest // each case signals this process, as the test does
		t.Run(p.Name, func(t *testing.T) {
			p.StopBound = 300 * time.Millisecond
			p.SweepGroup = false // which would kill the child too
			done, dir := run(t.Context(), t, p, "deaf-parent")
			child := childPID(t, dir, "ready")
			killAtEnd(t, child)
			signalPID1(t, syscall.SIGTERM)
			finish(t, done, 137, p.Name+" did not stop within 300ms")
			if !p.KillGroup {
				wakeUp(t, child)
				childPID(t, dir, "woken")
			}
			waitGone(t, child)
		})
	}
}

// TestSweepGroup: with SweepGroup, what the program started and left
// behind is killed once the program has ended.
func TestSweepGroup(t *testing.T) {
	t.Parallel()
	done, dir := run(t.Context(), t, stopsGroup(), "parent-exit")
	child := childPID(t, dir, "child")
	killAtEnd(t, child)
	finish(t, done, 0, "")
	waitGone(t, child)
}

// TestReapsOrphans: a process whose parent ends first becomes this
// process's child, and once it ends it is collected.
func TestReapsOrphans(t *testing.T) { //nolint:paralleltest // signals this process, which every Run in it would catch
	if runtime.GOOS != "linux" {
		t.Skip("no child subreaper, so no orphan is passed to this process")
	}
	for _, p := range []Program{stopsAlone(), killsGroup(), stopsGroup()} { //nolint:paralleltest // each case signals this process, as the test does
		t.Run(p.Name, func(t *testing.T) {
			done, dir := run(t.Context(), t, p, "orphan")
			childPID(t, dir, "ready")
			orphan := childPID(t, dir, "child")
			killAtEnd(t, orphan)
			status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", orphan))
			if err != nil {
				t.Fatal(err)
			}
			if want := fmt.Sprintf("\nPPid:\t%d\n", os.Getpid()); !strings.Contains(string(status), want) {
				t.Fatalf("the orphan's parent is not this process, %d:\n%s", os.Getpid(), status)
			}
			if err := syscall.Kill(orphan, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			waitGone(t, orphan)
			signalPID1(t, syscall.SIGTERM)
			finish(t, done, 0, "")
		})
	}
}

// TestStopAfterOwnExitSignalsNothing: a stop that comes once the program
// has ended by itself and been collected sends no signal, even when its
// PID is another process's by then.
func TestStopAfterOwnExitSignalsNothing(t *testing.T) {
	t.Parallel()
	other, _ := start(t, "sleep")
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		status := make(chan syscall.WaitStatus, 1) // the ended program's claim, on what is now other's PID
		p := &Program{StopSignal: syscall.SIGKILL, StopBound: time.Hour}
		done := make(chan result, 1)
		go func() {
			code, err := p.wait(ctx, nil, other.pid, status)
			done <- result{code, err}
		}()
		cancel()
		synctest.Wait() // the stop is taken, before the status
		status <- 3 << 8
		if r := <-done; r.code != 3 || r.err != nil {
			t.Errorf("wait() = %d, %v, want 3, nil", r.code, r.err)
		}
	})
	other.Signal(syscall.SIGTERM)
	waitDone(t, other)
	if ws := other.Status(); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("the other process's status is %v, want killed by SIGTERM", ws)
	}
}

// TestRunBesideStart: Run and Start share the one reaper, so neither takes
// the other's status.
func TestRunBesideStart(t *testing.T) {
	t.Parallel()
	p, _ := start(t, "sleep")
	done, _ := run(t.Context(), t, stopsAlone(), "exit0")
	finish(t, done, 0, "")
	p.Signal(syscall.SIGTERM)
	waitDone(t, p)
	if ws := p.Status(); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("status %v, want killed by SIGTERM", ws)
	}
}

// TestCode: how the program's end becomes Run's code.
func TestCode(t *testing.T) {
	t.Parallel()
	const (
		byTERM = syscall.WaitStatus(syscall.SIGTERM)
		byINT  = syscall.WaitStatus(syscall.SIGINT)
		byKILL = syscall.WaitStatus(syscall.SIGKILL)
	)
	exited := func(code uint32) syscall.WaitStatus { return syscall.WaitStatus(code << 8) }
	type ends []struct {
		ws             syscall.WaitStatus
		stop, byItself int // Run's code in a stop, and without one
	}
	onTERM := ends{
		{exited(143), 0, 143},
		{exited(130), 0, 130},
		{byTERM, 0, 143},
		{byINT, 0, 130},
		{exited(0), 0, 0},
		{exited(1), 1, 1},
		{exited(156), 156, 156},
		{byKILL, 137, 137},
	}
	onINT := ends{
		{exited(156), 0, 156},
		{exited(0), 0, 0},
		{exited(150), 150, 150},
		{exited(143), 143, 143},
		{byINT, 130, 130},
		{byKILL, 137, 137},
	}
	for _, tt := range []struct {
		p    Program
		ends ends
	}{{stopsAlone(), onTERM}, {killsGroup(), onTERM}, {stopsGroup(), onINT}} {
		t.Run(tt.p.Name, func(t *testing.T) {
			t.Parallel()
			for _, e := range tt.ends {
				if got := tt.p.code(e.ws, true); got != e.stop {
					t.Errorf("code(%#x) in a stop = %d, want %d", uint32(e.ws), got, e.stop)
				}
				if got := tt.p.code(e.ws, false); got != e.byItself {
					t.Errorf("code(%#x) without a stop = %d, want %d", uint32(e.ws), got, e.byItself)
				}
			}
		})
	}
}
