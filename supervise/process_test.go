// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// start starts a fake in mode, with a folder of the test's own, and stops
// it when the test ends.
func start(t *testing.T, mode string) (p *Process, dir string) {
	t.Helper()
	dir = t.TempDir()
	p, err := Start(fakeArgv(mode), fakeEnv(dir), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.Signal(syscall.SIGKILL)
		<-p.Done()
	})
	return p, dir
}

// childPID waits for the PID a fake wrote to dir's file name.
func childPID(t *testing.T, dir, name string) int {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: a file in the test's own temporary folder
		if err == nil {
			pid, err := strconv.Atoi(string(b))
			if err != nil {
				t.Fatal(err)
			}
			return pid
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the fake wrote no PID to %s", name)
	return 0
}

// waitDone waits for p to end.
func waitDone(t *testing.T, p *Process) {
	t.Helper()
	select {
	case <-p.Done():
	case <-time.After(waitFor):
		t.Fatal("the process did not end")
	}
}

// waitGone waits until pid names no process, not even a zombie: it has
// ended and been collected.
func waitGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("process %d is still there", pid)
}

func TestStartReportsExit(t *testing.T) {
	t.Parallel()
	p, _ := start(t, "exit3")
	waitDone(t, p)
	if ws := p.Status(); !ws.Exited() || ws.ExitStatus() != 3 {
		t.Fatalf("status %v, want exit 3", ws)
	}
	waitGone(t, p.Pid())
}

func TestStartFails(t *testing.T) {
	t.Parallel()
	if _, err := Start([]string{filepath.Join(t.TempDir(), "missing")}, nil, nil, nil); err == nil {
		t.Fatal("Start of a missing file did not fail")
	}
	if _, err := Start(nil, nil, nil, nil); err == nil {
		t.Fatal("Start of no command did not fail")
	}
}

// TestStartClaimsAnEarlyEnd: a process that ends at once, and so may have
// been collected before Start claims it, still reports its status.
func TestStartClaimsAnEarlyEnd(t *testing.T) {
	t.Parallel()
	env := fakeEnv(t.TempDir())
	for range 200 {
		p, err := Start(fakeArgv("exit0"), env, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		waitDone(t, p)
		if ws := p.Status(); !ws.Exited() || ws.ExitStatus() != 0 {
			t.Fatalf("status %v, want exit 0", ws)
		}
	}
}

// TestSignalReachesGroup: a signal reaches the process and what it
// started, its whole process group.
func TestSignalReachesGroup(t *testing.T) {
	t.Parallel()
	p, dir := start(t, "parent")
	child := childPID(t, dir, "child")
	p.Signal(syscall.SIGTERM)
	waitDone(t, p)
	if ws := p.Status(); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Fatalf("status %v, want killed by SIGTERM", ws)
	}
	waitGone(t, child)
}

// TestLeaderEndEndsGroup: once the process ends, by itself or by a crash,
// nothing it started is left running, and each is collected.
func TestLeaderEndEndsGroup(t *testing.T) {
	t.Parallel()
	p, dir := start(t, "parent-exit")
	child := childPID(t, dir, "child")
	waitDone(t, p)
	if ws := p.Status(); !ws.Exited() || ws.ExitStatus() != 0 {
		t.Fatalf("status %v, want exit 0", ws)
	}
	waitGone(t, child)
}

// TestSignalAfterEnd: signalling a process that has ended and been
// collected does nothing, and does not block.
func TestSignalAfterEnd(t *testing.T) {
	t.Parallel()
	p, _ := start(t, "exit3")
	waitDone(t, p)
	p.Signal(syscall.SIGKILL)
}

// TestOrphansAreCollected: an orphan passed to this process is collected,
// and its status kept nowhere.
func TestOrphansAreCollected(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("no child subreaper, so no orphan is passed to this process")
	}
	p, dir := start(t, "orphaner")
	waitDone(t, p)
	orphan := childPID(t, dir, "orphan")
	waitGone(t, orphan)
	// The reaper is every test's, and keeps the status while another
	// test's start is in progress
	deadline := time.Now().Add(waitFor)
	for reaperHolds(orphan) {
		if time.Now().After(deadline) {
			t.Fatalf("the reaper still holds the orphan %d", orphan)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// reaperHolds says whether the reaper waits for pid or keeps its status.
func reaperHolds(pid int) bool {
	reap.mu.Lock()
	defer reap.mu.Unlock()
	_, waiting := reap.waiting[pid]
	_, early := reap.early[pid]
	return waiting || early
}
