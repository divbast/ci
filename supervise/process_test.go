// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// start starts a fake in mode, with a folder of the test's own, and stops
// it when the test ends.
func start(t *testing.T, mode string) (p *Process, dir string) {
	t.Helper()
	// Not in TestMain, where it would hide a Run that does not
	BecomeSubreaper()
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
	pid, err := strconv.Atoi(waitFile(t, dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

// waitFile waits for what a fake wrote to dir's file name.
func waitFile(t *testing.T, dir, name string) string {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: a file in the test's own temporary folder
		if err == nil {
			return string(b)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the fake wrote no %s", name)
	return ""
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

// TestDirMissing: a Dir that is not there is named in the error, which
// would otherwise read as if the program were missing.
func TestDirMissing(t *testing.T) {
	t.Parallel()
	c := &Child{Name: "a", Argv: fakeArgv("exit0"), Dir: filepath.Join(t.TempDir(), "missing")}
	if _, err := c.start(); err == nil || !strings.Contains(err.Error(), c.Dir) {
		t.Fatalf("a start in a missing Dir: error %v, want one naming %s", err, c.Dir)
	}
}

// TestStatusBeforeClaim: a process collected before its start is over still
// gives the start its status, and the reaper keeps a status no start has
// claimed only while a start is in progress, so the statuses of processes
// nobody started do not pile up.
func TestStatusBeforeClaim(t *testing.T) {
	t.Parallel()
	r := newReaper()
	r.once.Do(func() {}) // no goroutine: the test does the collecting
	exited := func(code uint32) syscall.WaitStatus { return syscall.WaitStatus(code << 8) }
	started := func(pid int, collected func()) <-chan syscall.WaitStatus {
		_, status, err := r.start(func() (*os.Process, error) {
			collected()
			return &os.Process{Pid: pid}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return status
	}

	r.reaped(101, exited(0))
	if len(r.early) != 0 {
		t.Errorf("with no start in progress, an orphan's status was kept: %v", r.early)
	}

	status := started(103, func() {
		r.reaped(102, exited(0)) // an orphan's, which nobody claims
		r.reaped(103, exited(7)) // the start's own
	})
	wantStatus(t, status, exited(7))

	failed := errors.New("no process")
	if _, _, err := r.start(func() (*os.Process, error) { return nil, failed }); !errors.Is(err, failed) {
		t.Errorf("a start that failed: got the error %v, want %v", err, failed)
	}

	status = started(104, func() {})
	r.reaped(104, exited(3))
	wantStatus(t, status, exited(3))

	if r.starts != 0 || len(r.waiting) != 0 || len(r.early) != 0 {
		t.Errorf("with every start over, the reaper counts %d, waits for %v and keeps %v, want none", r.starts, r.waiting, r.early)
	}
}

// wantStatus checks that status holds want already, as it must once the
// reaper has handed it over.
func wantStatus(t *testing.T, status <-chan syscall.WaitStatus, want syscall.WaitStatus) {
	t.Helper()
	select {
	case ws := <-status:
		if ws != want {
			t.Errorf("the start got status %#x, want %#x", ws, want)
		}
	default:
		t.Errorf("the start got no status, want %#x", want)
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
	if ws := p.Status(); !ws.Exited() || ws.ExitStatus() != 4 {
		t.Fatalf("status %v, want exit 4, which says SIGTERM ended the child", ws)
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
// collected does nothing, and does not block, even once its PID is another
// process's.
func TestSignalAfterEnd(t *testing.T) {
	t.Parallel()
	p, _ := start(t, "exit3")
	waitDone(t, p)
	p.Signal(syscall.SIGKILL)

	q, _ := start(t, "sleep")
	stale := &Process{pid: q.pid, status: p.status} // p's claim, on a PID that is now q's
	stale.Signal(syscall.SIGKILL)
	q.Signal(syscall.SIGTERM)
	waitDone(t, q)
	if ws := q.Status(); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Fatalf("status %v, want killed by SIGTERM", ws)
	}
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
