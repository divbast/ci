// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestStatusReachesItsOwner: the one reaper hands each exit status to the
// child it belongs to, and to Exec.
func TestStatusReachesItsOwner(t *testing.T) {
	t.Parallel()
	h := newHelper(t, always("stop"))
	s, clk, logs := newTest(t, h, Child{Name: "a"}, Child{Name: "b"})
	r := runSupervisor(t, s)
	a, b := nextStart(t, h), nextStart(t, h)

	out, err := s.Exec(t.Context(), fakeArgv("echo3"), fakeEnv(""), []byte("while both run"))
	if string(out) != "while both run" {
		t.Errorf("Exec's stdout: got %q, want %q", out, "while both run")
	}
	if want := os.Args[0] + " exited with status 3"; err == nil || err.Error() != want {
		t.Errorf("Exec's error: got %v, want %q", err, want)
	}

	// b ends first, though it started second
	_ = syscall.Kill(b.pid, syscall.SIGINT)
	nextWait(t, clk)
	if !strings.Contains(logs.String(), "pid1: b exited with status 156;") {
		t.Errorf("b's status did not reach b; the log is:\n%s", logs)
	}
	if !s.State("a").Up || s.State("b").Up {
		t.Errorf("after b ended: a is %+v and b is %+v, want a up and b down", s.State("a"), s.State("b"))
	}
	_ = syscall.Kill(a.pid, syscall.SIGTERM)
	nextWait(t, clk)
	if !strings.Contains(logs.String(), "pid1: a exited with status 143;") {
		t.Errorf("a's status did not reach a; the log is:\n%s", logs)
	}
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
}

// TestBackoff: a child that keeps stopping waits 1, 2, 4 … 60, 60 s
// before each start, and the wait goes back to 1 s once a start has run
// for ResetAfter, and not before.
func TestBackoff(t *testing.T) {
	t.Parallel()
	h := newHelper(t, thenStop(8, "exit3"))
	s, clk, logs := newTest(t, h, Child{Name: "a"})
	r := runSupervisor(t, s)

	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
	for i, w := range want {
		nextStart(t, h)
		if got := nextWait(t, clk); got != w*time.Second {
			t.Fatalf("the wait after stop %d: got %s, want %s", i+1, got, w*time.Second)
		}
		clk.Advance(w * time.Second)
	}

	// Up a second short of ResetAfter: the wait stays at Max
	short := nextStart(t, h)
	clk.Advance(production.ResetAfter - time.Second)
	_ = syscall.Kill(short.pid, syscall.SIGKILL)
	if got := nextWait(t, clk); got != production.Max {
		t.Fatalf("after %s up: got a wait of %s, want %s", production.ResetAfter-time.Second, got, production.Max)
	}
	clk.Advance(production.Max)

	// Up for ResetAfter: the wait is Min again
	long := nextStart(t, h)
	clk.Advance(production.ResetAfter)
	_ = syscall.Kill(long.pid, syscall.SIGKILL)
	if got := nextWait(t, clk); got != production.Min {
		t.Fatalf("after %s up: got a wait of %s, want %s", production.ResetAfter, got, production.Min)
	}

	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
	for _, line := range []string{
		"pid1: a exited with status 3; starting it again in 1s\n",
		"pid1: a exited with status 3; starting it again in 1m0s\n",
		"pid1: a was ended by signal 9 (killed); starting it again in 1m0s\n",
		"pid1: a was ended by signal 9 (killed); starting it again in 1s\n",
	} {
		if !strings.Contains(logs.String(), line) {
			t.Errorf("the log has no line %q; it is:\n%s", line, logs)
		}
	}
}

// TestStopGrace: a child that ignores SIGTERM gets SIGKILL once Grace has
// passed, and so does every process in its group, and Run returns 1.
func TestStopGrace(t *testing.T) {
	t.Parallel()
	BecomeSubreaper() // the child's own child comes here, to be collected
	h := newHelper(t, always("deaf-parent"))
	s, clk, logs := newTest(t, h, Child{Name: "a"})
	r := runSupervisor(t, s)
	a := nextStart(t, h)
	child := childPID(t, a.dir, "child")
	killAtEnd(t, child)

	r.cancel()
	if got := nextWait(t, clk); got != production.Grace {
		t.Fatalf("the stop set a timer of %s, want %s", got, production.Grace)
	}
	select {
	case code := <-r.code:
		t.Fatalf("Run returned %d before the grace ended", code)
	case <-time.After(200 * time.Millisecond):
	}
	if err := syscall.Kill(a.pid, 0); err != nil {
		t.Fatalf("the child ended before the grace did: %v", err)
	}

	clk.Advance(production.Grace)
	if code := r.wait(t); code != 1 {
		t.Errorf("Run returned %d, want 1", code)
	}
	waitGone(t, a.pid)
	waitGone(t, child)
	if line := "pid1: a did not stop within 8s; killing it\n"; !strings.Contains(logs.String(), line) {
		t.Errorf("the log has no line %q; it is:\n%s", line, logs)
	}
	if got := s.State("a"); got.Up {
		t.Errorf("after Run, a's state is %+v, want down", got)
	}
}

// TestStopClean: children that stop on SIGTERM within Grace give 0.
func TestStopClean(t *testing.T) {
	t.Parallel()
	h := newHelper(t, always("stop"))
	s, _, _ := newTest(t, h, Child{Name: "a"}, Child{Name: "b"})
	r := runSupervisor(t, s)
	a, b := nextStart(t, h), nextStart(t, h)

	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
	for _, c := range []started{a, b} {
		waitGone(t, c.pid)
		if got := s.State(c.name); got.Up || got.Planned {
			t.Errorf("after Run, %s's state is %+v, want down and not planned", c.name, got)
		}
	}
}

// change is one call of OnChange.
type change struct {
	name  string
	state State
}

// TestPlannedRestart: Restart stops and starts the child with no wait,
// Planned is true while it is down, and OnChange sees every change, each
// with its time.
func TestPlannedRestart(t *testing.T) {
	t.Parallel()
	h := newHelper(t, always("stop"))
	inGate, release := make(chan struct{}), make(chan struct{})
	h.gate = func(n int) {
		if n == 2 {
			inGate <- struct{}{}
			<-release
		}
	}
	s, clk, _ := newTest(t, h, Child{Name: "a"})
	changes := make(chan change, 16)
	s.OnChange(func(name string, st State) { changes <- change{name, st} })
	r := runSupervisor(t, s)
	nextStart(t, h)
	nextChange := func() change {
		t.Helper()
		return recv(t, changes, "no change came")
	}
	if got, want := nextChange(), (change{"a", State{Up: true, Since: t0}}); got != want {
		t.Fatalf("the first change: got %+v, want %+v", got, want)
	}

	clk.Advance(time.Minute)
	errc := restartAsync(s)
	recv(t, inGate, "the restart started nothing")
	if got, want := s.State("a"), (State{Planned: true, Since: t0.Add(time.Minute)}); got != want {
		t.Errorf("while down: got %+v, want %+v", got, want)
	}
	clk.Advance(time.Second)
	close(release)
	if err := receive(t, errc); err != nil {
		t.Fatalf("Restart: %v", err)
	}

	for _, want := range []change{
		{"a", State{Up: true, Planned: true, Since: t0.Add(time.Minute)}},
		{"a", State{Planned: true, Since: t0.Add(time.Minute)}},
		{"a", State{Up: true, Since: t0.Add(time.Minute + time.Second)}},
	} {
		if got := nextChange(); got != want {
			t.Errorf("got the change %+v, want %+v", got, want)
		}
	}
	// The one timer is the stop's grace: no wait before the start
	if got := nextWait(t, clk); got != production.Grace {
		t.Errorf("the restart set a timer of %s, want only the grace, %s", got, production.Grace)
	}
	expectNoWait(t, clk)
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
}

// TestRestartRefused: Restart fails before Run, for a name it does not
// know, and once Run has returned.
func TestRestartRefused(t *testing.T) {
	t.Parallel()
	h := newHelper(t, always("stop"))
	s, _, _ := newTest(t, h, Child{Name: "a"})
	if err := s.Restart("a"); err == nil {
		t.Error("Restart before Run: no error")
	}
	r := runSupervisor(t, s)
	nextStart(t, h)
	if err := s.Restart("b"); err == nil || !strings.Contains(err.Error(), `"b"`) {
		t.Errorf("Restart of a name not known: got %v, want an error naming it", err)
	}
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
	if err := s.Restart("a"); err == nil {
		t.Error("Restart after Run: no error")
	}
}

// TestCrashDuringPendingReload: a child that ends on its own while a
// Restart is under way is started once, not twice.
func TestCrashDuringPendingReload(t *testing.T) {
	t.Parallel()

	t.Run("crash while stopping", func(t *testing.T) {
		t.Parallel()
		h := newHelper(t, thenStop(2, "deaf"))
		s, clk, _ := newTest(t, h, Child{Name: "a"})
		r := runSupervisor(t, s)
		first := nextStart(t, h)

		errc := restartAsync(s)
		if got := nextWait(t, clk); got != production.Grace {
			t.Fatalf("the restart set a timer of %s, want %s", got, production.Grace)
		}
		_ = syscall.Kill(first.pid, syscall.SIGKILL)
		second := nextStart(t, h)
		killAtEnd(t, second.pid)
		if err := receive(t, errc); err != nil {
			t.Fatalf("Restart: %v", err)
		}
		expectNoWait(t, clk)

		// The first grace's timer, stale now, fires during a second
		// Restart's grace, and must not cut that grace short
		clk.Advance(production.Grace / 2)
		errc = restartAsync(s)
		if got := nextWait(t, clk); got != production.Grace {
			t.Fatalf("the second restart set a timer of %s, want %s", got, production.Grace)
		}
		clk.Advance(production.Grace / 2)
		expectNoStart(t, h)
		if err := syscall.Kill(second.pid, 0); err != nil {
			t.Fatalf("the second start was killed before its grace ended: %v", err)
		}
		clk.Advance(production.Grace / 2)
		nextStart(t, h)
		if err := receive(t, errc); err != nil {
			t.Fatalf("the second Restart: %v", err)
		}
		if code := r.stop(t); code != 0 {
			t.Errorf("Run returned %d, want 0", code)
		}
	})

	t.Run("restart while waiting to start", func(t *testing.T) {
		t.Parallel()
		h := newHelper(t, thenStop(2, "exit3"))
		s, clk, _ := newTest(t, h, Child{Name: "a"})
		r := runSupervisor(t, s)
		nextStart(t, h)
		if got := nextWait(t, clk); got != production.Min {
			t.Fatalf("the crash set a timer of %s, want %s", got, production.Min)
		}

		if err := s.Restart("a"); err != nil {
			t.Fatalf("Restart: %v", err)
		}
		nextStart(t, h)
		// The Restart's start ends at once too. Its wait is the doubled
		// one, so the first wait's timer, stale now, fires before it ends
		if got := nextWait(t, clk); got != 2*production.Min {
			t.Fatalf("the second crash set a timer of %s, want %s", got, 2*production.Min)
		}
		clk.Advance(production.Min)
		expectNoStart(t, h)
		clk.Advance(production.Min)
		nextStart(t, h)
		if code := r.stop(t); code != 0 {
			t.Errorf("Run returned %d, want 0", code)
		}
	})

	t.Run("crash and restart together", func(t *testing.T) {
		t.Parallel()
		for range 10 {
			h := newHelper(t, always("stop"))
			s, clk, _ := newTest(t, h, Child{Name: "a"})
			r := runSupervisor(t, s)
			first := nextStart(t, h)

			errc := restartAsync(s)
			_ = syscall.Kill(first.pid, syscall.SIGKILL)
			nextStart(t, h)
			if err := receive(t, errc); err != nil {
				t.Fatalf("Restart: %v", err)
			}
			clk.Advance(production.Grace + production.Max)
			expectNoStart(t, h)
			if code := r.stop(t); code != 0 {
				t.Errorf("Run returned %d, want 0", code)
			}
		}
	})
}

// TestPlannedRestartKeepsUptime: a planned restart does not end the run
// ResetAfter counts. A child up 20 minutes, restarted by plan, that ends
// on its own 3 minutes later waits Min, not its doubled wait.
func TestPlannedRestartKeepsUptime(t *testing.T) {
	t.Parallel()
	h := newHelper(t, thenStop(1, "exit3"))
	s, clk, _ := newTest(t, h, Child{Name: "a"})
	r := runSupervisor(t, s)
	nextStart(t, h)
	if got := nextWait(t, clk); got != production.Min {
		t.Fatalf("the first end set a wait of %s, want %s", got, production.Min)
	}
	clk.Advance(production.Min)
	nextStart(t, h) // the next wait is now 2*Min

	clk.Advance(20 * time.Minute)
	errc := restartAsync(s)
	if got := nextWait(t, clk); got != production.Grace {
		t.Fatalf("the restart set a timer of %s, want %s", got, production.Grace)
	}
	third := nextStart(t, h)
	if err := receive(t, errc); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	clk.Advance(3 * time.Minute)
	_ = syscall.Kill(third.pid, syscall.SIGKILL)
	if got := nextWait(t, clk); got != production.Min {
		t.Errorf("after 20 minutes up, a planned restart and 3 more: got a wait of %s, want %s", got, production.Min)
	}
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
}

// TestGroupEndsWithLeader: once a child has ended, however it ended, the
// processes it left in its group are killed, so none outlives it into
// its next start.
func TestGroupEndsWithLeader(t *testing.T) {
	t.Parallel()
	BecomeSubreaper() // what the child leaves comes here, to be collected
	tree := thenStop(1, "orphan")

	t.Run("planned restart", func(t *testing.T) {
		t.Parallel()
		h := newHelper(t, tree)
		s, _, _ := newTest(t, h, Child{Name: "a"})
		r := runSupervisor(t, s)
		first := nextStart(t, h)
		child := childPID(t, first.dir, "child")
		killAtEnd(t, child)
		if err := s.Restart("a"); err != nil {
			t.Fatalf("Restart: %v", err)
		}
		nextStart(t, h)
		waitGone(t, child)
		if code := r.stop(t); code != 0 {
			t.Errorf("Run returned %d, want 0", code)
		}
	})

	t.Run("crash", func(t *testing.T) {
		t.Parallel()
		h := newHelper(t, tree)
		s, clk, _ := newTest(t, h, Child{Name: "a"})
		r := runSupervisor(t, s)
		first := nextStart(t, h)
		child := childPID(t, first.dir, "child")
		killAtEnd(t, child)
		_ = syscall.Kill(first.pid, syscall.SIGKILL)
		nextWait(t, clk)
		waitGone(t, child)
		if code := r.stop(t); code != 0 {
			t.Errorf("Run returned %d, want 0", code)
		}
	})

	t.Run("stop", func(t *testing.T) {
		t.Parallel()
		h := newHelper(t, tree)
		s, _, _ := newTest(t, h, Child{Name: "a"})
		r := runSupervisor(t, s)
		first := nextStart(t, h)
		child := childPID(t, first.dir, "child")
		killAtEnd(t, child)
		if code := r.stop(t); code != 0 {
			t.Errorf("Run returned %d, want 0: the child itself ended within the grace", code)
		}
		waitGone(t, child)
	})
}

// TestWithhold: no child and no Exec gets a withheld variable, whether it is
// given an environment or inherits PID 1's.
func TestWithhold(t *testing.T) {
	inherited, given := t.TempDir(), t.TempDir()
	t.Setenv("KEEP", "1")
	t.Setenv("SECRET_A", "x")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv("FAKE_DIR", inherited)
	o := production
	o.Withhold = []string{"SECRET_A", "SECRET_B"}
	s := New([]Child{
		{Name: "a", Argv: fakeArgv("env")},
		{Name: "b", Argv: fakeArgv("env"), Env: append(fakeEnv(given), "KEEP=2", "SECRET_B=y")},
	}, o, nil)
	s.clk, s.logw = newFakeClock(), &syncBuffer{}
	r := runSupervisor(t, s)
	check := func(who, env, keep string) {
		t.Helper()
		vars := strings.Split(env, "\n")
		if !slices.Contains(vars, keep) {
			t.Errorf("%s did not get %s", who, keep)
		}
		for _, name := range o.Withhold {
			if slices.ContainsFunc(vars, func(kv string) bool { return strings.HasPrefix(kv, name+"=") }) {
				t.Errorf("%s got %s", who, name)
			}
		}
	}
	check("the child with no Env", waitFile(t, inherited, "env"), "KEEP=1")
	check("the child with an Env", waitFile(t, given, "env"), "KEEP=2")
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}

	t.Setenv("FAKE_DIR", "") // the environment comes back on stdout
	for keep, env := range map[string][]string{
		"KEEP=1": nil,
		"KEEP=3": append(fakeEnv(""), "SECRET_B=y", "KEEP=3"),
	} {
		out, err := s.Exec(t.Context(), fakeArgv("env"), env, nil)
		if err != nil {
			t.Fatal(err)
		}
		check("Exec with "+keep, string(out), keep)
	}
}

// TestDirAtEachStart: a child starts in its Dir, the first time and after a
// restart.
func TestDirAtEachStart(t *testing.T) {
	t.Parallel()
	// The kernel names a folder without the links in its path
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := newHelper(t, always("cwd"))
	s, _, _ := newTest(t, h, Child{Name: "a", Dir: dir})
	r := runSupervisor(t, s)
	first := nextStart(t, h)
	if err := receive(t, restartAsync(s)); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	for _, st := range []started{first, nextStart(t, h)} {
		if got := waitFile(t, st.dir, "cwd"); got != dir {
			t.Errorf("start %d was in %s, want %s", st.n, got, dir)
		}
	}
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
}

// TestBeforeEachStart: a child's Before runs before each of its starts,
// the first, the one after it ended, and the one after a planned restart,
// and only then.
func TestBeforeEachStart(t *testing.T) {
	t.Parallel()
	h := newHelper(t, thenStop(1, "exit3"))
	var seen []int // how many starts there were, at each Before
	var mu sync.Mutex
	before := func() error {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, h.n) // the supervisor's goroutine, as h.start's
		return nil
	}
	s, clk, _ := newTest(t, h, Child{Name: "a", Before: before})
	r := runSupervisor(t, s)
	nextStart(t, h)
	clk.Advance(nextWait(t, clk))
	nextStart(t, h)
	if err := receive(t, restartAsync(s)); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	nextStart(t, h)
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []int{0, 1, 2}; !slices.Equal(seen, want) {
		t.Errorf("Before ran with %v starts made, want %v: once before each start", seen, want)
	}
}

// TestBeforeFails: when Before fails, the start fails: the child is not
// started, the log says why, and the start is tried again after the
// wait, Before first.
func TestBeforeFails(t *testing.T) {
	t.Parallel()
	h := newHelper(t, always("stop"))
	calls := 0
	before := func() error {
		calls++
		if calls == 1 {
			return errors.New("the folder could not be emptied")
		}
		return nil
	}
	s, clk, logs := newTest(t, h, Child{Name: "a", Before: before})
	r := runSupervisor(t, s)
	if got := nextWait(t, clk); got != production.Min {
		t.Fatalf("after Before failed: a wait of %s, want %s", got, production.Min)
	}
	expectNoStart(t, h)
	clk.Advance(production.Min)
	nextStart(t, h)
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
	if line := "pid1: a could not start: the folder could not be emptied; trying again in 1s\n"; !strings.Contains(logs.String(), line) {
		t.Errorf("the log has no line %q; it is:\n%s", line, logs)
	}
	if calls != 2 {
		t.Errorf("Before ran %d times, want 2", calls)
	}
}

// servesOnce is a Child.Serves for a child that answers once answer is
// closed.
func servesOnce(answer <-chan struct{}) func(context.Context) error {
	return func(ctx context.Context) error {
		select {
		case <-answer:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// TestStopResendsLostTerm: a child that loses the stop's SIGTERM gets one
// more as soon as it answers, and the stop ends then, with 0. The clock
// stands still, so the grace never ends.
func TestStopResendsLostTerm(t *testing.T) {
	t.Parallel()
	answer := make(chan struct{})
	h := newHelper(t, always("lossy"))
	s, _, _ := newTest(t, h, Child{Name: "a", Serves: servesOnce(answer)})
	r := runSupervisor(t, s)
	a := nextStart(t, h)
	killAtEnd(t, a.pid)

	r.cancel()
	childPID(t, a.dir, "lost")
	close(answer)
	if code := r.wait(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
}

// TestRestartResendsLostTerm: a child that loses a Restart's SIGTERM gets
// one more as soon as it answers, and the Restart's start comes then. The
// clock stands still, so the grace never ends.
func TestRestartResendsLostTerm(t *testing.T) {
	t.Parallel()
	answer := make(chan struct{})
	h := newHelper(t, thenStop(1, "lossy"))
	s, _, _ := newTest(t, h, Child{Name: "a", Serves: servesOnce(answer)})
	r := runSupervisor(t, s)
	first := nextStart(t, h)
	killAtEnd(t, first.pid)

	errc := restartAsync(s)
	childPID(t, first.dir, "lost")
	close(answer)
	if err := receive(t, errc); err != nil {
		t.Errorf("Restart = %v, want nil", err)
	}
	nextStart(t, h)
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
}

// TestServesWatchesTheStop: Serves is called once, only after the stop's
// SIGTERM, and its context ends with the child. A child that does not
// answer meanwhile gets that one SIGTERM and no other.
func TestServesWatchesTheStop(t *testing.T) {
	t.Parallel()
	called, ended := make(chan struct{}, 4), make(chan struct{}, 4)
	h := newHelper(t, always("count"))
	s, _, _ := newTest(t, h, Child{Name: "a", Serves: func(ctx context.Context) error {
		called <- struct{}{}
		<-ctx.Done()
		ended <- struct{}{}
		return ctx.Err()
	}})
	r := runSupervisor(t, s)
	a := nextStart(t, h)
	select {
	case <-called:
		t.Fatal("Serves was called with no SIGTERM sent")
	case <-time.After(200 * time.Millisecond):
	}
	if code := r.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
	recv(t, ended, "Serves still runs, though the child has ended")
	if n := len(called); n != 1 {
		t.Errorf("Serves was called %d times, want 1", n)
	}
	wantFile(t, a.dir, "signals", syscall.SIGTERM.String())
}

// schedule is a RestartEvery in progress, over a supervisor of the
// children a and b.
type schedule struct {
	s      *Supervisor
	h      *helper
	clk    *fakeClock
	logs   *syncBuffer
	run    *running
	cancel context.CancelFunc // ends RestartEvery's context, not Run's
	done   chan struct{}      // closed when RestartEvery has returned
	asked  chan string        // the child whose Serves RestartEvery called
	answer chan struct{}      // a value has that Serves return
}

// startSchedule starts a and b, then RestartEvery of names.
func startSchedule(t *testing.T, every time.Duration, names ...string) *schedule {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	c := &schedule{
		h: newHelper(t, always("stop")), cancel: cancel, done: make(chan struct{}),
		asked: make(chan string, 8), answer: make(chan struct{}, 1),
	}
	child := func(name string) Child {
		return Child{Name: name, Serves: func(got context.Context) error {
			if got != ctx { // the call that watches the stop, not RestartEvery's
				<-got.Done()
				return got.Err()
			}
			c.asked <- name
			return servesOnce(c.answer)(got)
		}}
	}
	c.s, c.clk, c.logs = newTest(t, c.h, child("a"), child("b"))
	c.h.gate = func(n int) {
		// The starts are to be a, b, a, b …, the first two not planned
		if name := []string{"b", "a"}[n%2]; n > 2 && !c.s.State(name).Planned {
			t.Errorf("at start %d, %s's restart is not planned: %+v", n, name, c.s.State(name))
		}
	}
	c.run = runSupervisor(t, c.s)
	nextStart(t, c.h)
	nextStart(t, c.h)
	go func() {
		defer close(c.done)
		c.s.RestartEvery(ctx, every, names...)
	}()
	return c
}

// ended checks that RestartEvery has returned, and that it restarts
// nothing more.
func (c *schedule) ended(t *testing.T) {
	t.Helper()
	recv(t, c.done, "RestartEvery did not return")
	c.clk.Advance(48 * time.Hour)
	expectNoStart(t, c.h)
	if code := c.run.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
}

// TestRestartEveryRestartsInOrder: each round restarts the children in
// order, each only once the one before it serves again, and is counted
// from the end of the round before it. A name that cannot be restarted is
// logged, and does not hold up the others.
func TestRestartEveryRestartsInOrder(t *testing.T) {
	t.Parallel()
	const every = 24 * time.Hour
	c := startSchedule(t, every, "none", "a", "b")
	for range 2 {
		if got := nextWait(t, c.clk); got != every {
			t.Fatalf("the round set a timer of %s, want %s", got, every)
		}
		expectNoStart(t, c.h)
		c.clk.Advance(every)
		for _, want := range []string{"a", "b"} {
			if got := nextStart(t, c.h); got.name != want {
				t.Fatalf("start %d is %s's, want %s's", got.n, got.name, want)
			}
			if got := recv(t, c.asked, "RestartEvery did not call Serves"); got != want {
				t.Fatalf("RestartEvery waits for %s, want %s", got, want)
			}
			if got := nextWait(t, c.clk); got != production.Grace {
				t.Fatalf("%s's restart set a timer of %s, want %s", want, got, production.Grace)
			}
			expectNoStart(t, c.h)
			expectNoWait(t, c.clk)
			c.answer <- struct{}{}
		}
	}
	if code := c.run.stop(t); code != 0 {
		t.Errorf("Run returned %d, want 0", code)
	}
	line := "pid1: the scheduled restart of none failed: supervise: no child is named \"none\"\n"
	if got := c.logs.String(); got != line+line {
		t.Errorf("the log is:\n%s\nwant this line once a round, and no other:\n%s", got, line)
	}
}

// TestRestartEveryEndsWithContext: RestartEvery returns when its context
// ends, between two rounds or in one, and restarts no child after that.
func TestRestartEveryEndsWithContext(t *testing.T) {
	t.Parallel()
	const every = 24 * time.Hour

	t.Run("between rounds", func(t *testing.T) {
		t.Parallel()
		c := startSchedule(t, every, "a", "b")
		nextWait(t, c.clk)
		c.cancel()
		c.ended(t)
	})

	t.Run("while a child does not serve yet", func(t *testing.T) {
		t.Parallel()
		c := startSchedule(t, every, "a", "b")
		nextWait(t, c.clk)
		c.clk.Advance(every)
		nextStart(t, c.h)
		recv(t, c.asked, "RestartEvery did not call Serves")
		c.cancel()
		c.ended(t)
	})
}

// TestRestartEveryOffAtZero: with a time of 0, RestartEvery returns at
// once and restarts nothing.
func TestRestartEveryOffAtZero(t *testing.T) {
	t.Parallel()
	startSchedule(t, 0, "a", "b").ended(t)
}
