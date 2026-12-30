// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// waitFor bounds, in real time, every wait in these tests, so a test that
// goes wrong fails instead of hanging. Nothing waits for it to pass.
const waitFor = 10 * time.Second

// wake is a signal Run never sends. A test sends it to a fake itself, to
// see that no other signal came first: it has a higher number than every
// stop signal, so one of those still pending is taken before it.
const wake = syscall.SIGWINCH

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "fake" {
		os.Exit(fake(os.Args[2], os.Getenv("FAKE_DIR")))
	}
	os.Exit(m.Run())
}

// fakeArgv is the command line that runs this test binary as a fake
// process in mode.
func fakeArgv(mode string) []string {
	return []string{os.Args[0], "fake", mode}
}

// fakeEnv is a fake's environment, with dir as the folder it writes to.
// Built for the race detector, a fake would wait 1 s at exit for other
// goroutines' races, unless GORACE says otherwise.
func fakeEnv(dir string) []string {
	return []string{"FAKE_DIR=" + dir, "GORACE=atexit_sleep_ms=0"}
}

// fake is a fake process's whole life, as mode says.
func fake(mode, dir string) int {
	switch mode {
	case "exit0":
		return 0
	case "exit3":
		return 3
	case "echo0", "echo3":
		// Exits with the code in its name
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			return 2
		}
		return int(mode[len(mode)-1] - '0')
	case "stderr0", "stderr3":
		// More lines than Exec keeps, then the one that says why, then
		// lines with nothing in them. Exits with the code in its name
		text := strings.Repeat("a line of what went before\n", 5000) + "the last line\n\n  \n"
		if _, err := os.Stderr.WriteString(text); err != nil {
			return 2
		}
		return int(mode[len(mode)-1] - '0')
	case "env":
		// Its environment, one variable to a line, on stdout when it has no
		// folder to write it to
		env := strings.Join(os.Environ(), "\n")
		if dir == "" {
			_, _ = os.Stdout.WriteString(env)
		} else if write(dir, "env", env) != nil {
			return 2
		}
		return 0
	case "hold-stdout":
		// Exits 0 with some output written, while its child holds stdout
		// open
		pid, _, err := launch(fakeArgv("sleep"), fakeEnv(dir), os.Stdout, nil)
		if err != nil || writePID(dir, "child", pid) != nil {
			return 2
		}
		if _, err := os.Stdout.WriteString("partial"); err != nil || writePID(dir, "ready", os.Getpid()) != nil {
			return 2
		}
		return 0
	case "sleep":
		time.Sleep(time.Hour)
	case "cwd":
		// Records the folder it runs in, and then is as stop
		cwd, err := os.Getwd()
		if err != nil || write(dir, "cwd", cwd) != nil {
			return 2
		}
		fallthrough
	case "stop":
		// Records the signal that stops it
		sig := notifyAll()
		if writePID(dir, "ready", os.Getpid()) != nil {
			return 2
		}
		s := <-sig
		if write(dir, "signal", s.String()) != nil {
			return 2
		}
		return stopCode(s)
	case "default":
		// Left to the kernel's default action, which a stop signal kills.
		// It starts with SIGINT ignored only if its parent ignored it still
		if signal.Ignored(syscall.SIGINT) || writePID(dir, "ready", os.Getpid()) != nil {
			return 2
		}
		time.Sleep(time.Hour)
	case "count":
		// Records every signal it gets for a while after the first
		sig := notifyAll()
		if writePID(dir, "ready", os.Getpid()) != nil {
			return 2
		}
		first := <-sig
		got := []string{first.String()}
		if writePID(dir, "first", os.Getpid()) != nil {
			return 2
		}
		for end := time.After(300 * time.Millisecond); ; {
			select {
			case s := <-sig:
				got = append(got, s.String())
				continue
			case <-end:
			}
			break
		}
		if write(dir, "signals", strings.Join(got, ",")) != nil {
			return 2
		}
		return stopCode(first)
	case "lossy":
		// Loses its first SIGTERM, and ends on the next
		term := make(chan os.Signal, 1)
		signal.Notify(term, syscall.SIGTERM)
		if writePID(dir, "ready", os.Getpid()) != nil {
			return 2
		}
		<-term
		if writePID(dir, "lost", os.Getpid()) != nil {
			return 2
		}
		return stopCode(<-term)
	case "deaf":
		// Runs on until wake, and says so
		signal.Ignore(syscall.SIGTERM, syscall.SIGINT)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, wake)
		if writePID(dir, "ready", os.Getpid()) != nil {
			return 2
		}
		<-sig
		if writePID(dir, "woken", os.Getpid()) != nil {
			return 2
		}
		return 0
	case "deaf-parent":
		// As deaf as its child, which says when both are ready
		signal.Ignore(syscall.SIGTERM, syscall.SIGINT)
		if _, err := startChild(dir, "child", "deaf", false); err != nil {
			return 2
		}
		time.Sleep(time.Hour)
	case "group":
		// Says when it is stopped, and ends as stopped only once its child
		// has ended. The child says when both are ready
		sig := notifyAll()
		c, err := startChild(dir, "child", "stop", false)
		if err != nil {
			return 2
		}
		s := <-sig
		if writePID(dir, "stopped", os.Getpid()) != nil {
			return 2
		}
		if _, err := c.Wait(); err != nil {
			return 2
		}
		return stopCode(s)
	case "orphan":
		// Its child starts one of its own, the file child, and exits, so
		// that one outlives its parent
		sig := notifyAll()
		c, err := startChild(dir, "middle", "parent-exit", false)
		if err != nil {
			return 2
		}
		if st, err := c.Wait(); err != nil || !st.Success() || writePID(dir, "ready", os.Getpid()) != nil {
			return 2
		}
		return stopCode(<-sig)
	case "parent":
		// Exits 4 only if SIGTERM reached its child as well as itself
		term := make(chan os.Signal, 1)
		signal.Notify(term, syscall.SIGTERM)
		c, err := startChild(dir, "child", "sleep", false)
		if err != nil {
			return 2
		}
		<-term
		st, err := c.Wait()
		if err != nil {
			return 2
		}
		if ws, ok := st.Sys().(syscall.WaitStatus); ok && ws.Signaled() && ws.Signal() == syscall.SIGTERM {
			return 4
		}
	case "parent-exit":
		if _, err := startChild(dir, "child", "sleep", false); err != nil {
			return 2
		}
		return 0
	case "orphaner":
		// In a group of its own, the orphan is not killed with this one's
		if _, err := startChild(dir, "orphan", "exit0", true); err != nil {
			return 2
		}
		return 0
	}
	return 2
}

// notifyAll catches every signal a stop could send, and wake.
func notifyAll() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, wake)
	return c
}

// stopCode is what a fake exits with once sig has stopped it: one of the
// StopCodes of the programs whose StopSignal is sig, and of no others.
func stopCode(sig os.Signal) int {
	switch sig {
	case syscall.SIGTERM:
		return 143
	case syscall.SIGINT:
		return 156
	}
	return 2
}

// startChild starts a fake in mode as a fake's own child, in its parent's
// process group or one of its own, and writes its PID to dir's file name.
func startChild(dir, name, mode string, ownGroup bool) (*os.Process, error) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		return nil, err
	}
	argv := fakeArgv(mode)
	c, err := os.StartProcess(argv[0], argv, &os.ProcAttr{
		Env:   fakeEnv(dir),
		Files: []*os.File{null, null, null},
		Sys:   &syscall.SysProcAttr{Setpgid: ownGroup},
	})
	if err != nil {
		return nil, err
	}
	return c, writePID(dir, name, c.Pid)
}

func writePID(dir, name string, pid int) error {
	return write(dir, name, strconv.Itoa(pid))
}

// write writes text to dir's file name, whole or not at all, so that no
// test reads half of it.
func write(dir, name, text string) error {
	tmp := filepath.Join(dir, name+".tmp")
	// G703: dir is the folder the test made, passed in FAKE_DIR
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil { //nolint:gosec // G703: as above
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name)) //nolint:gosec // G703: as above
}

// recv waits for a value on c, or fails with otherwise.
func recv[T any](t *testing.T, c <-chan T, otherwise string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(waitFor):
		t.Fatal(otherwise)
		panic("unreachable")
	}
}

// The helpers of the Supervisor's tests.

// production holds the numbers a real image runs with.
var production = Options{
	Name: "pid1",
	Min:  time.Second, Max: time.Minute, ResetAfter: 10 * time.Minute, Grace: 8 * time.Second,
}

// started is one start the supervisor made through a helper.
type started struct {
	name string
	n    int // 1 for the helper's first start
	mode string
	dir  string // the fake's folder
	// pid is the child's PID. The tests signal it by its PID, never
	// through the supervisor's *os.Process, whose Release would race.
	pid int
}

// helper is a start function for New that starts, for the nth start, the
// fake mode(n) in place of the child, as Child.start does, and reports it
// on starts.
type helper struct {
	mode   func(n int) string
	gate   func(n int) // when set, called before the nth start
	starts chan started
	dir    string // holds each fake's folder
	n      int    // only the supervisor's goroutine touches it
}

func newHelper(t *testing.T, mode func(n int) string) *helper {
	t.Helper()
	return &helper{mode: mode, starts: make(chan started, 64), dir: t.TempDir()}
}

func always(mode string) func(int) string {
	return func(int) string { return mode }
}

// thenStop is mode for the first n starts, and stop for the rest.
func thenStop(n int, mode string) func(int) string {
	return func(i int) string {
		if i <= n {
			return mode
		}
		return "stop"
	}
}

func (h *helper) start(child *Child) (*os.Process, error) {
	h.n++
	if h.gate != nil {
		h.gate(h.n)
	}
	dir, err := os.MkdirTemp(h.dir, "")
	if err != nil {
		return nil, err
	}
	s := started{name: child.Name, n: h.n, mode: h.mode(h.n), dir: dir}
	child.Argv, child.Env = fakeArgv(s.mode), fakeEnv(dir)
	p, err := child.start()
	if err != nil {
		return nil, err
	}
	s.pid = p.Pid
	h.starts <- s
	return p, nil
}

// nextStart waits for the supervisor's next start, and for the fake to be
// ready, unless it is one that only exits.
func nextStart(t *testing.T, h *helper) started {
	t.Helper()
	s := recv(t, h.starts, "the supervisor started nothing")
	if s.mode != "exit3" {
		childPID(t, s.dir, "ready")
	}
	return s
}

// expectNoStart fails if the supervisor starts anything within a fifth of
// a second.
func expectNoStart(t *testing.T, h *helper) {
	t.Helper()
	select {
	case s := <-h.starts:
		t.Fatalf("an extra start: %s's start %d", s.name, s.n)
	case <-time.After(200 * time.Millisecond):
	}
}

// fakeClock is the supervisor's clock in the tests. Time moves only by
// Advance, and each timer the supervisor sets is reported on waits.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []fakeTimer
	waits  chan time.Duration
}

type fakeTimer struct {
	at time.Time
	c  chan time.Time
}

var t0 = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func newFakeClock() *fakeClock {
	return &fakeClock{now: t0, waits: make(chan time.Duration, 64)}
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) After(d time.Duration) <-chan time.Time {
	c := make(chan time.Time, 1)
	f.mu.Lock()
	f.timers = append(f.timers, fakeTimer{at: f.now.Add(d), c: c})
	f.mu.Unlock()
	f.waits <- d
	return c
}

// Advance moves the clock on by d and fires every timer then due.
func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
	pending := f.timers[:0]
	for _, t := range f.timers {
		if t.at.After(f.now) {
			pending = append(pending, t)
			continue
		}
		t.c <- f.now
	}
	f.timers = pending
}

func nextWait(t *testing.T, clk *fakeClock) time.Duration {
	t.Helper()
	return recv(t, clk.waits, "the supervisor set no timer")
}

func expectNoWait(t *testing.T, clk *fakeClock) {
	t.Helper()
	select {
	case d := <-clk.waits:
		t.Fatalf("an extra timer, of %s", d)
	default:
	}
}

// syncBuffer is the supervisor's log in the tests.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// newTest is a supervisor of children, started through h, on a fake clock
// and logging to a buffer.
func newTest(t *testing.T, h *helper, children ...Child) (*Supervisor, *fakeClock, *syncBuffer) {
	t.Helper()
	s := New(children, production, h.start)
	clk, logs := newFakeClock(), &syncBuffer{}
	s.clk, s.logw = clk, logs
	return s, clk, logs
}

// running is a Run in progress.
type running struct {
	cancel context.CancelFunc
	code   chan int
}

func runSupervisor(t *testing.T, s *Supervisor) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	r := &running{cancel: cancel, code: make(chan int, 1)}
	go func() { r.code <- s.Run(ctx) }()
	return r
}

// stop ends Run's context, and returns what Run returns.
func (r *running) stop(t *testing.T) int {
	t.Helper()
	r.cancel()
	return r.wait(t)
}

func (r *running) wait(t *testing.T) int {
	t.Helper()
	return recv(t, r.code, "Run did not return")
}

// restartAsync calls Restart("a") on a goroutine of its own.
func restartAsync(s *Supervisor) <-chan error {
	errc := make(chan error, 1)
	go func() { errc <- s.Restart("a") }()
	return errc
}

func receive(t *testing.T, errc <-chan error) error {
	t.Helper()
	return recv(t, errc, "Restart did not return")
}
