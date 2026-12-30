// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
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
	case "sleep":
		time.Sleep(time.Hour)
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
