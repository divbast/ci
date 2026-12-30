// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// waitFor bounds, in real time, every wait in these tests, so a test that
// goes wrong fails instead of hanging. Nothing waits for it to pass.
const waitFor = 10 * time.Second

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "fake" {
		os.Exit(fake(os.Args[2], os.Getenv("FAKE_DIR")))
	}
	BecomeSubreaper()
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
	tmp := filepath.Join(dir, name+".tmp")
	// G703: dir is the folder the test made, passed in FAKE_DIR
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(c.Pid)), 0o600); err != nil { //nolint:gosec // G703: as above
		return nil, err
	}
	return c, os.Rename(tmp, filepath.Join(dir, name)) //nolint:gosec // G703: as above
}
