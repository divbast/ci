// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// execResult is what Exec returned.
type execResult struct {
	out []byte
	err error
}

// execAsync calls Exec on a goroutine of its own, for the fake in mode with
// dir as its folder.
func execAsync(ctx context.Context, s *Supervisor, mode, dir string) <-chan execResult {
	c := make(chan execResult, 1)
	go func() {
		out, err := s.Exec(ctx, fakeArgv(mode), fakeEnv(dir), nil)
		c <- execResult{out, err}
	}()
	return c
}

// TestExecOneOff: Exec passes stdin, returns stdout, takes the exit status
// from the reaper, and kills the program when ctx ends.
func TestExecOneOff(t *testing.T) {
	t.Parallel()
	s := New(nil, production, nil)
	bin := os.Args[0]

	t.Run("stdin to stdout", func(t *testing.T) {
		t.Parallel()
		out, err := s.Exec(t.Context(), fakeArgv("echo0"), fakeEnv(""), []byte("a\x00b\nc"))
		if err != nil || string(out) != "a\x00b\nc" {
			t.Errorf("got %q, %v; want %q, no error", out, err, "a\x00b\nc")
		}
	})
	t.Run("exit status", func(t *testing.T) {
		t.Parallel()
		out, err := s.Exec(t.Context(), fakeArgv("echo3"), fakeEnv(""), []byte("x"))
		if want := bin + " exited with status 3"; err == nil || err.Error() != want {
			t.Errorf("got the error %v, want %q", err, want)
		}
		if string(out) != "x" {
			t.Errorf("got stdout %q, want %q", out, "x")
		}
	})
	t.Run("context ends", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dir := t.TempDir()
		done := execAsync(ctx, s, "deaf", dir)
		pid := childPID(t, dir, "ready")
		killAtEnd(t, pid)
		cancel()
		err := recv(t, done, "Exec did not return").err
		if !errors.Is(err, context.Canceled) || !strings.HasPrefix(err.Error(), bin+": ") {
			t.Errorf("got the error %v, want one naming %s and wrapping %v", err, bin, context.Canceled)
		}
		waitGone(t, pid)
	})
	t.Run("no program", func(t *testing.T) {
		t.Parallel()
		if _, err := s.Exec(t.Context(), nil, nil, nil); err == nil {
			t.Error("an empty argv: no error")
		}
		missing := t.TempDir() + "/missing"
		if _, err := s.Exec(t.Context(), []string{missing}, nil, nil); err == nil || !strings.Contains(err.Error(), missing) {
			t.Errorf("a missing program: got %v, want an error naming it", err)
		}
	})
}

// TestExecFoldsStderr: a one-off program's stderr never reaches PID 1's.
// One that fails after writing many lines there gives an error of one
// line, ending with its last line that is not empty; one that succeeds
// gives no error.
func TestExecFoldsStderr(t *testing.T) { //nolint:paralleltest // it replaces os.Stderr, which every test shares
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	leaked := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(r) // the write end's close ends it
		leaked <- b
	}()
	saved := os.Stderr
	os.Stderr = w
	s := New(nil, production, nil)
	_, failed := s.Exec(t.Context(), fakeArgv("stderr3"), fakeEnv(""), nil)
	_, worked := s.Exec(t.Context(), fakeArgv("stderr0"), fakeEnv(""), nil)
	os.Stderr = saved
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if want := os.Args[0] + " exited with status 3: the last line"; failed == nil || failed.Error() != want {
		t.Errorf("a failed run: got the error %v, want %q", failed, want)
	}
	if worked != nil {
		t.Errorf("a run that worked: got the error %v, want none", worked)
	}
	if b := <-leaked; len(b) > 0 {
		t.Errorf("PID 1's stderr got %d bytes of the program's, starting %q, want none", len(b), b[:min(len(b), 60)])
	}
}

// TestExecManyAtOnce: programs that end at once, while others start, each
// give their own status.
func TestExecManyAtOnce(t *testing.T) {
	t.Parallel()
	s := New(nil, production, nil)
	modes := []string{"exit0", "exit3"}
	runs := make([]<-chan execResult, 40)
	for i := range runs {
		runs[i] = execAsync(t.Context(), s, modes[i%2], "")
	}
	for i, run := range runs {
		got := recv(t, run, "Exec did not return: its status was lost")
		if want := i%2 == 0; (got.err == nil) != want {
			t.Errorf("%s: got the error %v", modes[i%2], got.err)
		}
	}
}

// TestExecStdoutCutShort: when ctx ends after the program has exited 0
// but before its stdout has been read to the end, Exec returns ctx's
// error and no output, never the part it read as a success.
func TestExecStdoutCutShort(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := t.TempDir()
	done := execAsync(ctx, New(nil, production, nil), "hold-stdout", dir)
	killAtEnd(t, childPID(t, dir, "child"))
	waitGone(t, childPID(t, dir, "ready"))
	cancel()
	got := recv(t, done, "Exec did not return")
	if !errors.Is(got.err, context.Canceled) || got.out != nil {
		t.Errorf("got %q, %v; want no output and an error wrapping %v", got.out, got.err, context.Canceled)
	}
}
