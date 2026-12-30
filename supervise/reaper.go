// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package supervise

import (
	"errors"
	"os"
	"sync"
	"syscall"
)

// reap is the process's one reaper.
var reap = newReaper()

// reaper collects the exit status of every child of the process, with one
// goroutine calling Wait4(-1), and hands each to whoever started it.
//
// A child can end, and be collected, before its starter has claimed its
// PID. So a start is announced with begin, and while any start is in
// progress, a status no one has claimed is kept for its claim. Once no
// start is in progress, the statuses left unclaimed are dropped: they
// belong to processes nobody here started, such as those the kernel
// passes to PID 1 when their parent ends first.
type reaper struct {
	once sync.Once
	wake chan struct{} // a child now exists, for Wait4 to wait for

	mu      sync.Mutex
	waiting map[int]chan syscall.WaitStatus // claimed, and not yet collected
	early   map[int]syscall.WaitStatus      // collected, and not yet claimed
	starts  int                             // starts begun and not yet claimed or abandoned
}

func newReaper() *reaper {
	return &reaper{
		wake:    make(chan struct{}, 1),
		waiting: make(map[int]chan syscall.WaitStatus),
		early:   make(map[int]syscall.WaitStatus),
	}
}

// ensure starts r's goroutine, once.
func (r *reaper) ensure() {
	r.once.Do(func() { go r.run() })
}

func (r *reaper) run() {
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		switch {
		case err == nil:
			r.reaped(pid, ws)
		case errors.Is(err, syscall.EINTR):
		default:
			// ECHILD: no child exists until the next start
			<-r.wake
		}
	}
}

// reaped hands pid's status to its claim, or keeps it for one.
func (r *reaper) reaped(pid int, ws syscall.WaitStatus) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.waiting[pid]; ok {
		delete(r.waiting, pid)
		c <- ws
		return
	}
	if r.starts > 0 {
		r.early[pid] = ws
	}
}

// start has f start a process, and claims it: status receives its exit
// status, even when it ends before f returns.
func (r *reaper) start(f func() (*os.Process, error)) (p *os.Process, status <-chan syscall.WaitStatus, err error) {
	r.ensure()
	r.begin()
	p, err = f()
	if err != nil {
		r.abandon()
		return nil, nil, err
	}
	r.started()
	return p, r.claim(p.Pid), nil
}

// begin announces a start, before the process exists.
func (r *reaper) begin() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts++
}

// started tells r's goroutine that a child exists, once the start has
// made one.
func (r *reaper) started() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// claim ends a start that made pid. The channel it returns receives pid's
// exit status.
func (r *reaper) claim(pid int) <-chan syscall.WaitStatus {
	c := make(chan syscall.WaitStatus, 1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if ws, ok := r.early[pid]; ok {
		delete(r.early, pid)
		c <- ws
	} else {
		r.waiting[pid] = c
	}
	r.end()
	return c
}

// abandon ends a start that made no process.
func (r *reaper) abandon() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.end()
}

// end ends a start, under r.mu.
func (r *reaper) end() {
	r.starts--
	if r.starts == 0 {
		clear(r.early)
	}
}

// signal sends sig to target, which is pid for the process alone or -pid
// for its group, unless the process has been collected. status is what
// claim returned for it: another process may have been given its PID
// since, and claimed with a channel of its own.
func (r *reaper) signal(pid int, status <-chan syscall.WaitStatus, target int, sig syscall.Signal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Until it is collected the PID is the process's, a zombie's at worst.
	// Wait4 frees it just before reaped takes the lock, but it is very
	// unlikely to name another process already: the kernel hands out PIDs
	// in rising order, so it would have to come round to this one in that
	// moment
	if r.waiting[pid] == status {
		_ = syscall.Kill(target, sig) // ESRCH: a zombie's group, whose status is on its way
	}
}
