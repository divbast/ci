// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package contract

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/divbast/ci/harness"
)

// suite is one run of the checks against one image.
type suite struct {
	cfg    *Config
	engine harness.Engine
	// seccomp is the profile Config.SeccompProfile declares, nil for
	// none: every container the checks run is run under it.
	seccomp *seccompProfile

	// image is the image's own configuration, unless imageErr says why it
	// could not be read.
	image    harness.Config
	imageErr error

	// The container the checks run in, on an internal network, with the
	// probe installed and the app port, and the health port if there is
	// one, answering, or with Config.NoHTTP the health command passing.
	// ctrErr says why it did not come up, if it did not; network is set if
	// that much worked.
	network string
	ctr     *harness.Container
	probe   *harness.Probe
	ctrErr  error
	// mounts are those the app's Config gave that container.
	mounts []harness.Mount

	// helperStopped ends the context the checks run under, saying which of
	// Config.Helpers stopped. Each helper has a goroutine in watches that
	// calls it.
	helperStopped context.CancelCauseFunc
	watches       sync.WaitGroup
}

// up starts the container the checks run in: under the contract, on a
// network with no route out, so every check also shows the image works
// without one. loosen goes to the engine as raw flags. Why it did not come
// up, if it did not, is each check's failure that needs it, without the
// container's log: the harness prints that once, when the test ends
// failed.
func (s *suite) up(ctx context.Context, tb testing.TB, loosen []string) {
	tb.Helper()
	if err := orHelperStopped(ctx, s.start(ctx, tb, loosen)); err != nil {
		s.ctrErr = fmt.Errorf("the container under the contract did not come up: %w", withoutLog{err})
	}
}

// logMarks are where the words harness.WithLog adds for a container's log
// begin, in each of its forms: the log itself, an empty one, and one that
// could not be read.
var logMarks = []string{"; its log:\n", "; its log is empty", "; its log could not be read: "}

// withoutLog is err with the container's log that harness.WithLog added to
// its message cut out: the harness prints that log once, when the test
// ends failed, and every check that needed the container would print it
// again. errors.Is and errors.As see err as it was.
type withoutLog struct{ err error }

func (w withoutLog) Error() string {
	msg := w.err.Error()
	cut := len(msg)
	for _, mark := range logMarks {
		if i := strings.Index(msg, mark); i >= 0 && i < cut {
			cut = i
		}
	}
	if cut == len(msg) {
		return msg
	}
	return msg[:cut] + "; the harness prints its log once, when the test ends failed"
}

func (w withoutLog) Unwrap() error { return w.err }

// start is up, returning why the container did not come up.
func (s *suite) start(ctx context.Context, tb testing.TB, loosen []string) error {
	tb.Helper()
	network, err := s.engine.Network(ctx, tb, "", "", true)
	if err != nil {
		return err
	}
	s.network = network
	err = s.startHelpers(ctx, tb)
	if err != nil {
		return err
	}

	var mounts []harness.Mount
	if s.cfg.Mounts != nil {
		mounts = s.cfg.Mounts(tb)
	}
	s.mounts = mounts
	c, err := s.engine.Start(ctx, tb, &harness.RunSpec{
		Image:     s.cfg.Image,
		Network:   network,
		Confine:   harness.Contract(s.cfg.TmpfsSize),
		Env:       s.cfg.Env,
		Mounts:    mounts,
		HealthCmd: s.cfg.HealthCmd,
		Extra:     slices.Concat(s.seccomp.runFlags(), loosen),
		Probe:     s.probeSpec(),
	})
	if err != nil {
		return err
	}
	p, err := harness.AttachProbe(ctx, c)
	if err != nil {
		return stopped(ctx, c, fmt.Errorf("installing the probe: %w", err))
	}
	if err := s.awaitUp(ctx, c, p); err != nil {
		return err
	}
	if err := s.awaitReady(ctx, c, p); err != nil {
		return stopped(ctx, c, fmt.Errorf("the app never became ready: %w", err))
	}
	s.ctr, s.probe = c, p
	return nil
}

// errHelper means one of Config.Helpers stopped before the checks ended.
var errHelper = errors.New("a helper did not stay up")

// watchHelpers returns the context to run the checks under, which ends as
// ctx does, or once a helper that startHelpers starts has stopped, and a
// function that ends the watch and waits until it has.
func (s *suite) watchHelpers(ctx context.Context) (watched context.Context, unwatch func()) {
	watched, s.helperStopped = context.WithCancelCause(ctx)
	return watched, func() {
		s.helperStopped(nil)
		s.watches.Wait()
	}
}

// orHelperStopped returns err, or why ctx, which watchHelpers returned,
// ended if a helper that stopped ended it: what a check found after that
// says nothing of the app.
func orHelperStopped(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); errors.Is(cause, errHelper) {
		return cause
	}
	return err
}

// startHelpers starts each of Config.Helpers, in order, on the network the
// app's container will be on, and waits until it is ready, within
// readyWithin, before the next.
func (s *suite) startHelpers(ctx context.Context, tb testing.TB) error {
	tb.Helper()
	for _, h := range s.cfg.Helpers {
		var mounts []harness.Mount
		if h.Mounts != nil {
			mounts = h.Mounts(tb)
		}
		c, err := s.engine.Start(ctx, tb, &harness.RunSpec{
			Image:   h.Image,
			Network: s.network,
			Confine: harness.Contract(h.TmpfsSize),
			Env:     h.Env,
			Mounts:  mounts,
			// Not its container's name, which only one of the suites running
			// on the engine could have
			Extra: []string{"--network-alias", h.Name},
		})
		if err != nil {
			return fmt.Errorf("the helper %s: %w", h.Name, err)
		}
		s.watches.Go(func() { s.watch(ctx, h.Name, c) })
		if err := awaitHelper(ctx, &h, c); err != nil {
			return stopped(ctx, c, fmt.Errorf("the helper %s never became ready: %w", h.Name, err))
		}
	}
	return nil
}

// waiter is what watch needs of a [harness.Container].
type waiter interface {
	WaitExit(ctx context.Context, within time.Duration) (int, error)
}

// watch ends the checks' context, ctx, once the engine says the helper
// name, in c, has stopped. It returns then, or when ctx ends. An engine
// that fails to answer is asked again: that says nothing of the helper.
func (s *suite) watch(ctx context.Context, name string, c waiter) {
	for {
		// Longer than any suite runs: ctx is what ends the wait
		code, err := c.WaitExit(ctx, 24*time.Hour)
		if err == nil {
			s.helperStopped(fmt.Errorf("%w: %s: exit status %d; the harness prints its log once, when the test ends failed", errHelper, name, code))
			return
		}
		if harness.Pause(ctx, time.Second) != nil {
			return
		}
	}
}

// awaitHelper returns once h's own Ready says the helper in c is ready,
// within readyWithin.
func awaitHelper(ctx context.Context, h *Helper, c *harness.Container) error {
	ctx, cancel := context.WithTimeout(ctx, readyWithin)
	defer cancel()
	return h.Ready(ctx, c)
}

// probeSpec is the probe the container under test is started with: the
// core probe, and the app's own subcommands beside it.
func (s *suite) probeSpec() *harness.ProbeSpec {
	return &harness.ProbeSpec{AppPackage: s.cfg.AppProbe, PHP: s.cfg.PHP}
}

// mountTargets is where each of the mounts the app's Config gave the
// container is: what writable-mounts sets aside as the app's own.
func (s *suite) mountTargets() []string {
	targets := make([]string, len(s.mounts))
	for i, m := range s.mounts {
		targets[i] = m.Target
	}
	return targets
}

// ports is every TCP port listeners allows: AppPort, HealthPort when it
// is set, and ExtraTCPPorts.
func ports(cfg *Config) []string {
	all := []int{cfg.AppPort}
	if cfg.HealthPort != 0 {
		all = append(all, cfg.HealthPort)
	}
	p := make([]string, 0, 2+len(cfg.ExtraTCPPorts))
	for _, port := range slices.Concat(all, cfg.ExtraTCPPorts) {
		p = append(p, strconv.Itoa(port))
	}
	return p
}

// awaitUp returns once the app in c, with the probe p installed, is up:
// its app port, and its health port if it has one, answer, or with
// Config.NoHTTP its health command passes, each within readyWithin.
func (s *suite) awaitUp(ctx context.Context, c *harness.Container, p *harness.Probe) error {
	if s.cfg.NoHTTP {
		if err := awaitHealthCmd(ctx, c, s.cfg.HealthCmd); err != nil {
			return stopped(ctx, c, fmt.Errorf("the health command never passed: %w", err))
		}
		return nil
	}
	waitOn := []int{s.cfg.AppPort}
	if s.cfg.HealthPort != 0 {
		waitOn = append(waitOn, s.cfg.HealthPort)
	}
	for _, port := range waitOn {
		if _, err := p.WaitHTTP(ctx, fmt.Sprintf("http://127.0.0.1:%d/", port), readyWithin); err != nil {
			return err
		}
	}
	return nil
}

// execer is what awaitHealthCmd needs of a [harness.Container].
type execer interface {
	Exec(ctx context.Context, stdin io.Reader, argv ...string) (harness.Result, error)
	Inspect(ctx context.Context) (harness.Inspect, error)
}

// awaitHealthCmd runs cmd in c, once a second, until it exits 0. A
// container that stops first ends the wait at once, and one whose cmd
// still fails after readyWithin ends it then, each with cmd's last
// failure.
func awaitHealthCmd(ctx context.Context, c execer, cmd []string) error {
	return harness.Poll(ctx, readyWithin, time.Second, func(tryCtx context.Context) error {
		res, err := c.Exec(tryCtx, nil, cmd...)
		if err == nil && res.Code == 0 {
			return nil
		}
		if err == nil {
			err = fmt.Errorf("%q: exit status %d: %s", cmd, res.Code, strings.TrimSpace(string(res.Stdout)+string(res.Stderr)))
		}
		// ctx, not tryCtx, which has ended when cmd used up the wait.
		ins, ierr := c.Inspect(ctx)
		switch {
		case ierr != nil:
			return fmt.Errorf("%w; and then: %w", err, ierr)
		case !ins.State.Running:
			return err
		default:
			return harness.NotYet(err)
		}
	})
}

// awaitReady returns once the app's own Ready or ReadyProbe says the app
// in c, with the probe p installed, is ready: within readyWithin, as its
// ports had to answer.
func (s *suite) awaitReady(ctx context.Context, c *harness.Container, p *harness.Probe) error {
	if s.cfg.Ready == nil && s.cfg.ReadyProbe == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, readyWithin)
	defer cancel()
	if s.cfg.ReadyProbe != nil {
		return s.cfg.ReadyProbe(ctx, c, p)
	}
	return s.cfg.Ready(ctx, c)
}

// stopped adds to err how c ended, if it is no longer running, which is
// most often why err happened at all. What it logged the harness prints
// once, when the test ends failed.
func stopped(ctx context.Context, c *harness.Container, err error) error {
	ins, ierr := c.Inspect(ctx)
	if ierr != nil || ins.State.Running {
		return err
	}
	return fmt.Errorf("%w; it had stopped, exit status %d; the harness prints its log once, when the test ends failed", err, ins.State.ExitCode)
}

// container returns the probe, or why the container it runs in did not
// come up.
func (s *suite) container() (*harness.Probe, error) {
	if s.ctrErr != nil {
		return nil, s.ctrErr
	}
	return s.probe, nil
}

// defaultUser checks the user the image runs as when no --user is given,
// which no container run under the contract can show, since each passes
// --user.
func (s *suite) defaultUser(context.Context, testing.TB) ([]harness.Record, error) {
	if s.imageErr != nil {
		return nil, s.imageErr
	}
	return []harness.Record{
		equal("the image runs as uid/gid 65532 by default", harness.Contract("").User, s.image.User),
	}, nil
}

// The records runtime-user makes.
const (
	runtimeUIDRecord = "PID 1's real, effective, saved and filesystem uids"
	runtimeGIDRecord = "PID 1's real, effective, saved and filesystem gids"
)

// runtimeUser checks the user and group the server runs as once it is up,
// in all four IDs the kernel keeps of each, against the user the contract
// runs it as. default-user reads only what the image asks for, and every
// container under the contract is given --user: this reads what PID 1
// holds, which a run with another --user, or a server that changed its own
// IDs, would show.
func (s *suite) runtimeUser(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
	p, err := s.container()
	if err != nil {
		return nil, err
	}
	res, err := p.Output(ctx, "user")
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("probe user in container %s: exit status %d: %s", s.ctr, res.Code,
			strings.TrimSpace(string(res.Stdout)+string(res.Stderr)))
	}
	return runtimeUserRecords(harness.Contract("").User, string(res.Stdout))
}

// runtimeUserRecords checks out, what the probe's user subcommand printed,
// holds PID 1's Uid: and Gid: lines once each, and that each of the four
// IDs on them is the uid, or the gid, of user, given as uid:gid.
func runtimeUserRecords(user, out string) ([]harness.Record, error) {
	uid, gid, ok := strings.Cut(user, ":")
	if !ok {
		return nil, fmt.Errorf("the contract's user is %q, not uid:gid", user)
	}
	ids := make(map[string]string, 2)
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) == 0 || (f[0] != "Uid:" && f[0] != "Gid:") || ids[f[0]] != "" {
			return nil, fmt.Errorf("probe user printed %q, want one Uid: and one Gid: line", out)
		}
		if len(f) != 5 {
			return nil, fmt.Errorf("probe user printed %q, whose %s line does not hold four IDs", out, f[0])
		}
		ids[f[0]] = strings.Join(f[1:], " ")
	}
	if len(ids) != 2 {
		return nil, fmt.Errorf("probe user printed %q, want one Uid: and one Gid: line", out)
	}
	four := func(id string) string { return strings.Join(slices.Repeat([]string{id}, 4), " ") }
	return []harness.Record{
		equal(runtimeUIDRecord, four(uid), ids["Uid:"]),
		equal(runtimeGIDRecord, four(gid), ids["Gid:"]),
	}, nil
}

// fileCapabilityRecord is the record file-capability makes about binary.
// It names what the exec shows: a capability with no effective bit runs
// as any binary does, and only no-file-capability-xattr's scan sees it.
func fileCapabilityRecord(binary string) string {
	return binary + " runs under --cap-drop ALL, so it carries no effective file capability"
}

// fileCapability runs Config.Exec under the contract. A binary carrying a
// file capability with the effective bit, which --cap-drop ALL leaves out
// of the bounding set, cannot be executed at all: the kernel answers
// EPERM before a line of it runs. It runs in the foreground, since crun
// reports that refusal nowhere else.
func (s *suite) fileCapability(ctx context.Context, tb testing.TB) ([]harness.Record, error) {
	tb.Helper()
	binary := s.cfg.Exec[0]
	res, err := s.engine.Run(ctx, tb, &harness.RunSpec{
		Image:      s.cfg.Image,
		Network:    "none",
		Confine:    harness.Contract(s.cfg.TmpfsSize),
		Entrypoint: s.cfg.Exec[:1],
		Args:       s.cfg.Exec[1:],
		Extra:      s.seccomp.runFlags(),
	})
	if err != nil {
		return nil, err
	}
	found := "exit status 0"
	if res.Code != 0 {
		out := strings.TrimSpace(string(res.Stdout) + string(res.Stderr))
		found = fmt.Sprintf("exit status %d: %s", res.Code, out)
		if execRefused(out, binary) {
			found = "the kernel refused to execute it, as it does a binary carrying a file capability: " + found
		}
	}
	return []harness.Record{{
		OK:       res.Code == 0,
		What:     fileCapabilityRecord(binary),
		Expected: "exit status 0",
		Found:    found,
	}}, nil
}

// execRefused reports whether a run's output says the kernel refused to
// execute binary, in any runtime's words: runc's "exec
// /usr/local/bin/frankenphp: operation not permitted", or crun's "exec
// container process `/usr/local/bin/frankenphp`: Operation not permitted".
func execRefused(out, binary string) bool {
	return strings.Contains(strings.ToLower(out), "operation not permitted") && strings.Contains(out, binary)
}

// xattrRecord is the record no-file-capability-xattr makes.
const xattrRecord = "no file in any layer of the image carries a security.capability extended attribute"

// noFileCapabilityXattr reads the image's layers, as the engine saves
// them, for any file carrying a file capability. fileCapability can see
// only one with the effective bit, which the kernel refuses to exec, and
// only on the binary Config.Exec runs: a capability with no effective bit runs,
// as does any binary nothing runs.
func (s *suite) noFileCapabilityXattr(ctx context.Context, tb testing.TB) ([]harness.Record, error) {
	tb.Helper()
	caps, err := s.engine.FileCapabilities(ctx, tb, s.cfg.Image)
	if err != nil {
		return nil, err
	}
	return []harness.Record{equal(xattrRecord, "none", listOrNone(caps))}, nil
}

// probeCheck returns a check that runs one probe subcommand in the
// container, and takes its records.
func (s *suite) probeCheck(sub string, args ...string) func(context.Context, testing.TB) ([]harness.Record, error) {
	return func(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
		p, err := s.container()
		if err != nil {
			return nil, err
		}
		return p.Run(ctx, sub, args...)
	}
}

// noEgress checks the container cannot connect out, from a network the
// engine reports internal. The container serving there at all, and being
// healthy there, is what shows the image needs no route out.
func (s *suite) noEgress(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
	if s.network == "" {
		return nil, s.ctrErr
	}
	// harness.Network reads back what the engine made, and refuses a
	// network that is not internal.
	internal := harness.Record{
		OK:       true,
		What:     "test network really is internal",
		Expected: "true",
		Found:    "true, as " + s.engine.Name() + " network inspect reads it back",
	}
	p, err := s.container()
	if err != nil {
		return []harness.Record{internal}, err
	}
	egress, err := p.Run(ctx, "probe-egress")
	return slices.Concat([]harness.Record{internal}, egress), err
}

// healthcheckConfig checks the image's own HEALTHCHECK, which the engine
// runs on Docker. Podman never reads it from an image published as OCI,
// which is why its users pass --health-cmd, but a Docker user gets it.
func (s *suite) healthcheckConfig(context.Context, testing.TB) ([]harness.Record, error) {
	if s.imageErr != nil {
		return nil, s.imageErr
	}
	return []harness.Record{healthcheckRecord(s.cfg.Healthcheck, s.image.Healthcheck)}, nil
}

// healthcheckRecordWhat is the record healthcheck-config makes.
const healthcheckRecordWhat = "the image's HEALTHCHECK: the probe in exec form, with no shell, at the timings Config.Healthcheck states"

// healthcheckRecord checks got, the image's HEALTHCHECK, is want, in
// every field. want is in exec form: validate refuses a Config whose is
// not.
func healthcheckRecord(want Healthcheck, got *Healthcheck) harness.Record {
	r := harness.Record{
		What:     healthcheckRecordWhat,
		Expected: describe(&want),
		Found:    describe(got),
	}
	r.OK = got != nil && slices.Equal(got.Test, want.Test) && got.Interval == want.Interval &&
		got.Timeout == want.Timeout && got.StartPeriod == want.StartPeriod &&
		got.StartInterval == want.StartInterval && got.Retries == want.Retries
	return r
}

// describe says what a HEALTHCHECK is, for a record.
func describe(h *Healthcheck) string {
	if h == nil {
		return "none"
	}
	test, err := json.Marshal(h.Test)
	if err != nil {
		// Unreachable: JSON holds any list of strings.
		panic(err)
	}
	return fmt.Sprintf("%s, interval %s, timeout %s, start period %s, start interval %s, retries %d",
		test, h.Interval, h.Timeout, h.StartPeriod, h.StartInterval, h.Retries)
}

// healthProbe runs the health command in the container, as the engine's
// health check runs it.
func (s *suite) healthProbe(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
	if _, err := s.container(); err != nil {
		return nil, err
	}
	res, err := s.ctr.Exec(ctx, nil, s.cfg.HealthCmd...)
	if err != nil {
		return nil, err
	}
	probe := s.cfg.HealthCmd[len(s.cfg.HealthCmd)-1]
	out := strings.TrimSpace(string(res.Stdout) + string(res.Stderr))
	return []harness.Record{
		equal(probe+" exits 0", "0", strconv.Itoa(res.Code)),
		equal(probe+" prints nothing", "", out),
	}, nil
}

// engineHealthyRecord is the record engine-healthy makes, under one name
// on both engines: which engine said so is in what it found.
const engineHealthyRecord = "the engine reports the container healthy within the start period and three intervals"

// engineHealthy has the engine's own health machinery judge the
// container, on its own schedule, as it would for a user: Docker runs the
// image's HEALTHCHECK, and Podman the --health-cmd it was given, from the
// systemd timer it sets up for it. A shell-form command needs /bin/sh,
// which no divbast image has, so only the exec form can pass.
func (s *suite) engineHealthy(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
	if _, err := s.container(); err != nil {
		return nil, err
	}
	// The image's own start period bounds the wait, as it bounds Docker's
	// patience with a failing check.
	startPeriod := s.cfg.Healthcheck.StartPeriod
	if s.image.Healthcheck != nil {
		startPeriod = s.image.Healthcheck.StartPeriod
	}
	r := harness.Record{OK: true, What: engineHealthyRecord, Expected: "healthy", Found: s.engine.Name() + " reports it healthy"}
	if err := s.ctr.EngineHealthy(ctx, startPeriod); err != nil {
		r.OK, r.Found = false, err.Error()
	}
	return []harness.Record{r}, nil
}

// healthPortOnly checks the health port serves /healthz and nothing else,
// and the app port does not serve /healthz. A path that gets no answer is
// a failing record of its own.
func (s *suite) healthPortOnly(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
	p, err := s.container()
	if err != nil {
		return nil, err
	}
	type target struct {
		port int
		path string
	}
	targets := make([]target, 0, len(s.cfg.HealthOnly404)+1)
	for _, path := range s.cfg.HealthOnly404 {
		targets = append(targets, target{s.cfg.HealthPort, path})
	}
	targets = append(targets, target{s.cfg.AppPort, "/healthz"})

	records := make([]harness.Record, 0, len(targets))
	for _, tg := range targets {
		var found string
		resp, err := p.HTTP(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", tg.port, tg.path), nil, "")
		if err != nil {
			found = "no answer: " + err.Error()
		} else {
			found = strconv.Itoa(resp.Status)
		}
		records = append(records, equal(fmt.Sprintf("GET :%d%s", tg.port, tg.path), "404", found))
	}
	return records, nil
}

// healthOnAppPort checks the app serves its health route, Config.HealthPath,
// on the app port, as an app with one listener and no wrapper process
// does. No answer is a failing record.
func (s *suite) healthOnAppPort(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
	p, err := s.container()
	if err != nil {
		return nil, err
	}
	var found string
	resp, err := p.HTTP(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", s.cfg.AppPort, s.cfg.HealthPath), nil, "")
	if err != nil {
		found = "no answer: " + err.Error()
	} else {
		found = strconv.Itoa(resp.Status)
	}
	return []harness.Record{equal(fmt.Sprintf("GET :%d%s", s.cfg.AppPort, s.cfg.HealthPath), "200", found)}, nil
}

// The records no-volume makes.
const (
	volumeRecord     = "the image declares no VOLUME"
	mountsRecordWhat = "the mounts the engine reports are exactly the tmpfs at /tmp and Config.Mounts (Mounts, HostConfig.Tmpfs)"
)

// noVolume checks the image declares no volume, which the engine would
// mount writable whatever the run asked, and that the mounts the engine
// reports for the container under the contract are exactly the tmpfs the
// contract grants and the ones the app's Config gave it. Podman's
// --read-only adds tmpfs mounts of its own, which it does not report.
func (s *suite) noVolume(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
	if s.imageErr != nil {
		return nil, s.imageErr
	}
	declared := equal(volumeRecord, "none", listOrNone(slices.Sorted(maps.Keys(s.image.Volumes))))
	if _, err := s.container(); err != nil {
		return []harness.Record{declared}, err
	}
	ins, err := s.ctr.Inspect(ctx)
	if err != nil {
		return []harness.Record{declared}, err
	}
	return []harness.Record{declared, mountsRecord(s.mounts, &ins), probeMountRecord(&ins)}, nil
}

// probeMountRecordWhat is the record no-volume makes of the probe's own
// mount.
const probeMountRecordWhat = "the probe's volume is mounted read-only at " + harness.ProbeMount + ", and only there"

// probeMountRecord checks the mounts ins reports at harness.ProbeMount are
// exactly the probe's volume, read-only, once: mountsRecord sets that one
// aside, and a writable one would let the container change the probe the
// checks run.
func probeMountRecord(ins *harness.Inspect) harness.Record {
	var at []string
	for _, m := range ins.Mounts {
		if m.Destination == harness.ProbeMount {
			at = append(at, mountName(m.Type, m.Destination, m.RW))
		}
	}
	found := "none"
	if len(at) > 0 {
		found = strings.Join(at, ", ")
	}
	return equal(probeMountRecordWhat, mountName("volume", harness.ProbeMount, false), found)
}

// mountsRecord checks the mounts ins reports are exactly the contract's
// tmpfs at /tmp and given, the mounts the app's Config gave the
// container, each read-only if it was given so. The probe's own volume,
// read-only at harness.ProbeMount, is set aside, once: the harness
// mounts it to run the checks, and nothing ships with it.
func mountsRecord(given []harness.Mount, ins *harness.Inspect) harness.Record {
	want := make([]string, 0, 1+len(given))
	want = append(want, "tmpfs /tmp")
	for _, m := range given {
		kind := "bind"
		if m.Volume {
			kind = "volume"
		}
		want = append(want, mountName(kind, m.Target, !m.ReadOnly))
	}
	found := make([]string, 0, len(ins.HostConfig.Tmpfs)+len(ins.Mounts))
	for dest := range ins.HostConfig.Tmpfs {
		found = append(found, mountName("tmpfs", dest, true))
	}
	probe := false
	for _, m := range ins.Mounts {
		if !probe && m.Type == "volume" && m.Destination == harness.ProbeMount && !m.RW {
			probe = true
			continue
		}
		found = append(found, mountName(m.Type, m.Destination, m.RW))
	}
	slices.Sort(want)
	slices.Sort(found)
	foundText := "none"
	if len(found) > 0 {
		foundText = strings.Join(slices.Compact(found), ", ")
	}
	return equal(mountsRecordWhat, strings.Join(want, ", "), foundText)
}

// mountName names a mount for mountsRecord: its kind and where it is in
// the container, and whether the container may not write to it.
func mountName(kind, dest string, rw bool) string {
	if rw {
		return kind + " " + dest
	}
	return kind + " " + dest + " (read-only)"
}

// hostConfig checks how the engine ran the container, which no probe
// inside it can see: a raw flag a test passed could have loosened any of
// it.
func (s *suite) hostConfig(ctx context.Context, _ testing.TB) ([]harness.Record, error) {
	if _, err := s.container(); err != nil {
		return nil, err
	}
	ins, err := s.ctr.Inspect(ctx)
	if err != nil {
		return nil, err
	}
	return hostConfigRecords(ins.HostConfigJSON, s.seccomp)
}

// hostConfigRecords checks raw, the HostConfig the engine printed, is the
// contract's: no capability added, not privileged, a read-only root,
// seccomp, AppArmor and SELinux left as the engine confines by default, or
// seccomp under seccomp, the profile Config.SeccompProfile declares, when
// it is not nil, no init in front of the server, and a network namespace
// of the container's own.
//
// A field left out would read as its zero value, which for all but
// ReadonlyRootfs is the value the contract wants, so each record but
// Init's fails when its field is not there at all. Docker and Podman both
// print every one of them, except Docker's Init, which it leaves out
// unless --init was given.
func hostConfigRecords(raw json.RawMessage, seccomp *seccompProfile) ([]harness.Record, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("the engine's HostConfig: %w", err)
	}
	if fields == nil {
		return nil, fmt.Errorf("the engine printed no HostConfig, but %q", raw)
	}
	var h harness.HostConfig
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("the engine's HostConfig: %w", err)
	}
	records := hostConfigValues(&h, seccomp)
	for i, field := range hostConfigFields {
		if _, ok := fields[field]; field != "" && !ok {
			records[i].OK = false
			records[i].Found = "absent: the engine printed no HostConfig." + field
		}
	}
	return records, nil
}

// hostConfigFields names the field each of hostConfigValues' records
// reads, in order, and must find printed: all but Init's.
var hostConfigFields = []string{"CapAdd", "Privileged", "ReadonlyRootfs", "SecurityOpt", "SecurityOpt", "", "NetworkMode"}

// noNewPrivilegesRecordWhat is the record host-config makes of
// no-new-privileges.
const noNewPrivilegesRecordWhat = "the engine sets no-new-privileges (HostConfig.SecurityOpt)"

// noNewPrivileges reports whether opts, as either engine records them,
// set no-new-privileges and never unset it: Docker keeps the option as it
// was typed, the bare word or with a value after ":" or "=", which it
// reads with strconv.ParseBool, and Podman writes the bare word for each
// and drops one set false. A value Docker could not read proves nothing,
// so it fails as one set false does.
func noNewPrivileges(opts []string) bool {
	set := false
	for _, opt := range opts {
		value, ok := strings.CutPrefix(opt, "no-new-privileges")
		switch {
		case !ok:
			continue
		case value == "":
			set = true
			continue
		case value[0] != ':' && value[0] != '=':
			continue
		}
		if on, err := strconv.ParseBool(value[1:]); err != nil || !on {
			return false
		}
		set = true
	}
	return set
}

// hostConfigValues checks the values in h, as hostConfigRecords says.
func hostConfigValues(h *harness.HostConfig, seccomp *seccompProfile) []harness.Record {
	withInit := "unset"
	if h.Init != nil {
		withInit = strconv.FormatBool(*h.Init)
	}
	return []harness.Record{
		equal("the engine adds no capability (HostConfig.CapAdd)", "none", listOrNone(h.CapAdd)),
		equal("the container is not privileged (HostConfig.Privileged)", "false", strconv.FormatBool(h.Privileged)),
		equal("the engine mounts the root filesystem read-only (HostConfig.ReadonlyRootfs)", "true", strconv.FormatBool(h.ReadonlyRootfs)),
		securityOptRecord(h.SecurityOpt, seccomp),
		{
			OK:       noNewPrivileges(h.SecurityOpt),
			What:     noNewPrivilegesRecordWhat,
			Expected: "no-new-privileges",
			Found:    listOrNone(shownSecurityOpts(h.SecurityOpt, seccomp)),
		},
		{
			OK:       h.Init == nil || !*h.Init,
			What:     "the engine puts no init before the entrypoint (HostConfig.Init)",
			Expected: "unset or false",
			Found:    withInit,
		},
		{
			OK:       !sharesNetwork(h.NetworkMode),
			What:     "the container shares no other network namespace (HostConfig.NetworkMode)",
			Expected: "a network of its own: not host, container:<id> or ns:<path>",
			Found:    h.NetworkMode,
		},
	}
}

// securityOptRecord checks no option in opts loosens seccomp, AppArmor or
// SELinux. With seccomp, the profile Config.SeccompProfile declares, opts
// must hold the option that runs the container under it once, as either
// engine records it, and it alone of the seccomp options.
func securityOptRecord(opts []string, seccomp *seccompProfile) harness.Record {
	r := harness.Record{
		What:     "no security option turns off seccomp, AppArmor or SELinux confinement (HostConfig.SecurityOpt)",
		Expected: "no seccomp or apparmor option, and no label=disable",
	}
	declared, loosening := 0, 0
	for _, opt := range opts {
		switch {
		case seccomp.is(opt):
			declared++
		case loosens(opt):
			loosening++
		}
	}
	r.Found = listOrNone(shownSecurityOpts(opts, seccomp))
	r.OK = loosening == 0
	if seccomp != nil {
		r.Expected = "seccomp=" + seccomp.path + ", the declared profile, once, no other seccomp or apparmor option, and no label=disable"
		r.OK = r.OK && declared == 1
	}
	return r
}

// shownSecurityOpts is opts as a record shows them: each as the engine
// recorded it, but the option that runs the container under seccomp, the
// declared profile, by the profile's path, not the JSON Docker records.
func shownSecurityOpts(opts []string, seccomp *seccompProfile) []string {
	shown := slices.Clone(opts)
	for i, opt := range shown {
		if seccomp.is(opt) {
			shown[i] = "seccomp=" + seccomp.path
		}
	}
	return shown
}

// loosens reports whether a --security-opt value, as either engine
// records it, changes how seccomp or AppArmor confine the container, or
// turns SELinux labelling off. A profile of one's own counts: nothing
// here can tell whether it confines as tightly as the engine's default.
// securityOptRecord sets aside only the profile Config.SeccompProfile
// declares, which the contract checked before the run.
// Docker takes a colon between key and value as well as =.
func loosens(opt string) bool {
	key, value := opt, ""
	if i := strings.IndexAny(opt, "=:"); i >= 0 {
		key, value = opt[:i], opt[i+1:]
	}
	switch strings.ToLower(key) {
	case "seccomp", "apparmor":
		return true
	case "label":
		return strings.EqualFold(value, "disable")
	default:
		return false
	}
}

// sharesNetwork reports whether a NetworkMode, as either engine reports
// it, is a network namespace other than one of the container's own: the
// host's, another container's, or on Podman one joined by its path.
func sharesNetwork(mode string) bool {
	return mode == "host" || strings.HasPrefix(mode, "container:") || strings.HasPrefix(mode, "ns:")
}

// equal is a record of what, ok when found is want.
func equal(what, want, found string) harness.Record {
	return harness.Record{OK: found == want, What: what, Expected: want, Found: found}
}

// listOrNone returns list joined by spaces, or "none" when it is empty.
func listOrNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, " ")
}
