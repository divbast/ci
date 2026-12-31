// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package contract is the confinement contract every divbast image makes,
// as checks an app's acceptance suite runs against its image. An app
// supplies a short [Config], and [Run] makes each check a subtest. Each
// checks exactly this, and no more:
//
//   - default-user: the image's own configuration names 65532:65532 as
//     its user;
//   - runtime-user: PID 1 runs as 65532:65532, in each of the real,
//     effective, saved and filesystem IDs its status gives for each;
//   - file-capability: Config.Exec runs to exit 0 under --cap-drop ALL,
//     which the kernel refuses to a binary whose file capability has the
//     effective bit;
//   - no-file-capability-xattr: no file in any layer of the image, as the
//     engine saves it, carries a security.capability extended attribute,
//     with the effective bit or without, on whatever file;
//   - caps: PID 1 holds no capability, in any of its five sets;
//   - no-new-privs: PID 1 runs with no_new_privs set, so nothing it execs
//     can gain a privilege, as its status gives it;
//   - seccomp: PID 1 is confined by a seccomp filter, as its status gives
//     it;
//   - read-only: creating /.divbast-write-probe fails because the root is
//     mounted read-only;
//   - no-volume: the image declares no VOLUME, the mounts the engine
//     reports (Mounts and HostConfig.Tmpfs) are exactly tmpfs /tmp plus
//     Config.Mounts, beside the probe's own volume, and that volume is
//     mounted read-only at /divbast/probe, once;
//   - writable-mounts: every mount the container's user can write, but
//     Config.Mounts, is noexec, nosuid and nodev, and /tmp is a tmpfs it
//     can write. On Podman this is what catches the tmpfs mounts
//     --read-only adds of its own, at /run and /var/tmp, unless
//     --read-only-tmpfs=false is given, which it does not report;
//   - pid1: PID 1's comm is the file name of Config.PID1's first word, as
//     the kernel cuts it to 15 bytes, and its whole argv is Config.PID1;
//   - no-shell: nothing is at /bin/sh, /bin/bash or /bin/dash, and a path
//     the probe may not look up counts as one that is there;
//   - no-package-manager: no dpkg, apt, apk, rpm, dnf, microdnf or yum is
//     on PID 1's PATH or in the usual directories. The package database
//     a scanner reads, /var/lib/dpkg/status.d, is no package manager, and
//     stays;
//   - listeners: the processes in the container listen on Config.AppPort,
//     Config.HealthPort, when it has one, and Config.ExtraTCPPorts alone,
//     hold no unconnected UDP socket, which anyone could send to, and the
//     probe can read the descriptors of every one of them. A UDP socket
//     connected to one peer, such as the one a name lookup by glibc or Go
//     holds to its resolver, passes;
//   - no-egress: the container's network is one the engine reports
//     internal, and a TCP connect from it to 9.9.9.9:443 fails;
//   - healthcheck-config: its HEALTHCHECK is Config.Healthcheck, in exec
//     form, in every field;
//   - health-probe: Config.HealthCmd, run in the container, exits 0 and
//     prints nothing;
//   - engine-healthy: the engine runs the health check on its own
//     schedule, Docker from the image's HEALTHCHECK and Podman from the
//     systemd timer its --health-cmd sets up, and reports the container
//     healthy within the image's start period and three of the intervals
//     it runs the check at;
//   - health-port-only, when Config.HealthPort is set: each path in
//     Config.HealthOnly404, which may not be empty, answers 404 on the
//     health port, and /healthz answers 404 on the app port;
//   - health-on-app-port, when Config.HealthPath is set and HealthPort is
//     0, for an app with one listener and no wrapper process: Config.
//     HealthPath answers 200 on the app port. It runs in health-port-only's
//     place, and the app has no health port;
//   - host-config: the engine reports adding no capability, no
//     --privileged, a read-only root, no security option that loosens
//     seccomp, AppArmor or SELinux, no-new-privileges, no init before the
//     entrypoint, and a network namespace of the container's own, and
//     leaves none of those fields out but Init. With Config.SeccompProfile
//     set, the one seccomp option it allows, and needs, is that profile's.
//
// With Config.NoHTTP set, for an app that speaks no HTTP, such as a
// database, neither health-port-only nor health-on-app-port runs, since
// there is no health route to ask: health-probe and engine-healthy alone
// show the app's health. Every other check runs as it is. The contract
// sends the app no HTTP request, and starts the checks once
// Config.HealthCmd exits 0 in the container.
//
// Every container a check runs is run under exactly the confinement the
// contract claims, so no check can pass under a looser one. The container
// the checks share is on a network with no route out, so its serving
// there, and being healthy there, shows the image needs none. The records
// keep the names LibreSpeed's bash suite gave them, so an app's suite
// ported from bash still makes every check it made, and logs each one to
// $DIVBAST_CHECK_LOG through [harness.Checks]. no-volume's,
// no-file-capability-xattr's and runtime-user's are the contract's own:
// that suite had none of those checks. Three more are named for what they
// show: file-capability's, healthcheck-config's, and engine-healthy's,
// which has one name on both engines.
//
// An app that needs another container beside it, such as its database,
// names it in Config.Helpers. The contract starts it on that same network,
// under the same confinement, before the app. Every check is of the app's
// container alone.
//
// What the checks print, and what the harness prints for them, such as
// the log of a container that did not come up, goes to the test's log,
// and from there to a CI job's. That log is printed once, when the test
// ends failed: each check that needed the container says only why it did
// not come up. A helper's log is printed with it. A suite whose container,
// or whose helper, may print a secret, a password it was given or one the
// app made, sets [Config.Redact], and every message passes through it
// first.
package contract

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/divbast/ci/harness"
)

// Healthcheck is an image's HEALTHCHECK: its command, starting "CMD" for
// the exec form, and its timings, zero for one left unset.
type Healthcheck = harness.Healthcheck

// PHP is a PHP app's own probe subcommands, as [harness.PHPProbe] gives
// them: its PHP binary, and its app.php.
type PHP = harness.PHPProbe

// Helper is a container the app needs beside it, such as its database. It
// runs on the network the app's container is on, which has no route out,
// under the same confinement, [harness.Contract], and is removed when the
// app's is.
type Helper struct {
	// Name is the host name the app reaches it by.
	Name string
	// Image is its image.
	Image string
	// Env is set in it.
	Env map[string]string
	// Mounts, when set, returns the mounts it needs, as Config.Mounts does.
	Mounts func(tb testing.TB) []harness.Mount
	// TmpfsSize sizes its own /tmp, as Config.TmpfsSize does the app's.
	// Empty gives it none.
	TmpfsSize string
	// Ready returns once the helper in c is ready for the app, or an error
	// saying why it never was. Its context ends a minute after it is
	// called, or once a helper has stopped. It runs the helper's health
	// command with c.Exec rather than wait with c.EngineHealthy: Podman
	// runs no health check of a helper's.
	Ready func(ctx context.Context, c *harness.Container) error
}

// Config is what an app's contract says about its image.
type Config struct {
	// Image is the image under test. Empty takes $IMAGE.
	Image string
	// AppPort is the port the app serves on, and HealthPort the one only
	// /healthz answers on. HealthPort 0 means the app has no health port:
	// set HealthPath, or NoHTTP, and HealthOnly404 stays empty.
	AppPort, HealthPort int
	// HealthPath is the path the app serves its health route at on
	// AppPort, such as "/ping", when HealthPort is 0. Set one of
	// HealthPort and HealthPath, not both.
	HealthPath string
	// NoHTTP says the app speaks no HTTP, such as a database: HealthPort,
	// HealthPath and HealthOnly404 stay empty. The app counts as up once
	// HealthCmd exits 0 in the container, within the minute a port has to
	// answer in, and the contract sends it no HTTP request. HealthCmd must
	// pass only once the app listens on its TCP ports, since the checks
	// begin as soon as it does: one that asks over a Unix socket the app
	// opens first would make listeners fail now and then. health-port-only
	// and health-on-app-port are left out, and every other check runs.
	NoHTTP bool
	// TmpfsSize sizes the one tmpfs the contract grants, at /tmp.
	TmpfsSize string
	// PID1 is PID 1's whole argv once the image has started: the server,
	// as its bootstrap hands over to it.
	PID1 []string
	// Exec is an argv that runs to exit 0 under the contract with no
	// network, its first word an absolute path to one of the app's own
	// binaries, such as ["/usr/local/bin/frankenphp", "version"]:
	// file-capability runs it, and the kernel refuses to execute a binary
	// that carries an effective file capability.
	Exec []string
	// ExtraTCPPorts are the TCP ports the app listens on in this
	// configuration beside AppPort and HealthPort, such as a Gopher
	// server's. listeners allows these and no others.
	ExtraTCPPorts []int
	// HealthCmd is the image's health command, as a Podman user passes it
	// with --health-cmd.
	HealthCmd []string
	// Healthcheck is the image's HEALTHCHECK, exactly: "CMD" followed by
	// HealthCmd, and the timings.
	Healthcheck Healthcheck
	// Env is set in the container the checks run in.
	Env map[string]string
	// Mounts, when set, returns the mounts that container needs, such as
	// a volume made with [harness.Engine.Volume]. It may fail tb.
	Mounts func(tb testing.TB) []harness.Mount
	// Helpers are the containers the app needs beside it, such as its
	// database. They start before it, one after another in the order given,
	// each once the one before it is ready. The checks are of the app's
	// container alone, as is the rest of the Config. A helper that stops
	// before the checks end fails every check from then on.
	Helpers []Helper
	// Ready, when set, returns once the app in c is ready to be checked,
	// after the app port, and the health port if there is one, answer, or
	// with NoHTTP after HealthCmd exits 0, or an error saying why it never
	// was. Its context ends a minute after it is called, as long as each
	// port had to answer.
	Ready func(ctx context.Context, c *harness.Container) error
	// ReadyProbe is Ready, given as well the probe the contract attached
	// in c, with AppProbe or PHP beside the core probe, for an app that
	// asks its app through the probe. Set Ready or ReadyProbe, not both.
	ReadyProbe func(ctx context.Context, c *harness.Container, p *harness.Probe) error
	// AppProbe is the app's own Go probe: a main package of the module
	// under test, as go build takes it from the module's root, such as
	// "./test/probe", mounted beside the core probe. Empty for none.
	AppProbe string
	// PHP is a PHP app's own probe subcommands, written into the
	// container's /tmp and run under its PHP. Nil for none.
	PHP *PHP
	// HealthOnly404 holds the paths that must answer 404 on HealthPort,
	// such as the app's own pages: one at least when HealthPort is set,
	// and none when it is 0.
	HealthOnly404 []string
	// Scenario, when set, names the configuration the container under the
	// contract runs in, such as "telemetry off", for a suite that runs the
	// contract once for each configuration it supports. Each check's name
	// gains the prefix "<Scenario>: ", and so do the records of the two
	// checks that judge the app's health in that configuration,
	// health-probe and engine-healthy, as LibreSpeed's bash suite named
	// them. The records of the confinement checks hold whatever the
	// configuration, and keep their names.
	Scenario string
	// Redact, when set, rewrites every message before the test's log has
	// it: each that the contract writes there, its records, failures and
	// skips among them, and each that the harness writes there for it, the
	// logs of the container under the contract and of Helpers included,
	// such as replacing each password the suite gave a container, or the app
	// made, with <password>. It is given each message whole, and may be called
	// from more than one goroutine. A failing record quotes what it found as %q
	// does, on its own line and in its check's failure, so a secret there that
	// holds a quote, a backslash or a control character arrives escaped, as %q
	// writes it; a passing record, and an error a check stopped on, print it as
	// it is. Redact matches both forms. Nil leaves every message as it is.
	Redact func(string) string
	// SeccompProfile, when set, is the path of the seccomp profile the
	// image needs, such as "chromium-seccomp.json", relative to the test's
	// working directory, its package's, unless absolute. It must be
	// Docker's default profile, as ci pins it at
	// contract/seccomp/docker-default.json, with rules added that only
	// allow syscalls in AllowedSeccompAdditions: [CheckSeccompProfile]
	// checks it before anything runs, and a profile it refuses fails every
	// check. Every container the checks run is run under it, and
	// host-config accepts that one seccomp option and no other. Empty
	// leaves seccomp as the engine confines by default. Under some engines
	// clone3 may still fail with ENOSYS though the profile allows it,
	// since the default's rule that returns that error stays beside the
	// added allow; glibc then falls back to clone.
	SeccompProfile string
}

// validate refuses a Config that cannot be checked, or whose checks
// would prove nothing.
func (c *Config) validate() error {
	var errs []error
	if c.Image == "" {
		errs = append(errs, errors.New("no image to check: set Config.Image, or IMAGE"))
	}
	if c.AppPort < 1 || c.AppPort > 65535 {
		errs = append(errs, fmt.Errorf("the port in Config.AppPort, %d, is not a TCP port", c.AppPort))
	}
	errs = append(errs, c.validateHealthRoute()...)
	if strings.ContainsAny(c.Scenario, "\t\n\r") {
		errs = append(errs, fmt.Errorf("Config.Scenario is %q: a record's name is one line", c.Scenario))
	}
	if c.TmpfsSize == "" {
		errs = append(errs, errors.New("Config.TmpfsSize is empty: the contract's one tmpfs, /tmp, needs its size"))
	}
	switch {
	case c.NoHTTP: // validateHealthRoute refuses any HealthOnly404
	case c.HealthPort != 0 && len(c.HealthOnly404) == 0:
		errs = append(errs, errors.New("Config.HealthOnly404 is empty: health-port-only would check the app port alone, "+
			"and nothing of what the health port refuses"))
	case c.HealthPort == 0 && len(c.HealthOnly404) > 0:
		errs = append(errs, errors.New("Config.HealthOnly404 is set with no health port: it names paths the health port "+
			"refuses, and health-on-app-port checks none"))
	}
	if c.Ready != nil && c.ReadyProbe != nil {
		errs = append(errs, errors.New("Config.Ready and Config.ReadyProbe are both set: set one"))
	}
	if len(c.PID1) == 0 {
		errs = append(errs, errors.New("Config.PID1 is empty"))
	}
	if len(c.HealthCmd) == 0 {
		errs = append(errs, errors.New("Config.HealthCmd is empty"))
	}
	if len(c.Exec) == 0 || !path.IsAbs(c.Exec[0]) {
		errs = append(errs, fmt.Errorf("Config.Exec is %q: file-capability runs it, and needs an argv whose first word "+
			"is an absolute path to one of the app's binaries", c.Exec))
	}
	errs = append(errs, c.validateExtraPorts()...)
	errs = append(errs, c.validateHelpers()...)
	if c.PHP != nil && (!path.IsAbs(c.PHP.Binary) || len(c.PHP.Probe) == 0) {
		errs = append(errs, fmt.Errorf("Config.PHP names the binary %q and %d bytes of app.php: it needs the app's PHP "+
			"as an absolute path, and an app.php", c.PHP.Binary, len(c.PHP.Probe)))
	}
	if want := slices.Concat([]string{"CMD"}, c.HealthCmd); len(c.HealthCmd) > 0 && !slices.Equal(c.Healthcheck.Test, want) {
		errs = append(errs, fmt.Errorf("Config.Healthcheck.Test is %q, want %q: the exec form, since no divbast image has a shell, "+
			"and the command a Podman user is given", c.Healthcheck.Test, want))
	}
	return errors.Join(errs...)
}

// validateHealthRoute refuses a health route that is not in one place, or
// is not one the checks can ask, and any route at all with NoHTTP.
func (c *Config) validateHealthRoute() []error {
	if c.NoHTTP {
		if c.HealthPort != 0 || c.HealthPath != "" || len(c.HealthOnly404) > 0 {
			return []error{errors.New("Config.NoHTTP is set with an HTTP health route: leave Config.HealthPort, " +
				"Config.HealthPath and Config.HealthOnly404 empty")}
		}
		return nil
	}
	var errs []error
	switch {
	case c.HealthPort != 0 && c.HealthPath != "":
		errs = append(errs, fmt.Errorf("Config.HealthPort is %d and Config.HealthPath is %q: set one, since a health "+
			"route is on the health port or on the app port", c.HealthPort, c.HealthPath))
	case c.HealthPort == 0 && c.HealthPath == "":
		errs = append(errs, errors.New("neither Config.HealthPort nor Config.HealthPath is set: set one, to say where "+
			"the health route is"))
	}
	if c.HealthPort != 0 && (c.HealthPort < 1 || c.HealthPort > 65535) {
		errs = append(errs, fmt.Errorf("the port in Config.HealthPort, %d, is not a TCP port", c.HealthPort))
	}
	if c.HealthPath != "" && !strings.HasPrefix(c.HealthPath, "/") {
		errs = append(errs, fmt.Errorf("Config.HealthPath is %q: it needs an absolute path, starting with /", c.HealthPath))
	}
	if c.HealthPort != 0 && c.AppPort == c.HealthPort {
		errs = append(errs, fmt.Errorf("Config.AppPort and Config.HealthPort are the same port, %d", c.AppPort))
	}
	return errs
}

// validateExtraPorts refuses an ExtraTCPPorts entry that is no TCP port,
// one given twice, and one that is AppPort or HealthPort.
func (c *Config) validateExtraPorts() []error {
	var errs []error
	seen := map[int]bool{c.AppPort: true, c.HealthPort: true}
	for _, p := range c.ExtraTCPPorts {
		switch {
		case p < 1 || p > 65535:
			errs = append(errs, fmt.Errorf("Config.ExtraTCPPorts holds %d, which is not a TCP port", p))
		case seen[p]:
			errs = append(errs, fmt.Errorf("Config.ExtraTCPPorts holds %d, which is AppPort, HealthPort or another of its own", p))
		}
		seen[p] = true
	}
	return errs
}

// validateHelpers refuses a helper that names no image or could not be
// reached or waited for, and two of one name, which the network would
// answer with either.
func (c *Config) validateHelpers() []error {
	var errs []error
	seen := make(map[string]bool, len(c.Helpers))
	for i, h := range c.Helpers {
		if h.Name == "" {
			errs = append(errs, fmt.Errorf("Config.Helpers[%d] has no Name: the app reaches it by one", i))
			continue
		}
		if seen[h.Name] {
			errs = append(errs, fmt.Errorf("two helpers in Config.Helpers are named %q", h.Name))
		}
		seen[h.Name] = true
		if h.Image == "" {
			errs = append(errs, fmt.Errorf("the helper %q in Config.Helpers has no Image", h.Name))
		}
		if h.Ready == nil {
			errs = append(errs, fmt.Errorf("the helper %q in Config.Helpers has no Ready: the app would start before it is up", h.Name))
		}
	}
	return errs
}

// Result is one check's outcome.
type Result struct {
	// Check is the check's name, such as caps.
	Check string
	// OK is true when the check ran and every record it made is ok.
	OK bool
	// Detail says what failed, or why the check could not run.
	Detail string
	// Records are the assertions the check made, each named as the bash
	// suites named it. A check that could not run may have made none.
	Records []harness.Record

	// err is why the check stopped, if it did: a failing record says only
	// what it found, so a report gives err beside it.
	err error
}

// The checks, by name.
const (
	checkDefaultUser           = "default-user"
	checkRuntimeUser           = "runtime-user"
	checkFileCapability        = "file-capability"
	checkCaps                  = "caps"
	checkReadOnly              = "read-only"
	checkPID1                  = "pid1"
	checkNoShell               = "no-shell"
	checkListeners             = "listeners"
	checkNoEgress              = "no-egress"
	checkHealthcheckConfig     = "healthcheck-config"
	checkHealthProbe           = "health-probe"
	checkEngineHealthy         = "engine-healthy"
	checkHealthPortOnly        = "health-port-only"
	checkHealthOnAppPort       = "health-on-app-port"
	checkHostConfig            = "host-config"
	checkNoVolume              = "no-volume"
	checkNoFileCapabilityXattr = "no-file-capability-xattr"
	checkNoNewPrivs            = "no-new-privs"
	checkSeccomp               = "seccomp"
	checkWritableMounts        = "writable-mounts"
	checkNoPackageManager      = "no-package-manager"
)

// scenarioChecks are the checks whose records a Scenario names: those
// that judge the app's health in the configuration it runs in.
var scenarioChecks = map[string]bool{checkHealthProbe: true, checkEngineHealthy: true}

// allChecks is every check, in the order Check runs and returns them.
var allChecks = []string{
	checkDefaultUser, checkRuntimeUser, checkFileCapability, checkNoFileCapabilityXattr, checkCaps, checkNoNewPrivs,
	checkSeccomp, checkReadOnly, checkNoVolume, checkWritableMounts, checkPID1, checkNoShell, checkNoPackageManager,
	checkListeners, checkNoEgress, checkHealthcheckConfig, checkHealthProbe, checkEngineHealthy, checkHealthPortOnly,
	checkHostConfig,
}

// checksFor is the checks cfg runs: allChecks, but for an app with no
// health port, which has health-on-app-port in health-port-only's place,
// and one that speaks no HTTP, which has neither.
func checksFor(cfg *Config) []string {
	i := slices.Index(allChecks, checkHealthPortOnly)
	switch {
	case cfg.NoHTTP:
		return slices.Delete(slices.Clone(allChecks), i, i+1)
	case cfg.HealthPort != 0:
		return allChecks
	default:
		return slices.Replace(slices.Clone(allChecks), i, i+1, checkHealthOnAppPort)
	}
}

// Check runs every check against cfg's image, under the engine $ENGINE
// names, and returns a Result for each, in order. It never fails tb
// itself: [Run] reports the results. Everything it starts is removed when
// tb ends. What it, and the harness for it, writes to tb's log passes
// through cfg.Redact; the Results hold what the checks found, as they
// found it.
func Check(ctx context.Context, tb testing.TB, cfg *Config) []Result {
	tb.Helper()
	return check(ctx, tb, cfg, nil)
}

// check is [Check], with loosen given to the container the checks run in
// as raw run flags: how a test shows host-config catches a run looser
// than the contract.
func check(ctx context.Context, tb testing.TB, given *Config, loosen []string) []Result {
	tb.Helper()
	cfg := *given
	tb = redacting(tb, cfg.Redact)
	if cfg.Image == "" {
		cfg.Image = os.Getenv("IMAGE")
	}
	engine, err := harness.EngineFromEnv()
	if err == nil {
		err = cfg.validate()
	}
	var seccomp *seccompProfile
	if err == nil && cfg.SeccompProfile != "" {
		seccomp, err = loadSeccompProfile(cfg.SeccompProfile)
	}
	if err != nil {
		names := checksFor(&cfg)
		results := make([]Result, len(names))
		for i, name := range names {
			results[i] = resultFor(cfg.Scenario, name, nil, fmt.Errorf("the contract cannot be checked: %w", err))
		}
		return results
	}

	s := &suite{cfg: &cfg, engine: engine, seccomp: seccomp}
	s.image, s.imageErr = engine.ImageConfig(ctx, tb, cfg.Image)
	ctx, unwatch := s.watchHelpers(ctx)
	defer unwatch()
	s.up(ctx, tb, loosen)

	run := map[string]func(context.Context, testing.TB) ([]harness.Record, error){
		checkDefaultUser:           s.defaultUser,
		checkRuntimeUser:           s.runtimeUser,
		checkFileCapability:        s.fileCapability,
		checkNoFileCapabilityXattr: s.noFileCapabilityXattr,
		checkCaps:                  s.probeCheck("assert-caps"),
		checkNoNewPrivs:            s.probeCheck("assert-no-new-privs"),
		checkSeccomp:               s.probeCheck("assert-seccomp"),
		checkReadOnly:              s.probeCheck("assert-read-only"),
		checkNoVolume:              s.noVolume,
		checkWritableMounts:        s.probeCheck("assert-writable-mounts", s.mountTargets()...),
		checkPID1:                  s.probeCheck("assert-pid1", cfg.PID1...),
		checkNoShell:               s.probeCheck("assert-no-shell"),
		checkNoPackageManager:      s.probeCheck("assert-no-package-manager"),
		checkListeners:             s.probeCheck("assert-listeners", ports(&cfg)...),
		checkNoEgress:              s.noEgress,
		checkHealthcheckConfig:     s.healthcheckConfig,
		checkHealthProbe:           s.healthProbe,
		checkEngineHealthy:         s.engineHealthy,
		checkHealthPortOnly:        s.healthPortOnly,
		checkHealthOnAppPort:       s.healthOnAppPort,
		checkHostConfig:            s.hostConfig,
	}
	names := checksFor(&cfg)
	results := make([]Result, 0, len(names))
	for _, name := range names {
		records, err := run[name](ctx, tb)
		if stop := orHelperStopped(ctx, nil); stop != nil {
			records, err = nil, stop
		}
		results = append(results, resultFor(cfg.Scenario, name, records, err))
	}
	return results
}

// resultFor is the Result of the check name in scenario, which made
// records and then stopped with err, if err is not nil. A scenario prefixes
// the check's name, and the names of its records if it judges the app's
// health.
func resultFor(scenario, name string, records []harness.Record, err error) Result {
	if scenario == "" {
		return resultOf(name, records, err)
	}
	prefix := scenario + ": "
	if scenarioChecks[name] {
		named := make([]harness.Record, len(records))
		for i, rec := range records {
			rec.What = prefix + rec.What
			named[i] = rec
		}
		records = named
	}
	return resultOf(prefix+name, records, err)
}

// resultOf is the Result of the check name, which made records and then
// stopped with err, if err is not nil.
func resultOf(name string, records []harness.Record, err error) Result {
	r := Result{Check: name, Records: records, err: err}
	var problems []string
	for _, rec := range records {
		if !rec.OK {
			problems = append(problems, fmt.Sprintf("%s: got %q, want %q", rec.What, rec.Found, rec.Expected))
		}
	}
	switch {
	case err != nil:
		problems = append(problems, err.Error())
	case len(records) == 0:
		problems = append(problems, "the check asserted nothing, which proves nothing")
	}
	if len(problems) == 0 {
		r.OK = true
		r.Detail = fmt.Sprintf("%d records, every one ok", len(records))
		return r
	}
	r.Detail = strings.Join(problems, "; ")
	return r
}

// Run runs every check against cfg's image, as [Check] does, and reports
// each as a subtest of t named for it: a record that fails, fails the
// subtest, and every record's name goes to $DIVBAST_CHECK_LOG. What each
// subtest writes to its log passes through cfg.Redact, as Check's does.
func Run(t *testing.T, cfg *Config) {
	t.Helper()
	reportAll(t, Check(t.Context(), t, cfg), cfg.Redact)
}

// reportAll reports each of results as a subtest of t named for its
// check, every message passed through redact when it is not nil.
func reportAll(t *testing.T, results []Result, redact func(string) string) {
	t.Helper()
	for i := range results {
		t.Run(results[i].Check, func(t *testing.T) {
			t.Helper()
			report(redacting(t, redact), &results[i])
		})
	}
}

// report reports r's records through [harness.Checks], and r's failure
// itself when no failing record already says it: when none failed, or
// when the check also stopped on an error, which no record holds.
func report(tb testing.TB, r *Result) {
	tb.Helper()
	if len(r.Records) > 0 {
		harness.NewChecks(tb).Records(r.Records)
	}
	failed := slices.ContainsFunc(r.Records, func(rec harness.Record) bool { return !rec.OK })
	switch {
	case r.OK:
	case !failed:
		tb.Errorf("FAIL %s: %s", r.Check, r.Detail)
	case r.err != nil:
		tb.Errorf("FAIL %s: %v", r.Check, r.err)
	}
}

// readyWithin bounds how long the container's app port, and its health
// port if it has one, may take to answer, as LibreSpeed's bash suite
// bounded it, and how long HealthCmd may take to pass with Config.NoHTTP.
const readyWithin = time.Minute
