// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/divbast/ci/internal/execx"
)

// ownLabel is the label the harness gives everything it makes in ci's own
// tests, whose binaries are built in ci's module.
const ownLabel = "divbast.harness=github.com/divbast/ci"

// ownRun is the run label the harness gives everything it makes in this
// process.
var ownRun = processRun().label()

// contractFlags is what every container run under Contract("16m")
// carries on engine, in this order, and exactly once: on Podman,
// --read-only-tmpfs=false too, which keeps Podman from adding writable
// tmpfs mounts of its own beside the read-only root.
func contractFlags(engine string) []string {
	f := []string{"--cap-drop", "ALL", "--read-only"}
	if engine == "podman" {
		f = append(f, "--read-only-tmpfs=false")
	}
	return append(f, "--security-opt", "no-new-privileges", "--user", "65532:65532", "--tmpfs", "/tmp:size=16m,noexec,nosuid,nodev")
}

// healthProbe is an exec-form health command, as both apps' images declare
// theirs.
var healthProbe = []string{"/usr/local/bin/frankenphp", "php-cli", "/x"}

// count returns how many times sub appears in s as a contiguous run.
func count(s, sub []string) int {
	n := 0
	for i := range s {
		if i+len(sub) <= len(s) && slices.Equal(s[i:i+len(sub)], sub) {
			n++
		}
	}
	return n
}

func TestEngineFromEnv(t *testing.T) {
	tests := []struct {
		env     string
		want    string
		wantErr bool
	}{
		{env: "", want: "docker"},
		{env: "docker", want: "docker"},
		{env: "podman", want: "podman"},
		{env: "nerdctl", wantErr: true},
	}

	for _, tt := range tests {
		t.Run("ENGINE="+tt.env, func(t *testing.T) {
			t.Setenv("ENGINE", tt.env)

			e, err := EngineFromEnv()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("EngineFromEnv() = %q, nil; want an error", e.Name())
				}
				return
			}
			if err != nil {
				t.Fatalf("EngineFromEnv() error = %v", err)
			}
			if e.Name() != tt.want {
				t.Errorf("EngineFromEnv().Name() = %q, want %q", e.Name(), tt.want)
			}
		})
	}
}

func TestArgvContract(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"docker", "podman"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e := newEngine(name, nil)
			got := e.Argv(&RunSpec{Image: "img", Confine: Contract("16m")})
			if n := count(got, contractFlags(name)); n != 1 {
				t.Errorf("Argv(Contract(16m)) = %q\nholds %q %d times, want exactly once", got, contractFlags(name), n)
			}

			// A spec that asks for no confinement gets none of it.
			loose := e.Argv(&RunSpec{Image: "img", Confine: Unconfined()})
			for _, flag := range []string{"--cap-drop", "--read-only", "--read-only-tmpfs=false", "--security-opt", "--user", "--tmpfs"} {
				if slices.Contains(loose, flag) {
					t.Errorf("Argv(Unconfined()) = %q, holds %s", loose, flag)
				}
			}
		})
	}
}

func TestArgvPodmanHealthCmd(t *testing.T) {
	t.Parallel()

	spec := &RunSpec{Image: "img", HealthCmd: healthProbe}

	podman := newEngine("podman", nil).Argv(spec)
	want := []string{"--health-cmd", `["/usr/local/bin/frankenphp","php-cli","/x"]`}
	if count(podman, want) != 1 {
		t.Errorf("podman Argv = %q, want it to hold %q once", podman, want)
	}
	if slices.ContainsFunc(podman, func(a string) bool { return strings.Contains(a, `"CMD"`) }) {
		t.Errorf("podman Argv = %q holds \"CMD\", which Podman before 5.8.0 re-splits on white space", podman)
	}

	// Docker runs the image's own HEALTHCHECK, which is what is under test.
	if docker := newEngine("docker", nil).Argv(spec); slices.Contains(docker, "--health-cmd") {
		t.Errorf("docker Argv = %q, holds --health-cmd, which would stand in for the image's HEALTHCHECK", docker)
	}
}

func TestArgv(t *testing.T) {
	t.Parallel()

	spec := &RunSpec{
		Image:   "img",
		Name:    "ctr",
		Network: "net",
		IP:      "10.89.66.200",
		Confine: Contract("16m"),
		Env:     map[string]string{"B": "2", "A": "1 2"},
		Mounts: []Mount{
			{Source: "vol", Target: "/data", Volume: true},
			{Source: "/host/dir", Target: "/x", ReadOnly: true},
		},
		Publish:    []string{"18080:8080"},
		HealthCmd:  healthProbe,
		Entrypoint: []string{"/bin/e", "first"},
		Args:       []string{"a1"},
		Extra:      []string{"--init"},
	}
	head := func(engine string) []string {
		return slices.Concat([]string{"run", "-d", "--label", ownLabel, "--label", ownRun, "--name", "ctr"}, contractFlags(engine), []string{
			"--network", "net", "--ip", "10.89.66.200",
			"-e", "A=1 2", "-e", "B=2",
			"-v", "vol:/data", "-v", "/host/dir:/x:ro",
			"-p", "18080:8080",
		})
	}
	// Docker's --entrypoint takes one word, so the rest goes before Args.
	tail := []string{"--entrypoint", "/bin/e", "--init", "img", "first", "a1"}

	tests := []struct {
		engine string
		want   []string
	}{
		{engine: "docker", want: slices.Concat(head("docker"), tail)},
		{engine: "podman", want: slices.Concat(head("podman"), []string{"--health-cmd", `["/usr/local/bin/frankenphp","php-cli","/x"]`}, tail)},
	}
	for _, tt := range tests {
		t.Run(tt.engine, func(t *testing.T) {
			t.Parallel()

			if got := newEngine(tt.engine, nil).Argv(spec); !slices.Equal(got, tt.want) {
				t.Errorf("Argv() =\n%q\nwant\n%q", got, tt.want)
			}
		})
	}
}

func TestStart(t *testing.T) {
	t.Parallel()

	spec := &RunSpec{Image: "img", Name: "ctr", Network: "net", Confine: Contract("16m")}
	e := newEngine("docker", nil)
	fake := execx.NewFake(t,
		execx.Call{Argv: slices.Concat([]string{"docker"}, e.Argv(spec)), Result: execx.Result{Stdout: []byte("abc123\n")}},
		execx.Call{Argv: []string{"docker", "rm", "-f", "-v", "ctr"}},
	)
	e.run = fake

	c, err := e.Start(t.Context(), t, spec)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if c.ID != "abc123" || c.Name != "ctr" {
		t.Errorf("Start() = ID %q, Name %q; want abc123, ctr", c.ID, c.Name)
	}
}

func TestStartNamesTheContainer(t *testing.T) {
	t.Parallel()

	spec := &RunSpec{Image: "img", Confine: Contract("16m")}
	var ran []string
	e := newEngine("docker", runFunc(func(argv []string) execx.Result {
		ran = append(ran, strings.Join(argv, " "))
		return execx.Result{Stdout: []byte("id\n")}
	}))

	c, err := e.Start(t.Context(), t, spec)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !strings.HasPrefix(c.Name, "divbast-") || len(c.Name) <= len("divbast-") {
		t.Errorf("Start() named the container %q, want divbast- and something unique", c.Name)
	}
	if spec.Name != "" {
		t.Errorf("Start() wrote the name %q into the caller's spec", spec.Name)
	}
	if len(ran) != 1 || !strings.Contains(ran[0], "--name "+c.Name+" ") {
		t.Errorf("ran %q, want one run with --name %s", ran, c.Name)
	}
}

// TestNeverStartedOnlyForNeverStarted runs Start into each way a run can
// fail, in the words Docker 29 and Podman print. ErrNeverStarted is for a
// container the engine made and could not start; a run it refused before
// making one, for a flag, an image it could not pull or a name already in
// use, is ErrRefused instead. A container Start did not make is not its
// to remove: on a name in use, its cleanup issues no rm, which the Fake,
// having none scripted, would fail.
func TestNeverStartedOnlyForNeverStarted(t *testing.T) {
	t.Parallel()

	spec := &RunSpec{Image: "img", Name: "ctr", Confine: Contract("16m")}
	// whether the engine made ctr, as its container inspect says
	made := func(engine string) execx.Call {
		return execx.Call{Argv: []string{engine, "container", "inspect", "--format", "{{.Id}}", "ctr"}, Result: execx.Result{Stdout: []byte("abc123\n")}}
	}
	notMade := func(engine string, code int, stderr string) execx.Call {
		return execx.Call{Argv: []string{engine, "container", "inspect", "--format", "{{.Id}}", "ctr"}, Result: execx.Result{Code: code, Stderr: []byte(stderr)}}
	}
	tests := []struct {
		name, engine string
		run          execx.Result
		inspect      []execx.Call // none for a refusal the engine's words already settle
		othersName   bool         // the name is another container's, which no cleanup may remove
		want         error        // nil for neither
		wantText     string
	}{
		{
			// Docker prints the ID of the container it made, then fails
			name:   "docker-entrypoint-missing",
			engine: "docker",
			run: execx.Result{Code: 127, Stdout: []byte("64ca16a5b644\n"), Stderr: []byte(`docker: Error response from daemon: failed to create task for container: ` +
				`failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: ` +
				`error during container init: exec: "/nonexistent": stat /nonexistent: no such file or directory`)},
			inspect:  []execx.Call{made("docker")},
			want:     ErrNeverStarted,
			wantText: "/nonexistent",
		},
		{
			name:     "podman-entrypoint-missing",
			engine:   "podman",
			run:      execx.Result{Code: 127, Stderr: []byte("Error: crun: executable file `/nonexistent` not found in $PATH: No such file or directory: OCI runtime attempted to invoke a command that was not found")},
			inspect:  []execx.Call{made("podman")},
			want:     ErrNeverStarted,
			wantText: "/nonexistent",
		},
		{
			// A mount the runtime refused as it started the container,
			// which Docker made first: the process never ran either.
			name:   "docker-mount-refused-at-start",
			engine: "docker",
			run: execx.Result{Code: 125, Stdout: []byte("186a882cf7c6\n"), Stderr: []byte(`docker: Error response from daemon: failed to create task for container: ` +
				`error mounting "tmpfs" to rootfs at "/tmp": invalid argument`)},
			inspect:  []execx.Call{made("docker")},
			want:     ErrNeverStarted,
			wantText: "invalid argument",
		},
		{
			// Made, then refused a port another holds: "already in use",
			// but of an address, not a name, and the container exists.
			name:     "podman-port-in-use-at-start",
			engine:   "podman",
			run:      execx.Result{Code: 126, Stderr: []byte("Error: rootlessport listen tcp 127.0.0.1:18290: bind: address already in use")},
			inspect:  []execx.Call{made("podman")},
			want:     ErrNeverStarted,
			wantText: "address already in use",
		},
		{
			name:     "docker-bad-flag",
			engine:   "docker",
			run:      execx.Result{Code: 125, Stderr: []byte("unknown flag: --bogus\n\nUsage:  docker run [OPTIONS] IMAGE [COMMAND] [ARG...]")},
			inspect:  []execx.Call{notMade("docker", 1, "Error response from daemon: No such container: ctr")},
			want:     ErrRefused,
			wantText: "unknown flag: --bogus",
		},
		{
			name:     "podman-bad-flag",
			engine:   "podman",
			run:      execx.Result{Code: 125, Stderr: []byte("Error: unknown flag: --bogus\nSee 'podman run --help'")},
			inspect:  []execx.Call{notMade("podman", 125, "Error: no such container ctr")},
			want:     ErrRefused,
			wantText: "unknown flag: --bogus",
		},
		{
			name:   "docker-pull-fails",
			engine: "docker",
			run: execx.Result{Code: 125, Stderr: []byte("Unable to find image 'localhost:1/none:missing' locally\n" +
				`docker: Error response from daemon: failed to resolve reference "localhost:1/none:missing": connect: connection refused`)},
			inspect:  []execx.Call{notMade("docker", 1, "Error response from daemon: No such container: ctr")},
			want:     ErrRefused,
			wantText: "connection refused",
		},
		{
			name:   "podman-pull-fails",
			engine: "podman",
			run: execx.Result{Code: 125, Stderr: []byte("Trying to pull localhost:1/none:missing...\n" +
				`Error: initializing source docker://localhost:1/none:missing: pinging container registry localhost:1: connect: connection refused`)},
			inspect:  []execx.Call{notMade("podman", 125, "Error: no such container ctr")},
			want:     ErrRefused,
			wantText: "connection refused",
		},
		{
			// The container of that name is another's, so its state says
			// nothing of this run: it is never asked about, nor removed.
			name:       "docker-name-in-use",
			engine:     "docker",
			othersName: true,
			run: execx.Result{Code: 125, Stderr: []byte(`docker: Error response from daemon: Conflict. The container name "/ctr" is already in use by container "3f82dc47df74". ` +
				`You have to remove (or rename) that container to be able to reuse that name.`)},
			want:     ErrRefused,
			wantText: "already in use",
		},
		{
			name:       "podman-name-in-use",
			engine:     "podman",
			othersName: true,
			run: execx.Result{Code: 125, Stderr: []byte(`Error: creating container storage: the container name "ctr" is already in use by 3f82dc47df74. ` +
				`You have to remove that container to be able to reuse that name: that name is already in use`)},
			want:     ErrRefused,
			wantText: "already in use",
		},
		{
			// An engine that cannot say whether it made the container gets
			// neither error, and both of its failures are in the one given.
			name:     "engine-gone",
			engine:   "docker",
			run:      execx.Result{Code: 125, Stderr: []byte("docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock.")},
			inspect:  []execx.Call{notMade("docker", 1, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?")},
			wantText: "Is the docker daemon running?",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := newEngine(tt.engine, nil)
			calls := slices.Concat(
				[]execx.Call{{Argv: slices.Concat([]string{tt.engine}, e.Argv(spec)), Result: tt.run}},
				tt.inspect,
			)
			if !tt.othersName {
				// Removed all the same, and a missing one is no failure
				calls = append(calls, execx.Call{Argv: []string{tt.engine, "rm", "-f", "-v", "ctr"}, Result: execx.Result{
					Code: 1, Stderr: []byte("Error: no such container ctr"),
				}})
			}
			e.run = execx.NewFake(t, calls...)

			_, err := e.Start(t.Context(), t, spec)
			if err == nil || !strings.Contains(err.Error(), tt.wantText) {
				t.Fatalf("Start() error = %v, want one with the engine's own words, %q", err, tt.wantText)
			}
			for _, sentinel := range []error{ErrNeverStarted, ErrRefused} {
				if got, want := errors.Is(err, sentinel), errors.Is(tt.want, sentinel); got != want {
					t.Errorf("Start() error = %v; errors.Is(err, %q) = %t, want %t", err, sentinel, got, want)
				}
			}
		})
	}
}

func TestStartRejects(t *testing.T) {
	t.Parallel()

	confine := Contract("16m")
	tests := []struct {
		name string
		spec RunSpec
	}{
		{name: "no-image", spec: RunSpec{Confine: confine}},
		{name: "volume-named-like-a-path", spec: RunSpec{Image: "img", Confine: confine, Mounts: []Mount{{Source: "/srv", Target: "/data", Volume: true}}}},
		{name: "bind-not-absolute", spec: RunSpec{Image: "img", Confine: confine, Mounts: []Mount{{Source: "data", Target: "/data"}}}},
		{name: "colon-in-source", spec: RunSpec{Image: "img", Confine: confine, Mounts: []Mount{{Source: "a:b", Target: "/data", Volume: true}}}},
		{name: "target-not-absolute", spec: RunSpec{Image: "img", Confine: confine, Mounts: []Mount{{Source: "vol", Target: "data", Volume: true}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// A Fake with no calls: nothing may run.
			e := newEngine("docker", execx.NewFake(t))
			if _, err := e.Start(t.Context(), t, &tt.spec); err == nil {
				t.Errorf("Start(%+v) error = nil, want a refusal", tt.spec)
			}
		})
	}
}

// TestZeroConfinementRefused shows Start and Run refusing a spec that
// leaves Confine unset, which would run under the engine's defaults: as
// root, writable, with the default capabilities. Unconfined is how a test
// asks for that on purpose.
func TestZeroConfinementRefused(t *testing.T) {
	t.Parallel()

	if Unconfined() == (Confinement{}) {
		t.Fatal("Unconfined() is the zero Confinement, which Start and Run refuse")
	}
	if f := Unconfined().flags("podman"); len(f) != 0 {
		t.Errorf("Unconfined() runs with %q, want no confinement flags at all", f)
	}

	t.Run("zero-refused", func(t *testing.T) {
		t.Parallel()

		// A Fake with no calls: nothing may run.
		e := newEngine("docker", execx.NewFake(t))
		spec := &RunSpec{Image: "img"}
		if _, err := e.Start(t.Context(), t, spec); err == nil || !strings.Contains(err.Error(), "Unconfined") {
			t.Errorf("Start(zero Confine) error = %v, want a refusal naming Unconfined", err)
		}
		if _, err := e.Run(t.Context(), t, spec); err == nil || !strings.Contains(err.Error(), "Unconfined") {
			t.Errorf("Run(zero Confine) error = %v, want a refusal naming Unconfined", err)
		}
	})

	t.Run("unconfined-runs", func(t *testing.T) {
		t.Parallel()

		spec := &RunSpec{Image: "img", Name: "ctr", Confine: Unconfined()}
		e := newEngine("docker", execx.NewFake(t,
			execx.Call{Argv: []string{"docker", "run", "-d", "--label", ownLabel, "--label", ownRun, "--name", "ctr", "img"}, Result: execx.Result{Stdout: []byte("abc123\n")}},
			execx.Call{Argv: []string{"docker", "run", "--rm", "--label", ownLabel, "--label", ownRun, "--name", "ctr", "img"}},
			execx.Call{Argv: []string{"docker", "rm", "-f", "-v", "ctr"}},
			execx.Call{Argv: []string{"docker", "rm", "-f", "-v", "ctr"}},
		))
		if _, err := e.Start(t.Context(), t, spec); err != nil {
			t.Errorf("Start(Unconfined()) error = %v", err)
		}
		if _, err := e.Run(t.Context(), t, spec); err != nil {
			t.Errorf("Run(Unconfined()) error = %v", err)
		}
	})
}

func TestNetwork(t *testing.T) {
	t.Parallel()

	create := []string{"docker", "network", "create", "--label", ownLabel, "--label", ownRun, "--subnet", "10.89.66.0/24", "--internal", "net"}
	inspect := []string{"docker", "network", "inspect", "--format", "{{.Internal}}", "net"}
	remove := []string{"docker", "network", "rm", "net"}

	tests := []struct {
		name    string
		calls   []execx.Call
		wantErr string
	}{
		{
			name: "created",
			calls: []execx.Call{
				{Argv: create, Result: execx.Result{Stdout: []byte("f00\n")}},
				{Argv: inspect, Result: execx.Result{Stdout: []byte("true\n")}},
				{Argv: remove},
			},
		},
		{
			name: "create-fails",
			calls: []execx.Call{
				{Argv: create, Result: execx.Result{Code: 1, Stderr: []byte("Error response from daemon: Pool overlaps with other one on this address space")}},
			},
			wantErr: "Pool overlaps",
		},
		{
			name: "not-internal-after-all",
			calls: []execx.Call{
				{Argv: create, Result: execx.Result{Stdout: []byte("f00\n")}},
				{Argv: inspect, Result: execx.Result{Stdout: []byte("false\n")}},
				{Argv: remove},
			},
			wantErr: "internal",
		},
		{
			name: "inspect-fails",
			calls: []execx.Call{
				{Argv: create, Result: execx.Result{Stdout: []byte("f00\n")}},
				{Argv: inspect, Result: execx.Result{Code: 1, Stderr: []byte("Error: network net not found")}},
				{Argv: remove},
			},
			wantErr: "not found",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			e := newEngine("docker", execx.NewFake(t, tt.calls...))
			got, err := e.Network(t.Context(), t, "net", "10.89.66.0/24", true)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Network() = %q, %v; want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != "net" {
				t.Errorf("Network() = %q, %v; want net, nil", got, err)
			}
		})
	}
}

// TestNetworkWaitsForAFreeSubnet makes a network while the engine has
// none of its address pools left, as when many tests at once each hold a
// network of their own: Network waits, a second apart, for one to come
// free, and gives up after networkWithin with the engine's own words.
func TestNetworkWaitsForAFreeSubnet(t *testing.T) {
	t.Parallel()

	create := []string{"docker", "network", "create", "--label", ownLabel, "--label", ownRun, "--internal", "net"}
	inspect := []string{"docker", "network", "inspect", "--format", "{{.Internal}}", "net"}
	full := execx.Result{Code: 1, Stderr: []byte("Error response from daemon: all predefined address pools have been fully subnetted\n")}
	podmanFull := execx.Result{Code: 125, Stderr: []byte("Error: could not find free subnet from subnet pools\n")}

	t.Run("one-comes-free", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := newEngine("docker", execx.NewFake(t,
				execx.Call{Argv: create, Result: full},
				execx.Call{Argv: create, Result: podmanFull},
				execx.Call{Argv: create, Result: execx.Result{Stdout: []byte("f00\n")}},
				execx.Call{Argv: inspect, Result: execx.Result{Stdout: []byte("true\n")}},
				execx.Call{Argv: []string{"docker", "network", "rm", "net"}},
			))
			start := time.Now()
			if got, err := e.Network(t.Context(), t, "net", "", true); err != nil || got != "net" {
				t.Errorf("Network() = %q, %v; want net once a subnet came free", got, err)
			}
			if waited := time.Since(start); waited != 2*time.Second {
				t.Errorf("Network() waited %s, want two retries a second apart", waited)
			}
		})
	})
	t.Run("none-comes-free", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			tries := 0
			e := newEngine("docker", runFunc(func(argv []string) execx.Result {
				if !slices.Equal(argv, create) {
					t.Errorf("unexpected command %q", argv)
					return execx.Result{Code: 125}
				}
				tries++
				return full
			}))
			start := time.Now()
			_, err := e.Network(t.Context(), t, "net", "", true)
			if err == nil || !strings.Contains(err.Error(), "fully subnetted") || !strings.Contains(err.Error(), networkWithin.String()) {
				t.Errorf("Network() error = %v, want the engine's words after %s", err, networkWithin)
			}
			if waited := time.Since(start); waited < networkWithin || tries < 2 {
				t.Errorf("Network() gave up after %s and %d tries, want it to keep trying for %s", waited, tries, networkWithin)
			}
		})
	})
}

// TestMakeNetworkDualStack makes a network with an IPv6 subnet beside
// its IPv4 one, on each engine, and reads back what the engine made: a
// network without IPv6, without a subnet of each family, without a
// subnet that was asked for, or not internal as asked is an error.
func TestMakeNetworkDualStack(t *testing.T) {
	t.Parallel()

	const v4, v6 = "10.89.66.0/24", "fd00:d1b5:66::/64"
	formats := map[string]string{
		"docker": "{{.Internal}} {{.EnableIPv6}}{{range .IPAM.Config}} {{.Subnet}}{{end}}",
		"podman": "{{.Internal}} {{.IPv6Enabled}}{{range .Subnets}} {{.Subnet}}{{end}}",
	}
	tests := []struct {
		name     string
		engine   string
		spec     NetworkSpec
		flags    []string
		readBack string
		wantErr  string
	}{
		{
			name:     "docker-both-given",
			engine:   "docker",
			spec:     NetworkSpec{Name: "net", Subnet: v4, IPv6: true, IPv6Subnet: v6, Internal: true},
			flags:    []string{"--ipv6", "--subnet", v4, "--subnet", v6, "--internal"},
			readBack: "true true " + v4 + " " + v6 + "\n",
		},
		{
			name:     "podman-both-given",
			engine:   "podman",
			spec:     NetworkSpec{Name: "net", Subnet: v4, IPv6: true, IPv6Subnet: v6, Internal: true},
			flags:    []string{"--ipv6", "--subnet", v4, "--subnet", v6, "--internal"},
			readBack: "true true " + v4 + " " + v6 + "\n",
		},
		{
			// Docker lists the subnet it chose after the one it was given.
			name:     "engine-chooses-ipv4",
			engine:   "docker",
			spec:     NetworkSpec{Name: "net", IPv6: true, IPv6Subnet: v6},
			flags:    []string{"--ipv6", "--subnet", v6},
			readBack: "false true " + v6 + " 192.168.155.0/24\n",
		},
		{
			name:     "engine-chooses-both",
			engine:   "podman",
			spec:     NetworkSpec{Name: "net", IPv6: true},
			flags:    []string{"--ipv6"},
			readBack: "false true 10.89.0.0/24 fd61:da67:5aac:e2d7::/64\n",
		},
		{
			name:     "no-ipv6-after-all",
			engine:   "docker",
			spec:     NetworkSpec{Name: "net", Subnet: v4, IPv6: true, IPv6Subnet: v6},
			flags:    []string{"--ipv6", "--subnet", v4, "--subnet", v6},
			readBack: "false false " + v4 + "\n",
			wantErr:  "IPv6",
		},
		{
			name:     "no-ipv6-subnet",
			engine:   "podman",
			spec:     NetworkSpec{Name: "net", IPv6: true},
			flags:    []string{"--ipv6"},
			readBack: "false true 10.89.0.0/24\n",
			wantErr:  "IPv6 subnet",
		},
		{
			name:     "no-ipv4-subnet",
			engine:   "podman",
			spec:     NetworkSpec{Name: "net", IPv6: true, IPv6Subnet: v6},
			flags:    []string{"--ipv6", "--subnet", v6},
			readBack: "false true " + v6 + "\n",
			wantErr:  "IPv4 subnet",
		},
		{
			name:     "other-ipv6-subnet",
			engine:   "docker",
			spec:     NetworkSpec{Name: "net", Subnet: v4, IPv6: true, IPv6Subnet: v6},
			flags:    []string{"--ipv6", "--subnet", v4, "--subnet", v6},
			readBack: "false true " + v4 + " fd07:b51a:cc66:d000::/64\n",
			wantErr:  v6,
		},
		{
			name:     "not-internal-after-all",
			engine:   "docker",
			spec:     NetworkSpec{Name: "net", Subnet: v4, IPv6: true, IPv6Subnet: v6, Internal: true},
			flags:    []string{"--ipv6", "--subnet", v4, "--subnet", v6, "--internal"},
			readBack: "false true " + v4 + " " + v6 + "\n",
			wantErr:  "internal",
		},
		{
			name:     "unreadable",
			engine:   "docker",
			spec:     NetworkSpec{Name: "net", IPv6: true},
			flags:    []string{"--ipv6"},
			readBack: "false true not-a-subnet\n",
			wantErr:  "not-a-subnet",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			create := slices.Concat([]string{tt.engine, "network", "create", "--label", ownLabel, "--label", ownRun}, tt.flags, []string{"net"})
			e := newEngine(tt.engine, execx.NewFake(t,
				execx.Call{Argv: create, Result: execx.Result{Stdout: []byte("f00\n")}},
				execx.Call{Argv: []string{tt.engine, "network", "inspect", "--format", formats[tt.engine], "net"}, Result: execx.Result{Stdout: []byte(tt.readBack)}},
				execx.Call{Argv: []string{tt.engine, "network", "rm", "net"}},
			))
			got, err := e.MakeNetwork(t.Context(), t, &tt.spec)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("MakeNetwork(%+v) = %q, %v; want an error containing %q", tt.spec, got, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != "net" {
				t.Errorf("MakeNetwork(%+v) = %q, %v; want net, nil", tt.spec, got, err)
			}
		})
	}
}

// TestMakeNetworkRefuses shows MakeNetwork refusing, before it runs
// anything, a spec whose subnets are not of the family their fields name:
// Docker 29 drops an IPv6 subnet given without --ipv6 and says nothing.
func TestMakeNetworkRefuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		spec NetworkSpec
	}{
		{name: "ipv6-subnet-without-ipv6", spec: NetworkSpec{IPv6Subnet: "fd00:d1b5:66::/64"}},
		{name: "ipv6-subnet-is-ipv4", spec: NetworkSpec{IPv6: true, IPv6Subnet: "10.89.66.0/24"}},
		{name: "ipv6-subnet-is-no-subnet", spec: NetworkSpec{IPv6: true, IPv6Subnet: "fd00:d1b5:66::1"}},
		{name: "subnet-is-ipv6", spec: NetworkSpec{IPv6: true, Subnet: "fd00:d1b5:66::/64"}},
		{name: "subnet-is-no-subnet", spec: NetworkSpec{IPv6: true, Subnet: "10.89.66"}},
		{name: "ipv6-subnet-is-ipv4-mapped", spec: NetworkSpec{IPv6: true, IPv6Subnet: "::ffff:10.89.66.0/120"}},
		{name: "subnet-is-ipv4-mapped", spec: NetworkSpec{IPv6: true, Subnet: "::ffff:10.89.66.0/120"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// A Fake with no calls: nothing may run.
			e := newEngine("podman", execx.NewFake(t))
			if got, err := e.MakeNetwork(t.Context(), t, &tt.spec); err == nil {
				t.Errorf("MakeNetwork(%+v) = %q, nil; want a refusal", tt.spec, got)
			}
		})
	}
}

// TestMakeNetworkIPv6FaultFailsAtOnce makes a dual-stack network on a
// Podman that cannot draw an IPv6 subnet: it says "failed to get random
// ipv6 subnet" only when every random /64 of fd00::/8 it tries is in a
// subnet the host uses, which no test ending will change. MakeNetwork
// returns that at once, in Podman's words, and does not wait for a subnet
// to come free.
func TestMakeNetworkIPv6FaultFailsAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		create := []string{"podman", "network", "create", "--label", ownLabel, "--label", ownRun, "--ipv6", "--internal", "net"}
		e := newEngine("podman", execx.NewFake(t,
			execx.Call{Argv: create, Result: execx.Result{Code: 125, Stderr: []byte("Error: failed to get random ipv6 subnet\n")}},
		))
		start := time.Now()
		_, err := e.MakeNetwork(t.Context(), t, &NetworkSpec{Name: "net", IPv6: true, Internal: true})
		if err == nil || !strings.Contains(err.Error(), "failed to get random ipv6 subnet") || strings.Contains(err.Error(), "came free") {
			t.Errorf("MakeNetwork() error = %v, want Podman's own words, with no wait for a subnet", err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Errorf("MakeNetwork() waited %s, want it to fail at once", waited)
		}
	})
}

// TestNetworkPassesSubnetOn shows Network passing a subnet on as it was
// given, IPv6 or not, without the checks MakeNetwork makes when asked for
// IPv6: callers that pinned an older ci keep the commands they had.
func TestNetworkPassesSubnetOn(t *testing.T) {
	t.Parallel()

	e := newEngine("podman", execx.NewFake(t,
		execx.Call{Argv: []string{"podman", "network", "create", "--label", ownLabel, "--label", ownRun, "--subnet", "fd00:d1b5:66::/64", "net"}, Result: execx.Result{Stdout: []byte("net\n")}},
		execx.Call{Argv: []string{"podman", "network", "inspect", "--format", "{{.Internal}}", "net"}, Result: execx.Result{Stdout: []byte("false\n")}},
		execx.Call{Argv: []string{"podman", "network", "rm", "net"}},
	))
	if got, err := e.Network(t.Context(), t, "net", "fd00:d1b5:66::/64", false); err != nil || got != "net" {
		t.Errorf("Network(IPv6 subnet) = %q, %v; want net, nil", got, err)
	}
}

func TestVolume(t *testing.T) {
	t.Parallel()

	e := newEngine("podman", execx.NewFake(t,
		execx.Call{Argv: []string{"podman", "volume", "create", "--label", ownLabel, "--label", ownRun, "vol"}, Result: execx.Result{Stdout: []byte("vol\n")}},
		execx.Call{Argv: []string{"podman", "volume", "rm", "vol"}},
	))
	if got, err := e.Volume(t.Context(), t, "vol"); err != nil || got != "vol" {
		t.Errorf("Volume() = %q, %v; want vol, nil", got, err)
	}
}

// endedPID returns the ID of a process that has ended: one this test
// started, and waited for.
func endedPID(t *testing.T) int {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return cmd.Process.Pid
}

// TestSweepCommands lists what carries the module's label, reads the run
// label of each, and removes what a run that ended left: none labelled, e's
// own, or one whose process on this host is gone. What another run that is
// still going made stays: another of this process's, as a test makes
// them, one of another host's, and one whose label is no run's.
func TestSweepCommands(t *testing.T) {
	t.Parallel()

	// The module's label only: the key alone would match every module's.
	filter := []string{"--filter", "label=" + ownLabel}
	ps := slices.Concat([]string{"docker", "ps", "-a", "-q", "--no-trunc"}, filter)
	images := slices.Concat([]string{"docker", "image", "ls", "-q", "--no-trunc"}, filter)
	nets := slices.Concat([]string{"docker", "network", "ls", "--format", "{{.Name}}"}, filter)
	vols := slices.Concat([]string{"docker", "volume", "ls", "-q"}, filter)
	inspect := func(kind string, ids ...string) []string {
		format := "{{.Name}} {{json .Labels}}"
		if kind == "container" || kind == "image" {
			format = "{{.Id}} {{json .Config.Labels}}"
		}
		return slices.Concat([]string{"docker", kind, "inspect", "--format", format}, ids)
	}
	// The labels inspect prints for id, made by run
	labelled := func(id string, run runID) string {
		if run == (runID{}) {
			return id + " {\"" + labelKey + "\":\"github.com/divbast/ci\"}\n"
		}
		return id + " {\"" + labelKey + "\":\"github.com/divbast/ci\",\"" + runKey + "\":\"" + strings.TrimPrefix(run.label(), runKey+"=") + "\"}\n"
	}
	own := processRun()
	sibling := runID{host: own.host, pid: own.pid, value: "sibling"}
	var gone, foreign runID
	if processLookups {
		gone = runID{host: own.host, pid: endedPID(t), value: "x"}
		// A process that has ended, so that only its host keeps what it made
		foreign = runID{host: own.host + ".elsewhere", pid: gone.pid, value: "x"}
	}

	tests := []struct {
		name    string
		calls   []execx.Call
		wantErr []string
		lookups bool
	}{
		{
			// An image is listed once for each of its tags, and removed
			// once, after the containers that may run it. Docker's list
			// says sha256: where Podman's inspect does not.
			name: "removes-what-carries-no-run-label-and-its-own",
			calls: []execx.Call{
				{Argv: ps, Result: execx.Result{Stdout: []byte("c1\nc2\n")}},
				{Argv: inspect("container", "c1", "c2"), Result: execx.Result{Stdout: []byte(labelled("c1", runID{}) + labelled("c2", own))}},
				{Argv: []string{"docker", "rm", "-f", "-v", "c1", "c2"}},
				{Argv: images, Result: execx.Result{Stdout: []byte("sha256:i1\nsha256:i2\nsha256:i1\n")}},
				{Argv: inspect("image", "sha256:i1", "sha256:i2"), Result: execx.Result{Stdout: []byte(labelled("i1", own) + labelled("sha256:i2", runID{}))}},
				{Argv: []string{"docker", "image", "rm", "-f", "sha256:i1", "sha256:i2"}},
				{Argv: nets, Result: execx.Result{Stdout: []byte("n1\n")}},
				{Argv: inspect("network", "n1"), Result: execx.Result{Stdout: []byte(labelled("n1", runID{}))}},
				{Argv: []string{"docker", "network", "rm", "n1"}},
				{Argv: vols, Result: execx.Result{Stdout: []byte("v1\nv2\n")}},
				{Argv: inspect("volume", "v1", "v2"), Result: execx.Result{Stdout: []byte("v1 null\n" + labelled("v2", own))}},
				{Argv: []string{"docker", "volume", "rm", "v1", "v2"}},
			},
		},
		{
			// The process that made c2 and n1 is gone; the others made
			// theirs in a process that is there, on another host, or
			// under a label that names no run.
			name:    "leaves-runs-still-going",
			lookups: true,
			calls: []execx.Call{
				{Argv: ps, Result: execx.Result{Stdout: []byte("c1\nc2\nc3\n")}},
				{Argv: inspect("container", "c1", "c2", "c3"), Result: execx.Result{Stdout: []byte(labelled("c1", sibling) + labelled("c2", gone) + labelled("c3", foreign))}},
				{Argv: []string{"docker", "rm", "-f", "-v", "c2"}},
				{Argv: images, Result: execx.Result{Stdout: []byte("sha256:i1\n")}},
				{Argv: inspect("image", "sha256:i1"), Result: execx.Result{Stdout: []byte(labelled("sha256:i1", sibling))}},
				{Argv: nets, Result: execx.Result{Stdout: []byte("n1\nn2\n")}},
				{Argv: inspect("network", "n1", "n2"), Result: execx.Result{Stdout: []byte(labelled("n1", gone) + "n2 {\"" + runKey + "\":\"host/x/y\"}\n")}},
				{Argv: []string{"docker", "network", "rm", "n1"}},
				{Argv: vols, Result: execx.Result{Stdout: []byte("v1\n")}},
				{Argv: inspect("volume", "v1"), Result: execx.Result{Stdout: []byte(labelled("v1", foreign))}},
			},
		},
		{
			name: "nothing-left-behind",
			calls: []execx.Call{
				{Argv: ps},
				{Argv: images},
				{Argv: nets},
				{Argv: vols},
			},
		},
		{
			// Another sweep removed c2 between the list and the inspect,
			// and n1 between the inspect and the removal, which the
			// engine refuses as one it cannot find: once n1 is no longer
			// listed, that is no failure. n2 that is still listed is one.
			name: "removed-by-another-sweep",
			calls: []execx.Call{
				{Argv: ps, Result: execx.Result{Stdout: []byte("c1\nc2\n")}},
				{
					Argv:   inspect("container", "c1", "c2"),
					Result: execx.Result{Code: 1, Stdout: []byte(labelled("c1", runID{})), Stderr: []byte("Error response from daemon: No such container: c2\n")},
				},
				{Argv: []string{"docker", "rm", "-f", "-v", "c1"}},
				{Argv: images},
				{Argv: nets, Result: execx.Result{Stdout: []byte("n1\n")}},
				{Argv: inspect("network", "n1"), Result: execx.Result{Stdout: []byte(labelled("n1", runID{}))}},
				{Argv: []string{"docker", "network", "rm", "n1"}, Result: execx.Result{Code: 1, Stderr: []byte("Error response from daemon: network n1 not found\nexit status 1\n")}},
				{Argv: nets},
				{Argv: vols, Result: execx.Result{Stdout: []byte("v1\nv2\n")}},
				{Argv: inspect("volume", "v1", "v2"), Result: execx.Result{Stdout: []byte(labelled("v1", runID{}) + labelled("v2", runID{}))}},
				{Argv: []string{"docker", "volume", "rm", "v1", "v2"}, Result: execx.Result{Code: 1, Stderr: []byte("Error response from daemon: remove v2: volume is in use\n")}},
				{Argv: vols, Result: execx.Result{Stdout: []byte("v2\n")}},
			},
			wantErr: []string{"volume is in use"},
		},
		{
			// Every failure is reported, and one does not stop the rest.
			name: "errors-surface",
			calls: []execx.Call{
				{Argv: ps, Result: execx.Result{Code: 1, Stderr: []byte("Cannot connect to the Docker daemon")}},
				{Argv: images, Result: execx.Result{Stdout: []byte("sha256:i1\n")}},
				{Argv: inspect("image", "sha256:i1"), Result: execx.Result{Code: 1, Stderr: []byte("Error response from daemon: permission denied\n")}},
				{Argv: nets, Result: execx.Result{Stdout: []byte("n1\n")}},
				{Argv: inspect("network", "n1"), Result: execx.Result{Stdout: []byte(labelled("n1", runID{}))}},
				{Argv: []string{"docker", "network", "rm", "n1"}, Result: execx.Result{Code: 1, Stderr: []byte("network n1 has active endpoints")}},
				{Argv: nets, Result: execx.Result{Stdout: []byte("n1\n")}},
				{Argv: vols, Result: execx.Result{Stdout: []byte("v1\n")}},
				{Argv: inspect("volume", "v1"), Result: execx.Result{Stdout: []byte("v1 not-json\n")}},
			},
			wantErr: []string{"Cannot connect", "permission denied", "active endpoints", "labels that are not JSON for v1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.lookups && !processLookups {
				t.Skip("this platform cannot tell a process that ended from one that is there")
			}

			err := newEngine("docker", execx.NewFake(t, tt.calls...)).Sweep(t.Context())
			if len(tt.wantErr) == 0 {
				if err != nil {
					t.Errorf("Sweep() error = %v, want nil", err)
				}
				return
			}
			for _, want := range tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("Sweep() error = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}

// TestSweepsTakeTurns runs two sweeps of one engine at once, from one
// process and from what stands for two: an engine with a sweep lock of its
// own on the same file. The second lists nothing until the first has
// ended, so the two never set out to remove the same thing.
func TestSweepsTakeTurns(t *testing.T) {
	t.Parallel()

	for _, separate := range []bool{false, true} {
		t.Run(map[bool]string{false: "same-process", true: "another-process"}[separate], func(t *testing.T) {
			t.Parallel()
			if separate && !fileLocks {
				t.Skip("this platform has no lock on a file that other processes see")
			}
			ctx := t.Context()
			var (
				mu   sync.Mutex
				seen []string
			)
			started, release := make(chan struct{}), make(chan struct{})
			sweeping := func(who string) runFunc {
				return func(argv []string) execx.Result {
					switch argv[1] {
					case "ps":
						mu.Lock()
						seen = append(seen, who+" starts")
						mu.Unlock()
						if who == "first" {
							close(started)
							<-release
						}
					case "volume":
						mu.Lock()
						seen = append(seen, who+" ends")
						mu.Unlock()
					}
					return execx.Result{}
				}
			}
			lock := filepath.Join(t.TempDir(), "sweep.lock")
			first, second := newEngine("docker", sweeping("first")), newEngine("docker", sweeping("second"))
			first.own.sweeps = newSweepLock(lock)
			second.own.sweeps = first.own.sweeps
			if separate {
				second.own.sweeps = newSweepLock(lock)
			}

			done := make(chan error, 2)
			go func() { done <- first.Sweep(ctx) }()
			<-started
			go func() { done <- second.Sweep(ctx) }()
			due := 2
			select {
			case err := <-done:
				due--
				t.Errorf("a sweep ended, with %v, while the first was still listing", err)
			case <-time.After(stillHeld):
			}
			close(release)
			for range due {
				if err := <-done; err != nil {
					t.Errorf("Sweep() error = %v", err)
				}
			}
			if want := []string{"first starts", "first ends", "second starts", "second ends"}; !slices.Equal(seen, want) {
				t.Errorf("the sweeps ran %q, want %q", seen, want)
			}
		})
	}
}

// TestSweepWaitEndsWithContext gives up its wait for another sweep of the
// same engine when its context ends, with the context's error, and runs
// nothing: in one process, and from what stands for another, an engine
// with a sweep lock of its own on the same file.
func TestSweepWaitEndsWithContext(t *testing.T) {
	t.Parallel()

	for _, separate := range []bool{false, true} {
		t.Run(map[bool]string{false: "same-process", true: "another-process"}[separate], func(t *testing.T) {
			t.Parallel()
			if separate && !fileLocks {
				t.Skip("this platform has no lock on a file that other processes see")
			}
			lock := filepath.Join(t.TempDir(), "sweep.lock")
			held := newSweepLock(lock)
			unlock, err := held.hold(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			release := sync.OnceFunc(unlock)
			defer release()

			waiter := newEngine("docker", runFunc(func(argv []string) execx.Result {
				t.Errorf("Sweep ran %q while another sweep held the lock", argv)
				return execx.Result{}
			}))
			waiter.own.sweeps = held
			if separate {
				waiter.own.sweeps = newSweepLock(lock)
			}
			ctx, cancel := context.WithTimeout(t.Context(), stillHeld)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- waiter.Sweep(ctx) }()
			select {
			case err := <-done:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("Sweep() error = %v, want its context's deadline", err)
				}
			case <-time.After(20 * stillHeld):
				t.Errorf("Sweep() was still waiting for the other sweep %s after its context ended", 19*stillHeld)
				release()
				if err := <-done; err != nil {
					t.Logf("and once the other sweep let go, Sweep() returned %v", err)
				}
			}
		})
	}
}

// TestSweepLockReleasesOnce calls the release of one hold twice, as an
// early release beside a deferred one does: the second returns at once,
// and the lock is free once, so the next hold takes it and the one after
// that waits, in one process and on a file.
func TestSweepLockReleasesOnce(t *testing.T) {
	t.Parallel()

	for _, onFile := range []bool{false, true} {
		t.Run(map[bool]string{false: "in-process", true: "on-a-file"}[onFile], func(t *testing.T) {
			t.Parallel()
			if onFile && !fileLocks {
				t.Skip("this platform has no lock on a file that other processes see")
			}
			path := ""
			if onFile {
				path = filepath.Join(t.TempDir(), "sweep.lock")
			}
			l := newSweepLock(path)
			release, err := l.hold(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			released := make(chan struct{})
			go func() {
				release()
				release()
				close(released)
			}()
			select {
			case <-released:
			case <-time.After(20 * stillHeld):
				t.Fatalf("the second release() of one hold was still waiting after %s", 20*stillHeld)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 20*stillHeld)
			defer cancel()
			again, err := l.hold(ctx)
			if err != nil {
				t.Fatalf("hold() after the two releases: %v", err)
			}
			defer again()
			short, cancelShort := context.WithTimeout(t.Context(), stillHeld)
			defer cancelShort()
			if third, err := l.hold(short); err == nil {
				third()
				t.Error("hold() took the lock while another hold had it")
			}
		})
	}
}

// TestZeroEngine reads the label of, and the argv for, an Engine made by
// no constructor, without a panic: it labels nothing.
func TestZeroEngine(t *testing.T) {
	t.Parallel()

	var e Engine
	if got := e.Label(); got != "" {
		t.Errorf("Label() = %q, want \"\"", got)
	}
	if got := e.Argv(&RunSpec{Image: "img", Confine: Unconfined()}); slices.Contains(got, "--label") {
		t.Errorf("Argv() = %q, want no label", got)
	}
}

// TestLabelIsTheMainModules reads the label in ci's own test binary, whose
// main module go test makes ci's.
func TestLabelIsTheMainModules(t *testing.T) {
	t.Parallel()

	if got := newEngine("docker", nil).Label(); got != ownLabel {
		t.Errorf("Label() = %q, want %q", got, ownLabel)
	}
	e, err := EngineFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Label(); got != ownLabel {
		t.Errorf("EngineFromEnv().Label() = %q, want %q", got, ownLabel)
	}
}

// goDirective returns the go line of the go.mod at path, as written there.
// The scratch module a test builds takes it from ci's own, because a main
// module whose go line is below a dependency's needs a go.mod update, which
// -mod=readonly refuses: a line written in the test would break on every
// bump of ci's.
func goDirective(t *testing.T, path string) string {
	t.Helper()

	body, err := os.ReadFile(path) //nolint:gosec // G304: ci's own go.mod, named by this test
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(body)) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "go" {
			return "go " + f[1]
		}
	}
	t.Fatalf("%s has no go directive", path)
	return ""
}

// TestLabelInAnotherModule is the case the label is for. An app's
// acceptance suite is a test binary of the app's own module, which reaches
// the harness through a replace, and its label must be the app's: were it
// the harness's own module, every app's would be the same, and two suites
// on one host would sweep each other's containers. It builds such a test
// in a module of its own, laid out as LibreSpeed's is, and has it print
// its label.
func TestLabelInAnotherModule(t *testing.T) {
	t.Parallel()

	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("no go on PATH to build another module's test with: %v", err)
	}
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	goLine := goDirective(t, filepath.Join(ci, "go.mod"))
	dir := t.TempDir()
	for name, body := range map[string]string{
		"go.mod": "module example.com/app\n\n" + goLine + "\n\n" +
			"require github.com/divbast/ci v0.0.0-00010101000000-000000000000\n\n" +
			"replace github.com/divbast/ci => " + ci + "\n",
		"label_test.go": "package app\n\nimport (\n\t\"fmt\"\n\t\"testing\"\n\n\t\"github.com/divbast/ci/harness\"\n)\n\n" +
			"func TestLabel(t *testing.T) {\n\te, err := harness.EngineFromEnv()\n\tif err != nil {\n\t\tt.Fatal(err)\n\t}\n" +
			"\tfmt.Println(\"label:\", e.Label())\n}\n",
	} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.CommandContext(t.Context(), goBin, "test", "-count=1", "-v", "-run", "^TestLabel$", ".") //nolint:gosec // G204: the go on PATH, with this test's own arguments
	cmd.Dir = dir
	// Nothing to download, no workspace of the caller's, and no flags of
	// the run around this one
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOFLAGS=", "ENGINE=docker")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go test in example.com/app: %v\n%s", err, out)
	}
	if want := "label: divbast.harness=example.com/app\n"; !strings.Contains(string(out), want) {
		t.Errorf("go test in example.com/app printed\n%s\nwant the line %q", out, want)
	}
}

// TestLabelWithoutAModule covers a binary that records no main module, as
// a test of files named on go test's command line does. Its label is its
// own process's, so its Sweep could never remove another's.
func TestLabelWithoutAModule(t *testing.T) {
	t.Parallel()

	if got := labelFor(&debug.BuildInfo{Main: debug.Module{Path: "example.com/app"}}, true); got != "divbast.harness=example.com/app" {
		t.Errorf("labelFor(example.com/app) = %q, want divbast.harness=example.com/app", got)
	}
	noPath := labelFor(&debug.BuildInfo{}, true)
	noInfo := labelFor(nil, false)
	for _, got := range []string{noPath, noInfo} {
		if !strings.HasPrefix(got, "divbast.harness=divbast-") || len(got) <= len("divbast.harness=divbast-") {
			t.Errorf("labelFor(no main module) = %q, want divbast.harness= and a unique name", got)
		}
	}
	if noPath == noInfo {
		t.Errorf("labelFor(no main module) gave %q twice, want each its own", noPath)
	}
}

func TestExec(t *testing.T) {
	t.Parallel()

	c := &Container{ID: "abc", engine: newEngine("docker", execx.NewFake(t,
		execx.Call{Argv: []string{"docker", "exec", "abc", "id", "-u"}, Result: execx.Result{Stdout: []byte("65532\n")}},
		execx.Call{Argv: []string{"docker", "exec", "-i", "abc", "cat"}, Stdin: []byte("in"), Result: execx.Result{Stdout: []byte("in")}},
		execx.Call{Argv: []string{"docker", "exec", "abc", "false"}, Result: execx.Result{Code: 1}},
	))}

	if res, err := c.Exec(t.Context(), nil, "id", "-u"); err != nil || string(res.Stdout) != "65532\n" {
		t.Errorf("Exec(id -u) = %+v, %v", res, err)
	}
	if res, err := c.Exec(t.Context(), strings.NewReader("in"), "cat"); err != nil || string(res.Stdout) != "in" {
		t.Errorf("Exec(cat) = %+v, %v", res, err)
	}
	// A command that ran and failed is a Result, not an error.
	if res, err := c.Exec(t.Context(), nil, "false"); err != nil || res.Code != 1 {
		t.Errorf("Exec(false) = %+v, %v; want code 1, nil", res, err)
	}
}

// What engines and their runtimes print when they, and not the command,
// fail an exec, and what a command that ran prints when it fails.
var (
	// Podman, when crun failed an exec into a running container on an
	// arm64 runner.
	runtimeError = execx.Result{Code: 255, Stderr: []byte("Error: OCI runtime error: crun: setns `mnt`: Bad file descriptor\nfail startup\n")}
	// Docker, once, to an exec into a container still starting.
	stoppedRefusal = execx.Result{Code: 128, Stderr: []byte("OCI runtime exec failed: exec failed: cannot exec in a stopped container")}
	// Podman's own error, as for an exec into a container not running.
	engineError = execx.Result{Code: 125, Stderr: []byte("Error: can only create exec sessions on running containers: container state improper\n")}
	// Docker 29, for /bin/sh in an image without one.
	notFound = execx.Result{Code: 127, Stderr: []byte(`OCI runtime exec failed: exec failed: unable to start container process: exec: "/bin/sh": stat /bin/sh: no such file or directory` + "\n")}
	// Docker 29, for a file that is not executable.
	notExecutable = execx.Result{Code: 126, Stderr: []byte(`OCI runtime exec failed: exec failed: unable to start container process: exec: "/etc/passwd": permission denied` + "\n")}
	// frankenphp's PHP, for a fatal error, which exits 255 too.
	phpFatal = execx.Result{Code: 255, Stderr: []byte("PHP Fatal error:  Uncaught Error: Call to undefined function f() in Command line code:1\n")}
)

// TestExecRetriesEngineFailure runs Exec into each way an exec can fail.
// One the engine failed, rather than the command it ran, is run again, a
// second apart, three times in all, each fed the whole of stdin; one whose
// command ran and failed is not. Three engine failures in a row are an
// error naming the last attempt, except for a command the runtime could
// not execute or find, 126 or 127, which stays a Result: a check that an
// image has no /bin/sh asserts exactly that.
func TestExecRetriesEngineFailure(t *testing.T) {
	t.Parallel()

	argv := []string{frankenphp, "php-cli", "-r", "echo 1;"}
	tests := []struct {
		name   string
		engine string
		stdin  []byte
		// what each attempt returns, in order: the test fails on an
		// attempt more or fewer
		attempts []execx.Result
		wantCode int
		// wantErr is in the error; empty for none
		wantErr  string
		wantWait time.Duration
	}{
		{
			name:     "runtime-error-then-0",
			engine:   "podman",
			attempts: []execx.Result{runtimeError, {Stdout: []byte("1")}},
			wantWait: time.Second,
		},
		{
			name:     "255-without-the-prefix",
			engine:   "podman",
			attempts: []execx.Result{phpFatal},
			wantCode: 255,
		},
		{
			// The prefix must open stderr: PHP may print the words
			// anywhere else in what it was given to say.
			name:     "the-prefix-later",
			engine:   "podman",
			attempts: []execx.Result{{Code: 255, Stderr: []byte("PHP Fatal error:  Error: OCI runtime error: in Command line code:1\n")}},
			wantCode: 255,
		},
		{
			name:     "exit-1",
			engine:   "docker",
			attempts: []execx.Result{{Code: 1, Stderr: []byte("no\n")}},
			wantCode: 1,
		},
		{
			name:     "125-three-times",
			engine:   "podman",
			attempts: []execx.Result{engineError, engineError, engineError},
			wantCode: 125,
			wantErr:  "attempt 3 of 3",
			wantWait: 2 * time.Second,
		},
		{
			name:     "128-then-0-fed-again",
			engine:   "docker",
			stdin:    []byte("<?php return [];\n"),
			attempts: []execx.Result{stoppedRefusal, {}},
			wantWait: time.Second,
		},
		{
			name:     "128-three-times",
			engine:   "docker",
			attempts: []execx.Result{stoppedRefusal, stoppedRefusal, stoppedRefusal},
			wantCode: 128,
			wantErr:  "cannot exec in a stopped container",
			wantWait: 2 * time.Second,
		},
		{
			name:     "127-three-times-is-a-result",
			engine:   "docker",
			attempts: []execx.Result{notFound, notFound, notFound},
			wantCode: 127,
			wantWait: 2 * time.Second,
		},
		{
			name:     "126-three-times-is-a-result",
			engine:   "docker",
			attempts: []execx.Result{notExecutable, notExecutable, notExecutable},
			wantCode: 126,
			wantWait: 2 * time.Second,
		},
		{
			// A runtime error that lasts is an error, as 125 and 128 are,
			// never a Result of 255 a caller could take for PHP's
			name:     "runtime-error-three-times",
			engine:   "podman",
			attempts: []execx.Result{runtimeError, runtimeError, runtimeError},
			wantCode: 255,
			wantErr:  "attempt 3 of 3 failed in the engine, as each before it did: exit status 255: Error: OCI runtime error: crun: setns",
			wantWait: 2 * time.Second,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				run := slices.Concat([]string{tt.engine, "exec", "abc"}, argv)
				var stdin io.Reader
				if tt.stdin != nil {
					run = slices.Concat([]string{tt.engine, "exec", "-i", "abc"}, argv)
					stdin = bytes.NewReader(tt.stdin)
				}
				calls := make([]execx.Call, 0, len(tt.attempts))
				for _, res := range tt.attempts {
					calls = append(calls, execx.Call{Argv: run, Stdin: tt.stdin, Result: res})
				}
				c := &Container{ID: "abc", engine: newEngine(tt.engine, execx.NewFake(t, calls...))}

				start := time.Now()
				res, err := c.Exec(t.Context(), stdin, argv...)
				switch {
				case tt.wantErr == "" && err != nil:
					t.Errorf("Exec() error = %v, want nil", err)
				case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
					t.Errorf("Exec() error = %v, want one containing %q", err, tt.wantErr)
				}
				if res.Code != tt.wantCode {
					t.Errorf("Exec() exit status = %d, want %d", res.Code, tt.wantCode)
				}
				if waited := time.Since(start); waited != tt.wantWait {
					t.Errorf("Exec() took %s, want %s between its attempts", waited, tt.wantWait)
				}
			})
		})
	}
}

// TestExecRetryCodes runs Exec into each exit status once, then 0. Only
// the engine's own, 125 to 128, are tried again: any other is the
// command's, which another try would only repeat.
func TestExecRetryCodes(t *testing.T) {
	t.Parallel()

	run := []string{"docker", "exec", "abc", "true"}
	for _, code := range []int{1, 2, 124, 125, 126, 127, 128, 129, 137, 255} {
		retried := code >= 125 && code <= 128
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				calls := []execx.Call{{Argv: run, Result: execx.Result{Code: code, Stderr: []byte("exit " + strconv.Itoa(code))}}}
				if retried {
					calls = append(calls, execx.Call{Argv: run})
				}
				c := &Container{ID: "abc", engine: newEngine("docker", execx.NewFake(t, calls...))}

				res, err := c.Exec(t.Context(), nil, "true")
				switch {
				case err != nil:
					t.Errorf("Exec() after exit status %d: error = %v, want nil", code, err)
				case retried && res.Code != 0:
					t.Errorf("Exec() after exit status %d, then 0 = exit status %d, want it tried again and 0", code, res.Code)
				case !retried && res.Code != code:
					t.Errorf("Exec() after exit status %d = exit status %d, want that status, not tried again", code, res.Code)
				}
			})
		})
	}
}

// TestExecRetryHonoursContext ends the context while Exec waits to try an
// exec the engine failed again: it stops waiting, runs nothing more, and
// says why, with the engine's words for the attempt that failed.
func TestExecRetryHonoursContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		run := []string{"docker", "exec", "abc", "true"}
		c := &Container{ID: "abc", engine: newEngine("docker", execx.NewFake(t, execx.Call{Argv: run, Result: stoppedRefusal}))}
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := c.Exec(ctx, nil, "true")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Exec() error = %v, want the context's deadline", err)
		}
		if want := "exit status 128: " + string(stoppedRefusal.Stderr); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Exec() error = %v, want it to carry the engine's words, %q", err, want)
		}
		if waited := time.Since(start); waited != 300*time.Millisecond {
			t.Errorf("Exec() returned after %s, want at the deadline, 300ms", waited)
		}
	})
}

// TestRestart restarts a container by its name, and reads back from the
// engine that it runs again. A restart the engine refuses is an error in
// its words, and so is a container that is not running once it is done.
// Docker's health check counts its start period from the restart, so
// EngineHealthy's does too.
func TestRestart(t *testing.T) {
	t.Parallel()

	restart := []string{"docker", "restart", "ctr"}
	inspect := []string{"docker", "container", "inspect", "abc"}
	tests := []struct {
		name    string
		calls   []execx.Call
		wantErr string
	}{
		{
			name: "running-again",
			calls: []execx.Call{
				{Argv: restart, Result: execx.Result{Stdout: []byte("ctr\n")}},
				{Argv: inspect, Result: execx.Result{Stdout: state("running", true, 0, startedAt, "")}},
			},
		},
		{
			name: "refused",
			calls: []execx.Call{{Argv: restart, Result: execx.Result{
				Code: 1, Stderr: []byte("Error response from daemon: Cannot restart container ctr: tried to kill container, but did not receive an exit event\n"),
			}}},
			wantErr: "did not receive an exit event",
		},
		{
			name: "exited-again",
			calls: []execx.Call{
				{Argv: restart, Result: execx.Result{Stdout: []byte("ctr\n")}},
				{Argv: inspect, Result: execx.Result{Stdout: state("exited", false, 3, startedAt, "")}},
			},
			wantErr: "exit status 3",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := &Container{ID: "abc", Name: "ctr", engine: newEngine("docker", execx.NewFake(t, tt.calls...)), started: time.Now()}
				time.Sleep(time.Hour)

				err := c.Restart(t.Context())
				if tt.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
						t.Errorf("Restart() error = %v, want one containing %q", err, tt.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("Restart() error = %v", err)
				}
				if !c.started.Equal(time.Now()) {
					t.Errorf("after Restart(), the container started at %s, want the restart's time, %s", c.started, time.Now())
				}
			})
		})
	}
}

func TestLogs(t *testing.T) {
	t.Parallel()

	c := &Container{ID: "abc", engine: newEngine("docker", execx.NewFake(t,
		execx.Call{Argv: []string{"docker", "logs", "abc"}, Result: execx.Result{Stdout: []byte("out\n"), Stderr: []byte("refusing: reason\n")}},
	))}
	got, err := c.Logs(t.Context())
	if err != nil || !strings.Contains(got, "out\n") || !strings.Contains(got, "refusing: reason\n") {
		t.Errorf("Logs() = %q, %v; want both streams", got, err)
	}
}

// inspectJSON is `container inspect` output for one container, in the
// shape both engines print, with the fields the harness reads.
const inspectJSON = `[{
	"Id": "abc",
	"State": {
		"Status": "running", "Running": true, "ExitCode": 0, "Error": "",
		"StartedAt": "2026-11-11T04:06:16.053161074Z",
		"Health": {"Status": "healthy", "FailingStreak": 0, "Log": [
			{"Start": "2026-11-11T04:06:21Z", "End": "2026-11-11T04:06:22Z", "ExitCode": 0, "Output": ""}
		]}
	},
	"Config": {
		"User": "65532:65532",
		"Healthcheck": {"Test": ["CMD", "/usr/local/bin/frankenphp", "php-cli", "/x"],
			"Interval": 30000000000, "Timeout": 10000000000, "StartPeriod": 60000000000, "Retries": 3}
	},
	"HostConfig": {
		"CapAdd": null, "CapDrop": ["ALL"], "Privileged": false, "ReadonlyRootfs": true,
		"SecurityOpt": null, "Init": null, "NetworkMode": "net", "Tmpfs": {"/tmp": "size=16m"}
	},
	"Mounts": [{"Type": "volume", "Name": "divbast-abc", "Source": "/var/lib/docker/volumes/divbast-abc/_data",
		"Destination": "/data", "Driver": "local", "Mode": "z", "RW": true, "Propagation": ""}],
	"NetworkSettings": {"Networks": {"net": {"IPAddress": "10.89.66.3", "GlobalIPv6Address": "fd00:d1b5:66::3"}, "other": {"IPAddress": "10.0.0.9", "GlobalIPv6Address": "fd00:d1b5:9::9"}}}
}]`

// podmanHostConfig is the HostConfig of Podman's `container inspect`, as
// rootless Podman 6.1 printed it for a container run under the contract
// with --cap-add NET_RAW, --init and two security options on a named
// network: the same field names as Docker's, but its own values.
const podmanHostConfig = `[{
	"Id": "abc",
	"HostConfig": {
		"CapAdd": ["CAP_NET_RAW"],
		"CapDrop": ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL"],
		"Privileged": false, "ReadonlyRootfs": true,
		"SecurityOpt": ["no-new-privileges", "apparmor=unconfined"], "Init": true, "NetworkMode": "bridge"
	}
}]`

func TestInspect(t *testing.T) {
	t.Parallel()

	c := &Container{ID: "abc", network: "net", engine: newEngine("docker", execx.NewFake(t,
		execx.Call{Argv: []string{"docker", "container", "inspect", "abc"}, Result: execx.Result{Stdout: []byte(inspectJSON)}},
	))}
	got, err := c.Inspect(t.Context())
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	if !got.State.Running || got.State.Status != "running" || got.State.StartedAt.IsZero() {
		t.Errorf("Inspect().State = %+v", got.State)
	}
	if got.State.Health == nil || got.State.Health.Status != "healthy" || len(got.State.Health.Log) != 1 {
		t.Errorf("Inspect().State.Health = %+v", got.State.Health)
	}
	if got.Config.User != "65532:65532" {
		t.Errorf("Inspect().Config.User = %q", got.Config.User)
	}
	if hc := got.Config.Healthcheck; hc == nil || hc.StartPeriod != time.Minute || hc.Retries != 3 || len(hc.Test) != 4 {
		t.Errorf("Inspect().Config.Healthcheck = %+v", hc)
	}
	// The address on the container's own network, not on any other.
	if got.IP != "10.89.66.3" {
		t.Errorf("Inspect().IP = %q, want 10.89.66.3", got.IP)
	}
	if got.IPv6 != "fd00:d1b5:66::3" {
		t.Errorf("Inspect().IPv6 = %q, want fd00:d1b5:66::3", got.IPv6)
	}
	if h := got.HostConfig; len(h.CapAdd) != 0 || h.Privileged || !h.ReadonlyRootfs || len(h.SecurityOpt) != 0 ||
		h.Init != nil || h.NetworkMode != "net" {
		t.Errorf("Inspect().HostConfig = %+v, want Docker's null CapAdd, SecurityOpt and Init, read-only, on net", h)
	}
	// As printed, with what HostConfig does not read, so a check can see
	// which fields the engine left out
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(got.HostConfigJSON, &raw); err != nil || string(raw["CapDrop"]) != `["ALL"]` || len(raw) != 8 {
		t.Errorf("Inspect().HostConfigJSON = %s (%v), want the HostConfig inspect printed", got.HostConfigJSON, err)
	}
	if !maps.Equal(got.HostConfig.Tmpfs, map[string]string{"/tmp": "size=16m"}) {
		t.Errorf("Inspect().HostConfig.Tmpfs = %q", got.HostConfig.Tmpfs)
	}
	want := []MountPoint{{Type: "volume", Name: "divbast-abc", Source: "/var/lib/docker/volumes/divbast-abc/_data", Destination: "/data", RW: true}}
	if !slices.Equal(got.Mounts, want) {
		t.Errorf("Inspect().Mounts = %+v, want %+v", got.Mounts, want)
	}
}

func TestInspectPodmanHostConfig(t *testing.T) {
	t.Parallel()

	c := &Container{ID: "abc", engine: newEngine("podman", execx.NewFake(t,
		execx.Call{Argv: []string{"podman", "container", "inspect", "abc"}, Result: execx.Result{Stdout: []byte(podmanHostConfig)}},
	))}
	got, err := c.Inspect(t.Context())
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}
	h := got.HostConfig
	if !slices.Equal(h.CapAdd, []string{"CAP_NET_RAW"}) || h.Privileged || !h.ReadonlyRootfs ||
		!slices.Equal(h.SecurityOpt, []string{"no-new-privileges", "apparmor=unconfined"}) ||
		h.Init == nil || !*h.Init || h.NetworkMode != "bridge" {
		t.Errorf("Inspect().HostConfig = %+v (Init %v), want what Podman printed", h, h.Init)
	}
}

// TestInspectPorts reads the host address each published port is bound
// to. Docker 29 printed NetworkSettings.Ports as the docker case has it,
// for a container run with -p 127.0.0.1::8080 -p 8081 whose image exposes
// 8080 and 8081: one binding for an address given, one per address family
// for none, and null for a port exposed but not published.
//
// The podman case is the shape of Podman's define.InspectHostPort
// (libpod/define/container_inspect.go, v6.2.0), whose HostIp is "" for a
// port bound on every address. Podman 4.9 printed it so, since its
// makeInspectPorts (libpod/util.go) copied the address as given; from 5.0
// on Podman writes 0.0.0.0 there, as Docker does. An exposed port gets a
// nil binding (addInspectPortsExpose). Podman is not installed where this
// was written, so the shape is from the source, not a run.
func TestInspectPorts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, engine, ports string
		want                map[string]string
	}{
		{
			name:   "docker",
			engine: "docker",
			ports: `{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"32768"}],` +
				`"8081/tcp":[{"HostIp":"0.0.0.0","HostPort":"32769"},{"HostIp":"::","HostPort":"32769"}]}`,
			want: map[string]string{"8080/tcp": "127.0.0.1:32768", "8081/tcp": "0.0.0.0:32769"},
		},
		{
			name:   "podman",
			engine: "podman",
			ports:  `{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"18290"}],"8081/tcp":[{"HostIp":"","HostPort":"18291"}],"9000/tcp":null}`,
			want:   map[string]string{"8080/tcp": "127.0.0.1:18290", "8081/tcp": "0.0.0.0:18291"},
		},
		{name: "exposed-not-published", engine: "docker", ports: `{"8080/tcp":null,"8081/tcp":[]}`, want: map[string]string{}},
		{name: "none-exposed", engine: "podman", ports: `{}`, want: map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			out := `[{"State": {"Status": "running", "Running": true}, "NetworkSettings": {"Ports": ` + tt.ports + `}}]`
			c := &Container{ID: "abc", engine: newEngine(tt.engine, execx.NewFake(t,
				execx.Call{Argv: []string{tt.engine, "container", "inspect", "abc"}, Result: execx.Result{Stdout: []byte(out)}},
			))}
			got, err := c.Inspect(t.Context())
			if err != nil {
				t.Fatalf("Inspect() error = %v", err)
			}
			if !maps.Equal(got.Ports, tt.want) {
				t.Errorf("Inspect().Ports = %q, want %q", got.Ports, tt.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	t.Parallel()

	spec := &RunSpec{
		Image:      "img",
		Name:       "ctr",
		Network:    "none",
		Confine:    Contract("16m"),
		Entrypoint: []string{frankenphp},
		Args:       []string{"version"},
	}
	// What Docker 29 printed for a binary carrying a file capability: the
	// runtime execs it after the container has started, and exits 255.
	refused := execx.Result{Code: 255, Stderr: []byte("exec /usr/local/bin/frankenphp: operation not permitted\n")}
	e := newEngine("docker", nil)
	e.run = execx.NewFake(t,
		execx.Call{
			Argv: slices.Concat([]string{"docker", "run", "--rm", "--label", ownLabel, "--label", ownRun, "--name", "ctr"}, contractFlags("docker"),
				[]string{"--network", "none", "--entrypoint", frankenphp, "img", "version"}),
			Result: refused,
		},
		// --rm removed it already, and a missing one is no failure.
		execx.Call{Argv: []string{"docker", "rm", "-f", "-v", "ctr"}, Result: execx.Result{
			Code: 1, Stderr: []byte("Error response from daemon: No such container: ctr"),
		}},
	)

	got, err := e.Run(t.Context(), t, spec)
	if err != nil {
		t.Fatalf("Run() error = %v; an exit status is a Result, not an error", err)
	}
	if got.Code != 255 || !bytes.Equal(got.Stderr, refused.Stderr) {
		t.Errorf("Run() = %+v, want exit status 255 and the runtime's words", got)
	}
}

// TestRunNameInUse runs a spec whose name another container already has
// (backlog CI-24). That container is not the run's: the engine made
// nothing, and the run's cleanup must not remove what it found under the
// name, as Start's does not. The Fake scripts no rm, so one fails the
// test.
func TestRunNameInUse(t *testing.T) {
	t.Parallel()

	spec := &RunSpec{Image: "img", Name: "ctr", Network: "none", Confine: Contract("16m")}
	for _, tt := range []struct {
		engine string
		stderr string
	}{
		{engine: "docker", stderr: `docker: Error response from daemon: Conflict. The container name "/ctr" is already in use by container "3f82dc47df74". ` +
			`You have to remove (or rename) that container to be able to reuse that name.`},
		{engine: "podman", stderr: `Error: creating container storage: the container name "ctr" is already in use by 3f82dc47df74. ` +
			`You have to remove that container to be able to reuse that name: that name is already in use`},
	} {
		t.Run(tt.engine, func(t *testing.T) {
			t.Parallel()
			e := newEngine(tt.engine, nil)
			inUse := execx.Result{Code: 125, Stderr: []byte(tt.stderr)}
			e.run = execx.NewFake(t, execx.Call{Argv: slices.Concat([]string{tt.engine}, e.argv(spec, "--rm")), Result: inUse})

			got, err := e.Run(t.Context(), t, spec)
			if err != nil || got.Code != 125 || !bytes.Equal(got.Stderr, inUse.Stderr) {
				t.Errorf("Run() = %+v, %v; want the engine's refusal as the Result", got, err)
			}
		})
	}
}

func TestRunRejects(t *testing.T) {
	t.Parallel()

	// A Fake with no calls: nothing may run.
	e := newEngine("docker", execx.NewFake(t))
	if _, err := e.Run(t.Context(), t, &RunSpec{}); err == nil {
		t.Error("Run(no image) error = nil, want a refusal")
	}
}

// state is `container inspect` output with only the fields WaitExit and
// EngineHealthy read.
func state(status string, running bool, code int, started, health string) []byte {
	h := ""
	if health != "" {
		h = `, "Health": {"Status": "` + health + `", "Log": [{"ExitCode": 1, "Output": "probe said no"}]}`
	}
	return []byte(`[{"State": {"Status": "` + status + `", "Running": ` + strconv.FormatBool(running) +
		`, "ExitCode": ` + strconv.Itoa(code) + `, "StartedAt": "` + started + `"` + h + `}}]`)
}

const (
	startedAt = "2000-01-01T00:00:01Z"
	never     = "0001-01-01T00:00:00Z"
)

func TestWaitExitStates(t *testing.T) {
	t.Parallel()

	inspect := []string{"docker", "container", "inspect", "abc"}
	tests := []struct {
		name     string
		states   [][]byte
		within   time.Duration
		wantCode int
		wantErr  error
		wantText string
	}{
		{
			name:     "refuses-with-1",
			states:   [][]byte{state("running", true, 0, startedAt, ""), state("exited", false, 1, startedAt, "")},
			within:   30 * time.Second,
			wantCode: 1,
		},
		{
			name:     "never-started",
			states:   [][]byte{state("created", false, 127, never, "")},
			within:   30 * time.Second,
			wantErr:  ErrNeverStarted,
			wantText: "never started",
		},
		{
			name:     "still-running",
			states:   slices.Repeat([][]byte{state("running", true, 0, startedAt, "")}, 3),
			within:   time.Second,
			wantText: "still running after 1s",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				calls := make([]execx.Call, 0, len(tt.states))
				for _, s := range tt.states {
					calls = append(calls, execx.Call{Argv: inspect, Result: execx.Result{Stdout: s}})
				}
				c := &Container{ID: "abc", engine: newEngine("docker", execx.NewFake(t, calls...))}

				code, err := c.WaitExit(t.Context(), tt.within)
				if tt.wantText == "" {
					if err != nil || code != tt.wantCode {
						t.Errorf("WaitExit() = %d, %v; want %d, nil", code, err, tt.wantCode)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tt.wantText) {
					t.Fatalf("WaitExit() = %d, %v; want an error containing %q", code, err, tt.wantText)
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Errorf("WaitExit() error = %v, want %v", err, tt.wantErr)
				}
			})
		})
	}
}

// TestEngineHealthy shows EngineHealthy reading the engine's own verdict,
// on Podman as on Docker: it only ever inspects the container, and never
// runs the check itself, as podman healthcheck run would, so a Podman
// container is healthy only once the systemd timer that --health-cmd sets
// up has run the check on its own schedule.
func TestEngineHealthy(t *testing.T) {
	t.Parallel()

	// Why each engine may report no health check
	noCheck := map[string]string{"docker": "its image declares no HEALTHCHECK", "podman": "it was started with no --health-cmd"}
	for _, engine := range []string{"docker", "podman"} {
		inspect := []string{engine, "container", "inspect", "abc"}
		tests := []struct {
			name     string
			states   [][]byte
			wantText string
			// notText is what the error must not say.
			notText string
		}{
			{
				name: "healthy-once-the-engine-says-so",
				states: [][]byte{
					state("running", true, 0, startedAt, "starting"),
					state("running", true, 0, startedAt, "starting"),
					state("running", true, 0, startedAt, "healthy"),
				},
			},
			{
				// At once, with the checks the engine ran, rather than waiting
				// out the rest of the window.
				name:     "unhealthy-dumps-the-log",
				states:   [][]byte{state("running", true, 0, startedAt, "unhealthy")},
				wantText: engine + " reports container abc unhealthy; its checks:\n  exit 1: probe said no",
			},
			{
				// Only a missing --health-cmd leaves Podman reporting none: a
				// missing systemd session fails the run, or leaves the check
				// starting with none run.
				name:     "no-health-check",
				states:   [][]byte{state("running", true, 0, startedAt, "")},
				wantText: engine + " reports no health check for container abc: " + noCheck[engine],
				notText:  "systemd",
			},
			{
				// A container that stopped can never turn healthy.
				name:     "stopped",
				states:   [][]byte{state("exited", false, 3, startedAt, "starting")},
				wantText: "exited, exit status 3, before " + engine + " reported it healthy",
			},
		}
		for _, tt := range tests {
			t.Run(engine+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					calls := make([]execx.Call, 0, len(tt.states))
					for _, s := range tt.states {
						calls = append(calls, execx.Call{Argv: inspect, Result: execx.Result{Stdout: s}})
					}
					c := &Container{ID: "abc", started: time.Now(), engine: newEngine(engine, execx.NewFake(t, calls...))}

					err := c.EngineHealthy(t.Context(), time.Second)
					if tt.wantText == "" {
						if err != nil {
							t.Errorf("EngineHealthy() error = %v, want nil", err)
						}
						return
					}
					if err == nil || !strings.Contains(err.Error(), tt.wantText) {
						t.Errorf("EngineHealthy() error = %v, want it to contain %q", err, tt.wantText)
					}
					if tt.notText != "" && err != nil && strings.Contains(err.Error(), tt.notText) {
						t.Errorf("EngineHealthy() error = %v, want it not to contain %q", err, tt.notText)
					}
				})
			})
		}
	}
}

// healthState is `container inspect` output for a running container whose
// health check is status, run every interval as the engine says, or at
// the engine's default when interval is zero and the field is left out.
// Its log holds one failed check when checked is set, and none otherwise.
func healthState(status string, interval time.Duration, checked bool) []byte {
	hc := ""
	if interval > 0 {
		hc = `, "Config": {"Healthcheck": {"Test": ["CMD", "/x"], "Interval": ` + strconv.FormatInt(int64(interval), 10) + `}}`
	}
	log := "[]"
	if checked {
		log = `[{"ExitCode": 1, "Output": "probe said no"}]`
	}
	return []byte(`[{"State": {"Status": "running", "Running": true, "StartedAt": "` + startedAt +
		`", "Health": {"Status": "` + status + `", "Log": ` + log + `}}` + hc + `}]`)
}

// TestEngineHealthyWindow shows how long EngineHealthy waits for a
// container the engine still calls starting: the start period it is
// given, counted from when the container started, and then three of the
// intervals the engine runs the check at, as the container's inspection
// gives them, or 30 s, both engines' default, when it gives none. By then
// a check that had passed would have been seen, and one that kept failing
// would have been retried as often as Docker's default and Podman's. A
// Podman container with no check run by then says that Podman's timer
// needs a systemd user session; one with a check run, or Docker's, does
// not.
func TestEngineHealthyWindow(t *testing.T) {
	t.Parallel()

	const session = "Podman runs its checks only from a transient systemd timer, which needs a systemd user session"
	tests := []struct {
		engine      string
		startPeriod time.Duration
		interval    time.Duration // as inspect gives it; zero for none
		// checked is whether the engine logged a check by then.
		checked bool
		want    time.Duration
	}{
		{engine: "docker", startPeriod: time.Minute, interval: 30 * time.Second, want: 150 * time.Second},
		{engine: "docker", startPeriod: 10 * time.Second, interval: 2 * time.Second, want: 16 * time.Second},
		{engine: "podman", startPeriod: time.Minute, interval: 30 * time.Second, want: 150 * time.Second},
		{engine: "podman", startPeriod: 0, interval: 5 * time.Second, want: 15 * time.Second},
		{engine: "podman", startPeriod: 0, want: 90 * time.Second},
		{engine: "podman", startPeriod: 0, interval: 5 * time.Second, checked: true, want: 15 * time.Second},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%s+3x%s/checked=%t", tt.engine, tt.startPeriod, tt.interval, tt.checked), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				inspect := []string{tt.engine, "container", "inspect", "abc"}
				var others []string
				e := newEngine(tt.engine, runFunc(func(argv []string) execx.Result {
					if !slices.Equal(argv, inspect) {
						others = append(others, strings.Join(argv, " "))
						return execx.Result{Code: 125, Stderr: []byte("not scripted")}
					}
					return execx.Result{Stdout: healthState("starting", tt.interval, tt.checked)}
				}))
				// Started a little before EngineHealthy is called, as a container
				// is, and the window is counted from then.
				c := &Container{ID: "abc", started: time.Now(), engine: e}
				time.Sleep(3 * time.Second)

				err := c.EngineHealthy(t.Context(), tt.startPeriod)
				if waited := time.Since(c.started); waited != tt.want {
					t.Errorf("EngineHealthy() gave up %s after the container started, want %s", waited, tt.want)
				}
				if err == nil || !strings.Contains(err.Error(), "still starting") {
					t.Fatalf("EngineHealthy() error = %v, want one saying it is still starting", err)
				}
				wantSession := tt.engine == "podman" && !tt.checked
				if got := strings.Contains(err.Error(), session); got != wantSession {
					t.Errorf("EngineHealthy() error = %v; saying %q is %t, want %t", err, session, got, wantSession)
				}
				if len(others) > 0 {
					t.Errorf("EngineHealthy() ran %q, want nothing but %q", others, inspect)
				}
			})
		})
	}
}

// runFunc is an execx.StdinRunner and execx.StreamRunner that answers
// every command from a function, for tests that cannot know an argv in
// advance. It never reads stdin.
type runFunc func(argv []string) execx.Result

func (f runFunc) RunStdin(_ context.Context, _ io.Reader, name string, args ...string) (execx.Result, error) {
	return f(append([]string{name}, args...)), nil
}

// RunStream writes the Result's Stdout to stdout, and returns the Result
// without it, as a command that streams would.
func (f runFunc) RunStream(_ context.Context, _ io.Reader, stdout io.Writer, name string, args ...string) (execx.Result, error) {
	res := f(append([]string{name}, args...))
	if _, err := stdout.Write(res.Stdout); err != nil {
		return execx.Result{}, fmt.Errorf("run %s: %w", name, err)
	}
	res.Stdout = nil
	return res, nil
}

// RunCombined writes the Result's Stdout and then its Stderr to out, and
// returns the Result without either, as a command whose two streams are
// read as one would.
func (f runFunc) RunCombined(_ context.Context, _ io.Reader, out io.Writer, name string, args ...string) (execx.Result, error) {
	res := f(append([]string{name}, args...))
	if _, err := out.Write(slices.Concat(res.Stdout, res.Stderr)); err != nil {
		return execx.Result{}, fmt.Errorf("run %s: %w", name, err)
	}
	res.Stdout, res.Stderr = nil, nil
	return res, nil
}

// stdinOnly gives a test's execx.StdinRunner the RunStream and
// RunCombined an Engine's runner has, for tests that read no zstd layer
// and build with no output shown: one that does fails.
type stdinOnly struct{ execx.StdinRunner }

func (stdinOnly) RunStream(_ context.Context, _ io.Reader, _ io.Writer, name string, _ ...string) (execx.Result, error) {
	return execx.Result{}, fmt.Errorf("run %s: this test streams no command", name)
}

func (stdinOnly) RunCombined(_ context.Context, _ io.Reader, _ io.Writer, name string, _ ...string) (execx.Result, error) {
	return execx.Result{}, fmt.Errorf("run %s: this test reads no command's output as one", name)
}

// withoutZstd is a runFunc on a host with no zstd command: running it
// fails as execx.OS fails a command missing from PATH.
type withoutZstd struct{ runFunc }

func (w withoutZstd) RunStream(ctx context.Context, stdin io.Reader, stdout io.Writer, name string, args ...string) (execx.Result, error) {
	if name == "zstd" {
		return execx.Result{}, fmt.Errorf("run %s: %w", name, exec.ErrNotFound)
	}
	return w.runFunc.RunStream(ctx, stdin, stdout, name, args...)
}

func TestParseRecords(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		out     string
		want    []Record
		wantErr bool
	}{
		{
			name: "records",
			out:  "ok\tCapEff, every capability bit clear\t0000000000000000\t0000000000000000\nFAIL\tPID 1 comm\tfrankenphp\tdocker-init\n",
			want: []Record{
				{OK: true, What: "CapEff, every capability bit clear", Expected: "0000000000000000", Found: "0000000000000000"},
				{OK: false, What: "PID 1 comm", Expected: "frankenphp", Found: "docker-init"},
			},
		},
		{name: "empty-found", out: "ok\tUDP ports\tnone\t\n", want: []Record{{OK: true, What: "UDP ports", Expected: "none"}}},
		{name: "nothing", out: "", want: nil},
		{name: "unknown-verdict", out: "pass\twhat\texpected\tfound\n", wantErr: true},
		{name: "too-few-fields", out: "ok\twhat\texpected\n", wantErr: true},
		{name: "too-many-fields", out: "ok\twhat\texpected\tfound\textra\n", wantErr: true},
		{name: "not-a-record", out: "ok\tfine\ta\ta\nPHP Warning:  something\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseRecords([]byte(tt.out))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseRecords(%q) = %+v, nil; want an error", tt.out, got)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("parseRecords(%q) = %+v, %v; want %+v, nil", tt.out, got, err, tt.want)
			}
		})
	}
}

// fakeTB is a testing.TB that keeps what checks report instead of failing
// the test running them. Only the methods Checks calls are implemented.
type fakeTB struct {
	testing.TB

	mu         sync.Mutex
	logs, errs []string
}

func (*fakeTB) Helper() {}

func (f *fakeTB) Logf(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
}

func (f *fakeTB) Errorf(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs = append(f.errs, fmt.Sprintf(format, args...))
}

func TestChecks(t *testing.T) {
	t.Parallel()

	tb := &fakeTB{}
	c := newChecks(tb, "")
	c.Records([]Record{
		{OK: true, What: "CapEff, every capability bit clear", Expected: "0", Found: "0"},
		{OK: false, What: "PID 1 comm", Expected: "frankenphp", Found: "docker-init"},
	})
	Equal(c, "status", 401, 401)
	Equal(c, "body", "ok\n", "fail\n")
	c.True("healthy", true, "")
	c.True("internal", false, "network inspect says false")
	c.Records(nil)

	wantLogs := []string{"ok   CapEff, every capability bit clear (0)", "ok   status (401)", "ok   healthy ()"}
	wantErrs := []string{
		`FAIL PID 1 comm: got "docker-init", want "frankenphp"`,
		`FAIL body: got "fail\n", want "ok\n"`,
		"FAIL internal: network inspect says false",
		"FAIL no records",
	}
	if !slices.Equal(tb.logs, wantLogs) {
		t.Errorf("logged %q, want %q", tb.logs, wantLogs)
	}
	if len(tb.errs) != len(wantErrs) {
		t.Fatalf("reported %q, want %q", tb.errs, wantErrs)
	}
	for i, want := range wantErrs {
		if !strings.HasPrefix(tb.errs[i], want) {
			t.Errorf("report %d = %q, want it to start %q", i, tb.errs[i], want)
		}
	}
}

func TestChecksLog(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	tb := &fakeTB{}
	c := newChecks(tb, filepath.Join(dir, "checks.log"))

	// Checks from parallel subtests share one log, and every name must land
	// whole, on a line of its own.
	want := make([]string, 0, 66)
	var wg sync.WaitGroup
	for i := range 64 {
		name := fmt.Sprintf("check %02d x%s", i, strings.Repeat("x", i*16))
		want = append(want, name)
		wg.Go(func() { c.True(name, true, "") })
	}
	wg.Wait()
	// Failed checks are named too, and a name never spans two lines.
	c.Records([]Record{{OK: false, What: "a record\twith a tab", Expected: "a", Found: "b"}})
	Equal(c, "equal\nthat fails", 1, 2)
	want = append(want, "a record with a tab", "equal that fails")

	b := readLog(t, dir)
	got := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the log holds\n%q\nwant\n%q", got, want)
	}
}

func TestChecksLogFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DIVBAST_CHECK_LOG", filepath.Join(dir, "checks.log"))

	c := NewChecks(&fakeTB{})
	c.True("named from the environment", true, "")

	if b := readLog(t, dir); string(b) != "named from the environment\n" {
		t.Errorf("the log holds %q, want the one name", b)
	}
}

// readLog returns checks.log from dir.
func readLog(t *testing.T, dir string) []byte {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := root.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	b, err := root.ReadFile("checks.log")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestChecksLogUnwritable(t *testing.T) {
	t.Parallel()

	tb := &fakeTB{}
	c := newChecks(tb, filepath.Join(t.TempDir(), "no-such-dir", "checks.log"))
	c.True("named", true, "")
	if len(tb.errs) != 1 || !strings.Contains(tb.errs[0], "DIVBAST_CHECK_LOG") {
		t.Errorf("reported %q, want the log's failure surfaced once", tb.errs)
	}
}

func TestParseHTTP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		out     string
		want    HTTPResponse
		wantErr bool
	}{
		{out: "200\n{\"processedString\":\"127.0.0.1\"}", want: HTTPResponse{Status: 200, Body: []byte(`{"processedString":"127.0.0.1"}`)}},
		{out: "404\n", want: HTTPResponse{Status: 404, Body: []byte{}}},
		{out: "200", wantErr: true},
		{out: "ok\nbody", wantErr: true},
		{out: "2000\nbody", wantErr: true},
	}
	for _, tt := range tests {
		got, err := parseHTTP([]byte(tt.out))
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseHTTP(%q) = %+v, nil; want an error", tt.out, got)
			}
			continue
		}
		if err != nil || got.Status != tt.want.Status || !bytes.Equal(got.Body, tt.want.Body) {
			t.Errorf("parseHTTP(%q) = %+v, %v; want %+v", tt.out, got, err, tt.want)
		}
	}
}

func TestWaitHTTP(t *testing.T) {
	t.Parallel()

	const url = "http://127.0.0.1:8080/"
	request := probeArgv("http-request", "GET", url, "", "")
	inspect := []string{"docker", "container", "inspect", "abc"}
	refused := execx.Result{Code: 1, Stdout: []byte("FAIL\thttp-request completed\tno exception\tRuntimeException: cannot connect to 127.0.0.1:8080 (errno 111: Connection refused)\n")}
	tests := []struct {
		name     string
		calls    []execx.Call
		wantText string
	}{
		{
			name: "serves-once-started",
			calls: []execx.Call{
				{Argv: request, Result: refused},
				{Argv: inspect, Result: execx.Result{Stdout: state("running", true, 0, startedAt, "")}},
				{Argv: request, Result: execx.Result{Stdout: []byte("200\nhello")}},
			},
		},
		{
			name: "stops-instead",
			calls: []execx.Call{
				{Argv: request, Result: refused},
				{Argv: inspect, Result: execx.Result{Stdout: state("exited", false, 1, startedAt, "")}},
				{Argv: []string{"docker", "logs", "abc"}, Result: execx.Result{Stderr: []byte("refusing: TRUSTED_PROXIES holds '::/0'\n")}},
			},
			wantText: "TRUSTED_PROXIES",
		},
		{
			name: "never-serves",
			calls: slices.Concat(
				slices.Repeat([]execx.Call{
					{Argv: request, Result: refused},
					{Argv: inspect, Result: execx.Result{Stdout: state("running", true, 0, startedAt, "")}},
				}, 2),
				[]execx.Call{{Argv: []string{"docker", "logs", "abc"}, Result: execx.Result{Stdout: []byte("starting\n")}}},
			),
			wantText: "Connection refused",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := &Probe{c: &Container{ID: "abc", engine: newEngine("docker", execx.NewFake(t, tt.calls...))}}
				got, err := p.WaitHTTP(t.Context(), url, time.Second)
				if tt.wantText == "" {
					if err != nil || got.Status != 200 || string(got.Body) != "hello" {
						t.Errorf("WaitHTTP() = %+v, %v; want 200 hello", got, err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tt.wantText) {
					t.Errorf("WaitHTTP() error = %v, want it to contain %q", err, tt.wantText)
				}
			})
		})
	}
}

func TestHostClient(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/admin/install/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := HostClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := resp.Body.Close(); err != nil {
			t.Error(err)
		}
	})
	// The redirect is the answer: following it would turn a 302 into a 200.
	if resp.StatusCode != http.StatusFound {
		t.Errorf("GET / status = %d, want 302, unfollowed", resp.StatusCode)
	}
}
