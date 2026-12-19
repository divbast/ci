// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package aptlocked tests apt-locked, the POSIX sh snippet a Containerfile
// stage runs to install or download exactly the packages apt.lock.json
// locks for it. These tests run it on the host with a stub apt-get, which
// records how it was called and answers as each case says, against a lock
// aptlock.Marshal wrote, so the snippet reads the generator's own layout.
// The slow tests run it in a DHI image with the real apt.
package aptlocked

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/divbast/ci/internal/aptlock"
)

// stubAptGet is the apt-get the tests put first on PATH. It appends its
// arguments to $STUB/calls, then answers from files in $STUB: for -s,
// sim.out, sim.err and sim.code, or post.* once an install has run; for
// download, download.err fails it, and otherwise each name=version gets a
// file named as apt-get download names it, holding "name=version\n", and
// download.extra adds a file no argument asked for.
const stubAptGet = `#!/bin/sh
printf '%s\n' "$*" >>"${STUB}/calls"
answer() {
	[ ! -e "${STUB}/$1.out" ] || cat "${STUB}/$1.out"
	[ ! -e "${STUB}/$1.err" ] || cat "${STUB}/$1.err" >&2
	[ ! -e "${STUB}/$1.code" ] || exit "$(cat "${STUB}/$1.code")"
	exit 0
}
case " $* " in
*" update "*) answer update ;;
*" -s "*) if [ -e "${STUB}/installed" ]; then answer post; else answer sim; fi ;;
*" install "*) : >"${STUB}/installed"; answer install ;;
*" download "*)
	[ ! -e "${STUB}/download.err" ] || { cat "${STUB}/download.err" >&2; exit 100; }
	for a in "$@"; do
		case ${a} in *=*)
			v=$(printf '%s' "${a#*=}" | sed 's/:/%3a/')
			printf '%s\n' "${a}" >"${a%%=*}_${v}_all.deb" ;;
		esac
	done
	[ ! -e "${STUB}/download.extra" ] || printf 'x\n' >extra_1_all.deb
	exit 0 ;;
esac
echo "stub apt-get: unexpected call: $*" >&2
exit 99
`

// debSum is the sha256 of the file the stub downloads for pkg.
func debSum(pkg string) string {
	s := sha256.Sum256([]byte(pkg + "\n"))
	return hex.EncodeToString(s[:])
}

func debs(pkgs ...string) []aptlock.Deb {
	out := make([]aptlock.Deb, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, aptlock.Deb{Package: p, SHA256: debSum(p)})
	}
	return out
}

// testLock has toolchain, whose lists differ by architecture, beside
// stages whose names a careless pattern would take for another's: tool, a
// prefix of toolchain, and x.y and xzy, which a dot read as any character
// confuses.
func testLock() *aptlock.Lock {
	inputs := "sha256:" + strings.Repeat("0", 64)
	return &aptlock.Lock{Generator: aptlock.Generator, Stages: map[string]aptlock.StageLock{
		"tool": {Inputs: inputs, Arch: map[string][]aptlock.Deb{
			"amd64": debs("decoy=1"), "arm64": debs("decoy=1"),
		}},
		"toolchain": {Inputs: inputs, Arch: map[string][]aptlock.Deb{
			"amd64": debs("a=1.0-1+dhi0", "b=1:2.0~rc1-1+dhi2"),
			"arm64": debs("a=1.0-1+dhi0", "c=3"),
		}},
		"x.y": {Inputs: inputs, Arch: map[string][]aptlock.Deb{
			"amd64": debs("dotted=1"), "arm64": debs("dotted=1"),
		}},
		"xzy": {Inputs: inputs, Arch: map[string][]aptlock.Deb{
			"amd64": debs("xzy=1"), "arm64": debs("xzy=1"),
		}},
	}}
}

// fixture is one run's setup: the stub's answers, the lock, and the
// environment.
type fixture struct {
	lock *aptlock.Lock // nil writes no lock
	arch string        // TARGETARCH; "" leaves it unset
	stub map[string]string
}

// result is what one run of the snippet did.
type result struct {
	out   string   // stdout and stderr together
	code  int      // exit status
	calls []string // apt-get's arguments, one call a line
	dir   string   // the working directory it ran in
}

func run(t *testing.T, f fixture, args ...string) result {
	t.Helper()
	snippet, err := filepath.Abs("apt-locked")
	if err != nil {
		t.Fatal(err)
	}
	stub, bin, work := t.TempDir(), t.TempDir(), t.TempDir()
	// No fork may start while the stub's write fd is open, or the forked child
	// keeps it open and exec fails with "text file busy" (golang/go#22315).
	syscall.ForkLock.RLock()
	werr := os.WriteFile(filepath.Join(bin, "apt-get"), []byte(stubAptGet), 0o700) //nolint:gosec // G306: the stub must be executable, and only by its owner
	syscall.ForkLock.RUnlock()
	if werr != nil {
		t.Fatal(werr)
	}
	for name, body := range f.stub {
		if err = os.WriteFile(filepath.Join(stub, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lock := filepath.Join(t.TempDir(), "apt.lock.json")
	if f.lock != nil {
		if err = os.WriteFile(lock, aptlock.Marshal(f.lock), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "STUB=" + stub, "APT_LOCK=" + lock}
	if f.arch != "" {
		env = append(env, "TARGETARCH="+f.arch)
	}
	cmd := exec.CommandContext(t.Context(), "sh", append([]string{snippet}, args...)...) //nolint:gosec // G204: the arguments are this test's own
	cmd.Env = env
	cmd.Dir = work
	b, err := cmd.CombinedOutput()
	r := result{out: string(b), dir: work}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		r.code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("sh apt-locked: %v\n%s", err, b)
	}
	if calls, err := os.ReadFile(filepath.Join(stub, "calls")); err == nil { //nolint:gosec // G304: the stub's own file in this test's temp dir
		r.calls = strings.Split(strings.TrimSpace(string(calls)), "\n")
	}
	return r
}

func TestUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{},
		{"install"},
		{"install", "toolchain", "extra"},
		{"download", "toolchain"},
		{"download", "toolchain", "/tmp/d", "extra"},
		{"remove", "toolchain"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			r := run(t, fixture{lock: testLock(), arch: "amd64"}, args...)
			if r.code != 2 || !strings.Contains(r.out, "usage: apt-locked install <stage>") {
				t.Errorf("exit %d and\n%s\nwant exit 2 and the usage", r.code, r.out)
			}
			if len(r.calls) != 0 {
				t.Errorf("apt-get ran: %q", r.calls)
			}
		})
	}
}

// TestRefusals covers what the snippet refuses before apt runs.
func TestRefusals(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		f    fixture
		args []string
		want string
	}{
		{
			name: "TARGETARCH unset", f: fixture{lock: testLock()}, args: []string{"install", "toolchain"},
			want: "apt-locked: TARGETARCH is not set: declare ARG TARGETARCH in the stage that runs apt-locked\n",
		},
		{
			name: "another architecture", f: fixture{lock: testLock(), arch: "riscv64"}, args: []string{"install", "toolchain"},
			want: "apt-locked: TARGETARCH is riscv64, and apt.lock.json locks amd64 and arm64 alone\n",
		},
		{
			name: "no lock", f: fixture{arch: "amd64"}, args: []string{"install", "toolchain"},
			want: "apt.lock.json is missing: COPY apt.lock.json /tmp/ in the stage first\n",
		},
		{
			name: "stage not in the lock", f: fixture{lock: testLock(), arch: "arm64"}, args: []string{"install", "nosuch"},
			want: "locks no packages for nosuch/arm64: name a stage apt.toml lists, and regenerate the lock\n",
		},
		{
			name: "stage name with a quote", f: fixture{lock: testLock(), arch: "arm64"}, args: []string{"install", `a"b`},
			want: "apt-locked: a\"b is not a stage name\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := run(t, tt.f, tt.args...)
			if r.code != 1 || !strings.Contains(r.out, tt.want) {
				t.Errorf("exit %d and\n%s\nwant exit 1 and %q", r.code, r.out, tt.want)
			}
			if len(r.calls) != 0 {
				t.Errorf("apt-get ran: %q", r.calls)
			}
		})
	}
}

// TestInstall checks the calls a good install makes: apt-get update, a
// simulation of exactly the stage's packages for the architecture, the
// install, and the simulation again.
func TestInstall(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		stage, arch, sim string
		pkgs             []string
	}{
		{
			stage: "toolchain", arch: "amd64", pkgs: []string{"a=1.0-1+dhi0", "b=1:2.0~rc1-1+dhi2"},
			sim: "Inst a (1.0-1+dhi0 dhi:trixie [amd64])\nInst b [1:1.0-1] (1:2.0~rc1-1+dhi2 dhi:trixie [amd64])\nConf a (1.0-1+dhi0 dhi:trixie [amd64])\n",
		},
		{
			stage: "toolchain", arch: "arm64", pkgs: []string{"a=1.0-1+dhi0", "c=3"},
			sim: "Inst a (1.0-1+dhi0 dhi:trixie [arm64])\nInst c:arm64 (3 dhi:trixie [arm64])\n",
		},
		{stage: "tool", arch: "amd64", pkgs: []string{"decoy=1"}, sim: "Inst decoy (1 dhi:trixie [amd64])\n"},
		{stage: "x.y", arch: "amd64", pkgs: []string{"dotted=1"}, sim: "Inst dotted (1 dhi:trixie [amd64])\n"},
		{stage: "xzy", arch: "arm64", pkgs: []string{"xzy=1"}, sim: "Inst xzy (1 dhi:trixie [arm64])\n"},
	} {
		t.Run(tt.stage+"/"+tt.arch, func(t *testing.T) {
			t.Parallel()
			r := run(t, fixture{lock: testLock(), arch: tt.arch, stub: map[string]string{"sim.out": tt.sim, "post.out": "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"}}, "install", tt.stage)
			if r.code != 0 {
				t.Fatalf("exit %d\n%s", r.code, r.out)
			}
			set := strings.Join(tt.pkgs, " ")
			want := []string{
				"-q update --error-on=any",
				"install -s --no-install-recommends " + set,
				"install -y --no-install-recommends " + set,
				"install -s --no-install-recommends " + set,
			}
			if !slices.Equal(r.calls, want) {
				t.Errorf("apt-get calls\n%s\nwant\n%s", strings.Join(r.calls, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// TestInstallFailures covers each way apt can say the lock is wrong. None
// installs anything.
func TestInstallFailures(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		stub    map[string]string
		want    []string
		install bool // whether apt-get install -y must have run
	}{
		{
			name: "build gone",
			stub: map[string]string{
				"sim.out":  "Reading package lists...\nPackage b is not available, but is referred to by another package.\n",
				"sim.err":  "E: Version '1:2.0~rc1-1+dhi2' for 'b' was not found\n",
				"sim.code": "100",
			},
			want: []string{"apt.lock.json names b=1:2.0~rc1-1+dhi2 for toolchain/amd64, which DHI no longer serves; the daily index refresh regenerates the lock\n"},
		},
		{
			name: "package gone",
			stub: map[string]string{"sim.err": "E: Unable to locate package a\n", "sim.code": "100"},
			want: []string{"apt.lock.json names a=1.0-1+dhi0 for toolchain/amd64, which DHI no longer serves; the daily index refresh regenerates the lock\n"},
		},
		{
			name: "both gone",
			stub: map[string]string{"sim.err": "E: Version '1:2.0~rc1-1+dhi2' for 'b' was not found\nE: Unable to locate package a\n", "sim.code": "100"},
			want: []string{
				"apt.lock.json names a=1.0-1+dhi0 for toolchain/amd64, which DHI no longer serves",
				"apt.lock.json names b=1:2.0~rc1-1+dhi2 for toolchain/amd64, which DHI no longer serves",
			},
		},
		{
			name: "unmet dependency",
			stub: map[string]string{
				"sim.out":  "The following packages have unmet dependencies:\n a : Depends: z (= 2) but 3 is to be installed\n",
				"sim.err":  "E: Unable to correct problems, you have held broken packages.\n",
				"sim.code": "100",
			},
			want: []string{
				"a : Depends: z (= 2) but 3 is to be installed",
				"E: Unable to correct problems",
				"apt-locked: apt cannot install the packages apt.lock.json locks for toolchain/amd64, as apt says above; regenerate the lock from apt.toml\n",
			},
		},
		{
			name: "dependency not locked",
			stub: map[string]string{"sim.out": "Inst a (1.0-1+dhi0 dhi:trixie [amd64])\nInst z (2+dhi1 dhi:trixie [amd64])\nInst b (1:2.0~rc1-1+dhi2 dhi:trixie [amd64])\n"},
			want: []string{"apt-locked: apt would also install z=2+dhi1, which apt.lock.json does not lock for toolchain/amd64; regenerate the lock from apt.toml\n"},
		},
		{
			name: "upgrade not locked",
			stub: map[string]string{"sim.out": "Inst a (1.0-1+dhi0 dhi:trixie [amd64])\nInst libc6 [2.41-1] (2.41-2+dhi0 dhi:trixie [amd64])\n"},
			want: []string{"apt-locked: apt would also install libc6=2.41-2+dhi0, which apt.lock.json does not lock for toolchain/amd64"},
		},
		{
			name: "removal",
			stub: map[string]string{"sim.out": "Remv q [1]\nInst a (1.0-1+dhi0 dhi:trixie [amd64])\n"},
			want: []string{"apt-locked: apt would remove q, which installing apt.lock.json's packages for toolchain/amd64 must not do; regenerate the lock from apt.toml\n"},
		},
		{
			name: "update fails",
			stub: map[string]string{"update.err": "E: Failed to fetch http://dhi.io/x 503\n", "update.code": "100"},
			want: []string{"E: Failed to fetch", "apt-locked: apt-get update failed for toolchain/amd64, as apt says above\n"},
		},
		{
			name: "install fails",
			stub: map[string]string{"install.err": "E: Sub-process /usr/bin/dpkg returned an error code (1)\n", "install.code": "100"},
			want: []string{"apt-locked: apt-get install failed for toolchain/amd64, as apt says above\n"}, install: true,
		},
		{
			name: "still not installed after",
			stub: map[string]string{"post.out": "Inst b (1:2.0~rc1-1+dhi2 dhi:trixie [amd64])\n"},
			want: []string{"apt-locked: after the install, apt would still install or remove packages for toolchain/amd64:\nInst b (1:2.0~rc1-1+dhi2 dhi:trixie [amd64])\n"}, install: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := run(t, fixture{lock: testLock(), arch: "amd64", stub: tt.stub}, "install", "toolchain")
			if r.code != 1 {
				t.Errorf("exit %d, want 1\n%s", r.code, r.out)
			}
			for _, w := range tt.want {
				if !strings.Contains(r.out, w) {
					t.Errorf("output\n%s\nwant %q in it", r.out, w)
				}
			}
			installed := slices.ContainsFunc(r.calls, func(c string) bool { return strings.HasPrefix(c, "install -y") })
			if installed != tt.install {
				t.Errorf("apt-get install -y ran: %v, want %v; calls:\n%s", installed, tt.install, strings.Join(r.calls, "\n"))
			}
		})
	}
}

// TestDownload checks a download: the files land in the directory named,
// made if missing, and must be exactly the files the lock's sha256s name.
func TestDownload(t *testing.T) {
	t.Parallel()
	wrong := testLock()
	wrong.Stages["toolchain"].Arch["arm64"][1].SHA256 = strings.Repeat("f", 64)
	for _, tt := range []struct {
		name string
		lock *aptlock.Lock
		stub map[string]string
		code int
		want []string
	}{
		{name: "good", lock: testLock(), want: []string{"apt-locked: downloaded the 2 packages apt.lock.json locks for toolchain/arm64\n"}},
		{
			name: "build gone", lock: testLock(), code: 1,
			stub: map[string]string{"download.err": "E: Version '3' for 'c' was not found\n"},
			want: []string{"apt.lock.json names c=3 for toolchain/arm64, which DHI no longer serves; the daily index refresh regenerates the lock\n"},
		},
		{
			name: "other failure", lock: testLock(), code: 1,
			stub: map[string]string{"download.err": "E: Failed to fetch http://dhi.io/c.deb 503\n"},
			want: []string{"E: Failed to fetch", "apt-locked: apt-get download failed for toolchain/arm64, as apt says above\n"},
		},
		{
			name: "file not locked", lock: testLock(), code: 1, stub: map[string]string{"download.extra": ""},
			want: []string{"apt-locked: extra_1_all.deb, sha256 " + debSum("x") + ", is not a file apt.lock.json locks for toolchain/arm64\n"},
		},
		{
			name: "sha256 differs", lock: wrong, code: 1,
			want: []string{
				"apt-locked: c=3 has sha256 " + strings.Repeat("f", 64) + " in apt.lock.json, and no file downloaded for toolchain/arm64 has it\n",
				"apt-locked: c_3_all.deb, sha256 " + debSum("c=3") + ", is not a file apt.lock.json locks for toolchain/arm64\n",
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := run(t, fixture{lock: tt.lock, arch: "arm64", stub: tt.stub}, "download", "toolchain", "debs/new")
			if r.code != tt.code {
				t.Errorf("exit %d, want %d\n%s", r.code, tt.code, r.out)
			}
			for _, w := range tt.want {
				if !strings.Contains(r.out, w) {
					t.Errorf("output\n%s\nwant %q in it", r.out, w)
				}
			}
			want := []string{"-q update --error-on=any", "download a=1.0-1+dhi0 c=3"}
			if !slices.Equal(r.calls, want) {
				t.Errorf("apt-get calls\n%s\nwant\n%s", strings.Join(r.calls, "\n"), strings.Join(want, "\n"))
			}
			if tt.code != 0 || tt.stub != nil {
				return
			}
			for _, name := range []string{"a_1.0-1+dhi0_all.deb", "c_3_all.deb"} {
				if _, err := os.Stat(filepath.Join(r.dir, "debs", "new", name)); err != nil {
					t.Errorf("%s not downloaded into the directory: %v", name, err)
				}
			}
		})
	}
}
