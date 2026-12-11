// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

//go:build slow

// The slow test resolves a lock with divbast-apt-lock's resolver, then
// builds Containerfile stages that run apt-locked with the real apt in
// DHI's Python image, for amd64 and arm64, given ci's checkout as the
// named build context divbast-ci, as ci's builds give it. It is built
// only with the slow tag, so neither go test ./... nor CI runs it: it
// needs a Docker daemon with buildx, logged in to dhi.io, and
// DHI_USERNAME and DHI_TOKEN for the resolver. Run it with
//
//	DHI_USERNAME=... DHI_TOKEN=... go test -tags slow -count=1 -v -run TestAptLockedInDHI ./share/apt-lock/
//
// with DOCKER_HOST naming the daemon's unix:// socket when it is not
// /var/run/docker.sock. The roots are builds DHI served on 2026-12-10;
// when DHI stops serving one, move it.

package aptlocked

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/divbast/ci/internal/aptlock"
	"github.com/divbast/ci/internal/dockerapi"
	"github.com/divbast/ci/internal/verify"
)

const (
	devImage     = "dhi.io/python:3.13.18-debian13-dev@sha256:4faac7ac990d828d0903e3045b8b4a76acc8823d8484f6c086ae6e4cb061ed77"
	runtimeImage = "dhi.io/python:3.13.18-debian13@sha256:0a2adb09556ce899dd34c7294b312381163ab72ba9fabc848e7236854f0a7954"
)

const slowConfig = `[index]
url = "https://dhi.io/deb/debian/main"
suite = "trixie"
date = "20261210052001"

[[stage]]
name = "toolchain"
image = "` + devImage + `"
kind = "install"
packages = ["curl=8.14.1-2+deb13u7+dhi2"]

[[stage]]
name = "runtimelibs"
image = "` + devImage + `"
status_image = "` + runtimeImage + `"
kind = "download"
packages = ["libwebpmux3=1.5.0-0.1+deb13u0+dhi0"]
`

// slowContainerfile has a stage for each of slowConfig's, as a
// repository's Containerfile would run apt-locked, and one that does not
// use divbast-ci at all.
const slowContainerfile = `FROM ` + devImage + ` AS toolchain
ARG TARGETARCH
COPY --from=divbast-ci share/apt-lock/apt-locked /usr/local/bin/
COPY apt.lock.json /tmp/
RUN rm /etc/apt/sources.list.d/debian.sources && apt-locked install toolchain && curl --version

FROM ` + devImage + ` AS runtimelibs
ARG TARGETARCH
COPY --from=divbast-ci share/apt-lock/apt-locked /usr/local/bin/
COPY apt.lock.json /tmp/
RUN rm /etc/apt/sources.list.d/debian.sources && apt-locked download runtimelibs /tmp/debs && ls /tmp/debs/libwebpmux3_*.deb

FROM ` + devImage + ` AS plain
RUN true
`

func TestAptLockedInDHI(t *testing.T) {
	t.Parallel()
	user, token := os.Getenv("DHI_USERNAME"), os.Getenv("DHI_TOKEN")
	if user == "" || token == "" {
		t.Fatal("DHI_USERNAME and DHI_TOKEN must be set: the slow tests pull from dhi.io")
	}
	socket, err := dockerapi.SocketPath(os.Getenv("DOCKER_HOST"))
	if err != nil {
		t.Fatal(err)
	}
	ci, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "apt.toml"), []byte(slowConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := aptlock.LoadConfig(filepath.Join(dir, "apt.toml"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	r := &aptlock.Resolver{
		Engine: &aptlock.Docker{Client: dockerapi.New(socket), Auth: &dockerapi.Auth{Username: user, Password: token, ServerAddress: "dhi.io"}},
		Repo:   root,
		Log:    t.Output(),
	}
	good, err := r.Resolve(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}

	// edited returns good's lock with fn applied to a copy of the stage's
	// list for arch.
	edited := func(stage, arch string, fn func([]aptlock.Deb) []aptlock.Deb) *aptlock.Lock {
		l := &aptlock.Lock{Generator: good.Generator, Stages: map[string]aptlock.StageLock{}}
		for name, s := range good.Stages {
			archs := map[string][]aptlock.Deb{}
			for a, list := range s.Arch {
				archs[a] = append([]aptlock.Deb(nil), list...)
			}
			if name == stage {
				archs[arch] = fn(archs[arch])
			}
			l.Stages[name] = aptlock.StageLock{Inputs: s.Inputs, Arch: archs}
		}
		return l
	}
	// renamed replaces name's version in the list with version.
	renamed := func(name, version string) func([]aptlock.Deb) []aptlock.Deb {
		return func(list []aptlock.Deb) []aptlock.Deb {
			for i, d := range list {
				if strings.HasPrefix(d.Package, name+"=") {
					list[i].Package = name + "=" + version
				}
			}
			return list
		}
	}
	// version is name's version in good's list for the stage and arch.
	version := func(stage, arch, name string) string {
		for _, d := range good.Stages[stage].Arch[arch] {
			if n, v, _ := strings.Cut(d.Package, "="); n == name {
				return v
			}
		}
		t.Fatalf("%s/%s locks no %s", stage, arch, name)
		return ""
	}

	type build struct {
		name, arch, target string
		lock               *aptlock.Lock
		fails              bool
		want               []string
	}
	builds := make([]build, 0, 6*len(aptlock.Arches))
	for _, arch := range aptlock.Arches {
		builds = append(builds,
			build{
				name: "install", arch: arch, target: "toolchain", lock: good,
				want: []string{"apt-locked: installed the ", " packages apt.lock.json locks for toolchain/" + arch, "curl 8.14.1"},
			},
			build{
				name: "download", arch: arch, target: "runtimelibs", lock: good,
				want: []string{"apt-locked: downloaded the ", " packages apt.lock.json locks for runtimelibs/" + arch},
			},
			build{
				name: "install, build gone", arch: arch, target: "toolchain", fails: true,
				lock: edited("toolchain", arch, renamed("curl", "0.0-0+dhi0")),
				want: []string{"apt.lock.json names curl=0.0-0+dhi0 for toolchain/" + arch + ", which DHI no longer serves; the daily index refresh regenerates the lock"},
			},
			build{
				name: "install, dependency not locked", arch: arch, target: "toolchain", fails: true,
				lock: edited("toolchain", arch, func(list []aptlock.Deb) []aptlock.Deb {
					out := list[:0]
					for _, d := range list {
						if !strings.HasPrefix(d.Package, "libcurl4t64=") {
							out = append(out, d)
						}
					}
					return out
				}),
				want: []string{"apt-locked: apt would also install libcurl4t64=" + version("toolchain", arch, "libcurl4t64") +
					", which apt.lock.json does not lock for toolchain/" + arch},
			},
			build{
				name: "download, build gone", arch: arch, target: "runtimelibs", fails: true,
				lock: edited("runtimelibs", arch, renamed("libwebpmux3", "0.0-0+dhi0")),
				want: []string{"apt.lock.json names libwebpmux3=0.0-0+dhi0 for runtimelibs/" + arch + ", which DHI no longer serves"},
			},
			build{name: "context unused", arch: arch, target: "plain", lock: good},
		)
	}
	for _, b := range builds {
		t.Run(b.arch+"/"+b.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.TempDir()
			if err := os.WriteFile(filepath.Join(ctx, "Containerfile"), []byte(slowContainerfile), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ctx, "apt.lock.json"), aptlock.Marshal(b.lock), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "docker", "buildx", "build", "--progress", "plain", "--no-cache", //nolint:gosec // G204: the arguments are this test's own
				"--platform", "linux/"+b.arch, "--build-context", verify.CIContext+"="+ci, "--target", b.target,
				"--output", "type=cacheonly", "-f", filepath.Join(ctx, "Containerfile"), ctx)
			out, err := cmd.CombinedOutput()
			_, failed := errors.AsType[*exec.ExitError](err)
			switch {
			case err != nil && !failed:
				t.Fatalf("docker buildx build: %v\n%s", err, out)
			case failed != b.fails:
				t.Errorf("build failed: %v, want %v\n%s", failed, b.fails, out)
			}
			for _, w := range b.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("build output\n%s\nwant %q in it", out, w)
				}
			}
		})
	}
}
