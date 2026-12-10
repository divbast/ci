// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

//go:build slow

// The slow tests resolve with Docker and DHI for real. They are built only
// with the slow tag, so neither go test ./... nor CI runs them: they need
// a Docker daemon, dhi.io credentials and several minutes. Run them with
//
//	DHI_USERNAME=... DHI_TOKEN=... go test -tags slow -count=1 -v -run TestResolveBazarrToolchain ./internal/aptlock/
//
// with DOCKER_HOST naming the daemon's unix:// socket when it is not
// /var/run/docker.sock. The roots are bazarr's toolchain at builds DHI
// served on 2026-12-10, with libpq5 beside libpq-dev, since libpq-dev
// asks for its exact version; when DHI stops serving one, move it.

package aptlock

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/divbast/ci/internal/dockerapi"
)

const bazarrToolchain = validIndex + `
[[stage]]
name = "toolchain"
image = "dhi.io/python:3.13.18-debian13-dev@sha256:4faac7ac990d828d0903e3045b8b4a76acc8823d8484f6c086ae6e4cb061ed77"
kind = "install"
packages = [
  "binutils=2.44-3+deb13u0+dhi10",
  "cargo=1.100.1-1",
  "curl=8.14.1-2+deb13u7+dhi2",
  "g++=4:14.2.0-1+deb13u0+dhi0",
  "gcc=4:14.2.0-1+deb13u0+dhi0",
  "git=1:2.47.3-0+deb13u1+dhi4",
  "gpg=2.4.7-21+deb13u1+dhi5",
  "gpg-agent=2.4.7-21+deb13u1+dhi5",
  "gzip=1.13-1+deb13u1+dhi2",
  "libavif-dev=1.2.1-1.2+deb13u0+dhi0",
  "libffi-dev=3.4.8-2+deb13u0+dhi2",
  "libfreetype-dev=2.13.3+dfsg-1+deb13u2+dhi0",
  "libfribidi-dev=1.0.16-1+deb13u0+dhi0",
  "libharfbuzz0b=10.2.0-1+deb13u1+dhi2",
  "libjpeg62-turbo-dev=1:2.1.5-4+deb13u0+dhi0",
  "liblcms2-dev=2.16-2+deb13u2+dhi2",
  "libopenjp2-7-dev=2.5.3-2.1~deb13u2+dhi3",
  "libpq-dev=18.7-4+dhi",
  "libpq5=18.7-4+dhi",
  "libssl-dev=3.5.10-1~deb13u1+dhi0",
  "libtiff-dev=4.7.0-3+deb13u3+dhi3",
  "libwebp-dev=1.5.0-0.1+deb13u0+dhi0",
  "libxml2-dev=2.12.7+dfsg+really2.9.14-2.1+deb13u3+dhi3",
  "libxslt1-dev=1.1.35-1.2+deb13u3+dhi2",
  "make=4.4.1-2+deb13u0+dhi1",
  "pkgconf=1.8.1-4+deb13u0+dhi1",
  "rustc=1.100.1-1",
  "zlib1g-dev=1:1.3.dfsg+really1.3.1-1+deb13u1+dhi0",
]
`

func TestResolveBazarrToolchain(t *testing.T) {
	t.Parallel()

	user, token := os.Getenv("DHI_USERNAME"), os.Getenv("DHI_TOKEN")
	if user == "" || token == "" {
		t.Fatal("DHI_USERNAME and DHI_TOKEN must be set: the slow tests pull from dhi.io")
	}
	socket, err := dockerapi.SocketPath(os.Getenv("DOCKER_HOST"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	cfg := loadTestConfig(t, bazarrToolchain)
	r := &Resolver{
		Engine: &Docker{Client: dockerapi.New(socket), Auth: &dockerapi.Auth{Username: user, Password: token, ServerAddress: "dhi.io"}},
		Repo:   root,
		Log:    t.Output(),
	}
	start := time.Now()
	lock, err := r.Resolve(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	t.Logf("resolved in %s", time.Since(start).Round(time.Second))
	if err := Check(cfg, Marshal(lock)); err != nil {
		t.Errorf("Check(Resolve()) = %v", err)
	}
	for _, arch := range Arches {
		versions := map[string]string{}
		for _, d := range lock.Stages["toolchain"].Arch[arch] {
			name, version, _ := strings.Cut(d.Package, "=")
			versions[name] = version
		}
		t.Logf("%s: %d packages", arch, len(versions))
		for _, pair := range [][2]string{{"libpq5", "libpq-dev"}, {"curl", "libcurl4t64"}} {
			if a, b := versions[pair[0]], versions[pair[1]]; a == "" || a != b {
				t.Errorf("%s: %s %q and %s %q, want one version", arch, pair[0], a, pair[1], b)
			}
		}
		native := map[string]string{"amd64": "binutils-x86-64-linux-gnu", "arm64": "binutils-aarch64-linux-gnu"}[arch]
		if versions[native] == "" {
			t.Errorf("%s: no %s", arch, native)
		}
		if _, ok := versions["libquadmath0"]; ok != (arch == "amd64") {
			t.Errorf("%s: libquadmath0 in the list: %v, want it on amd64 alone", arch, ok)
		}
	}
}
