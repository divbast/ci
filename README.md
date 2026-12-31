<!-- SPDX-License-Identifier: BSD-2-Clause -->
<!-- SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee> -->

# ci

The reusable workflows, Go tools, acceptance harness and lint
configuration that every divbast repository shares. A repository calls
ci's workflows at one release, and checks ci out at that release's commit
into a git-ignored `.ci/`. Its local `just` recipes and its CI then run
the same code, and a ci change reaches it only through a pull request that
moves the pin.

- [Using ci from a repository](#using-ci-from-a-repository)
- [Releases](#releases)
- [Workflows](#workflows)
- [Attestations](#attestations)
- [Tools](#tools)
- [Shared configuration](#shared-configuration)
- [Working on ci](#working-on-ci)

## Using ci from a repository

### One pin

Every `uses:` line that names ci names the same [release](#releases) of
it: the release's full commit SHA, with its tag as the comment.

```yaml
jobs:
  lint:
    uses: divbast/ci/.github/workflows/lint.yml@<commit> # vX.Y.Z
```

Renovate moves every such line together, commit and comment, in one pull
request. `lint.yml`, `app-check.yml` and `app-publish.yml`, which run the
repository's own recipes and code, check ci out at their own commit into
`.ci` and run `divbast-pin -expect <that commit>`, so a repository whose
workflows name more than one commit, or one other than the commit running,
fails its CI. `divbast-pin` reads ci's name in any case, as GitHub does,
so `DivBast/CI/...@<other>` counts as a second pin, and it reads a `uses:`
in YAML's flow style, `{uses: ...}`, as well.

### `just setup`

The repository's `setup` recipe checks ci out at the pinned commit, by
object rather than by tarball, and then installs the toolchain. These are
the recipes, as each repository carries them:

```just
# Fetch divbast/ci at the commit the workflows pin, then install the toolchain
setup: ci-checkout
    #!/usr/bin/env bash
    # Not through the mise exec shell: this is what installs what it runs
    set -euo pipefail
    mise install

# Fetch divbast/ci at the commit the workflows pin, into .ci, and nothing else
ci-checkout:
    #!/usr/bin/env bash
    # Not through the mise exec shell, which would first install what is missing
    set -euo pipefail
    # The one commit the workflows call divbast/ci at, spelt in any case
    uses="^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*[\"']?divbast/ci/[^@[:space:]\"']+@[^[:space:]\"'#]+"
    sha=$(grep -hoiE "${uses}" .github/workflows/*.y*ml | sed 's/.*@//' | sort -u | paste -sd ' ' - || true)
    if [[ ! "${sha}" =~ ^[0-9a-f]{40}$ ]]; then
        echo "ci-checkout: the workflows must call divbast/ci at one full commit SHA, not at: ${sha:-none}" >&2
        exit 1
    elif [[ "$(git -C .ci rev-parse HEAD 2>/dev/null || true)" == "${sha}" ]]; then
        echo "ci-checkout: .ci is already at ${sha}"
        exit 0
    fi
    changed=$([[ ! -e .ci/.git ]] || git -C .ci status --porcelain)
    if [[ -n "${changed}" ]]; then
        printf 'ci-checkout: moving .ci to %s would carry its own changes across, or stop on them; save or discard them first:\n%s\n' "${sha}" "${changed}" >&2
        exit 1
    fi
    git init -q .ci
    git -C .ci fetch -q --depth 1 https://github.com/divbast/ci "${sha}"
    git -C .ci checkout -q FETCH_HEAD && rm -rf .ci/bin
```

`ci-checkout` refuses workflows that call ci at more than one ref, or at
anything but a full commit, and names every ref it found. It reads ci's
name in any case, as GitHub does, so `DivBast/CI/...@<other>` beside
`divbast/ci/...@<commit>` is two refs. It reads block-style `uses:` lines
only, the form Renovate writes; `ci-fresh` and CI's pin check read flow
style as well. It does nothing to `.ci` when `.ci` is already at the
pinned commit, which is how it finds a checkout that one of ci's
workflows made, so that CI runs the workflow's own commit of the recipes.
It refuses to move a `.ci` that holds changes of its own, edited or
untracked files, and names each: a checkout would carry them across to
the new commit, or stop halfway on one. The tools `ci-tools` builds into
`.ci/bin` are not changes, since ci's own `.gitignore` leaves them out,
and for that reason a checkout leaves them in place too. So once `.ci`
has moved, `ci-checkout` deletes `.ci/bin`, and each shared recipe that
runs a tool builds it again, from the new commit.

`setup` runs `ci-checkout`, then `mise install`. A repository that needs
more, such as `composer install`, adds it after `mise install`.
`ci-checkout` on its own fetches `.ci` and installs nothing.

`.ci/` goes in `.gitignore`, and in `.dockerignore` in a repository that
builds an image.

### The justfile

A repository imports ci's recipes from `.ci` and sets the shell they need:
bash, with the tools from the repository's own `mise.toml`.

```just
set shell := ["mise", "exec", "--", "bash", "-euo", "pipefail", "-c"]

import? '.ci/just/common.just'
# App repositories only, after defining ENGINE, IMAGE, ARCHIVE and PUBLISHED
import? '.ci/just/app.just'

# Every lint gate
lint:
    {{ just_executable() }} ci-fresh actions-check workflow-audit actionlint shell-lint go-lint go-test reuse-lint app-lint
```

That is an app's `lint`. A repository runs `go-lint` and `go-test` only
when it has Go code, and `app-lint` only when it builds an image; one with
neither runs the rest, as in
[A repository that builds no image](#a-repository-that-builds-no-image).
Every repository that checks ci out at `.ci` runs `ci-fresh` first in its
`lint`. ci's own `lint` does not: ci is its own checkout, with no pin to
check.

The imports are optional and the shared recipes are run from a recipe's
body, never named as dependencies (`lint: actions-check`). just resolves
dependencies when it reads the justfile, so until `setup` has fetched
`.ci`, a dependency on a shared recipe would stop every recipe running,
`setup` included.

`ci-fresh` fails when `.ci` does not hold the commit the workflows pin. A
`git pull` that moves the pin leaves `.ci` where it was until `just setup`
moves it, and every shared recipe would go on running the old commit's
recipes, tools and configuration. It runs `divbast-pin -expect` with the
commit `.ci` holds, so a failure names both commits, and builds
`.ci/bin/divbast-pin` first when it is missing. It says that `just setup`
moves `.ci` only when the workflows pin one commit, since `ci-checkout`
refuses workflows that pin several or none. In CI it passes, since each
workflow checks `.ci` out at the commit it checks the pin against. Inside
ci, its own checkout, it checks nothing.

`common.just` holds what every repository runs:

| Recipe | What it does |
|---|---|
| `ci-tools` | Builds ci's tools into `.ci/bin/` |
| `ci-fresh` | Fails unless `.ci` holds the commit the workflows pin |
| `actions-check` | pinact: every action pinned to a full SHA whose version comment is right |
| `actions-pin`, `actions-update` | pinact: pin tag references, or move every action to its latest release |
| `workflow-audit` | zizmor, auditor persona, over `.github/workflows` |
| `actionlint` | actionlint, with its ShellCheck pass over `run:` scripts |
| `shell-lint` | ShellCheck, under ci's `.shellcheckrc`, and shfmt over every tracked `*.sh`; fails first if the repository has a `.shellcheckrc` of its own at its root |
| `go-lint` | `ci-checkout-copy`, then the compiler, `go vet`, `go fix -diff`, `go mod tidy -diff`, `golangci-lint fmt --diff` and `golangci-lint run`, in [each module](#a-test-module) |
| `ci-checkout-copy` | Fails unless the repository's `cmd/divbast-ci-checkout/main.go`, where it has one, is byte for byte `.ci/cmd/divbast-ci-checkout/main.go` |
| `go-test` | `go test -race -count=1 ./...`, in [each module](#a-test-module) |
| `reuse-lint` | `reuse lint` |

App repositories, the ones that build an image, also import `app.just`,
and define what it acts on:

```just
ENGINE := env_var_or_default("ENGINE", "docker")
IMAGE := "localhost/librespeed:dev"
ARCHIVE := env_var_or_default("ARCHIVE", "/tmp/librespeed-image.tar")
PUBLISHED := env_var_or_default("PUBLISHED", "ghcr.io/divbast/librespeed:latest")
```

`ENGINE`, `ARCHIVE` and `PUBLISHED` take a value from the environment, so
`ENGINE=podman just test` works. `IMAGE` here is a plain value, which the
environment cannot change. To run the acceptance suite against another
image, set it on just's command line:

```sh
just IMAGE=ghcr.io/divbast/librespeed:latest acceptance
```

`IMAGE=... just acceptance` would quietly test the local image.

| Recipe | What it does |
|---|---|
| `build` | `ENGINE build --build-context divbast-ci=.ci -t IMAGE -f Containerfile .`, with `--format docker` under Podman, whose default, OCI, drops the HEALTHCHECK; ci's checkout is the named build context a stage copies [`apt-locked`](#apt-locked) from |
| `acceptance` | `go test -json ./test/acceptance/...`, or `go -C test test -json ./acceptance/...` where there is a [test module](#a-test-module), against `IMAGE` under `ENGINE`, through `divbast-testcount` |
| `test` | `build`, then `acceptance` |
| `archive` | Writes `IMAGE` to `ARCHIVE` as an OCI archive |
| `scan` | `divbast-scan` over `ARCHIVE`, against `PUBLISHED`, with the Containerfile, for Docker's VEX document of the final stage's base, and `-vex openvex.json` when the app has one ([VEX](#vex)) |
| `app-lint` | hadolint, and BuildKit's own `docker build --check` with the same build context, over the Containerfile; then `divbast-apt-lock -check` for each `apt.toml`, at the root and in `layers/python`, when there is one; then `divbast-pins -check` for each `python/sources.toml`, at the root and in `layers/python`, when there is one; then `divbast-generated-check`, which fails on a value a Renovate post-upgrade command should have written and did not |

`go test` exits 0 when every test skipped, and prints only `ok`, so an
acceptance suite that never ran reads in a log as one that passed.
`acceptance` therefore pipes go test's events into
[`divbast-testcount`](#tools), which prints each test's output, as
`go test -v` would, then a count:

```
divbast-testcount: 109 passed, 0 skipped, 0 failed in 1 package(s)
```

It fails the recipe unless every package built and passed with at least
one test of its own passing, and no test failed or skipped, and names on
stderr each test and package that broke the rule. A package that passes
having run no test, such as one whose `TestMain` returns before `m.Run`
when `IMAGE` is unset, fails it too.

The tool sees only what go test printed, so a go test killed between
packages leaves a stream that passes. The recipe therefore sets `pipefail`
itself, whatever the caller's shell sets, and go test's own exit status
still fails it. It runs `ci-tools` first, every time, so the tool is the
one the pinned ci builds, never one an older checkout left in `.ci/bin`;
go's build cache makes that cheap. `go-test` stays a plain `go test`, so an
acceptance suite that skips when `IMAGE` is unset still passes in a `lint`
that runs it.

The tools these recipes call come from the repository's `mise.toml`:
pinact, zizmor, actionlint, ShellCheck, shfmt, Go, golangci-lint, reuse and
just, and for an app hadolint, trivy, grype and cosign as well. `ci/mise.toml` holds the
versions ci itself is tested with.

### A test module

Code that imports ci, such as an app's acceptance suite, can be a module of
its own, `test/go.mod`, with `replace github.com/divbast/ci => ../.ci`. A
root module that imports nothing from ci then needs nothing from `.ci`, so
it builds, and Renovate updates it, where there is no checkout of ci. One
that imports `supervise` needs more of Renovate
([below](#a-root-module-that-imports-supervise)).

Where `test/go.mod` exists, `go-lint` runs its gates and `go-test` its
tests in `test/` as well as at the root, and `acceptance` runs
`./acceptance/...` from `test/`. An acceptance suite there skips when
`IMAGE` is unset, as any does.

The recipes add no gate that keeps the two modules' requirements in step: a
repository that needs one runs it in its own `lint`.

### A root module that imports `supervise`

Renovate's clone has no `.ci`, which such a module needs before Go can
tidy it. So in the repository's `renovate.json`:

- The rule for `divbast/ci` and the one for the root `go.mod` each run
  `go run ./cmd/divbast-ci-checkout`, then `go mod tidy`, as
  `postUpgradeTasks`, before any other command, with `go.mod` and `go.sum`
  in `fileFilters`, `golang` in `installTools`, and `executionMode` set to
  `branch`. The checkout command itself needs no `.ci`.
- The `go.mod` rule leaves out major updates, by its `matchUpdateTypes`:
  the code still imports the old major, so `go mod tidy` would put it back
  and undo the update. A person makes those.
- Where the root `go.sum` is not empty, one more rule sets
  `skipArtifactsUpdate: true` for the managers `gomod` and `mise` together.
  Renovate runs its own `go get` and `go mod tidy` before any
  `postUpgradeTasks`, so before the checkout, and they fail; with an empty
  `go.sum`, or none, it runs neither. It skips them only when every update
  in the branch says so, and the shared preset puts Go modules and mise's
  tools in one branch. It puts composer's and npm's updates there too, and
  with one of those in the branch this rule is not enough.

### A repository that builds no image

A repository that builds no image calls `lint.yml` for its lint, and
`stall.yml` and `renovate.yml`. This is the least it carries.

Its `mise.toml` lists, at the versions in `ci/mise.toml`:

- Go, as `"core:go"`, with `GOTOOLCHAIN = "local"` under `[env]`. It needs
  Go even with no Go code of its own: `lint.yml`'s pin check builds ci's
  tools with the repository's Go, and so does `ci-fresh` locally.
  `GOTOOLCHAIN=local` keeps that the pinned Go, rather than one that ci's
  `go.mod` would have Go download.
- just, pinact, zizmor, actionlint and reuse, which `lint` runs.
- ShellCheck and shfmt. `shell-lint` does nothing while the repository
  tracks no `*.sh`, and checks any added later; ShellCheck also gives
  actionlint its pass over `run:` scripts.

Its `.gitignore` holds `.ci/`. Its justfile is the shell, the import of
`common.just`, `setup` and `ci-checkout` as above, and:

```just
# Every lint gate
lint:
    {{ just_executable() }} ci-fresh actions-check workflow-audit actionlint shell-lint reuse-lint

# Every gate. Run before committing
ci: lint
```

Never `go-lint` or `go-test` without Go code: both fail in a repository
that has no Go package. A gate of the repository's own, such as a config
validator, is a recipe and a job of its own beside these, and `required`
needs that job too.

Its CI workflow calls `lint.yml`, and its `required` job needs the call:

```yaml
jobs:
  lint:
    name: lint
    uses: divbast/ci/.github/workflows/lint.yml@<commit> # vX.Y.Z
    permissions:
      contents: read

  required:
    name: required
    needs: [lint]
    if: always()
    # ... fails unless every needed job succeeded
```

Its stall workflow, on a daily schedule, leaves out `slots`, since the
repository publishes nothing. Its calling job still grants everything
`stall.yml`'s job asks for: a called job that asks for more than its
caller grants fails, even for a check the caller leaves out.

```yaml
jobs:
  stall:
    name: stall
    uses: divbast/ci/.github/workflows/stall.yml@<commit> # vX.Y.Z
    with:
      checks: '["open","stuck","renovate","lookups","flaky"]'
    permissions:
      contents: read
      pull-requests: read
      actions: read
      checks: read
      statuses: read
      packages: read
      issues: read
```

`renovate.yml` is called as [below](#renovateyml).

### Local GitHub token

The shared recipes in `common.just` that call GitHub, pinact's
`actions-check`, `actions-pin` and `actions-update` and zizmor's
`workflow-audit`, read `GITHUB_TOKEN`, and take only a fine-grained
personal access token (`github_pat_`) or the job token CI passes
(`ghs_`). Without a token, or with any other kind, gh's own (`gho_`) or a
classic one (`ghp_`) among them, they refuse with one line that names the
kind, never the token. An app built through `app.just` needs no token at
all.

The recipes can tell a token's kind, not what it may reach, so that is
yours to choose: a fine-grained personal access token with Repository
access set to Public repositories, and no permissions beyond the default
metadata read. It reads only what anyone can read anonymously, so a leak
costs at most your API rate limit, and an expiry of up to a year is
reasonable. GitHub allows up to 366 days or none, emails before the token
expires, and its "Regenerate token" keeps the token's settings.

Keep it in a password manager or the OS keychain, and pass it per command:

```sh
GITHUB_TOKEN="$(<your password manager's get command>)" just lint
```

Do not export it from a shell profile or a `mise.toml`'s `[env]`: gh
prefers `GITHUB_TOKEN` over its own stored login (`gh help environment`),
so your own gh commands would start using the read-only token.

CI passes the job's own token.

### Go

A repository with Go code reaches ci's packages, the `harness`, the
`contract` suite and `supervise`, through the checkout in `.ci`, so the
workflows' pin is still the only one:

```
require github.com/divbast/ci v0.0.0-00010101000000-000000000000

replace github.com/divbast/ci => ./.ci
```

The shared Renovate preset tells Renovate's gomod manager to leave
`github.com/divbast/ci` alone.

`supervise` is for the program an image runs as its one PID 1: `Run`
runs one program, a `Supervisor` several, and `Start` starts a process of
PID 1's own. A `Supervisor`'s `Child` starts in the folder its `Dir`
names, or in PID 1's own. A process can have only one reaper, so from the
first of these calls on, or of a `Supervisor`'s `Exec`, every program such
a PID 1 starts goes through the package, never through `os/exec`. Before
that, `os/exec` is safe for a program that has been waited for by then.
`go doc github.com/divbast/ci/supervise` says the rest.

An image takes it with the two `go.mod` lines above, in its own module,
the Renovate rules that module [then needs](#a-root-module-that-imports-supervise),
and two lines in the build stage of its PID 1:

```dockerfile
# divbast-ci is the named build context ci's builds pass, which hadolint cannot know
# hadolint ignore=DL3022
COPY --from=divbast-ci go.mod .ci/go.mod
# hadolint ignore=DL3022
COPY --from=divbast-ci supervise/ .ci/supervise/
```

The probe the contract's checks run inside a container is a static Go
binary, `harness/probe/core`, so it needs nothing in the image: no PHP,
no shell, no tool of any kind. A container started with `RunSpec.Probe`
set has it mounted read-only at `/divbast/probe`, and `AttachProbe`
returns the `Probe` that runs it. The harness builds it once per test
process, from the `github.com/divbast/ci` module the caller's `go.mod`
replaces with `./.ci`, for the image's architecture, so it is always the
pinned commit's and nothing is fetched. It puts it in an image holding
nothing else, fills a named volume from that image, by the engine's copy
of an image's files into an empty volume on first mount, and mounts the
volume. The volume lives with the engine, so the probe works the same on
CI, Docker Desktop, podman machine or a remote engine.

An app adds subcommands of its own beside the core ones in either of two
ways, each named on the `ProbeSpec` that asks for the probe:

- a Go app probe, `AppPackage`: a main package of the app's own module,
  such as `./test/probe`, built and mounted beside the core probe at
  `/divbast/probe/app`. `harness/probekit` writes its records and sends
  its requests, so no app reimplements the format. `Probe.RunApp` runs
  it;
- a PHP app probe, `PHP`: the app's `app.php` and the PHP it runs under,
  such as FrankenPHP's `/usr/local/bin/frankenphp`, for subcommands that
  must run as the app's own PHP: reading its ini, querying its schema,
  seeding its users. `AttachProbe` writes it, with the PHP probe's own
  `probe.php`, into the container's `/tmp`, and `Probe.RunPHP` runs it.

The probe volume carries the harness's label and outlives the test that
made it, since every later test of the process mounts it. A suite's
`TestMain` removes it with `Engine.RemoveProbeVolumes` once `m.Run` has
returned, or else the next run's `Engine.Sweep` does.

A contract check that fails says what it found, and the harness prints
the log of the container under the contract, in the test's log, which on
CI is the job's log. A suite whose container may print a secret, such as
a password the suite gave it or one the app made, sets
`contract.Config.Redact`: a function every message passes through before
the test's log has it, what the harness prints for the contract, the
container's log among it, included. Nil leaves every message as it is.
The container's log is printed once, when the test ends failed, and each
check that needed the container says only why it did not come up.

Over UDP, `listeners` fails a process in the container that holds an
unconnected socket, which anyone can send to. One that holds a socket
connected to one peer passes, since that is no service: a name lookup by
glibc or Go holds one to its resolver for a moment. musl and dnspython do
not connect theirs, so an app that looks names up with them can still fail
now and then.

An app that speaks no HTTP, such as a database, sets
`contract.Config.NoHTTP` and leaves `HealthPort`, `HealthPath` and
`HealthOnly404` empty; a Config that sets any of them beside it is
refused. The contract then sends the app no HTTP request: it starts the
checks once `HealthCmd` exits 0 in the container, within the minute a
port has to answer in, and stops waiting at once if the container stops.
`HealthCmd` must pass only once the app listens on its TCP ports, since
the checks begin as soon as it does: one that asks over a Unix socket
the app opens first would make `listeners` fail now and then. It leaves
out `health-port-only` and `health-on-app-port`, which ask for an HTTP
route, and runs every other check, so the app's health is what
`health-probe` and `engine-healthy` show.

An app that needs another container beside it, such as its database, names
it in `contract.Config.Helpers`:

```go
Helpers: []contract.Helper{{
	Name:      "db",
	Image:     "ghcr.io/divbast/postgres:<version>@sha256:<digest>",
	Env:       map[string]string{"POSTGRES_PASSWORD": password},
	Mounts:    func(tb testing.TB) []harness.Mount { … },
	TmpfsSize: "16m",
	Ready:     func(ctx context.Context, c *harness.Container) error { … },
}},
```

The contract starts the helpers before the app, in the order given, each
once the `Ready` of the one before it, which has a minute, has returned. A
helper runs on the app's own network, which has no route out, under the
same confinement as the app, and the app reaches it by its `Name`, at
whatever port it listens on. Every check is still of the app's container
alone: `listeners`, for one, counts none of a helper's ports. A helper
that stops before the checks end is seen within about half a second, and
fails every check from then on. Its log is printed with the app's, once,
through `Redact`. A helper with no `Name`, `Image` or `Ready`, or two of
one name, is refused.

An image that cannot run under the engine's default seccomp filter, such
as one whose browser starts a namespace sandbox with no capability, ships
a profile of its own and sets `contract.Config.SeccompProfile` to its
path, relative to the test's package unless absolute. Before anything
runs, the contract checks the profile with `contract.CheckSeccompProfile`:
it must be Docker's default profile with rules added that only allow
syscalls in `contract.AllowedSeccompAdditions`, `clone`, `clone3`,
`unshare`, `setns` and `chroot`. Every field and every rule of the
default stays as it is; whitespace and the order of an object's fields
do not count. A profile it refuses fails every check, naming each
difference. The containers the checks run are run with
`--security-opt seccomp=<path>`, and `host-config` accepts that one
seccomp option, as Docker records it, the profile's JSON, or as Podman
does, its path, and no other seccomp or AppArmor option. With the field
empty, every check is as before. Under some engines `clone3` may still
fail with `ENOSYS` even when the profile allows it, because the
default's rule that returns that error stays beside the added allow;
glibc then falls back to `clone`.

The default the profile is checked against is
`contract/seccomp/docker-default.json`, Docker's `seccomp/default.json`
from moby/profiles, byte for byte, at the tag and commit
`contract.DockerDefaultSeccompTag` and `contract.DockerDefaultSeccompCommit`
pin. The file is fetched by the commit. `contract.DockerDefaultSeccompSHA256`
holds the copy's sha256, and a test fails when the copy is not that sum's,
so the copy is never edited by hand. An image builds its profile from
that file in `.ci`, so the two match at every pin. Renovate moves the tag
and commit together and runs [`divbast-seccomp-default`](#tools) in the
same pull request, which rewrites the copy from the new commit and the
sum beside the pin.

The contract's `no-file-capability-xattr` check, `Engine.FileCapabilities`,
reads each layer of the image as the engine saves it: a gzip layer in Go,
and a zstd layer, as every layer of a Docker Hardened Image is, through
the `zstd` command, since Go's standard library has no zstd reader yet.
So a host that runs such an image's suite under Docker needs `zstd` on its
`PATH`, and without it the check fails naming the layer and the command.
GitHub's Ubuntu runners carry it; a Mac gets it with `brew install zstd`.
Podman saves every layer uncompressed, and an image with no zstd layer
never runs it.

The harness labels every container, image, network and volume it makes
`divbast.harness=<module>`, the path of the main module of the test
binary running it. A repository's acceptance suite is a test of its own
module, so `Engine.Sweep` in one repository's suite removes what a dead
run of that suite left behind, and nothing another repository's suite
on the same host made. A second label, `divbast.harness.run`, names the
run that made it, as `<host>/<pid>/<value>`, and `Engine.Sweep` leaves
alone what a run of the same suite whose process on this host is still
there made: two runs of one suite on one engine, each sweeping as it
starts, no longer remove each other's containers. What carries no run
label, as what an older pin made, still goes; what a run on another host
made goes once a sweep on that host finds its process gone.
Two sweeps of one engine take turns, through a `flock` of
`divbast-harness-<engine>-sweep-<uid>.lock` in the directory the store's
lock below is in, so the two never set out to remove the same thing.
Only runs that share that directory take turns: two with different ones,
as two with different `TMPDIR`s, can sweep at once, and then one may fail
to remove what the other is removing already, though neither removes
what a run still going made.

`Engine.Network` makes a network for one test, labelled as above, and
removes it when the test ends. `Engine.MakeNetwork` takes a
`NetworkSpec` with the same fields and one more: `IPv6` gives the
network an IPv6 subnet beside its IPv4 one, with `--ipv6` and a second
`--subnet`, so each container on it has an address of each family.
`Inspect` returns the IPv6 address as `IPv6`. With `IPv6` set, `Subnet`
must be an IPv4 subnet and `IPv6Subnet` an IPv6 one, and an
`IPv6Subnet` without `IPv6` is refused, since Docker 29 drops it and
says nothing. An empty `IPv6Subnet` leaves the engine to choose a
random /64 inside `fd00::/8`, as Docker 29 and Podman 5.7 both do. A
fixed one should be inside `fd00::/8` too, and must be one no other
test asks for: the engine refuses a subnet already in use.
`MakeNetwork` reads back that the engine turned IPv6 on and gave the
network a subnet of each family, including any it was asked for. A
Docker with no IPv6 subnet left is waited for, as one with no IPv4
subnet left is. Podman never runs out of IPv6 subnets: its "failed to
get random ipv6 subnet" means every /64 it drew lay in a subnet the
host uses, which no test ending will change, so it fails at once. The
labels, the sweep and `Internal`
work as they do for `Network`. Rootless Podman 5.7, with netavark and
pasta, needs nothing more: two containers on such a network, internal
or not, reach each other at both addresses. The host's kernel needs
IPv6 turned on (`net.ipv6.conf.all.disable_ipv6=0`).

On Podman, the harness never removes an image while a build is running.
`podman image rm -f` also removes each parent image it leaves dangling
and, being forced, every container still using one, Buildah's build
containers among them, so a build that took a step from the removed
image's cache would lose its container and fail. `Engine.Build` holds
the image store shared, as other builds may, and the removal of an image,
by a `Build`'s cleanup or by `Engine.Sweep`, holds it alone. Across the
test binaries running at once, such as two packages', the hold is a
`flock` of `divbast-harness-podman-store-<uid>.lock`, which every process
of the user's shares, as rootless Podman keeps one store for each user.
It is in `$XDG_RUNTIME_DIR` when that is set, the user's own directory,
and otherwise in the temporary directory. Docker is never held: its
builder keeps what a build uses out of `image rm`'s reach.

`Engine.BuildOutput` builds as `Build` does, with the same labels, tag,
cleanup and hold on the store, but shows each step's output, Docker's as
plain text, and returns all the engine printed, stdout and stderr as
one, in the order it printed them, beside the tag. A build that fails
returns its output beside the error, so a suite that checks a recipe
refuses what it should can read why, under the same hold, rather than
run the engine and lock the store itself. A step taken from the
builder's cache prints nothing of its own. `Engine.ImageLabels` returns
the labels an image carries, as its configuration holds them, on either
engine.

Before that, every suite labelled what it made `divbast.harness=1`.
Suites on this version no longer remove anything carrying that label.
An interrupted run under an older pin can leave containers and networks
behind on a developer's machine, holding the host ports and subnets a
suite fixes, and then the first run after the pin moves fails on a
conflict. Remove them once, with the engine that made them, after
stopping any suite still on an older pin, since this removes what a
running one made too:

```sh
docker ps -aq --filter label=divbast.harness=1 | xargs -r docker rm -f -v
docker image ls -q --filter label=divbast.harness=1 | sort -u | xargs -r docker image rm -f
docker network ls -q --filter label=divbast.harness=1 | xargs -r docker network rm
docker volume ls -q --filter label=divbast.harness=1 | xargs -r docker volume rm
```

```sh
podman ps -aq --filter label=divbast.harness=1 | xargs -r podman rm -f -v
podman image ls -q --filter label=divbast.harness=1 | sort -u | xargs -r podman image rm -f
podman network ls -q --filter label=divbast.harness=1 | xargs -r podman network rm
podman volume ls -q --filter label=divbast.harness=1 | xargs -r podman volume rm
```

Containers go first, since an image, network or volume one still uses
cannot. CI runners start empty, and need none of this.

`Container.Exec` runs an exec again when the engine, not the command,
failed it, which it tells by exit status alone: 125 to 128, or Podman's
255 with stderr opening `Error: OCI runtime error:`. It makes three
attempts in all, a second apart, and feeds each the same stdin, so
`AttachProbe`'s writes, the probe's subcommands, the contract's health exec and
a suite's own execs ride out an engine that refuses an exec into a
container still starting. A command that itself exits 125 to 128 is
taken for the engine's, and so run again, so a command run through
`Exec` should not exit that way. Any other exit status is the command's
own, and is never retried. A third failure in the engine is an error
naming that attempt, except for 126 and 127, a command the runtime could
not execute or find, which stay a `Result`, as a check that an image has
no `/bin/sh` needs.

`Container.Restart` restarts a container in place, as `<engine> restart`
does, and returns once the engine reports it running again. The
container keeps its ID and what its volumes hold. `/tmp` comes back a
new, empty tmpfs on both engines, and a PHP probe written there goes
with it, so attach the probe again; the probe volume stays mounted. A host port the engine picked moves on Docker and
stays on Podman, so read `Inspect` again for it.

`Container.EngineHealthy` waits for the engine's own verdict, reached on
the engine's own schedule, as a user's engine would reach it, and never
runs a check itself. Docker runs the image's `HEALTHCHECK`. Podman runs
the `--health-cmd` that a `RunSpec`'s `HealthCmd` gives it, from a
transient systemd timer, which needs a systemd user session, such as the
one `app-check.yml`'s Podman legs set up: without one, Podman fails to
start the container, or runs no check, and the wait ends in an error
saying none has run. It waits for the start period it is given, the
image's own, from when the container started or last restarted, then
for three of the intervals the engine runs the check at, or 30 s each
when the engine reports none. Docker counts a failed check only once the
start period is past; Podman, which is not told the start period, counts
each from its first check, one interval in. Either way, a check that
keeps failing has failed as often as the engine retries by default by
the end of the wait, and the engine calls the container unhealthy.
`EngineHealthy` returns that as soon as the engine reports it, as it does
a container that stopped. A last failure that lands just as the wait
ends, as Podman's third does with a start period of 0, can end it as
still starting instead, which fails too.

The harness also carries the helpers an app's suite needs to serve its
image and check what it answers, so no suite carries its own copy:

- `Engine.Serve` starts a container from a `ServeSpec` and waits until
  it serves. The caller sets the `RunSpec`'s image, confinement,
  environment, mounts, network and health command; `Serve` publishes
  `AppPort`, and `HealthPort` unless it is 0, each on `127.0.0.1` at a
  host port the engine picks, and reads it back from `Inspect`, so no
  two suites on one host collide. Rootless Podman binds the port it
  picked a moment later, so a container starting beside it can take the
  port first; a start that fails only for that is tried again, up to
  three times in all, and logged. A spec with no network gets one of
  its own. `Serve` then asks for `ReadyPath`, `/` by default, from the
  host until any status comes back, for up to `ServeWithin`, a minute,
  and attaches the probe: the core probe always, and the app's own
  beside it, as `ServeSpec.Probe` asks. A
  container that stops first, or never answers, is an error carrying
  its log. `Engine.StartServing` starts one without waiting.
- `Serving` is the container, its `Probe`, and `Base` and `HealthBase`,
  where its ports are from the host. `Serving.Wait` waits for a path of
  its own, as `Serve` does. `Serving.Restart` restarts the container in
  place, reads its ports again, waits, and attaches the probe again.
- `Serving.Get` and `Serving.Do` send a request from the host to `Base`
  exactly as it is written, as `curl --path-as-is` sends it, with each
  header name in the case it was given, and return a `Response`.
  `Serving.Health` returns a copy whose requests, `StatusIs`'s among
  them, go to the health port, wherever the `Serving` it was taken from
  has it when each is sent, so the copy follows a restart. It never
  sends to the app port instead: with the health port unpublished, its
  every request is an error saying so.
- Each assertion is a named check, through `Checks`: `StatusIs` and
  `Answers` for an exact status, `Contains` and `Lacks` for text,
  `LogContains` and `LogLacks` for a container's log (`LogContains`
  reads it again for up to 5 s, since the engine logs a line a moment
  after it is written), `IsFile` for a path present or absent, which the
  core probe looks up, following any link, and which fails when the
  probe cannot tell, `RunRecords`, `RunAppRecords` and `RunPHPRecords`
  for the records of a core, Go app or PHP app subcommand, and `Refuses`
  for a container that must exit with exactly the status given within
  `ServeWithin`, and say why in its log.
- `PHPIn` runs PHP in a container, through the PHP binary given,
  `WithLog` adds a container's log to an error, `Pause` waits, or stops
  when the context ends, `Poll` calls a check at once and then at an
  interval until it passes, its budget runs out or the context ends, and
  `NotYet` marks the failures that `Poll` should try again after. `Clip`
  quotes a text for a check's detail, cut short past 600 bytes.

### ci's tools in `.ci/bin`

`just ci-tools` builds every command under `cmd/` into `.ci/bin/`. A
repository runs them from its own root, as `.ci/bin/<tool>`, so the paths
they are given are its own. Go builds them as ci's own module: it maps no
`./.ci/...` path into the calling repository's module, so `go run
./.ci/cmd/<tool>` does not work. In CI, `lint.yml`, `app-check.yml` and
`app-publish.yml` build them in their pin check, before any step that
needs one. `stall.yml` builds them with ci's own Go and checks no pin,
since it reads nothing of the calling repository's but GitHub's API and
the registry. `renovate.yml`, on a scheduled run, runs
`divbast-renovate-retry` the same way, with `go -C .ci run`.

## Releases

Every green merge to ci's main that changes something a caller uses is a
release. `self-ci.yml` runs on pull requests, in the merge queue
(`merge_group`), on pushes to main and on main once a day. Once `required`
has passed on a push to main, its `release` job runs `divbast-release`, which tags the
merged commit with the next version and publishes it as a GitHub
Release, immutable once published, then reads the tag back from origin and fails unless it is at
that commit. Its notes list the subject of every commit since the last
release, leaving out merge commits. When two merges land close together,
the run for the earlier one finds main has moved on and leaves the
release to the run for the later one, which decides for both; a re-run
of the earlier one once a later release is out says which release holds
it. Only origin's release tags count: a tag in a clone alone releases
nothing and moves no version.

The daily run does the same for main's tip, so a release that failed, or
that a failed test held back, is tried again within about a day, not at the
next merge. When there is nothing left to release, it says so and succeeds.

A merge that changes only ci's own files is not released: its own
workflows, README.md, CLAUDE.md and CODEOWNERS, its justfile, the
configuration of its own Renovate, ShellCheck, Composer and PHPStan, the
licence texts, and its tests, test data and test fixtures. The release
job then prints `nothing a caller uses changed since vX.Y.Z: no release`
and succeeds, and the next release lists those commits with its own.
`divbast-release` reads what changed with `git diff` from the last
release's tag to the merged commit, so it judges every commit since that
release together, and a rename counts as both its paths. A merge is
released whatever it changed when any commit since the last release
marks a breaking change, and when together they change no file at all.
`selfOnly` in `internal/release` lists ci's own files: add one there only
when no caller can use it, since a wrong entry holds a change back from
every caller.

- The version is the last release's with its minor number raised:
  v1.4.0 follows v1.3.0. The first release is v1.0.0.
- A commit that marks a breaking change makes the next release major
  instead: v2.0.0 follows v1.3.0, and the notes open with what each mark
  says, each text once. A commit marks one with a
  `Breaking-change: <what broke>` trailer, even an empty one, or with any
  line of its message that starts, after optional blanks and an optional
  `*` or `-` bullet followed by blanks, with `Breaking-change`, in any
  case, then optional blanks and `:`. So such a line anywhere in a squash
  merge's body counts, and so does one on a merge commit. The words
  mid-sentence do not, nor does a bullet with no blank after it, as in
  `*Breaking-change:`: GitHub writes a squash body's bullets `* `. A
  trailer folded over several lines gives the notes all of them.
- [What breaks a caller](#what-breaks-a-caller) says which changes those
  are.

Every pull request previews the release its merge would make:
`self-ci.yml`'s `release-preview` job, which `required` needs, dry-runs
`divbast-release` on GitHub's test merge of the pull request into main
and writes the version, minor or major, and its notes to the run's
summary, or, for a pull request that changes only ci's own files, that
merging it releases nothing. Re-running an old preview fails once a
later release is out: it runs on the test merge GitHub made at the time,
whose next version is taken now. A push to the pull request, or a
rebase, makes a new test merge.

A repository pins ci at a release, the release's commit with its tag as
the comment, and zizmor and pinact check that pair as they do any other
action's:

```yaml
uses: divbast/ci/.github/workflows/lint.yml@<commit> # vX.Y.Z
```

Renovate moves every ci ref in a repository together, commit and comment,
in one pull request. A minor release goes into that repository's merge queue
once its checks pass, and the queue merges it; a major one waits for approval on the Dependency Dashboard.

The job acts as the divbast org's `divbast-renovate` GitHub App, whose key
is in ci's `renovate` environment, which only main can deploy to, so the
job runs from main alone.

### What breaks a caller

A ci change reaches a caller through the pull request that moves its pin,
where a minor release enters the caller's merge queue once its checks pass,
and the queue merges it. A change breaks callers when one that has changed
nothing would stop working with it, or fail those checks. Each of these does, and its commit carries
the mark, above, that makes the next release major:

- **Reusable workflows:** an input, output or secret changed or taken
  away, or a new one required; a permission added to what the calling job
  must grant; or more asked of the calling repository: a recipe the
  workflow runs (`setup`, `lint`, `acceptance`, `scan`), a variable it
  evaluates (`IMAGE`), a tool it installs by name from the caller's
  `mise.toml`, a file it reads, or the `required` check that `stall.yml`
  waits for.
- **Tools:** a flag or exit code a caller relies on: a flag taken away or
  changed, or another exit code for a command line a caller runs.
  Refusing a command line that no caller runs, such as an empty
  `divbast-pin -expect`, breaks no one.
- **Recipes:** a recipe in `common.just` or `app.just` renamed or taken
  away, or one that needs more of the caller than before: a tool its
  `mise.toml` lacks, or a variable an app must define beyond the `ENGINE`,
  `IMAGE`, `ARCHIVE` and `PUBLISHED` that `app.just` needs today.
- **Names:** a recipe or variable added to `common.just` or `app.just`
  under a name a caller's justfile already uses. just refuses a recipe or
  a variable defined twice unless the justfile sets
  `allow-duplicate-recipes` or `allow-duplicate-variables`. So a caller
  defines none of the recipes in the tables above, nor `common.just`'s
  private `_github-token`, and none of the variables `ci_dir`, `LAYOUT`,
  `REPORT`, `SARIF` and `BASELINE`. In turn, neither file ever defines
  what callers define themselves: the recipes `default`, `setup`,
  `ci-checkout`, `lint` and `ci`, and an app's `ENGINE`, `IMAGE`,
  `ARCHIVE` and `PUBLISHED`. Any other new name is checked against every
  caller's justfile first: frankenphp's, for one, defines `test` and
  `build-app`.
- **Go:** the exported API of `harness`, `harness/probekit`, `contract`
  and `supervise`, the packages callers import through `.ci`, or what
  they do wherever an unchanged caller would see it: a new contract check
  that an image which passed before now fails, say, a harness default a
  caller's suite relies on, or how `supervise` stops a program and which
  code it exits with.
- **The probe:** more asked of an image, or of the engine, than the
  probe asks today. The core probe is a static Go binary on a read-only
  volume, so it asks nothing of the image, and of the engine only that it
  copies an image's files into an empty named volume on first mount, as
  Docker and Podman both do. A PHP app's own probe runs as the PHP binary
  its `Config.PHP` names.
- **apt-locked:** its command line, the lock it reads, or its path in
  ci, `share/apt-lock/apt-locked`, changed; or a build that `build`,
  `app-lint` or `app-check.yml` runs no longer given ci's checkout as
  the build context `divbast-ci`.
- **prune and libcheck:** the command line of either, what it asks of the
  stage, its path in ci, `share/closure/prune` and
  `share/closure/libcheck`, or a package it kept or a tree it passed that
  it now would not.
- **divbast-pins:** a flag or exit code taken away, or a key of
  `python/sources.toml` no longer read. New output for the same inputs
  breaks no one: the pull request that moves a caller's ci pin runs
  divbast-pins and commits what it writes.
- **divbast-shard-lock:** a flag or exit code taken away, the
  Containerfile's comment that names upstream read differently, or the
  first line of `shard.lock` written differently: `-check` compares it
  exactly, so it fails until the command is run again.
- **check-licences.py:** its path in ci, `share/pins/check-licences.py`,
  a flag taken away or changed, a key of `build/licences.json` no longer
  read, or the hook's name, `build/licences_local.py`, or its functions
  `arguments`, `gather` and `claims`, called differently.
- **Shared configuration:** `go/golangci.yml`, `.shellcheckrc`,
  `.github/actionlint.yaml` or `.github/pinact.yaml` changed so that a
  caller's unchanged code or workflows fail.

When unsure whether a change breaks callers, mark it: a major release only
waits for approval on each caller's Dependency Dashboard.

v2.0.0 is such a release: it added a permission a calling job must grant,
and made a run that passed fail. [Moving to v2](#moving-to-v2) says what
a caller changes. v3.0.0 is another: [Moving to v3](#moving-to-v3). So
are v4.0.0, [Moving to v4](#moving-to-v4), v5.0.0,
[Moving to v5](#moving-to-v5), v6.0.0,
[Moving to v6](#moving-to-v6), v7.0.0, [Moving to v7](#moving-to-v7), and
v8.0.0, [Moving to v8](#moving-to-v8).

### Moving to v2

v2.0.0 breaks three things a v1 caller relies on.

- **`app-check.yml` needs `packages: read`.** Its `scan` job asks GitHub
  whether a published image the registry refuses is absent, private, or
  public and failing, where v1 read Trivy's error text and took any
  refusal for nothing published. So a registry refusing a public image
  for any reason but a missing tag now fails the scan, where v1 made it
  advisory. And for an image the registry refuses, even one never
  published, such as the template's, the scan now fails when GitHub's
  packages API does not answer. A called job gets no more than its
  caller grants, so a caller's `check` job that does not grant it fails
  before any job starts. The `check` job's permissions become:

  ```yaml
      permissions:
        contents: read
        attestations: read # verify the FrankenPHP binary
        packages: read # the scan asks GitHub whether the published image is absent or private
        security-events: write # code scanning, from main
  ```

  `divbast-scan`'s `-published` must name a ghcr.io image, as every
  caller's does.
- **`divbast-scan` needs skopeo.** It runs `skopeo inspect` on
  `PUBLISHED` before it scans, where v1 ran only Trivy, and no caller's
  `mise.toml` installs skopeo. CI's runners carry it, so CI needs
  nothing more, but a local `just scan`, and so `just ci`, fails until
  `skopeo` is on the host's `PATH`.
- **`app-publish.yml` rehearses only in `divbast/oci-image-template`.**
  Anywhere else, `rehearse: true` fails the publish job, where v1 warned
  and went on. A repository made from the template sets `image` to its own
  and removes `rehearse` before it moves to v2; the
  [Rehearsal](#rehearsal) section says how.

`lint.yml`, `renovate.yml` and `stall.yml` take the same inputs and
permissions as in v1, so a repository that calls only those moves its pin
and nothing more. An app may add an `openvex.json` ([VEX](#vex)); without
one, `scan` passes Trivy no VEX document.

### Moving to v3

v3.0.0 makes the pipeline language-neutral: every check runs through a
probe that needs nothing in the image, so an image with no PHP goes
through the same lint, build, contract, scan and publish. A v2 caller
changes these.

- **`contract.Config`.** `ProbeApp` is gone: a PHP app sets
  `PHP: &contract.PHP{Binary: "/usr/local/bin/frankenphp", Probe: probe.App}`.
  `Exec` is required, the argv `file-capability` runs, which for a
  FrankenPHP app is `[]string{"/usr/local/bin/frankenphp", "version"}`, so
  its record reads as it did. `ExtraTCPPorts`, further ports
  `listeners` allows, and `AppProbe`, a Go app probe's main package, are
  new. A `ReadyProbe` that asks the app through its own subcommands runs
  them with `p.RunPHP`.
- **The harness.** `InstallProbe`, `ProbeDir` and `FrankenPHP` are gone. A
  test that starts its own container sets `RunSpec.Probe` and calls
  `AttachProbe`; `ServeSpec.ProbeApp` is `ServeSpec.Probe`, a
  `harness.ProbeSpec` with `PHP` for a PHP app. `Probe.Run` and
  `RunRecords` run the core probe only: an app's own subcommands run
  through `RunPHP` and `RunPHPRecords`, or `RunApp` and `RunAppRecords`.
  `IsFile` takes the `*Probe` in place of the container, and `PHPIn`
  takes the PHP binary. A suite's `TestMain` may call
  `Engine.RemoveProbeVolumes` after `m.Run`.
- **The PHP probe's file.** `harness/probe/core.php` is gone. What an
  `app.php` may use, `Assertions`, `readOrThrow()`, `jsonList()` and
  `httpRequest()`, is in `harness/probe/php/probe.php`, so a PHPStan
  configuration that scans `.ci/harness/probe/core.php` for those
  definitions scans `.ci/harness/probe/php/probe.php` instead.
- **The confinement.** `harness.Contract` adds
  `--security-opt no-new-privileges`, mounts `/tmp` as
  `size=<n>,noexec,nosuid,nodev`, and on Podman adds
  `--read-only-tmpfs=false`, so Podman's own tmpfs mounts at `/run` and
  `/var/tmp` are gone. An app that runs what it writes to `/tmp`, or
  writes anywhere on Podman but `/tmp` and its declared mounts, fails.
  The README and Quadlet examples gain the same flags:
  `--security-opt no-new-privileges` (`NoNewPrivileges=true`), the tmpfs
  options, and on Podman `--read-only-tmpfs=false` (`ReadOnlyTmpfs=false`).
- **Four new checks**, `no-new-privs`, `seccomp`, `writable-mounts` and
  `no-package-manager`, and two new records, the probe volume's in
  `no-volume` and no-new-privileges' in `host-config`, join the check log.
  Every v2 check and record keeps its name.
- **`app-check.yml`.** `php` defaults to `false`: a PHP app passes
  `php: true` on its `check` job. The build job runs
  `divbast-verify-images` in place of `divbast-verify-frankenphp`
  ([Verified inputs](#verified-inputs)), which refuses any image not
  pinned as `<name>:<tag>@sha256:<digest>`, and needs cosign in the
  caller's `mise.toml` as `"aqua:sigstore/cosign"`. The comment on the
  `attestations: read` grant changes to say it verifies the attestations
  of the images the Containerfile builds from.

`lint.yml`, `app-publish.yml`, `renovate.yml` and `stall.yml` take the
same inputs and permissions as in v2.

### Moving to v4

v4.0.0 scans an image whose base says `ID=dhi`, Docker's own model for
its Hardened Images, with Grype ([Scan](#scan)), and adds stall's
`lookups` check ([`stall.yml`](#stallyml)). A v3 caller changes these,
and can make the first two before it moves, since v3 asks for less:

- **`stall.yml`'s calling job grants `issues: read`**, which `lookups`
  needs to read the Dependency Dashboard. A called job that asks for
  more than its caller grants fails, even for a check the caller leaves
  out.
- **An app's `mise.toml` pins Grype** as `"aqua:anchore/grype"`, at one
  version, beside Trivy: `app-check.yml`'s scan job installs it and holds
  it to the caller's pin, whatever the image's base.
- **A caller with its own `checks` list adds `"lookups"`** to it, with
  the move to v4, since v3's stall refuses a check it does not know. One
  that takes the default gets it with the move.
- **Code scanning's category** moves from `trivy-<arch>` to
  `scan-<arch>`, so alerts under the old category stay open until someone
  closes them.
- **An app's `openvex.json`** that names a CVE for a language package,
  if its base says `ID=dhi`, lists the GHSA Grype reports it under as one
  of its `aliases` ([VEX](#vex)).

`divbast-scan` gains one optional flag, `-cache`, and `divbast-stall` one
check; every v3 command line runs as it did. The other workflows take
the same inputs and permissions.

### Moving to v5

v5.0.0 adds two checks to `stall.yml`'s default `checks`, `starved` and
`flaky` ([`stall.yml`](#stallyml)). Neither asks for a new permission.
`starved` was removed in v9, see [Moving to v9](#moving-to-v9).

- **What goes red on the first run.** A caller that takes the default
  runs both from its first stall run after the move, and either can fail
  at once, for what happened before the move. `starved` reads the
  Dependency Dashboard's edits back 8 days, so an update that has
  already waited more than 7 days fails it. `flaky`'s first window runs
  from the stall run before the move to this one, so a job that first
  both failed and passed on one commit in that time, or failed again
  after it had passed, fails it.
- **A caller with its own `checks` list** adds `"starved"` and
  `"flaky"` to it to run them. One that takes the default gets both
  with the move.
- **A caller whose stall workflow is not `stall.yml`** sets
  `stall-workflow` to its file, as ci's own `self-stall.yml` does.
  Otherwise `flaky` fails, naming the file it found no workflow in.
- **To turn either off,** set `checks` to the list without it, such as
  `'["open","stuck","renovate","slots","lookups","starved"]'` for no
  `flaky`.

`stall.yml` gains two inputs, `starved-days` and `stall-workflow`, and
`divbast-stall` two checks; every v4 command line runs as it did. The
other workflows take the same inputs and permissions.

### Moving to v6

v6.0.0 makes `shell-lint` read ShellCheck's configuration from ci,
`.ci/.shellcheckrc`, which it passes with `--rcfile`, and refuse a
repository that has a `.shellcheckrc` of its own at its root. ShellCheck
would read that file in place of ci's, so the two would lint under
different rules.

- **A caller deletes its `.shellcheckrc`,** and its `.license` sidecar or
  `REUSE.toml` entry if it has one, before the move or in the same pull
  request. Until then `shell-lint` fails, with a message saying so.
- **What ShellCheck reports** follows ci's file from then on:
  `enable=all` and `external-sources=true`. The minimum severity is
  ShellCheck's default, style, as before.

No workflow's inputs, outputs or permissions change.

### Moving to v7

v7.0.0 moves `divbast-ci-checkout` into ci, as the one source of every
repository's copy, and makes `go-lint` run `ci-checkout-copy` first.

- **A caller with `cmd/divbast-ci-checkout/main.go`** copies
  `.ci/cmd/divbast-ci-checkout/main.go` over it, before the move or in
  the same pull request. Until then `go-lint` fails, saying which file to
  copy. A caller without one changes nothing.
- **`renovate.yml`** mounts the runner's Docker socket into Renovate's
  container and, when the caller passes `dhi-username` and `DHI_TOKEN`,
  hands the commands postUpgradeTasks run the paths of two read-only
  files that hold them, as `DHI_USERNAME_FILE` and `DHI_TOKEN_FILE`. It
  allows `go -C .ci run ./cmd/divbast-apt-lock -C ..`, and the same with
  `-C ../layers/python`. With `dhi-username` but no `DHI_TOKEN`, Renovate
  no longer gets a dhi.io host rule with an empty password. Its inputs
  and secrets do not change. The socket makes every allowed command root
  on the runner (see [`renovate.yml`](#renovateyml)).

### Moving to v8

v8.0.0 makes `app-lint` run `divbast-pins -check` for each
`python/sources.toml`, at the root and in `layers/python`, and makes
`renovate.yml` refuse the command `go run ./layers/python/cmd/divbast-pins
-C layers/python`, which oci-image-template's Python layer ran from a
folder of its own. `divbast-pins` is ci's, and a Python repository runs it
as `go -C .ci run ./cmd/divbast-pins -C ..`, which `renovate.yml` has
allowed since v7.

- **A caller with a `python/sources.toml`** has files that match what
  `divbast-pins` writes from it: its locks, the generated lines of its
  Containerfile, and its licence files. Until they do, `app-lint` fails,
  and prints a diff of each stale file. Running `divbast-pins` from ci's
  checkout, as above, writes them.
- **A caller whose `postUpgradeTasks` run the layer's own command** moves
  them to ci's before the move, since `renovate.yml` no longer allows it
  and a task it refuses fails the Renovate run. A caller that keeps
  `go run ./cmd/divbast-pins` for its own tool, as native-tools and seerr
  do, changes nothing, and its `python/sources.toml`, if it has one, is
  checked by ci's tool as well.
- **A caller without a `python/sources.toml`** changes nothing.

No workflow's inputs, outputs or permissions change.

### Moving to v9

v9.0.0 removes the `starved` check from `stall.yml` and `divbast-stall`,
with its `starved-days` input, and makes `divbast-pins` write no
`exclude-newer` into `pyproject.toml`, so uv resolves every release as
soon as it is out.

- **A caller with its own `checks` list** drops `"starved"` from it, and
  any `starved-days` it sets, before the move or in the same pull
  request. Until then the `starved` job fails as an unknown check, and a
  `starved-days` the workflow no longer takes fails the call. A caller
  that takes the default changes nothing.
- **A caller with a `python/sources.toml`** regenerates its files with
  `divbast-pins`: `pyproject.toml` loses `exclude-newer`, and `uv.lock`
  its matching header, so `app-lint`'s `divbast-pins -check` fails until
  they do. The Renovate pull request that moves the ci pin runs
  `divbast-pins` as a post-upgrade task, which regenerates them in the
  same pull request.

No other workflow's inputs, outputs or permissions change.

## Workflows

The caller grants each called job its permissions. A called job gets no
more than its caller grants, so each workflow below lists what the calling
job must grant, and each sets `permissions: {}` at its top.

### `lint.yml`

The lint job for repositories that build no image. It checks ci out at its
own commit, checks the pin, then runs the caller's `just setup` and
`just lint`. What the calling repository carries for it is in
[A repository that builds no image](#a-repository-that-builds-no-image).

| Input | Type | Default | What |
|---|---|---|---|
| `php` | boolean | `false` | Install PHP 8.5 and Composer, for a lint that runs PHPStan |
| `dhi-username` | string | `''` | The Docker Hardened Images (`dhi.io`) username that `DHI_TOKEN` belongs to. When set, the job logs in to `dhi.io` with it before `just setup`, for a lint that reads a base image, as `docker build --check` does |

| Secret | Required | What |
|---|---|---|
| `DHI_TOKEN` | no | The access token for `dhi-username` on `dhi.io`, which answers nothing without a login |

Both are optional, so a caller that passes neither works as before. A
caller passes them as `app-check.yml`'s are passed, below. A pull request
from a fork gets no secrets, so it cannot lint a Containerfile that builds
from `dhi.io`.

The calling job grants `contents: read`.

### `app-check.yml`

Lint, build, test and scan for an app repository, on every event its build
workflow runs on:

- `lint` repeats `lint.yml`'s steps. Its pin check's skip names
  divbast/ci, which never calls `app-check.yml`, so an app's pin is
  always checked. Before `just setup`, it verifies the images of each
  Containerfile `verify-containerfiles` lists, as `build` verifies the
  root one's. Like `build`'s layers, its Go cache (Go's build cache,
  golangci-lint's cache and the module cache) is restored by a pull
  request and the merge queue and saved only by the daily slot and a
  manual run on main, which restore nothing, so a lint no longer
  compiles the whole module from scratch. The key names the runner, the
  Go release and the `go.sum` files. No check is weaker for it: the
  recipes run `go test -count=1`, so no test result comes from the
  cache, and Go and golangci-lint miss on any changed input.
- `build` verifies every image the Containerfile builds from
  ([below](#verified-inputs)), then builds the image for amd64 and
  arm64 with BuildKit's provenance and SBOM, as an OCI archive. A pull
  request and the merge queue restore the build cache and save nothing;
  a queue ref reads the default branch's caches. The daily slot and a
  manual run on main, the two that publish, never restore it, build on the
  builder that `docker/setup-buildx-action` has just made for the job, so
  every stage builds from scratch, and then save their layers as the
  cache the others restore. Each image is uploaded as the artifact
  `image-<arch>`. Each also carries the label
  `org.opencontainers.image.revision`, set to the commit the job checked
  out and built, which overrides a `LABEL` of that name in the
  Containerfile ([Revision label](#revision-label), below). ci's
  checkout, at `.ci`, is the named build context `divbast-ci`, from
  which a stage copies [`apt-locked`](#apt-locked).
- `test` loads each image into Docker, with `docker load` on Docker's
  containerd image store, which the job checks Docker is on, and into
  rootless Podman, with skopeo, and runs `just acceptance` against it, on
  both architectures. Each layer stays as the build wrote it: skopeo's
  `docker-daemon:` transport refuses a zstd layer, and every layer of a
  Docker Hardened Image is one, which the harness reads through the
  `zstd` command ([Go](#go)).
- `scan` runs `just scan` over each image, and on main uploads its
  findings to code scanning: [Scan](#scan), below.

| Input | Type | Default | What |
|---|---|---|---|
| `php` | boolean | `false` | Install PHP 8.5 and Composer for the lint job, for a lint that runs PHPStan: a PHP app passes `true` |
| `no-cache-filters` | string | `''` | No effect. The daily slot and a manual run already build every stage from scratch, so the stages named here change nothing. A caller that passes it keeps working |
| `dhi-username` | string | `''` | The Docker Hardened Images (`dhi.io`) username that `DHI_TOKEN` belongs to. When set, `lint`, `build` and `test` log in to `dhi.io` with it before they read a base image, `test` under the engine each job runs |
| `verify-containerfiles` | string | `''` | Containerfiles besides the root one, one path per line from the caller's root, whose images `lint` verifies with `divbast-verify-images` ([Verified inputs](#verified-inputs)) before `just lint` runs, as `build` verifies the root one's. A caller lists each Containerfile whose images its lint runs, such as a template layer's |

| Secret | Required | What |
|---|---|---|
| `DHI_TOKEN` | no | The access token for `dhi-username` on `dhi.io`, which answers nothing without a login. `build`, and `lint` for `verify-containerfiles`, also hand both to `divbast-verify-images` |

Both are optional, so a caller that passes neither works as before. A
caller passes them as `with: dhi-username: ${{ vars.DHI_USERNAME }}` and
`secrets: DHI_TOKEN: ${{ secrets.DHI_TOKEN }}`. A pull request from a fork
gets no secrets, so it cannot lint, build or test an image that builds from
`dhi.io`.

The calling job grants `contents: read`, `attestations: read`,
`packages: read` and `security-events: write`. `lint` and `build`
install the caller's whole `mise.toml`, which declares cosign as
`"aqua:sigstore/cosign"` for `divbast-verify-images`.

`scan`, which can change code scanning alerts, installs only Go, just,
Trivy, Grype and cosign from the caller's `mise.toml`, and turns mise's
auto-install off. The caller declares each at one version: Go as
`"core:go"` (mise reads the short `go` the same way), and just, Trivy,
Grype and cosign as exactly `"aqua:casey/just"`,
`"aqua:aquasecurity/trivy"`, `"aqua:anchore/grype"` and
`"aqua:sigstore/cosign"`, the cosign `build` already needs. mise would
install a name that `mise.toml` does not declare at its latest version,
so `scan` fails unless all five are there. Grype runs only for an image
that says `ID=dhi` ([Scan](#scan)), but every caller pins it, so a base
that switches needs no change in the caller.

#### Revision label

The label `org.opencontainers.image.revision` holds the full commit SHA
of the caller's repository that the image was built from. On the daily
slot and a manual run, the two that publish, that is main's commit, the
same one `app-publish.yml` writes on the index's
`org.opencontainers.image.revision` annotation. On a pull request it is
the test merge GitHub made of the pull request into main, since that is
the tree the job checks out and builds; those images are never
published. To read it from a pulled image:

```sh
docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' ghcr.io/divbast/<app>:latest
podman image inspect --format '{{ index .Labels "org.opencontainers.image.revision" }}' ghcr.io/divbast/<app>:latest
```

A file from the repository at that commit is at
`https://raw.githubusercontent.com/divbast/<repo>/<revision>/<path>`.
A local `just build` sets no such label: its tree may hold changes no
commit has.

#### Scan

`divbast-scan` fails only on a HIGH or CRITICAL finding that the published
image, `PUBLISHED`, lacks for the same architecture. A finding is already
shipped when `PUBLISHED` has the same vulnerability in the same package,
at any version, matched by any of its IDs where the scanner records
aliases (Trivy records none: its `VendorIDs` are vendor bulletins, each
fixing many vulnerabilities), or when `PUBLISHED` ships that package at
that very version, whatever the advisory. With one scanner and one
vulnerability database on both sides, the second rule decides nothing the
first does not; it matters only when the advisories' model changes
between the two images, as at DHI's cutover, below, where every ID
changes. A package new to the image, or at a new version, is still judged
by its IDs. A new advisory against something already shipped is
reported, not blocked. Whether anything is
published is the registry's to say, never a scanner's: the tool first reads
`PUBLISHED` as an anonymous client, as users pull it, and when ghcr.io
refuses, asks the GitHub API why, through gh and the job's token, which
is what `packages: read` is for. It reads `PUBLISHED` with `skopeo`, from
`PATH`, which no `mise.toml` lists: CI's runners carry it, and a local
`just scan` needs it installed on the host.

| `PUBLISHED` is | The scan |
|---|---|
| readable | Compares with what the same scanner finds in it, from the same vulnerability database. Any failure of that scan fails, whatever the scanner says about why |
| not published yet: no such package, or no such tag in a public one | Advisory, with a warning: nothing is shipped to compare with |
| private | Advisory, with a warning that it stays advisory until the package is public |
| public, but refused for any other reason | Fails: a registry failing to serve the image is not nothing published |
| unreadable, or GitHub does not answer | Fails |

Each warning is a GitHub Actions warning and a callout on the run's
summary. Only gh gets the token: Trivy, Grype and skopeo run without it.

It also refuses a report, of the build or of `PUBLISHED`, in which the
scanner recognised no operating system (Trivy's family empty, or `none`)
or saw no OS package. An image whose OS a scanner does not know still has its language
packages, which would pass the check for a scan that saw no packages, yet
the scan could then not see the OS packages, and nothing would show they
are clean.

A scanner can also be wrong without being blind. Before either scan,
the tool reads the image's architecture and its own os-release,
`/etc/os-release` or else `/usr/lib/os-release`, from the build's OCI
layout, layer by layer, and the os-release picks the scanner. Docker is
moving its Hardened Images to their own model: an image that says
`ID=dhi`, judged by Docker's own advisories rather than Debian's. Trivy
takes Debian from `/etc/debian_version`, which those images keep, so it
would read a switched image as plain Debian and scan it against the wrong
advisories, with a report that looks like any other. So an image that
says `ID=dhi` is scanned by [Grype](https://github.com/anchore/grype),
which reads that model, and any other image by Trivy. `PUBLISHED` is
scanned by the candidate's scanner, so both sides share one model and
one database: a published image from before its base switched reads as
Debian, and the version rule above carries the comparison across. For
Grype, the tool:

- writes Grype's configuration itself, into the directory `-cache` names,
  by default `divbast-scan/grype` in the user's cache directory so that a
  local scan keeps the database between runs, and names it on every
  call, so a `.grype.yaml` in the caller's repository is never read; and
  it runs Grype with no `GRYPE_` variable in its environment, since one
  would beat even that, and Grype reads an empty one as a value;
- updates the vulnerability database once, with `grype db update`, about
  200 MB, and lets neither scan update it again. Grype's own checks of
  the database's age and checksum stay on; the database carries no
  signature;
- asks the database about a package a record in DHI's own namespace is
  known to match, kept in a table in `cmd/divbast-scan` by the image's
  `ID_LIKE` and `VERSION_ID`, and refuses to scan unless the match comes
  from there, since a database without DHI's advisories would read every
  DHI image as clean. A release with no entry, or a record that is gone,
  fails, naming `grype db search --provider dhi --distro dhi-<VERSION_ID>`
  to find another;
- refuses a report not of the image's own model, naming what it found:
  a distro other than `dhi` at the image's `VERSION_ID`, an OS package
  keyed outside `dhi`, or a match from Debian's or Alpine's advisories.
  The model covers the image's own package database alone: a package a
  binary names in its own ELF package note, the one that built it, such
  as a Debian package behind a binary an app ships, is judged by the
  advisories of the distribution it names, its findings count as any
  other's, and stdout and the summary list it as
  `<path>: <purl>, from the binary's own package note`;
- refuses two reports from different databases, or without the `dhi`
  provider.

Grype reports some of DHI's findings with no severity: a new one is
listed, on stdout and the summary, and never blocks, as Trivy's
`HIGH,CRITICAL` filter leaves such findings out altogether. The SARIF
holds the HIGH and CRITICAL findings alone, whichever scanner wrote it,
and `app-check.yml` uploads it under the code scanning category
`scan-<arch>`. A report the tool refuses leaves no SARIF behind, since
`app-check.yml` uploads one from main even when the scan fails.

Grype does not check that an `ID=dhi` image's packages are DHI's own: a
Debian package installed on a DHI base is judged by DHI's advisories,
which do not cover it, and reads clean. No divbast image adds OS
packages to a DHI base.

Trivy reads `.trivyignore` and `trivy.yaml` from its working directory,
which is the caller's repository, and a `TRIVY_` variable for each of its
flags from the environment, which the scan job's steps inherit from the
caller's `mise.toml` `[env]`. Any of them could hide a finding from the
verdict and from code scanning. The scan turns both files off on every
Trivy call and runs Trivy with no `TRIVY_` variable in its environment: a finding
an app argues is not reachable goes in its `openvex.json`
([VEX](#vex)), which the verdict and the summary both show.

Neither scanner sees a binary an image builds from source or copies in
whole, since no package database lists it. An image names such binaries
in a [CycloneDX](https://cyclonedx.org) SBOM it ships, and declares the
file in a label, as it declares the lockfiles of the packages that built
it:

```dockerfile
LABEL io.github.divbast.scan.sboms="/usr/local/share/divbast/sbom.cdx.json"
```

- The label holds absolute paths in the image, separated by commas. Each
  names a file, not a symlink, whose name ends in `.cdx.json`, of 16 MiB
  at most.
- Each component the SBOM names has a name, a version, and a package URL
  (`purl`) or a CPE (`cpe`).
- Grype scans each SBOM, whichever scanner reads the image, as an
  `sbom:` source: it matches a component by its CPE, which Trivy does
  not, or by its package URL. A Docker Hardened Images package is named
  by its own package URL, such as
  `pkg:deb/dhi/brotli@1.1.0-1?arch=arm64&distro=dhi-13`.
- The tool refuses an SBOM unless Grype's own record of the scan names
  every component in it, so a file Grype read only in part cannot pass
  for clean.
- Its findings are judged as every finding is, against the SBOMs
  `PUBLISHED` declares, and are listed, not blocking, while `PUBLISHED`
  declares none. In code scanning each sits at the SBOM's path in the
  image.

An image that ships a payload it cannot patch, such as a signed bundle
from upstream that carries its own copies of libraries, marks the SBOM of
that payload advisory in a second label:

```dockerfile
LABEL io.github.divbast.scan.sboms.advisory="/opt/bundle/sbom.cdx.json"
```

- The label names paths as the first label does, and each path must also
  be in the first label. The tool refuses an image whose second label
  names any other path, and says which.
- A new finding in an advisory SBOM is listed, on stdout, the summary and
  the SARIF, and never blocks, whether or not `PUBLISHED` declares an
  SBOM. The verdict line counts it as "in advisory SBOMs listed, not
  blocking".
- The image scan may find one of the payload's libraries in its binaries
  too. Such a finding is held the same way when an advisory SBOM has the
  same finding, by any of its IDs, in the same package at the same
  version: the payload's SBOM vouches for it. Any other finding the image
  scan makes is judged as before.
- Use it only for what the repository cannot patch. An SBOM the repository
  builds from its own sources stays unmarked, so that a new finding in it
  blocks.
- An image without the label is judged as before.

Outside GitHub Actions the tool never asks GitHub, since the token a
person gives the recipes, a fine-grained one, cannot read packages: the
API answers it HTTP 403. A local `just scan`
whose `PUBLISHED` the registry refuses is therefore advisory too, with a
warning that only CI can tell what the refusal means; one the registry
shows compares as CI does.

#### VEX

An app that argues a finding unreachable does it in an
[OpenVEX](https://openvex.dev) document named `openvex.json` at its root,
with an `openvex.json.license` sidecar for REUSE. `scan` passes it to both
of Trivy's scans when it is there, and passes no `-vex` when it is not.
Each statement names one advisory and the product, with its version, that
it was argued against, so that a bump that moves the product brings the
finding back, to be argued again. Grype, which scans an image that says
`ID=dhi`, matches a statement on its own IDs, and keys a language
package's finding by its GitHub advisory, `GHSA-…`: a statement naming
the CVE lists the GHSA under its vulnerability's `aliases` too, or Grype
applies none of it.

Trivy reads a Docker Hardened Image's Debian packages, Docker's own
builds versioned `…+dhiN`, as Debian's, and reports every vulnerability
Debian has not fixed in them. Docker states which of those its builds
are not affected by in a signed OpenVEX document per image, keyed by
package URL, so the statements hold in an app built on the image.
`scan` gives `divbast-scan` the Containerfile. When the final stage's
base is a `dhi.io/<name>` image (the last `FROM`'s image, a build
argument resolved to its default, or the base of the earlier stage that
`FROM` names), the tool fetches
`vex/<name>/dhi-<name>.vex.json` and its Sigstore bundle, `.sig`, from
the main branch of
[docker-hardened-images/advisories](https://github.com/docker-hardened-images/advisories),
anonymously, and verifies the one with the other against the
`dhi-2.pub` it embeds ([Verified inputs](#verified-inputs)):

```sh
cosign verify-blob --key dhi-2.pub --bundle dhi-<name>.vex.json.sig dhi-<name>.vex.json
```

Docker signs every image's document with the same key, so each of the
verified document's statements must also name `dhi.io/<name>`, and no
other image, among its products, as every statement of Docker's does.
Both of Trivy's scans then apply the verified document, after the app's
own. A document that cannot be fetched, that cosign does not verify, or
that is another image's, fails the scan, naming the image. A build stage's document is never
applied, though its image is `dhi.io`'s too: a build stage's packages
never ship, a document is Docker's assessment of its own image, and some
of its statements name a package with no version, so applied to the
runtime it would answer for packages Docker never assessed there. A
final stage on any other base, or on `scratch`, fetches nothing. The
document comes from main rather than a pinned commit, since the
signature is the trust, and a pin would need a person or a Renovate rule
to move it. Docker has at times changed a document on main without
signing it again, so when main's document does not verify, the tool
asks the GitHub API for the last 20 commits that changed it (through gh
and the job's token in CI, anonymously in a local run), and tries each,
newest first, the document with the bundle of the same commit. The
first pair that verifies is used, and the scan's output says so:

```text
VEX vex/aspnetcore/dhi-aspnetcore.vex.json: main's document does not verify; using 82d532a from 2026-12-02T12:37:00Z (8 days old)
```

When none verifies, the scan fails as above, naming the path, how many
commits it tried, how many of them lacked the document or its bundle,
and cosign's last refusal: a document is never applied unverified. A local `just scan` does the same, with cosign from
`mise.toml`.

`raw.githubusercontent.com`, which serves these files, is at times down
for longer than a fetch's three tries, 10 and 30 seconds apart. In CI,
once a file's third try has got no answer, a 429 or a 5xx, the tool asks
the GitHub API for the same file at the same ref, through gh and the
job's token, and goes straight to the API for the later ones. A 404 stays
final, and what the API gives is verified the same. `divbast-pins` does
so too for each file it reads there, wherever gh is on `PATH` and has a
token (`GITHUB_TOKEN` in `just lint`) or a login. When both fail, the
error names both.

### `app-publish.yml`

Publishes what `app-check.yml` built. The caller calls it from the daily
slot and the manual run on main, once its `required` job has passed, and
it fails on any other event or ref, so a merge never publishes. It decides
with `divbast-published-revision` and `divbast-publish-decision`: it
publishes when main has moved since the commit `:latest` was built from,
or when run by hand, and never replaces `:latest` with an image of an
older commit. When it publishes, it:

1. pushes each architecture as `<image>:<version>-<arch>`;
2. merges them into one index, annotated with the version, the commit, the
   commit's time and the description, and tags it
   `<image>:<version>-staging` alone, trying three times, ten seconds apart;
3. attests the index, and pushes the attestation to the registry;
4. verifies that attestation as a user would, with `gh attestation verify`
   for the calling repository, this workflow and `refs/heads/main`, against
   the index's bytes, fetched by digest and checked against it, trying three
   times, ten seconds apart;
5. only then tags the index `<image>:<version>` and `<image>:latest`, and
   `<image>:<extra>` when `extra-tag-arg` or `extra-tag-command` gives an
   extra tag, once a dry run of that `imagetools create` shows it would
   push the index attested, byte for byte;
6. checks that each of those tags, as an anonymous client pulls it, is
   that index, and fails if one is not: a private package fails here. A
   rehearsal, below, checks with the job's login instead.

The staging tag is where the index waits while it is attested and
verified. Like each architecture's tag, it sits in the package as any tag
does, but it is not for pulling, and the next publish overwrites it.
Neither `<image>:<version>` nor `<image>:latest`, nor the extra tag, ever
names an index whose attestation has not verified. When a step after the
decision fails before they move, the job says so in an error: the public
tags `:<version>` and `:latest` did not move. Re-running the failed job
then publishes, since the decision still reads the last index published,
but only within a day of the build: it downloads the images
`app-check.yml` built, whose artifacts are kept for a day. A newer image
published in the meantime keeps `:latest`, and once the artifacts are gone
the next daily slot or a manual run publishes.

Publishes queue one at a time in the calling repository's `publish`
concurrency group, so the calling job needs no group of its own.

| Input | Type | What |
|---|---|---|
| `image` | string, required | The image, without a tag, such as `ghcr.io/divbast/librespeed` |
| `version-arg` | string, default `''` | The Containerfile `ARG` whose value is the app's version, which tags the image: a tag that is not `latest`. Set this or `version-command`, not both: the job fails, on every run, when both or neither are set |
| `version-command` | string, default `''` | A JSON array of strings, a command and its arguments, such as `'["/usr/local/bin/divbast-chromium","version"]'`, for an app whose version only its image can tell. The job loads the amd64 image `app-check.yml` built and runs the command in it, before any push, with no network, no capabilities, a read-only root and user `65532`. Its output must be one line, which is the version, checked as `version-arg`'s value is. Set this or `version-arg`, not both |
| `extra-tag-arg` | string, default `''` | A Containerfile `ARG` whose value tags the image too, beside `<version>` and `latest`, such as the build's own version, whichever input gives the version. Read and checked as `version-arg`'s is; the job fails, before any push, when its value is the version or `latest`. Set this or `extra-tag-command`, not both: the job fails, on every run, when both are set. Empty tags nothing more |
| `extra-tag-command` | string, default `''` | A JSON array of strings, a command and its arguments, whose one line of output tags the image too, beside `<version>` and `latest`, for a value only the image can tell. Run in the image and checked as `version-command` is; the job fails, before any push, when its output is the version or `latest`. Set this or `extra-tag-arg`, not both. Empty tags nothing more |
| `description` | string, required | The index's description annotation, which GHCR shows on the package page |
| `rehearse` | boolean, default `false` | Decide against `image` as ever, then publish into a registry started inside the job instead: [Rehearsal](#rehearsal) |

The calling job grants `contents: read`, `packages: write`,
`id-token: write` and `attestations: write`.

Of the caller's `mise.toml` it installs Go alone, declared there as
`"core:go"` (mise reads the short `go` the same way), and turns mise's
auto-install off: the job can push the image and sign its attestation, so
it runs no other tool's install code. The steps' own shells get none of
the `mise.toml`'s `[env]`, the `PATH` mise makes, or mise's shims, where a
`BASH_ENV` or a `PATH` would change what the publish scripts run; only a
command run through `mise exec --` gets the `[env]`. mise itself stays on
`PATH`, and the one step that needs Go, the build of ci's tools, runs it
through `mise exec`, which needs no shim and gives Go the caller's
toolchain and its `[env]`, such as `GOTOOLCHAIN` and `GOFLAGS`, for that
command alone.

An app's build workflow puts the two together, and keeps its own triggers
and its `required` job, the one check its ruleset requires:

```yaml
jobs:
  check:
    name: check
    uses: divbast/ci/.github/workflows/app-check.yml@<commit> # vX.Y.Z
    permissions:
      contents: read
      attestations: read # verify the FrankenPHP binary
      packages: read # the scan asks GitHub whether the published image is absent or private
      security-events: write # code scanning, from main

  required:
    name: required
    needs: [check]
    if: always()
    # ... fails unless every needed job succeeded

  publish:
    name: publish
    needs: [required]
    if: >-
      github.ref == 'refs/heads/main'
      && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')
    uses: divbast/ci/.github/workflows/app-publish.yml@<commit> # vX.Y.Z
    with:
      image: ghcr.io/divbast/librespeed
      version-arg: LIBRESPEED_VERSION
      description: LibreSpeed speed test. Zero capabilities, read-only root, non-root, no shell
    permissions:
      contents: read
      packages: write # push the image and its attestation
      id-token: write # Sigstore signs against the runner's OIDC identity
      attestations: write # write the attestation
```

The checks are then named `check / lint`, `check / build (amd64, ...)`
and so on.

#### Rehearsal

With `rehearse: true`, the job still runs only from the daily slot or the
manual run on main, and still decides against `image` on ghcr.io. When it
publishes, it starts the `registry` image inside the job, on
`127.0.0.1:5000`, pinned by version and digest, which the org's Renovate
preset moves. The registry asks for a throwaway login, which the job
writes and gives Docker: actions/attest pushes only to a registry whose
first answer is a 200 or a challenge for one, and one that asks no login
answers 202. The job runs every step after the decision there, under
`localhost:5000/<path of image>`: it pushes, stages, attests, verifies,
promotes and checks both tags. The attestation is real: signed for the
calling repository like any other, and pushed to that registry. The
registry takes no anonymous pulls, so the last check reads the tags with
the job's login. Nothing reaches ghcr.io, and no package is made. Each
rehearsal says so in a warning and on the run's summary:
`rehearsal: nothing was published to ghcr.io`. A rehearsal that fails
before its promotion names the rehearsal registry's tags in its error,
not the public ones, and says that re-running the failed job rehearses
again while the images' artifacts last.

Only `divbast/oci-image-template` rehearses, since it has no package. A
repository made from it inherits `rehearse: true`, and its publish job
fails, before it logs in anywhere or pushes, until it makes the switch,
saying in an error and on the run's summary how: `to publish, set image
to this app's own and remove rehearse from the job that calls
app-publish.yml`. That is the switch, in the calling job's `with:`: set
`image` to the app's own `ghcr.io/divbast/<app>`, and remove
`rehearse: true`. A job that drops `rehearse` but keeps the template's
image fails as early, and says to set image to the app's own name.

### `renovate.yml`

Self-hosted Renovate for the calling repository alone, as the divbast org's
`divbast-renovate` GitHub App. Once every check on one of its pull requests
has passed, and only while `automerge` is true, Renovate adds the pull
request to main's merge queue; the queue tests it on top of main and merges
it with a squash, and [`merge-queue.yml`](#merge-queueyml) marks a pull
request red that failed there. Renovate rebases a pull request only when it
conflicts with main. Where main has no merge queue, Renovate merges the pull
request itself, with a squash.

| Input | Type | What |
|---|---|---|
| `automerge` | boolean, required | The kill switch: true only while the caller's automerge variable is `enabled` |
| `dhi-username` | string, default `''` | The Docker Hardened Images (`dhi.io`) username that `DHI_TOKEN` belongs to. When it and `DHI_TOKEN` are both set, Renovate gets a docker host rule for `dhi.io`, which answers nothing without a login |

The calling job grants nothing (`permissions: {}`): Renovate works through
the App's token. The App's client ID and private key are the caller's
`renovate` environment's `RENOVATE_APP_CLIENT_ID` variable and
`RENOVATE_APP_PRIVATE_KEY` secret, which divbast/infra manages.

| Secret | Required | What |
|---|---|---|
| `RENOVATE_APP_PRIVATE_KEY` | yes | The App's private key |
| `DHI_TOKEN` | no | The access token for `dhi-username` on `dhi.io`. A repo secret, which reaches the job although it runs in the `renovate` environment |

The called job reads the caller's `renovate` environment, but an
environment secret is not handed to a called workflow on its own: the
caller must pass it explicitly, or it arrives as an empty string. A caller
passes it by name:

```yaml
jobs:
  renovate:
    uses: divbast/ci/.github/workflows/renovate.yml@<commit> # vX.Y.Z
    with:
      automerge: ${{ vars.AUTOMERGE == 'enabled' }}
    secrets:
      RENOVATE_APP_PRIVATE_KEY: ${{ secrets.RENOVATE_APP_PRIVATE_KEY }}
    permissions: {}
```

A caller whose repository builds from `dhi.io` also passes
`with: dhi-username: ${{ vars.DHI_USERNAME }}` and
`secrets: DHI_TOKEN: ${{ secrets.DHI_TOKEN }}`, the same as for
`app-check.yml`. Both are optional, but go together: with one alone,
Renovate runs as with neither, with no host rule, and a caller that
passes neither works as before.

With both, every command a repository's postUpgradeTasks run can read
them too, from two files mounted read-only into Renovate's container,
whose paths it finds in `DHI_USERNAME_FILE` and `DHI_TOKEN_FILE`; without
them neither is set. Only the paths go through Renovate's
`customEnvVariables`, since its debug log prints those as they are. The
files are 0640, in a 0750 directory under the runner's temp, owned by the
runner's user and the docker group, and a last step removes them however
the job ended. Renovate has no environment for a single task, so every
allowed command can read them. `divbast-apt-lock` sends them to Docker
for its `dhi.io` pulls.

Renovate's container gets the runner's Docker socket, so a task can pull
and run images, and its user, the image's own, gets the runner's docker
group. A step before it fails unless the socket belongs to that group.
The socket gives whoever holds it root on the runner, so every allowed
post-upgrade command is root there, a repository's own generators among
them, which run against the dependencies the pull request has just
updated. As root, a command can read the job's secrets, the Renovate
App's private key among them.

A command a task runs must never print what the files hold: Renovate's
debug log keeps each task's output.

On a scheduled run, before Renovate, `divbast-renovate-retry` rebuilds
each of Renovate's pull requests that failed, which Renovate itself leaves
as it is until its branch must change anyway. One has failed when, on its
head commit:

- a postUpgradeTask's command failed: Renovate then commits what it has,
  comments "Artifact update problem" and sets a failed
  `renovate/artifacts` status;
- a check run ended in failure, the newest of its name, whether main's
  ruleset requires it or not, since Renovate merges only once every check
  is green; or
- the `merge-queue` status, which `merge-queue.yml` sets, is a failure.

The last two wait until no check run on the commit is unfinished. The
retry ticks the pull request's rebase checkbox, for this run's Renovate to
act on, after a comment that says what failed, links the run and counts
the attempt, such as "Rebasing because the check `required` failed
(attempt N of 3).". Renovate then makes the branch anew, which would lose
a commit someone else pushed to it, so a pull request whose head commit a
person made, or amended or rebased, is left alone, and the log says so.
`stuck` still reports it once it has been red too long. One that cannot be
read fails the step, but does not stop the others.
Only Renovate's own comments count, the App's, since anyone can comment
on a public repository's pull request. It asks GitHub again, after 10 s
and then 30 s, when GitHub answers a request with a server error or not
at all. A failed retry never holds Renovate back: Renovate runs all the
same, and a step after it fails the job, naming the retry.
After 3 in 7 days, by when each comment was made, it leaves the pull
request to `stall.yml`'s `stuck`, until the oldest is 7 days old. Runs that
a push, a finished check or a dashboard edit start retry nothing, so the
attempts come one per scheduled Renovate run (every 6 hours, often later). A
pull request a person holds red on purpose is rebuilt too, within the same
limit. It runs as the App, with the token Renovate
uses, and builds from ci at the workflow's commit, fetched into `.ci`
with git and no token, as `divbast-ci-checkout` fetches it, since
divbast/ci is public: the calling job still grants nothing.

Do not use `secrets: inherit`: it hands the called workflow every secret
the caller can see, where one is all it needs.

### `stall.yml`

The daily stall check: fails, so GitHub emails someone, when updates have
stopped flowing without anything failing loudly. One job per check, run
by `divbast-stall`.

| Input | Type | Default | What |
|---|---|---|---|
| `checks` | string | `'["open","stuck","renovate","slots","lookups","flaky"]'` | The checks to run, as a JSON array |
| `published` | string | `''` | The image the daily slot publishes, such as `ghcr.io/divbast/librespeed:latest`; `slots` needs it |
| `slot-workflow` | string | `build.yml` | The workflow whose scheduled runs on main are the daily slots |
| `renovate-workflow` | string | `renovate.yml` | The workflow that runs Renovate |
| `stall-workflow` | string | `stall.yml` | The caller's workflow that calls `stall.yml` on a schedule, whose previous run starts `flaky`'s window |
| `open-days` | number | `3` | Days a Renovate pull request may stay open |
| `stuck-hours` | number | `24` | Hours one may stay red since it opened, or pending since its last push |
| `run-hours` | number | `48` | Hours Renovate may go without a successful run |
| `lost-slots` | number | `2` | Lost daily slots that make a stall |
| `content-gated` | boolean | `false` | The slot workflow publishes only when the image's content moved, so once the image is published a slot run that succeeded is never lost |
| `slot-job` | string | `''` | With `content-gated`, the job in each slot run that publishes the image, as GitHub names it in the run, whose conclusion counts rather than the whole run's |

`lookups` reads the open issues `divbast-renovate` made, keeps the one
titled exactly `Dependency Dashboard`, and fails once the Dependency
Dashboard has listed the same failed lookup after each of the last 3
scheduled runs of `renovate-workflow` that succeeded: a datasource that
answered nothing, or a digest Renovate could not resolve, leaves that
dependency where it is, and only the dashboard says so. Runs a push or a
dashboard edit started do not count, since they can come minutes apart,
inside one registry's outage. It reads the dashboard's edit history to
see what each of those runs left on it, the body as it stood when the
run finished, and names each lookup and the files it is in now; a lookup
listed after fewer of them, or before there have been 3, is named with
how many when the check passes. GitHub keeps only the newest 99 edits of
an issue, so on a dashboard edited more often than that since the oldest
of the 3 runs, the check cannot see what that run left and stays quiet
until it can. It anchors on the sentence Renovate lists them under, which
its other warnings never use, and a sentence it cannot read fails the
check at once, even when the runs or the history cannot be read. With no
open dashboard it fails once Renovate has succeeded, since Renovate
remakes the dashboard on every run; before that, the `renovate` check
owns the case. If Renovate ever rewords the sentence, the check goes
quietly green.

`stuck` also fails, however young the pull request, once
`renovate.yml`'s `divbast-renovate-retry` has made its 3 retries in 7 days
and the pull request failed again, by that command's own rule: its
post-upgrade step, a check run or its run in the merge queue. It says
which, and links the run: no rebase is coming to rebuild it. Only
comments by `divbast-renovate` count.

`flaky` fails when a job both failed and passed on one commit, in runs
of the same workflow that the same kind of event started. A test that
fails at random fails a pull request, someone re-runs it, and nothing
else records that it happened. Jobs are the same job when they ran on
the same commit, in the same workflow, for the same event, such as
`push` or `schedule`, under the same name up to its matrix cell, such
as `check / test` for `check / test (amd64, docker)`. Runs for different
events are never compared: a push run that passed and the daily slot
that failed on the same commit are not a flake, since the slot's own red
run already reports what changed upstream. Two daily slots of an unmoved
main are the same event, though, and are compared: a slot that fails
one day and passes the next on the same commit reads as a flake. Only a
job that failed or passed counts: a cancelled or skipped job does not,
and neither does `required`, which fails whenever a job it needs does.
A job that a re-run of the failed jobs lists again, unchanged, counts
once, in the attempt that ran it.

A failure and a pass make a flake in two ways:

- **In one attempt of a run,** a cell that failed and a cell that passed
  make a flake, unless the failing cells all share one matrix value that
  no passing cell has. The values are the comma-separated parts inside the
  parentheses, such as `amd64` and `docker`. Both podman cells failing
  while both docker cells pass, or arm64 failing while amd64 passes, is
  a fault of that engine or that architecture, not a flake. One odd cell
  still counts: `(arm64, podman)` failing while `(arm64, docker)` and
  `(amd64, podman)` pass is a flake, since each of its values passed
  somewhere.
- **Between two runs, or two attempts of one run,** the same job, or the
  same cell, failing in one and passing in the other makes a flake. A
  podman failure that passes when re-run is a flake.

Each flake is reported once, on the day it happens. The check's window
runs from when the previous run of `stall-workflow` was created, or 24
hours earlier when there is none, to when this run was created. A flake
is reported when one of its failures finished inside the window, or
when its first pass did: the moment the job first both failed and
passed. A new failure on the same commit on a later day is a new flake,
and is reported again. Each job is timed by when it finished, or by
when its attempt finished, if that is later: for the latest attempt of
its run, when the whole run finished, and for an earlier one, when the
last job of that attempt finished, whatever its conclusion. A run still
going when a stall run lists the runs is then reported by the next one,
even when it was re-run in between. A job that finished after this run
was created, in the moments before it listed the runs, is left to the
next run, so a flake whose last job finished then is reported once, by
the next one. The check reads the runs created from a day before the
window, so that a failure then still pairs with a pass inside it. A run
created earlier than that, and re-run inside the window, is not read.
The window starts at the previous stall run whether or not that run's
`flaky` job ran or succeeded, so a window it missed is not read again.

Runs of `stall-workflow` and `renovate-workflow` do not count, since
both run on an unmoved main every day, and a file that holds no
workflow fails the check. A repository with another workflow that can
fail one day and pass the next on an unchanged main, such as infra's
daily drift check, leaves `flaky` out of its own `checks`, or it sees
false reds. Jobs are read only for a run that failed, a run re-run, and
the other runs of the same commit, workflow and event. A job can fail
in a run that is then cancelled, which leaves the run cancelled rather
than failed: that failure is read only when another run of the same
commit, workflow and event is. GitHub lists at most 1,000 runs for one
search, so when 1,000 come back, the check fails rather than read part
of them.

`content-gated` is for a repository whose daily slot runs
`divbast-publish-decision -content-gated`, and so can succeed while it
leaves an older commit published, because nothing in the image moved. Set,
it runs `divbast-stall slots -content-gated`, under which a successful slot
is never lost once the image is published. One that failed, was cancelled
or ended any other way still is, as is a day with none, and with nothing
published yet every slot run publishes, so one that succeeded and left
nothing published is lost too. Unset, every check runs as it always has.

`slot-job` is for a slot workflow that publishes more than one image, one
job each. A run in which one image's build failed ends red as a whole,
though the other image's publish job succeeded; read as a whole, that run
would count as a lost slot for both. With `slot-job` naming the image's
own job as the run lists it, such as `publish (baikal)` for a matrix job
named `publish (${{ matrix.app }})`, only that job's conclusion counts.
GitHub decides a job's `if:` before it expands the job's matrix, so a run
in which it skipped or cancelled the matrix, its lint red say, lists the
job once, by its unexpanded name, which stands for every name it expands
to: that job did not succeed. So give a matrix publish job a `name:`
that holds its matrix expression, as that one does: a matrix job with
no `name:` is listed by its bare id when skipped that way, as `publish`
alone, which stands for no other name. A run that never started, and so
has no jobs, counts as the run ended. Only a run of a commit ahead of
the published one has its jobs read, and one whose jobs include neither
the name nor an unexpanded name standing for it fails the check, as does
`slot-job` without `content-gated`, the one slot check that reads a
conclusion.

The calling job grants `contents: read`, `pull-requests: read`,
`actions: read`, `checks: read`, `statuses: read`, `packages: read` and
`issues: read`.

### `merge-queue.yml`

Marks a pull request with a failing commit status when it fails in the
merge queue. GitHub drops such a pull request and keeps no record of it
that Renovate can read, so Renovate would queue it again unchanged. The
status, context `merge-queue` and description `Failed in the merge queue`,
links to the failed run and makes the pull request red to Renovate, which
leaves it alone until its head commit changes. A new head commit clears
the mark, as any new commit does. When main itself was broken, tick
"rebase all open PRs" on the Dependency Dashboard, which gives every open
pull request a new head.

It takes no inputs and no secrets. It reads the pull request number from
the merge group's head ref, `gh-readonly-queue/<base>/pr-<N>-<sha>`, and
sets the status on that pull request's head commit. It fails, marking
nothing, when run on any event but `merge_group` or when the ref has no
pull request number.

Copy this job into the caller's CI workflow, which has `merge_group:` among
its triggers and a `required` job. It marks only when `required` failed. A
cancelled run usually ends that way too, since `required` runs always and
fails on a cancelled job, so cancelling a merge queue run by hand marks its
pull request:

```yaml
  merge-queue:
    needs: [required]
    if: always() && github.event_name == 'merge_group' && needs.required.result == 'failure'
    uses: divbast/ci/.github/workflows/merge-queue.yml@<commit> # vX.Y.Z
    permissions:
      statuses: write
      pull-requests: read
```

## Verified inputs

Every image a Containerfile builds from is pinned, and every one whose
publisher signs it is verified as theirs, before `app-check.yml` builds
anything. Its lint job also verifies each Containerfile a caller lists
in `verify-containerfiles`, before the lint runs any of their images.
`divbast-verify-images` reads each image a `FROM`, a `COPY --from=` or a
`RUN --mount from=` takes, a `FROM`'s build argument resolved to its
default, and the frontend a `# syntax=` directive names, which BuildKit
runs as the build itself:

```dockerfile
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:<digest>
FROM ${RUNTIME_IMAGE}
COPY --from=ghcr.io/divbast/frankenphp:librespeed@sha256:<digest> --chmod=0755 /frankenphp /usr/local/bin/frankenphp
```

Each must be `<name>:<tag>@sha256:<digest>`, written out in full, so that
Renovate can follow the tag and move the digest. A `COPY --from=` or a
`RUN --mount from=` that names `divbast-ci`, written exactly so, takes
ci's checkout, the named build context every build ci runs passes
([apt-locked](#apt-locked)), and no image; a `FROM` that names it is
refused. A tag with no digest, a
`COPY --from=` built from a variable, or a `FROM` built from a build
argument with no default before the first `FROM`, or from one whose
default names another, fails the build. A registry host is read as the
registry serves it, so `GHCR.IO:443/divbast/frankenphp` is verified as
`ghcr.io/divbast/frankenphp`. Then
each image in its table is verified:

| Image | Verified by |
|---|---|
| `ghcr.io/divbast/frankenphp` | Its attestation, by divbast/frankenphp's build workflow from main, named once: `gh attestation verify oci://ghcr.io/divbast/frankenphp@sha256:<digest> --repo divbast/frankenphp --signer-workflow divbast/frankenphp/.github/workflows/build.yml@refs/heads/main --source-ref refs/heads/main` |
| `ghcr.io/divbast/unrar`, `ghcr.io/divbast/ffmpeg`, `ghcr.io/divbast/mediainfo`, `ghcr.io/divbast/libvips`, `ghcr.io/divbast/poppler`, `ghcr.io/divbast/resvg` | Its attestation, by divbast/native-tools' build workflow from main, once per digest: `gh attestation verify oci://ghcr.io/divbast/<package>@sha256:<digest> --repo divbast/native-tools --signer-workflow divbast/native-tools/.github/workflows/build.yml@refs/heads/main --source-ref refs/heads/main` |
| `ghcr.io/divbast/chromium` | Its attestation, by ci's app-publish.yml for divbast/chromium-oci-image, from main, once per digest: `gh attestation verify oci://ghcr.io/divbast/chromium@sha256:<digest> --repo divbast/chromium-oci-image --signer-workflow divbast/ci/.github/workflows/app-publish.yml --source-ref refs/heads/main` |
| `ghcr.io/divbast/postgres` | The same, for divbast/postgres-oci-image |
| `gcr.io/distroless/*` | Its keyless signature, by the distroless project: `cosign verify gcr.io/distroless/<image>@sha256:<digest> --certificate-identity keyless@distroless.iam.gserviceaccount.com --certificate-oidc-issuer https://accounts.google.com` |
| `dhi.io/*` | Its signature, by Docker's key: `cosign verify --key dhi-2.pub --experimental-oci11 dhi.io/<image>:<tag>@sha256:<digest>`. `dhi-2.pub` is the copy of Docker's key that ci commits and embeds, never fetched, and dhi.io answers nothing without a login: `DHI_USERNAME` and `DHI_TOKEN`, a Docker ID and its personal access token with "Public Repo Read-only", written for dhi.io alone to the command's temporary Docker configuration, and only when a `dhi.io` image is named |

A registry now and then fails for a moment, so a `cosign verify` that
exits other than 0, for any reason, is run again, up to 3 times in all, 5
seconds apart, with a line in the log for each failed try. An image passes only when
cosign itself exits 0.

So only a FrankenPHP binary that divbast/frankenphp's build made from its
main branch, only an unrar, ffmpeg, mediainfo, libvips, poppler or resvg
that divbast/native-tools' build made from its main branch, only a
chromium or postgres that ci's app-publish.yml built for
divbast/chromium-oci-image or divbast/postgres-oci-image from its main
branch, only a distroless base the distroless
project signed, and only a Docker Hardened Image Docker signed, is built
into an app. A divbast image the table does not name is refused, and an
image in it may stand only in a `FROM`, a `COPY --from=` or the default
of a build argument a `FROM` uses: named anywhere else, a `LABEL` or a
`RUN` among them, it is a way in no verification sees. Any other image,
such as `golang` or `debian`, passes once it is pinned: its
publisher signs it against no fixed identity, so the digest Renovate
moves is what holds it.

A local `just build` verifies nothing. It builds from whatever digests
the Containerfile names. To check a Containerfile by hand, with gh
2.102.0 or newer logged in and cosign from `mise.toml`, and, for a
`dhi.io` image, `DHI_USERNAME` and `DHI_TOKEN` in the environment:

```sh
just ci-tools && .ci/bin/divbast-verify-images
```

## Attestations

### Published images

`app-publish.yml` signs each image's attestation itself, for the app's
repository and its main branch, and moves the image's version tag and
`:latest` only once that attestation verifies. To verify an image:

```sh
gh attestation verify oci://ghcr.io/divbast/librespeed:latest \
    --repo divbast/librespeed-oci-image \
    --signer-workflow divbast/ci/.github/workflows/app-publish.yml \
    --source-ref refs/heads/main
```

`--repo` and `--source-ref` say the image was built from the app's main
branch, and `--signer-workflow` that ci's publish workflow signed it. It
names no `@ref`, because each app calls that workflow at whichever ci
commit it pins, and gh then accepts it at any ref.

Use gh 2.102.0 or newer. Older versions compare `--signer-workflow` with
only the start of the signer's identity, and `--source-ref` without regard
to case. When gh reports that the token was denied for a public image, it
is sending a stale registry login from Docker's configuration: run it with
`DOCKER_CONFIG` pointing at an empty directory.

## Tools

Each command is a thin `main` over an `internal/` package, prints plain
text, and documents its usage and exit codes in its package comment
(`go doc ./cmd/<tool>`). Exit code 0 is success, 1 a refusal or a
failure, and 2 a wrong command line. Four tools also exit 2 when they
could not get far enough to answer at all: `divbast-stall` when its
environment is wrong or GitHub or the registry could not say,
`divbast-renovate-retry` when its environment is not set,
`divbast-token-leak` when the archive cannot be read, holds no files, or
`GITHUB_TOKEN` is wrong, and `divbast-testcount` when stdin cannot be
read, is not go test -json's, or is empty. `divbast-token-leak` exits 2,
too, when it cannot write that the archive is clean, since its 1 means
the token was found. `divbast-apt-lock`, whose 1 means `-check` found the
lock is not `apt.toml`'s, exits 2 for any failure to write the lock.

| Command | What | 0 | 1 |
|---|---|---|---|
| `divbast-pin [-dir DIR] [-expect SHA]` | Prints the one commit the workflows pin ci at | One commit, and it is `SHA` when given | None, more than one, not `SHA`, or unreadable |
| `divbast-published-revision IMAGE` | Prints the commit a published image was built from | Printed, or nothing published yet | Private, or unreadable |
| `divbast-publish-decision -event E -built SHA -published SHA [-content-change TEXT] [-content-gated]` | Decides whether a run publishes | Decided, publish or skip | Refused: an event that does not publish, a `-built` or `-published` that is not a full commit SHA, a published commit not on main, a built commit that diverged, or git failed |
| `divbast-scan -layout DIR -report F -published IMAGE -baseline F -sarif F [-containerfile F] [-vex F]... [-cache DIR]` | Fails on a HIGH or CRITICAL finding the published `IMAGE`, on ghcr.io, lacks, scanning with Grype an image that says `ID=dhi` and with Trivy any other, applying Docker's verified VEX document for the Containerfile's final stage's base when it is a `dhi.io` image | Nothing new; or advisory because `IMAGE` is not published yet, with no such package or no such tag in a public one, or is private, or, outside GitHub Actions, the registry refused it | A new finding; a Containerfile unreadable or naming an image unpinned; the final stage's `dhi.io` base's VEX document not fetched, not verified at main nor at any of the last 20 commits that changed it, or not that image's; a report, of the build or of `IMAGE`, that recognised no operating system or saw no OS package; a layout that is not one linux image, or whose os-release cannot be read; for an `ID=dhi` image, Grype's database not updated, no probe for its release or the probe unanswered from DHI's namespace, a report under another model, or the two reports from different databases; `IMAGE` unreadable, or refused though public for any reason but a missing tag; GitHub not answering or refusing the token; or the scan failed |
| `divbast-token-leak ARCHIVE` | Fails when an image archive holds `GITHUB_TOKEN` | Clean | Found (2: unreadable or empty archive, no token, or the verdict not written) |
| `go test -json ... \| divbast-testcount` | Fails a go test run in which no test ran, or one skipped; prints each test's output and a count | Every package built and passed with a test of its own passing, and no test failed or skipped | A test failed or skipped; a package failed, did not build, never finished, or ran no test that passed; or a write failed (2: stdin unreadable, not go test -json's, or empty) |
| `divbast-stall open\|stuck\|renovate\|slots\|lookups\|flaky`, `divbast-stall slots [-content-gated]` | Fails when updates have stopped flowing | Nothing stalled | Stalled (2: GitHub or the registry could not say) |
| `divbast-verify-images [-containerfile FILE]` | Refuses a Containerfile that builds from an image not pinned by digest, or from one in its table (FrankenPHP, native-tools' unrar, ffmpeg, mediainfo, libvips, poppler and resvg, the chromium and postgres images, distroless, `dhi.io`) its publisher did not sign | Every image pinned, and each in the table verified | An image unpinned, or named where it may not be; an unlisted divbast image, or FrankenPHP's named twice; gh too old; a `dhi.io` image with no `DHI_USERNAME` and `DHI_TOKEN`; or a verification failed |
| `divbast-generated-check [-C DIR]` | Reads `renovate.json` in `DIR`, and refuses an `ARG NAME=` that a customManager's `autoReplaceStringTemplate` writes empty and that is still empty in a file the manager rewrites, such as `ARG CALIBRE_WEB_SHA256 is empty: the post-upgrade command "go run ./cmd/divbast-pins" did not finish; read Renovate's artifact comment on the PR`, naming the commands of the packageRules whose `postUpgradeTasks` `fileFilters` cover the file; and a file those `fileFilters` cover whose comment lines say `Generated by` and that holds nothing else. Without a `renovate.json` there is nothing to check | Every such value filled in | A value empty, or a file or `renovate.json` unreadable, or a pattern in it not one |
| `divbast-renovate-retry` | On a scheduled run (`GITHUB_EVENT_NAME=schedule`), for each open pull request by `divbast-renovate[bot]` in `GH_REPO` whose head commit failed, by Renovate's "Artifact update problem" comment made or edited at or after the commit, or the comment beside a failed `renovate/artifacts` status; or, with no check run unfinished, by a check run, the newest of its name, or its `merge-queue` status; no person having made or changed that commit; and with fewer than 3 of its own comments made in the last 7 days (hidden marker `<!-- divbast-renovate-retry -->`), counting only comments by `divbast-renovate[bot]`: comments what failed and the attempt, then ticks the rebase checkbox; with `GH_TOKEN`, and `GITHUB_API_URL` if set. A server error or no answer is asked again after 10 s and 30 s. Any other event does nothing | Done, or nothing to do | GitHub failed a request 3 times, or refused one (2: a wrong command line, or the environment unset) |
| `divbast-apt-lock [-C DIR] [-check]` | Writes `apt.lock.json` from `apt.toml` in `DIR`: for each stage and for amd64 and arm64, every Debian package the stage installs or downloads from DHI's index, at its exact build and with its `.deb`'s sha256, resolved by apt in an amd64 container of the stage's image through the Docker daemon at `DOCKER_HOST`, pulling with `DHI_USERNAME` and `DHI_TOKEN`, each read instead from the file `DHI_USERNAME_FILE` or `DHI_TOKEN_FILE` names, less one trailing newline, when that is set; a repository runs `go -C .ci run ./cmd/divbast-apt-lock -C ..`. Each root's dependencies on exactly one version, `(= v)`, join the roots at that version, and theirs in turn, unless the image has that build already, so a `-dev` package pinned to its build brings its library at the same build, with nothing listed by hand; they are locked like any other package. A package in `packages` or `nodeps` written with no version, as `name=`, takes the newest one the amd64 and arm64 indexes both have, which is written into `apt.toml` with the lock and changes nothing else there, so an update that renames a package can leave its version empty. An install stage fails when apt would downgrade a package its image has, which the stage's `apt-get install -y` would refuse, naming the stage, the architecture, the package, the image's build and the root. `-check` uses no network, and also fails unless the Containerfile in `DIR` (or the path in `DIR` that `apt.toml`'s optional top-level `containerfile` key names) pins every image `apt.toml` pins, each stage's `image`, `status_image` and `overlay.image`, as the exact same reference in a `FROM` line or an `ARG` default | Written, or with `-check` the lock is `apt.toml`'s and the Containerfile pins its images | With `-check`: a file unreadable, `apt.toml` not valid, a package in it with no version, the lock not in the generator's layout or not written for `apt.toml` as it is, or an image of `apt.toml` in no `FROM` line or `ARG` default of the Containerfile (2: a wrong command line; or, writing: `apt.toml` or an overlay script unreadable, `apt.toml` not valid, `DHI_USERNAME` or `DHI_TOKEN` unset, a `_FILE` naming a file unreadable or empty, Docker, a pull or DHI's index failed after 3 attempts, a package with no version has none that both architectures share, apt cannot install a stage's packages, an install stage would downgrade a package its image has, or the lock or `apt.toml` not written) |
| `divbast-pins [-C DIR] [-check]` | Writes an image's Python project from `python/sources.toml` and the Containerfile's DHI Python in `DIR`: `pyproject.toml`, with upstream's requirements at the commit the Containerfile builds, less `leave_out`, plus `extra`, each `[[ranged]]` package in the one range its `url`'s file asks, and what each `[[tagged]]` package's `pyproject.toml` requires, at the commit its `commit_arg` names in `repository`, its version (`version_arg`) refused outside the range its `range_url`'s file asks; the build group its source releases' `[build-system]` ask for, and `drop` as overrides; `uv.lock`, which uv resolves from it, keeping every locked version it allows and locking again until the build group settles; `ty.toml`'s `python-version`, when there is one; with `build/licences.json`, that table, the Containerfile's `LICENSES` label and, with `[licences] frozen`, `sbom/frozen.json`; and with `python/renovate-bounds.json`, the Renovate caps the locked packages' `Requires-Dist` put on `pyproject.toml`'s, with each tagged package's repository tags held to its range and its `[build-system]`'s `==` pins as the group `build-<name>`. A `[[checksum]]` entry fills an empty checksum ARG with the sha256 of the file at its `url`, downloaded in full, and holds a set one to it; with `sums`, the https URL of the publisher's own checksum file for that one file (a list of several, such as a `SHA256SUMS`, would give its first line's digest), it uses the sha256 or sha512 that small file gives instead, and never downloads the file itself. `vendored` lists requirements of releases that replace copies of packages the app carries itself, as the dependency group `vendored`; `alone` names packages built from source whose `[build-system]` pins a backend with `==`, each in a group `build-<name>`; `wheels`, even empty, selects the `PYTHON_FROM_SOURCE` model, so the Containerfile must hold `ARG PYTHON_FROM_SOURCE=` and the listed packages take their compiled wheels; `[image_pair]` names the ARGs of both versions of a paired image, for `ARG IMAGE_PAIR`; and `ruff.toml`'s `target-version` is set to the Containerfile's Python, as `ty.toml`'s is. uv and its Python come from `PATH`. A repository runs `go -C .ci run ./cmd/divbast-pins -C ..`, or `-C ../layers/python` for the template's layer. `-check` writes nothing: it prints a diff of each stale file and has uv check `uv.lock` offline | Written, or with `-check` every file current | With `-check`, a file stale; or `python/sources.toml` not valid, a fetch, uv or a resolve failed, or a file unreadable or not written (2: a wrong command line) |
| `divbast-shard-lock [-C DIR] [-check]` | Writes `shard.lock` in `DIR` from upstream's at the commit the Containerfile there pins, each Crystal library held to the commit its version's tag points to ([divbast-shard-lock](#divbast-shard-lock)). `-check` uses no network and writes nothing | Written, or with `-check` written for the Containerfile's commit and every library held to a commit | A tag moved since `shard.lock` was written, or missing; a line of upstream's lock, of `shard.lock` or of the Containerfile it does not understand; a file not fetched, read or written; or with `-check`, `shard.lock` written for another commit, or a library held to none |
| `python3 -I check-licences.py --table F --site DIR --added DIR --root DIR [--sbom F]... --expect LABEL` | Not a command: the build-time check an image's libcheck stage copies from ci and runs, which holds the Containerfile's `LICENSES` label to what the image ships ([check-licences.py](#check-licencespy)) | The label names exactly what the image ships | A Python package, licence name or copyright file the table does not know or no longer needs, the table's `other` list not exactly what it should be, or the label not the one to set (2: a wrong command line) |
| `divbast-seccomp-default [-C DIR] [-check]` | Writes ci's copy of Docker's default seccomp profile, `contract/seccomp/docker-default.json`, from the moby/profiles commit `contract.DockerDefaultSeccompCommit` pins, byte for byte, and its sha256 into `contract.DockerDefaultSeccompSHA256`; Renovate runs it when it moves the pin | Written, or with `-check` the copy and the sum already the pinned file's | Not fetched; the copy or the sum not written or read, or the sum not in `contract/seccomp.go` once; or with `-check` the copy or the sum not the pinned file's |
| `divbast-ci-checkout [-C DIR]` | Checks ci out into `.ci` at the one commit the workflows pin, for Renovate's postUpgradeTasks, where just is not installed. It imports nothing from ci, so it builds before `.ci` exists, and is the one command that is not a thin `main` over `internal/`: a repository that runs it keeps a byte-for-byte copy, which `ci-checkout-copy` checks | `.ci` at the pinned commit | The workflows do not pin one full commit SHA; `.ci` not a directory, not a git repository of its own, or holding changes of its own; git failed or did not finish in 5 minutes; or `.ci` not at the pinned commit after the checkout |
| `divbast-release -sha SHA [-dry-run]` | Releases a commit on main as the next vX.Y.Z, unless nothing a caller uses changed since the last release | Released, already released, nothing a caller uses changed, left to a later merge's run or held by its release, or the dry run printed | Refused: not a commit, not on origin's main with something to release, a release tag the clone lacks, or the version's tag taken; the release made on a tag at another commit; or git or gh failed |

### apt-locked

`share/apt-lock/apt-locked`, a POSIX sh script, is the one way a
Containerfile stage installs or downloads the Debian packages
`apt.lock.json` locks for it. Every build ci runs is given ci's checkout
as the named build context `divbast-ci`, so a stage takes it, and the
lock, as

```dockerfile
FROM dhi.io/python:3.13.18-debian13-dev@sha256:4faac7ac990d828d0903e3045b8b4a76acc8823d8484f6c086ae6e4cb061ed77 AS toolchain
ARG TARGETARCH
# divbast-ci is the named build context ci's builds pass, which hadolint cannot know
# hadolint ignore=DL3022
COPY --from=divbast-ci share/apt-lock/apt-locked /usr/local/bin/
COPY apt.lock.json /tmp/
RUN rm /etc/apt/sources.list.d/debian.sources \
    && apt-locked install toolchain \
    && rm -rf /var/lib/apt/lists/*
```

hadolint takes `divbast-ci` for a stage the Containerfile never defines
(DL3022), so the ignore stands on the line above that one `COPY`, and
nowhere else. The script and `/tmp/apt.lock.json` stay in the stage:
use it in build stages, or remove both before a final stage ships them.

`apt-locked install <stage>` runs apt-get update, then fails unless
installing the stage's list for `TARGETARCH` would install exactly
those builds and remove nothing, installs them, and fails if apt would
still install anything after. `apt-locked download <stage> <dir>`
downloads the list into `<dir>` and fails unless the `.deb` files there
are exactly the ones whose sha256 the lock names. It runs no
simulation: a download stage's list was resolved against its
`status_image`, not the image the stage runs in (`status_image` is
required for a download stage, and `divbast-apt-lock` refuses a download
stage without it), and `apt-get download`
fetches exactly what it is given, so the files' sha256s are the check;
the stage's own `apt-get check` against the runtime stays the stage's.

A stage's lock entry records the hash of its inputs: its `apt.toml`
table, the index, its parent's inputs and, for a stage with an
`overlay`, the content of the overlay's `script`, so editing the script
makes `-check` fail until the lock is regenerated. The script's content
joined the inputs after the lock itself: a lock written before then for
an overlay stage (chromium's, today) fails `-check` once, and its
repository regenerates it with `go -C .ci run ./cmd/divbast-apt-lock -C ..`
in the pull request that moves its ci pin; a lock with no overlay stage
keeps its inputs.

`apt.toml`'s `nodeps`, packages fetched without their Depends, belong to
download stages alone, and `divbast-apt-lock` refuses them on an install
stage, where apt would install their Depends: a stage that needs one
such file gets a download stage of its own. A build the lock names
that DHI no longer serves fails the step with
`apt.lock.json names <package>=<version> for <stage>/<arch>, which DHI no longer serves; the daily index refresh regenerates the lock`.
It exits 1 on any failure and 2 on a wrong command line, and leaves
apt's lists for the stage to remove.

### prune and libcheck

`share/closure/prune` and `share/closure/libcheck`, two bash scripts, are
for an image that copies packages onto a runtime with no package manager.
`prune` ships only the packages the image uses, and `libcheck` fails the
build, and not a user's start, when a library is missing from what is
left. A stage takes both from the `divbast-ci` build context, as it does
`apt-locked`:

```dockerfile
FROM closure AS prune
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
COPY --from=runtime / /check/
# divbast-ci is the named build context ci's builds pass, which hadolint cannot know
# hadolint ignore=DL3022
COPY --from=divbast-ci share/closure/prune share/closure/libcheck /usr/local/bin/
RUN cp -a /out/. /check/; \
    prune /check /out /lists -x /usr/lib/app/unused-plugin.so app app-data; \
    rm -rf /check

FROM prune AS libcheck
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
COPY --from=runtime / /check/
RUN cp -a /out/. /check/; \
    libcheck /check /out; \
    rm -rf /check
```

In both, `/out` is what the image adds, and `/check` the image's whole
tree, the runtime with `/out` copied over it, in which the runtime's own
loader traces each ELF file. The stage makes that tree, runs as root, and
has bash, binutils and diffutils, on the runtime's architecture and C
library.

`prune CHECK OUT LISTS [-x FILE]... PACKAGE...` keeps each `PACKAGE`, and
every package that ships a library a kept file loads, and deletes the
rest from `OUT`, with their `status.d` entries. `LISTS/<name>` holds the
paths of each package's files, one a line. The loader sees no library
that a program opens only at run time, with `dlopen`, and no data file, so
name the packages of those. `-x` deletes one file of a kept package, and
follows none of its libraries. A library that no package ships or the
loader cannot find, and a name in the command that fits no package, fail
the run, with nothing deleted.

`libcheck CHECK OUT` fails when an ELF file in `OUT` needs a library the
loader cannot find, when `OUT` has no ELF file that needs one, since
nothing was then checked, and when a file or directory in `CHECK` is
setuid or setgid. It leaves `CHECK` as it was, for checks of the image's
own.

Both exit 1 on a failure and 2 on a wrong command line.

### check-licences.py

`share/pins/check-licences.py` is the build-time half of the licences
`divbast-pins` writes: it holds the Containerfile's `LICENSES` label to
what the image ships, before the image takes it. An image's libcheck
stage copies it from the `divbast-ci` build context, beside the
repository's `build/licences.json`, and runs it with the toolchain's
Python, 3.15 or later, under `-I`:

```dockerfile
# divbast-ci is the named build context ci's builds pass, which hadolint cannot know
# hadolint ignore=DL3022
COPY --from=divbast-ci share/pins/check-licences.py /tmp/licences/
COPY build/licences.json /tmp/licences/
RUN python3 -I /tmp/licences/check-licences.py --table /tmp/licences/licences.json \
    --site <site-packages> --added <status.d> --root / --expect "${LICENSES}"
```

| Flag | What |
|---|---|
| `--table F` | `build/licences.json` |
| `--site DIR` | The venv's `site-packages`: each package's `License-Expression`, or its `python` entry, and the crates of each CycloneDX SBOM in its dist-info |
| `--added DIR` | The `status.d` entries of the DHI packages the image adds: each one's `/usr/share/doc/<package>/copyright` under `--root` |
| `--root DIR` | The image's tree |
| `--sbom F` | A CycloneDX SBOM the image carries, whose components' licences go to `other`; repeatable |
| `--arch ARCH` | The image's Debian architecture, as `dpkg --print-architecture` gives it. A `copyright` entry with another `arch` is not named as one the image no longer ships. Without it, every entry is held to the image |
| `--expect LABEL` | The label the Containerfile gives |

`build/licences.json` is one JSON object:

| Key | What |
|---|---|
| `own` | Names to SPDX expressions the image ships beside what it reads: `this repository`, which leads the label, and the rest, such as the upstream app |
| `python` | A package that declares no `License-Expression`, by its normalised name: `metadata`, what its metadata said when its licence files were read, and `spdx`, what they say. `divbast-pins` takes an entry out once its package declares one, or is gone |
| `debian` | A `License:` value of a machine-readable copyright file to its SPDX expression |
| `copyright` | A package whose copyright file is not machine-readable: its `sha256` and `spdx`, and, for one only some architectures ship, its `arch` |
| `sbom` | A licence name an SBOM gives without an SPDX id to its SPDX expression |
| `other` | The terms of everything the image ships beside its Python packages and their crates, in the label's order; the check prints the list to set |
| `frozen` | With `[licences] frozen` in `python/sources.toml`: the frozen packages' entries, as `python`'s, which `divbast-pins` reads |

A key of the repository's own hook is the hook's to read. A repository
whose image ships more, such as packages bundled outside Python, puts a
hook, `build/licences_local.py`, beside the script, in the same `COPY`.
The script loads it by its path, since `-I` leaves the script's directory
off `sys.path`, and calls:

- `arguments(parser: argparse.ArgumentParser) -> None`, to add its flags;
- `gather(check: Check, args: argparse.Namespace) -> None`, after the
  Python packages, the DHI packages and each `--sbom`, to add what else
  the image ships with `check.add(expression, what, other=True)`, or a
  failure to `check.errors`, read from `check.table`;
- optionally `claims(package: str) -> bool`, true for a DHI package it
  reads itself instead of by its copyright file.

Every failure is printed, one line each, and the script exits 1 if there
was any; 2 is a wrong command line.

### divbast-shard-lock

Upstream's `shard.lock` names each Crystal library by version, and `shards
install` takes whatever that version's tag points to and runs its
`postinstall`. `divbast-shard-lock` writes the repository's own
`shard.lock` from it: the same libraries in the same order, each version
followed by its tag's commit, as `1.6.0+git.commit.<commit>`, the form
shards has for one. The image's build copies that file over upstream's and
runs `shards install --production --frozen`.

The Containerfile names upstream's GitHub repository in a comment, with
the `ARG` that pins its commit on the next line:

```dockerfile
# divbast-shard-lock: iv-org/invidious
ARG INVIDIOUS_COMMIT=<commit>
```

`go -C .ci run ./cmd/divbast-shard-lock -C ..` writes the file, the first
time too. Its first line says which commit it was written for. It has no
room for an SPDX header, which the next run would drop, so
`shard.lock.license` beside it carries one.

A library whose version has not changed must still be at the commit
`shard.lock` holds it to. If its tag now points to another, the command
fails, names the library and both commits, and writes nothing. Once a
person has looked at the new commit, deleting the library's entry from
`shard.lock` and running the command again accepts it. A library that is
not on GitHub, or a line the command does not know, fails it too. It takes
GitHub's libraries alone because Shards would follow a branch named like
the locked commit, and GitHub refuses such branch names.

The repository's `lint` recipe checks the file, with no network:

```just
    go -C .ci run ./cmd/divbast-shard-lock -C .. -check
```

In `renovate.json`, the packageRule for the update of the commit checks ci
out and runs the command, both of which `renovate.yml` allows:

```json
"postUpgradeTasks": {
  "commands": ["go run ./cmd/divbast-ci-checkout", "go -C .ci run ./cmd/divbast-shard-lock -C .."],
  "fileFilters": ["shard.lock"],
  "executionMode": "branch",
  "installTools": { "golang": {} }
}
```

## Shared configuration

Each lives here once and reaches a repository through `.ci`, so it moves
with the pin:

- `go/golangci.yml`: the one golangci-lint configuration, which `go-lint`
  passes with `-c`.
- `.shellcheckrc`: the one ShellCheck configuration, which `shell-lint`
  passes with `--rcfile`. ShellCheck would read a `.shellcheckrc` at a
  repository's root instead, so `shell-lint` refuses a repository that
  has one, rather than lint under two configurations.
- `.github/actionlint.yaml`: the ubuntu-26.04 runner labels, and an
  ignore for each name GitHub documents that actionlint 1.7.12 does not
  know yet, scoped to that name.
- `.github/pinact.yaml`: pinact's, with no rule that leaves an action
  unchecked, which the actions recipes pass as both the project's and the
  global configuration, so that neither a repository's own `.pinact.yaml`
  nor a user's is read.
- `share/betterleaks/pisati.toml`: betterleaks' default rules and one
  more, for Pisati's API tokens (`pisati_` and 43 base64url characters),
  with no allowlist. Pisati's `secrets` recipe passes it with `--config`,
  so a token in its history fails the gate as any other secret does.

A tool's configuration lives here when its findings should be the same
in every repository: ShellCheck's, actionlint's, pinact's and
golangci-lint's, each passed explicitly, so that a repository's own copy
is never read. It stays with the repository when the tools really differ
between them: ruff, ty and PHPStan.

## Pinned build tools

Four tools the workflows run are not actions, so nothing pins them by
default. Each is fixed, and Renovate moves it through the org preset's
managers (`divbast/renovate-config`), which read these exact shapes:

- BuildKit: `driver-opts: image=moby/buildkit:vX.Y.Z@sha256:<digest>` on
  every `docker/setup-buildx-action` step, not the `buildx-stable-1` tag.
- The SBOM scanner: `--attest 'type=sbom,generator=docker/buildkit-syft-scanner:X.Y.Z@sha256:<digest>'`
  in `app-check.yml`, not the scanner buildx picks.
- mise: `MISE_VERSION` in each workflow's `env:`, under a
  `# renovate: datasource=github-releases depName=jdx/mise` line, and
  `version: ${{ env.MISE_VERSION }}` on every `jdx/mise-action` step.
- Renovate: `renovate-image: ghcr.io/renovatebot/renovate:X.Y.Z@sha256:<digest>`
  in `renovate.yml`. The input is `renovate-image` and not
  `renovate-version`, because the github-actions manager reads a digest
  from the first and takes the whole of the second, digest included, as the
  version. The action ignores `renovate-version` once the image has a tag.

`go test ./internal/workflows` fails when any of them floats.

## Working on ci

`just setup` installs the toolchain from `mise.toml`, and PHPStan from
`composer.lock` for the probe's PHP. `just ci` runs every gate: the lint
recipes above, PHPStan, ruff and ty over `share/pins` (`python-lint`),
and the tests. It needs `GITHUB_TOKEN` set (see
[Local GitHub token](#local-github-token)). The tests that build and run
containers run only when `ENGINE` is `docker` or `podman`, so
`ENGINE=docker just ci` runs them all. `self-ci.yml` runs them on amd64 and
arm64 under Docker and Podman, and calls `lint.yml` from the commit under
test. A merge to main that passes them is released, unless it changes
only ci's own files ([Releases](#releases)).

Two packages have slow tests, built only with the `slow` tag, which
neither `just ci` nor CI runs: they resolve and install with Docker and
DHI for real, so they need a Docker daemon logged in to `dhi.io`, with
`DHI_USERNAME` and `DHI_TOKEN` set, and several minutes.
`go test -tags slow -count=1 ./internal/aptlock/ ./share/apt-lock/`
runs them; each file's header says what its roots are and when to move
them.

The contract suite runs against four images. Two are the published
LibreSpeed and Baikal images `internal/testfixture` pins, Baikal's with
a volume and an admin password as its own suite gives it. The third is
the minimal fixture in `contract/testdata/minimal`, which the tests build from the
distroless runtime and the FrankenPHP binary the template copies: an app
with no bootstrap and no volume, and nothing in it the contract does not
need. The fourth is the Go fixture in `contract/testdata/minimal-go`, a
static stdlib server on static-debian13 with no PHP and no shell at all,
and a Go app probe of its own, `contract/internal/minimalgoprobe`. A
contract change that would fail any of those kinds of app fails here
first. The mutants under `contract/testdata/mutants` each break one thing
in the LibreSpeed image or the minimal fixture, and exactly the records
for that one thing must fail. The Go fixture's mutants are configurations
instead: an extra listener the configuration names, and the same one
unnamed; and with the fixture serving its health route on the app port
alone (`MINIMAL_ONE_PORT`), the route that fixture does not serve, and a
health port opened anyway.
Renovate's dockerfile manager moves the digests every one of those
Containerfiles pins, and `just lint` runs hadolint over them, and PHPStan
over the fixture's PHP and the mutants'. The contract package's
documentation says exactly what each check asserts.

The shell `app-publish.yml`'s publish job runs, from its gate and its
decision on, is pinned word for word in
`internal/workflows/testdata/app-publish-shell.golden.txt`, so a change to
it fails the tests with a diff until the file is rewritten on purpose:

```sh
go test ./internal/workflows -run TestPublishShellPinned -update
```

To see what the next release would be, from a clone with origin's tags:

```sh
just ci-tools && bin/divbast-release -sha "$(git rev-parse HEAD)" -dry-run
```

## Licence

BSD-2-Clause.
