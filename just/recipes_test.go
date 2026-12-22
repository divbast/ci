// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package just_test runs the shared recipes in common.just through ci's own
// justfile, which imports them as a caller's does, and reads app.just's
// through a justfile set up as an app's. Each test needs just and mise on
// PATH, as `just ci` has them, and skips, saying so, where they are not.
package just_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/divbast/ci/internal/verify"
)

// secret stands in for the part of a token after its prefix, which no
// refusal may print.
const secret = "Secret0123456789abcdefSECRET"

// refusal is the one line the token guard prints for a GITHUB_TOKEN of the
// given kind.
func refusal(kind string) string {
	return "GITHUB_TOKEN is " + kind + "; these recipes take a fine-grained personal access token (github_pat_)" +
		" or CI's job token (ghs_): see https://github.com/divbast/ci#local-github-token"
}

// needJustAndMise skips the test unless just and mise are both on PATH:
// just runs the recipes, and ci's justfile runs them through mise's shell.
// `just ci` runs the tests under mise, which puts both there; a bare go
// test from a shell without them would otherwise fail on every recipe.
func needJustAndMise(t *testing.T) {
	t.Helper()
	for _, program := range []string{"just", "mise"} {
		if _, err := exec.LookPath(program); err != nil {
			t.Skipf("%s is not on PATH: run these tests through `just ci`, which runs them with ci's toolchain", program)
		}
	}
}

// TestGitHubTokenGuard runs the guard every recipe that calls GitHub runs
// first, with each kind of GITHUB_TOKEN. It must pass a fine-grained
// personal access token or a job token in silence, and refuse anything
// else with one line naming its kind, never the token.
func TestGitHubTokenGuard(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	tests := []struct {
		name string
		env  []string
		kind string // empty for a token the guard accepts
	}{
		{name: "fine-grained", env: []string{"GITHUB_TOKEN=github_pat_" + secret}},
		{name: "job token", env: []string{"GITHUB_TOKEN=ghs_" + secret}},
		{name: "gh", env: []string{"GITHUB_TOKEN=gho_" + secret}, kind: "a gh/OAuth token (gho_)"},
		{name: "classic", env: []string{"GITHUB_TOKEN=ghp_" + secret}, kind: "a classic personal access token (ghp_)"},
		{name: "app user", env: []string{"GITHUB_TOKEN=ghu_" + secret}, kind: "a GitHub App user token (ghu_)"},
		{name: "refresh", env: []string{"GITHUB_TOKEN=ghr_" + secret}, kind: "a GitHub App refresh token (ghr_)"},
		{name: "unknown", env: []string{"GITHUB_TOKEN=" + secret}, kind: "not a GitHub token of any known kind"},
		{name: "prefix without its underscore", env: []string{"GITHUB_TOKEN=ghs" + secret}, kind: "not a GitHub token of any known kind"},
		{name: "empty", env: []string{"GITHUB_TOKEN="}, kind: "unset or empty"},
		{name: "unset", kind: "unset or empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, code := just(t, "_github-token", tt.env)
			if tt.kind == "" {
				if code != 0 || out != "" {
					t.Errorf("exit %d, printed %q; want 0 and nothing", code, out)
				}
				return
			}
			if code == 0 {
				t.Errorf("exit 0, want a refusal\n%s", out)
			}
			if want := refusal(tt.kind); !strings.HasPrefix(out, want+"\n") {
				t.Errorf("printed\n%s\nwant first the line %q", out, want)
			}
			if strings.Contains(out, secret) {
				t.Errorf("printed the token:\n%s", out)
			}
		})
	}
}

// TestGitHubRecipesRefuseWithoutAGuardedToken runs each recipe that calls
// GitHub with GITHUB_TOKEN unset, empty, and gh's own token, while GH_TOKEN
// is set and a gh on PATH would hand out a token. Each must refuse, say
// where to read about the token, and never run gh.
func TestGitHubRecipesRefuseWithoutAGuardedToken(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	for _, recipe := range []string{"actions-check", "actions-pin", "actions-update", "workflow-audit"} {
		for _, token := range []struct {
			name, kind string
			env        []string
		}{
			{name: "unset", kind: "unset or empty"},
			{name: "empty", kind: "unset or empty", env: []string{"GITHUB_TOKEN="}},
			{name: "gh", kind: "a gh/OAuth token (gho_)", env: []string{"GITHUB_TOKEN=gho_" + secret}},
		} {
			t.Run(recipe+"/"+token.name, func(t *testing.T) {
				t.Parallel()
				out, code := just(t, recipe, token.env)
				if code == 0 {
					t.Errorf("just %s: exit 0, want a refusal\n%s", recipe, out)
				}
				if want := refusal(token.kind); !strings.Contains(out, want+"\n") {
					t.Errorf("just %s printed\n%s\nwant the line %q", recipe, out, want)
				}
				if strings.Contains(out, "gh ran") {
					t.Errorf("just %s ran gh:\n%s", recipe, out)
				}
			})
		}
	}
}

// TestAcceptancePipesThroughTestcount checks app.just's acceptance recipe
// in a justfile set up as an app's. go test exits 0 when every test
// skipped, so the recipe must pipe go test -json into divbast-testcount,
// which fails such a run, as the pipeline's last command; and it builds
// ci's tools first, every time, as scan does (backlog CI-2): a tool left
// in .ci/bin by an older checkout of ci would otherwise judge the run,
// and go build's cache makes a build with nothing to do cost nothing.
//
// The tool sees only the events go test printed before it stopped. A go
// test killed between packages leaves a stream that passes, and only its
// own exit status says otherwise, so the recipe must keep that status
// under a caller's shell that sets no pipefail.
func TestAcceptancePipesThroughTestcount(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("commands", func(t *testing.T) {
		t.Parallel()
		app := appJustfile(t, ci, `["mise", "exec", "--", "bash", "-euo", "pipefail", "-c"]`)
		// G204 objects to a subprocess whose arguments are variables. They
		// are this test's own: the justfile it wrote and a recipe it names.
		cmd := exec.CommandContext(t.Context(), "just", "--justfile", app, "--dry-run", "acceptance") //nolint:gosec // G204: the arguments are this test's own
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("just --dry-run acceptance: %v\n%s", err, out)
		}
		commands := strings.Split(strings.TrimSpace(string(out)), "\n")

		build := regexp.MustCompile(`^go -C '\.ci' build -o '/\S+/\.ci/bin/' \./cmd/\.{3}$`)
		pipe := "set -o pipefail; ENGINE=docker IMAGE=localhost/app:dev go test -json -count=1 -timeout 90m ./test/acceptance/... | .ci/bin/divbast-testcount"
		if len(commands) != 2 || !build.MatchString(commands[0]) || commands[1] != pipe {
			t.Errorf("acceptance runs\n%s\nwant a line matching\n%s\nthen\n%s", out, build, pipe)
		}
	})

	// The real tool, which passes the stream the stub go prints below
	tool := filepath.Join(t.TempDir(), "divbast-testcount")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", tool, "./cmd/divbast-testcount") //nolint:gosec // G204: the arguments are this test's own
	build.Dir = ci
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	for _, tt := range []struct {
		name, shell string
	}{
		{name: "pipefail shell", shell: `["bash", "-euo", "pipefail", "-c"]`},
		{name: "plain bash", shell: `["bash", "-c"]`},
	} {
		for _, goExit := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s/go test exits %d", tt.name, goExit), func(t *testing.T) {
				t.Parallel()
				app := appJustfile(t, ci, tt.shell)
				dir := filepath.Dir(app)
				if err := os.MkdirAll(filepath.Join(dir, ".ci", "bin"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tool, filepath.Join(dir, ".ci", "bin", "divbast-testcount")); err != nil {
					t.Fatal(err)
				}
				// A go that builds nothing, since the tool above is in
				// place, and as go test prints a stream divbast-testcount
				// passes, then exits as the case says
				stub := t.TempDir()
				goScript := "#!/bin/sh\n[ \"$1\" = -C ] && exit 0\ncat <<'EOF'\n" +
					`{"Action":"start","Package":"example.com/app/test/acceptance"}` + "\n" +
					`{"Action":"run","Package":"example.com/app/test/acceptance","Test":"TestServes"}` + "\n" +
					`{"Action":"pass","Package":"example.com/app/test/acceptance","Test":"TestServes"}` + "\n" +
					`{"Action":"pass","Package":"example.com/app/test/acceptance"}` + "\n" +
					"EOF\n" + fmt.Sprintf("exit %d\n", goExit)
				// No fork may start while the stub's write fd is open, or the forked child
				// keeps it open and exec fails with "text file busy" (golang/go#22315).
				syscall.ForkLock.RLock()
				werr := os.WriteFile(filepath.Join(stub, "go"), []byte(goScript), 0o700) //nolint:gosec // G306: the stub must be executable, and only by its owner
				syscall.ForkLock.RUnlock()
				if werr != nil {
					t.Fatal(werr)
				}

				cmd := exec.CommandContext(t.Context(), "just", "--justfile", app, "acceptance") //nolint:gosec // G204: the arguments are this test's own
				cmd.Env = justEnv("PATH=" + stub + string(os.PathListSeparator) + os.Getenv("PATH"))
				out, err := cmd.CombinedOutput()
				if !strings.Contains(string(out), "divbast-testcount: 1 passed, 0 skipped, 0 failed in 1 package(s)\n") {
					t.Errorf("divbast-testcount did not pass the stream:\n%s", out)
				}
				switch _, failed := errors.AsType[*exec.ExitError](err); {
				case err != nil && !failed:
					t.Fatalf("just acceptance: %v\n%s", err, out)
				case goExit == 0 && failed:
					t.Errorf("just acceptance failed though go test passed:\n%s", out)
				case goExit != 0 && !failed:
					t.Errorf("just acceptance passed though go test exited %d:\n%s", goExit, out)
				}
			})
		}
	}
}

// TestTestModule runs go-lint and go-test with go and golangci-lint
// stubbed, in a repository with and without a test module. Each gate runs
// in every module there is: a module left out would pass in silence.
// acceptance then runs the suite from the test module.
func TestTestModule(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		test bool
	}{
		{name: "root"},
		{name: "both", test: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := appJustfile(t, ci, `["bash", "-euo", "pipefail", "-c"]`)
			dir := filepath.Dir(app)
			if tt.test {
				writeFile(t, dir, "test/go.mod", "")
			}
			stub := t.TempDir()
			calls := filepath.Join(stub, "calls")
			for _, name := range []string{"go", "golangci-lint"} {
				// No fork may start while the stub's write fd is open (golang/go#22315)
				syscall.ForkLock.RLock()
				werr := os.WriteFile(filepath.Join(stub, name), []byte("#!/bin/sh\necho \"${PWD##*/} "+name+" $1 $2 $3\" >>'"+calls+"'\n"), 0o700) //nolint:gosec // G306: the stub must be executable, and only by its owner
				syscall.ForkLock.RUnlock()
				if werr != nil {
					t.Fatal(werr)
				}
			}
			cmd := exec.CommandContext(t.Context(), "just", "--justfile", app, "go-lint", "go-test") //nolint:gosec // G204: the arguments are this test's own
			cmd.Env = justEnv("PATH=" + stub + string(os.PathListSeparator) + os.Getenv("PATH"))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("just go-lint go-test: %v\n%s", err, out)
			}
			b, err := os.ReadFile(calls) //nolint:gosec // G304: this test's own file
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Base(dir)
			// Six gates of go-lint and one of go-test in each module
			want := 7
			if tt.test {
				want += 7
			}
			if got := strings.Count(string(b), "\n"); got != want {
				t.Errorf("ran %d commands, want %d\n%s", got, want, b)
			}
			if !strings.Contains(string(b), root+" go test -race") {
				t.Errorf("did not test the root module\n%s", b)
			}
			if got := strings.Contains(string(b), root+" go -C test test\n"); got != tt.test {
				t.Errorf("tested the test module: %t, want %t\n%s", got, tt.test, b)
			}

			cmd = exec.CommandContext(t.Context(), "just", "--justfile", app, "--dry-run", "acceptance") //nolint:gosec // G204: the arguments are this test's own
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("just --dry-run acceptance: %v\n%s", err, out)
			}
			suite := "go test -json -count=1 -timeout 90m ./test/acceptance/... |"
			if tt.test {
				suite = "go -C test test -json -count=1 -timeout 90m ./acceptance/... |"
			}
			if !strings.Contains(string(out), suite) {
				t.Errorf("acceptance runs\n%s\nwant %q", out, suite)
			}
		})
	}
}

// TestBuildFormat checks app.just's build under each engine. Podman builds
// in OCI's format by default, which has no place for a HEALTHCHECK and
// drops the image's, so the image a local `ENGINE=podman just test` built
// would fail the contract's healthcheck-config check however right its
// Containerfile was. Docker has only its own format. Both are given ci's
// checkout as the named build context divbast-ci, which a stage copies
// apt-locked from.
func TestBuildFormat(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	app := appJustfile(t, ci, `["mise", "exec", "--", "bash", "-euo", "pipefail", "-c"]`)
	for _, tt := range []struct{ engine, want string }{
		{engine: "docker", want: "docker build --build-context " + verify.CIContext + "=.ci -t localhost/app:dev -f Containerfile ."},
		{engine: "podman", want: "podman build --format docker --build-context " + verify.CIContext + "=.ci -t localhost/app:dev -f Containerfile ."},
	} {
		t.Run(tt.engine, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(t.Context(), "just", "--justfile", app, "--dry-run", "ENGINE="+tt.engine, "build") //nolint:gosec // G204: the arguments are this test's own
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("just --dry-run ENGINE=%s build: %v\n%s", tt.engine, err, out)
			}
			if got := strings.TrimSpace(string(out)); got != tt.want {
				t.Errorf("ENGINE=%s just build runs\n%s\nwant\n%s", tt.engine, got, tt.want)
			}
		})
	}
}

// TestAppLint runs app.just's app-lint in a justfile set up as an app's,
// with hadolint, docker and go stubbed, and divbast-apt-lock a stub that
// records its arguments and exits as the case says. BuildKit's check is
// given divbast-ci, as the build is, or a stage copying from it would not
// resolve; each apt.toml, at the root and in the template's
// layers/python, has its lock checked, and only those that exist; and
// divbast-generated-check runs last, a stub too, failing the recipe when
// it fails.
func TestAppLint(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name  string
		tomls []string // the apt.toml and python/sources.toml files the app has
		fail  bool     // whether divbast-apt-lock fails
		pins  bool     // whether divbast-pins fails
		gen   bool     // whether divbast-generated-check fails
		want  []string // divbast-apt-lock's calls, then divbast-pins', then divbast-generated-check's
	}{
		{name: "no apt.toml", want: []string{"generated-check"}},
		{name: "root", tomls: []string{"apt.toml"}, want: []string{"-C . -check", "generated-check"}},
		{name: "python layer", tomls: []string{"layers/python/apt.toml"}, want: []string{"-C layers/python -check", "generated-check"}},
		{name: "both", tomls: []string{"apt.toml", "layers/python/apt.toml"}, want: []string{"-C . -check", "-C layers/python -check", "generated-check"}},
		{name: "elsewhere", tomls: []string{"layers/node/apt.toml"}, want: []string{"generated-check"}},
		{name: "stale lock", tomls: []string{"apt.toml"}, fail: true, want: []string{"-C . -check"}},
		{name: "python sources", tomls: []string{"python/sources.toml"}, want: []string{"pins -C . -check", "generated-check"}},
		{name: "python layer sources", tomls: []string{"layers/python/python/sources.toml"}, want: []string{"pins -C layers/python -check", "generated-check"}},
		{name: "sources elsewhere", tomls: []string{"layers/node/python/sources.toml", "sources.toml"}, want: []string{"generated-check"}},
		{name: "apt lock, then pins", tomls: []string{"apt.toml", "python/sources.toml"}, want: []string{"-C . -check", "pins -C . -check", "generated-check"}},
		{name: "stale pins", tomls: []string{"python/sources.toml"}, pins: true, want: []string{"pins -C . -check"}},
		{name: "empty generated value", gen: true, want: []string{"generated-check"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := appJustfile(t, ci, `["bash", "-euo", "pipefail", "-c"]`)
			dir := filepath.Dir(app)
			for _, name := range tt.tomls {
				writeFile(t, dir, name, "")
			}
			calls := filepath.Join(t.TempDir(), "calls")
			exit := 0
			if tt.fail {
				exit = 1
			}
			stub := t.TempDir()
			for name, body := range map[string]string{
				"hadolint": "#!/bin/sh\nexit 0\n",
				"docker":   "#!/bin/sh\necho \"docker $*\" >>'" + calls + "'\n",
				"go":       "#!/bin/sh\n[ \"$1\" = -C ] && exit 0\nexit 1\n",
			} {
				writeFile(t, stub, name, body)
				if err := os.Chmod(filepath.Join(stub, name), 0o700); err != nil { //nolint:gosec // G302: the stub must be executable, and only by its owner
					t.Fatal(err)
				}
			}
			writeFile(t, dir, ".ci/bin/divbast-apt-lock", fmt.Sprintf("#!/bin/sh\necho \"$*\" >>'%s'\nexit %d\n", calls, exit))
			if err := os.Chmod(filepath.Join(dir, ".ci", "bin", "divbast-apt-lock"), 0o700); err != nil { //nolint:gosec // G302: the stub must be executable, and only by its owner
				t.Fatal(err)
			}
			pinsExit := 0
			if tt.pins {
				pinsExit = 1
			}
			// No fork may start while the stub's write fd is open, or the forked child
			// keeps it open and exec fails with "text file busy" (golang/go#22315).
			syscall.ForkLock.RLock()
			werr := os.WriteFile(filepath.Join(dir, ".ci", "bin", "divbast-pins"), fmt.Appendf(nil, "#!/bin/sh\necho \"pins $*\" >>'%s'\nexit %d\n", calls, pinsExit), 0o700) //nolint:gosec // G306: the stub must be executable, and only by its owner
			syscall.ForkLock.RUnlock()
			if werr != nil {
				t.Fatal(werr)
			}
			genExit := 0
			if tt.gen {
				genExit = 1
			}
			writeFile(t, dir, ".ci/bin/divbast-generated-check", fmt.Sprintf("#!/bin/sh\necho \"generated-check$*\" >>'%s'\nexit %d\n", calls, genExit))
			if err := os.Chmod(filepath.Join(dir, ".ci", "bin", "divbast-generated-check"), 0o700); err != nil { //nolint:gosec // G302: the stub must be executable, and only by its owner
				t.Fatal(err)
			}

			cmd := exec.CommandContext(t.Context(), "just", "--justfile", app, "app-lint") //nolint:gosec // G204: the arguments are this test's own
			cmd.Env = justEnv("PATH=" + stub + string(os.PathListSeparator) + os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			_, failed := errors.AsType[*exec.ExitError](err)
			switch {
			case err != nil && !failed:
				t.Fatalf("just app-lint: %v\n%s", err, out)
			case failed != (tt.fail || tt.pins || tt.gen):
				t.Errorf("just app-lint failed: %v, want %v\n%s", failed, tt.fail || tt.pins || tt.gen, out)
			}
			b, err := os.ReadFile(calls) //nolint:gosec // G304: this test's own file
			if err != nil {
				t.Fatal(err)
			}
			want := append([]string{"docker build --check --build-context " + verify.CIContext + "=.ci -f Containerfile ."}, tt.want...)
			if got := strings.Split(strings.TrimSpace(string(b)), "\n"); !slices.Equal(got, want) {
				t.Errorf("app-lint ran\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// TestScanPassesVEXWhenPresent checks app.just's scan in a justfile set up
// as an app's: it always gives divbast-scan the app's Containerfile, whose
// final stage's base, when a dhi.io image, has its VEX document applied
// by both scans; with an openvex.json beside the justfile, at the app's
// root, it gives -vex openvex.json too; without one, no -vex at all, since
// trivy refuses a --vex file that is not there. A file of that name
// anywhere else is not the app's.
func TestScanPassesVEXWhenPresent(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	const scan = ".ci/bin/divbast-scan -layout /tmp/app-image.tar.layout -report /tmp/app-image.tar.report.json" +
		" -published ghcr.io/divbast/app:latest -baseline /tmp/app-image.tar.published.json -sarif /tmp/app-image.tar.sarif" +
		" -containerfile Containerfile"
	for _, tt := range []struct {
		name string
		// vex is where an openvex.json is written, relative to the
		// justfile's directory, or "" for none.
		vex  string
		want string
	}{
		{name: "present", vex: "openvex.json", want: scan + " -vex openvex.json"},
		{name: "absent", want: scan},
		{name: "elsewhere", vex: "test/openvex.json", want: scan},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := appJustfile(t, ci, `["mise", "exec", "--", "bash", "-euo", "pipefail", "-c"]`)
			if tt.vex != "" {
				vex := filepath.Join(filepath.Dir(app), tt.vex)
				if err := os.MkdirAll(filepath.Dir(vex), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(vex, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// From another directory, so that only the justfile's own
			// directory can be where the recipe looks
			cmd := exec.CommandContext(t.Context(), "just", "--justfile", app, "--dry-run", "scan") //nolint:gosec // G204: the arguments are this test's own
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("just --dry-run scan: %v\n%s", err, out)
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if got := lines[len(lines)-1]; got != tt.want {
				t.Errorf("just scan runs\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// TestActionsRecipesUseCIsPinactConfig (CI-38) checks that each recipe
// that runs pinact gives it ci's configuration and nothing else: with -c,
// so a caller's own .pinact.yaml or .github/pinact.yaml is never read, and
// as PINACT_GLOBAL_CONFIG, so no global configuration is merged into it.
// Then, with the real pinact, offline, that the two keep out the rules a
// caller's and a global configuration hold: a workflow whose unpinned
// action both say to ignore passes without them, and fails with them.
func TestActionsRecipesUseCIsPinactConfig(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	app := appJustfile(t, ci, `["mise", "exec", "--", "bash", "-euo", "pipefail", "-c"]`)
	const config = "'.ci/.github/pinact.yaml'"
	for recipe, args := range map[string]string{
		"actions-check":  "run --verify --check",
		"actions-pin":    "run",
		"actions-update": "run --update",
	} {
		t.Run(recipe, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(t.Context(), "just", "--justfile", app, "--dry-run", recipe) //nolint:gosec // G204: the arguments are this test's own
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("just --dry-run %s: %v\n%s", recipe, err, out)
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			want := "PINACT_GLOBAL_CONFIG=" + config + " pinact -c " + config + " " + args
			if got := lines[len(lines)-1]; got != want {
				t.Errorf("just %s runs\n%s\nwant\n%s", recipe, got, want)
			}
		})
	}

	t.Run("the configuration keeps out others", func(t *testing.T) {
		t.Parallel()
		if _, err := exec.LookPath("pinact"); err != nil {
			t.Skip("pinact is not on PATH: run these tests through `just ci`, which runs them with ci's toolchain")
		}
		caller := t.TempDir()
		ignore := "version: 3\nignore_actions:\n  - name: actions/checkout\n    ref: v4\n"
		for name, body := range map[string]string{
			".github/workflows/w.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-26.04\n    steps:\n      - uses: actions/checkout@v4\n",
			".pinact.yaml":            ignore,
			"global.yaml":             ignore,
		} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(caller, name)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(caller, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ours := filepath.Join(ci, ".github", "pinact.yaml")
		for _, tt := range []struct {
			name, global string
			args         []string
			pass         bool
		}{
			// The fixture's rules do work, or the case after proves nothing
			{name: "the caller's and the global rules", global: filepath.Join(caller, "global.yaml"), args: []string{"run", "--fix=false", "--no-api"}, pass: true},
			{name: "ci's alone", global: ours, args: []string{"-c", ours, "run", "--fix=false", "--no-api"}},
		} {
			cmd := exec.CommandContext(t.Context(), "pinact", tt.args...) //nolint:gosec // G204: the arguments are this test's own
			cmd.Dir = caller
			cmd.Env = append(os.Environ(), "PINACT_GLOBAL_CONFIG="+tt.global, "NO_COLOR=1")
			out, err := cmd.CombinedOutput()
			if _, failed := errors.AsType[*exec.ExitError](err); err != nil && !failed {
				t.Fatalf("%s: pinact: %v\n%s", tt.name, err, out)
			}
			if passed := err == nil; passed != tt.pass {
				t.Errorf("with %s, pinact passed: %t, want %t\n%s", tt.name, passed, tt.pass, out)
			}
			// Failing for the unpinned action, not for a configuration it
			// could not read
			if !tt.pass && !strings.Contains(string(out), ".github/workflows/w.yml:6") {
				t.Errorf("with %s, pinact did not fail on the unpinned action:\n%s", tt.name, out)
			}
		}
	})
}

// TestCIFresh runs common.just's ci-fresh in a repository set up as a
// caller's, whose workflows pin one commit while .ci holds another, as
// after a git pull that moved the pin without a `just setup`, or the same
// one. It must fail naming both commits and saying that just setup moves
// .ci, or pass. Workflows that pin more than one commit, or none, must
// fail it too, without that hint, since setup refuses them as well.
// ci-fresh builds divbast-pin from its own body when .ci/bin lacks it,
// and only then. In ci itself, its own checkout, there is no pin to check.
func TestCIFresh(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(t.TempDir(), "divbast-pin")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", tool, "./cmd/divbast-pin") //nolint:gosec // G204: the arguments are this test's own
	build.Dir = ci
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	// A commit no fixture's .ci holds
	const other = "3d3c42e5aac5ba805825da76410c181273ba90b1"

	// What the fixture's workflows pin, against the commit .ci holds
	const (
		fresh = "fresh" // that commit
		stale = "stale" // another one
		mixed = "mixed" // that commit and another
		none  = "none"  // no commit at all
	)
	for _, tt := range []struct {
		name, pins string
		built      bool
		want       string // what the output must say, beside the commits
	}{
		{name: "stale", pins: stale, built: true},
		{name: "fresh", pins: fresh, built: true},
		{name: "stale, divbast-pin not built", pins: stale},
		{name: "fresh, divbast-pin not built", pins: fresh},
		{name: "mixed", pins: mixed, built: true, want: "workflows pin more than one divbast/ci commit"},
		{name: "none", pins: none, built: true, want: "no workflow pins divbast/ci to a commit"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			git(t, dir, "init", "--quiet", ".ci")
			git(t, filepath.Join(dir, ".ci"), "commit", "--quiet", "--allow-empty", "--message", "ci")
			have := git(t, filepath.Join(dir, ".ci"), "rev-parse", "HEAD")
			calls := func(sha string) string {
				return "jobs:\n  lint:\n    uses: divbast/ci/.github/workflows/lint.yml@" + sha + " # v1.0.0\n"
			}
			workflows := filepath.Join(dir, ".github", "workflows")
			if err := os.MkdirAll(workflows, 0o700); err != nil {
				t.Fatal(err)
			}
			files := map[string]string{
				filepath.Join(dir, "justfile"): `set shell := ["bash", "-euo", "pipefail", "-c"]

import '` + filepath.Join(ci, "just", "common.just") + `'
`,
			}
			pinned := have
			switch tt.pins {
			case fresh:
				files[filepath.Join(workflows, "build.yml")] = calls(have)
			case stale:
				pinned = other
				files[filepath.Join(workflows, "build.yml")] = calls(other)
			case mixed:
				files[filepath.Join(workflows, "build.yml")] = calls(have)
				files[filepath.Join(workflows, "stall.yml")] = calls(other)
			case none:
				files[filepath.Join(workflows, "build.yml")] = "jobs:\n  lint:\n    uses: ./.github/workflows/lint.yml\n"
			}
			for name, body := range files {
				if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tt.built {
				if err := os.MkdirAll(filepath.Join(dir, ".ci", "bin"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tool, filepath.Join(dir, ".ci", "bin", "divbast-pin")); err != nil {
					t.Fatal(err)
				}
			}
			// A go that notes it ran and builds divbast-pin by copying the
			// real one into the directory -o names
			stub := t.TempDir()
			goScript := "#!/bin/sh\necho \"go $*\" >>'" + filepath.Join(stub, "ran") + "'\n" +
				"while [ $# -gt 0 ]; do\n  if [ \"$1\" = -o ]; then out=$2; fi\n  shift\ndone\n" +
				"mkdir -p \"${out}\" && cp '" + tool + "' \"${out}divbast-pin\"\n"
			// No fork may start while the stub's write fd is open, or the forked child
			// keeps it open and exec fails with "text file busy" (golang/go#22315).
			syscall.ForkLock.RLock()
			werr := os.WriteFile(filepath.Join(stub, "go"), []byte(goScript), 0o700) //nolint:gosec // G306: the stub must be executable, and only by its owner
			syscall.ForkLock.RUnlock()
			if werr != nil {
				t.Fatal(werr)
			}

			cmd := exec.CommandContext(t.Context(), "just", "--justfile", filepath.Join(dir, "justfile"), "ci-fresh") //nolint:gosec // G204: the arguments are this test's own
			cmd.Dir = dir
			cmd.Env = justEnv("PATH=" + stub + string(os.PathListSeparator) + os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			_, failed := errors.AsType[*exec.ExitError](err)
			if err != nil && !failed {
				t.Fatalf("just ci-fresh: %v\n%s", err, out)
			}
			hint := strings.Contains(string(out), "just setup")
			switch {
			case tt.pins == fresh && failed:
				t.Errorf("just ci-fresh failed, though the workflows pin %s, which .ci holds:\n%s", have, out)
			case tt.pins == fresh:
			case !failed:
				t.Errorf("just ci-fresh passed, though the workflows pin %s and .ci holds %s:\n%s", tt.pins, have, out)
			case tt.pins == stale && (!strings.Contains(string(out), pinned) || !strings.Contains(string(out), have)):
				t.Errorf("just ci-fresh failed without naming both %s, the pin, and %s, .ci's:\n%s", pinned, have, out)
			case tt.pins == stale && !hint:
				t.Errorf("just ci-fresh failed without saying `just setup` moves .ci:\n%s", out)
			case tt.pins != stale && hint:
				t.Errorf("just ci-fresh says `just setup` would help, which refuses workflows that pin %s:\n%s", tt.pins, out)
			case !strings.Contains(string(out), tt.want):
				t.Errorf("just ci-fresh failed without saying %q:\n%s", tt.want, out)
			}
			root, err := os.OpenRoot(stub)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			ran, err := root.ReadFile("ran")
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if got := len(ran) > 0; got != !tt.built {
				t.Errorf("built divbast-pin: %t, want %t\ngo ran: %s\n%s", got, !tt.built, ran, out)
			}
		})
	}

	t.Run("in ci", func(t *testing.T) {
		t.Parallel()
		out, code := just(t, "ci-fresh", nil)
		if code != 0 || !strings.Contains(out, "ci-fresh: ci is its own checkout") {
			t.Errorf("just ci-fresh in ci: exit %d, printed\n%s\nwant 0, and a line saying there is nothing to check", code, out)
		}
	})
}

// A script ShellCheck passes under ci's configuration, and one it fails
// there for a bare variable reference, which only enable=all reports.
const (
	cleanScript = "#!/usr/bin/env bash\nset -euo pipefail\nname=a\necho \"${name}\"\n"
	bareScript  = "#!/usr/bin/env bash\nset -euo pipefail\nname=a\necho \"$name\"\n"
)

// TestShellLintReadsCIsConfig runs shell-lint in a repository that imports
// common.just from ci's checkout. ShellCheck reads a .shellcheckrc at the
// repository's root unless given --rcfile, so the recipe must pass ci's
// and refuse a root copy, which would otherwise be ignored without a word.
// ci's own checkout, whose root copy is ci's, is not refused.
func TestShellLintReadsCIsConfig(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	for _, tool := range []string{"shellcheck", "shfmt", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is not on PATH: run these tests through `just ci`, which runs them with ci's toolchain", tool)
		}
	}
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(ci, ".shellcheckrc")
	refused := "a repo-root .shellcheckrc is not read: ci's " + config + " is the one config; delete it\n"

	tests := []struct {
		name   string
		rootRC bool // the repository has a .shellcheckrc of its own
		script string
		want   string // in the output; empty for a run that must pass
	}{
		{name: "clean script", script: cleanScript},
		{name: "finding only ci's config reports", script: bareScript, want: "SC2250"},
		{name: "root copy", rootRC: true, script: cleanScript, want: refused},
		{name: "root copy before any finding", rootRC: true, script: bareScript, want: refused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "justfile", `set shell := ["bash", "-euo", "pipefail", "-c"]
set allow-duplicate-variables

ci_dir := "`+ci+`"
import '`+filepath.Join(ci, "just", "common.just")+`'
`)
			writeFile(t, dir, "a.sh", tt.script)
			if tt.rootRC {
				writeFile(t, dir, ".shellcheckrc", "enable=all\n")
			}
			git(t, dir, "init", "-q")
			git(t, dir, "add", "-A")
			out, code := shellLint(t, ci, dir)
			if tt.want == "" {
				if code != 0 {
					t.Errorf("just shell-lint: exit %d, want 0\n%s", code, out)
				}
				return
			}
			if code == 0 || !strings.Contains(out, tt.want) {
				t.Errorf("just shell-lint: exit %d and\n%s\nwant a failure with %q", code, out, tt.want)
			}
		})
	}

	t.Run("ci's own root copy", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		for _, name := range []string{".shellcheckrc", "just/common.just"} {
			b, err := os.ReadFile(filepath.Join(ci, name)) //nolint:gosec // G304: ci's own files
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, dir, name, string(b))
		}
		writeFile(t, dir, "justfile", `set shell := ["bash", "-euo", "pipefail", "-c"]
set allow-duplicate-variables

ci_dir := "."
import 'just/common.just'
`)
		writeFile(t, dir, "a.sh", cleanScript)
		git(t, dir, "init", "-q")
		git(t, dir, "add", "-A")
		if out, code := shellLint(t, ci, dir); code != 0 {
			t.Fatalf("just shell-lint: exit %d, want 0\n%s", code, out)
		}
		writeFile(t, dir, "b.sh", bareScript)
		git(t, dir, "add", "-A")
		if out, code := shellLint(t, ci, dir); code == 0 || !strings.Contains(out, "SC2250") {
			t.Fatalf("just shell-lint: exit %d and\n%s\nwant a failure with SC2250, which only ci's config reports", code, out)
		}
	})
}

// TestCICheckoutCopy runs ci-checkout-copy in a repository that imports
// common.just from its .ci, as a caller does. divbast-ci-checkout runs
// before .ci exists, so a repository keeps a copy of ci's; the check
// passes a repository with no copy, or with one byte for byte ci's, and
// refuses one that differs by a single byte, saying what to copy.
func TestCICheckoutCopy(t *testing.T) {
	t.Parallel()
	needJustAndMise(t)
	ci, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := os.ReadFile(filepath.Join(ci, "cmd", "divbast-ci-checkout", "main.go")) //nolint:gosec // G304: ci's own file
	if err != nil {
		t.Fatal(err)
	}
	changed := slices.Clone(canonical)
	changed[len(changed)/2] ^= 1
	const refused = "cmd/divbast-ci-checkout/main.go differs from ci's: copy .ci/cmd/divbast-ci-checkout/main.go\n"

	tests := []struct {
		name string
		copy []byte // the repository's main.go; nil for none
		want string // in the output; empty for a run that must pass
	}{
		{name: "no copy"},
		{name: "ci's bytes", copy: canonical},
		{name: "one byte different", copy: changed, want: refused},
		{name: "empty", copy: []byte{}, want: refused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.Symlink(ci, filepath.Join(dir, ".ci")); err != nil {
				t.Fatal(err)
			}
			writeFile(t, dir, "justfile", `set shell := ["bash", "-euo", "pipefail", "-c"]
import '.ci/just/common.just'
`)
			if tt.copy != nil {
				writeFile(t, dir, "cmd/divbast-ci-checkout/main.go", string(tt.copy))
			}
			cmd := exec.CommandContext(t.Context(), "just", "ci-checkout-copy")
			cmd.Dir = dir
			cmd.Env = justEnv()
			b, err := cmd.CombinedOutput()
			out := string(b)
			_, failed := errors.AsType[*exec.ExitError](err)
			if err != nil && !failed {
				t.Fatalf("just ci-checkout-copy: %v\n%s", err, out)
			}
			if tt.want == "" {
				if failed {
					t.Errorf("just ci-checkout-copy: %v, want a pass\n%s", err, out)
				}
				return
			}
			if !failed || !strings.Contains(out, tt.want) {
				t.Errorf("just ci-checkout-copy: %v and\n%s\nwant a failure with %q", err, out, tt.want)
			}
		})
	}
}

// shellLint runs `just shell-lint` in dir, and returns what it printed,
// stdout and stderr together, and its exit code. A fixture has no
// mise.toml, so a mise shim of shfmt on PATH would find no version: ci's
// mise.toml is named as the global one.
func shellLint(t *testing.T, ci, dir string) (out string, code int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "just", "shell-lint")
	cmd.Dir = dir
	cmd.Env = justEnv("MISE_GLOBAL_CONFIG_FILE=" + filepath.Join(ci, "mise.toml"))
	b, err := cmd.CombinedOutput()
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return string(b), exitErr.ExitCode()
	}
	if err != nil {
		t.Fatalf("just shell-lint: %v\n%s", err, b)
	}
	return string(b), 0
}

// writeFile writes body to dir/name, making the directories above it.
func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil { //nolint:gosec // G703: name is this test's own constant, under its temp dir
		t.Fatal(err)
	}
}

// git runs a git command in dir that must succeed, as no one's in
// particular and unsigned, and returns its stdout.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	argv := append([]string{
		"-C", dir, "-c", "user.name=divbast test", "-c", "user.email=test@divbast.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
	}, args...)
	out, err := exec.CommandContext(t.Context(), "git", argv...).Output() //nolint:gosec // G204: the arguments are this test's own
	if err != nil {
		t.Fatalf("git %q: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

// appJustfile writes a justfile set up as an app's, with shell as its
// shell, into a directory of its own, and returns its path.
func appJustfile(t *testing.T, ci, shell string) string {
	t.Helper()
	app := filepath.Join(t.TempDir(), "justfile")
	body := `set shell := ` + shell + `

ENGINE := "docker"
IMAGE := "localhost/app:dev"
ARCHIVE := "/tmp/app-image.tar"
PUBLISHED := "ghcr.io/divbast/app:latest"

import '` + filepath.Join(ci, "just", "common.just") + `'
import '` + filepath.Join(ci, "just", "app.just") + `'
`
	if err := os.WriteFile(app, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return app
}

// just runs `just recipe` against ci's justfile, with GITHUB_TOKEN and
// GH_TOKEN taken out of the environment and then env added, GH_TOKEN set,
// and first on PATH a gh that says it ran and hands out a token. It returns
// what just printed, stdout and stderr together, and its exit code.
func just(t *testing.T, recipe string, env []string) (out string, code int) {
	t.Helper()
	justfile, err := filepath.Abs(filepath.Join("..", "justfile"))
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	gh := "#!/bin/sh\necho 'gh ran' >&2\necho gho_from_gh\n"
	// No fork may start while the stub's write fd is open, or the forked child
	// keeps it open and exec fails with "text file busy" (golang/go#22315).
	syscall.ForkLock.RLock()
	werr := os.WriteFile(filepath.Join(bin, "gh"), []byte(gh), 0o700) //nolint:gosec // G306: the stub must be executable, and only by its owner
	syscall.ForkLock.RUnlock()
	if werr != nil {
		t.Fatal(werr)
	}
	base := []string{"BASH_ENV=", "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "GH_TOKEN=gh_token_from_env"}
	for _, kv := range os.Environ() {
		switch name, _, _ := strings.Cut(kv, "="); name {
		case "PATH", "GITHUB_TOKEN", "GH_TOKEN", "BASH_ENV":
		default:
			base = append(base, kv)
		}
	}

	// G204 objects to a subprocess whose arguments are variables. They are
	// this test's own: the justfile beside it and a recipe it names.
	cmd := exec.CommandContext(t.Context(), "just", "--justfile", justfile, recipe) //nolint:gosec // G204: the arguments are this test's own constants
	cmd.Env = slices.Concat(base, env)
	b, err := cmd.CombinedOutput()
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return string(b), exitErr.ExitCode()
	}
	if err != nil {
		t.Fatalf("just %s: %v\n%s", recipe, err, b)
	}
	return string(b), 0
}

// justEnv is the environment a test gives just: the test's own, plus extra,
// with BASH_ENV empty. just runs its recipes under bash, and bash reads the
// file BASH_ENV names in every non-interactive shell. A host that exports
// BASH_ENV=~/.bashrc, where that file activates mise, would put the real
// tools ahead of a test's stubs on PATH, so a test never inherits it.
func justEnv(extra ...string) []string {
	return slices.Concat(os.Environ(), []string{"BASH_ENV="}, extra)
}
