// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package workflows_test reads ci's workflows as text, so that no job
// holding a write scope runs install code from the caller's toolchain that
// it does not need. Every job whose permissions, its own or else its
// workflow's, grant a write scope, and every job that mints a GitHub App
// token in a step, whose scopes its permissions do not bound, must give
// each jdx/mise-action step install_args that name a tool, set
// MISE_AUTO_INSTALL to false in the job's env if it has such a step, and
// set it to nothing else in any step. A permissions value the test cannot
// read fails as well.
package workflows_test

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/divbast/ci/internal/execx"
	// civerify, since verify names a step in many of these tests.
	civerify "github.com/divbast/ci/internal/verify"
)

// mustGuard are jobs the derived set must hold, so that a parser
// regression cannot empty it unnoticed: the two whose permissions hold a
// write scope today, and the two that mint a GitHub App token in a step.
var mustGuard = []string{"app-check.yml/scan", "app-publish.yml/publish", "renovate.yml/renovate", "self-ci.yml/release"}

// TestWriteScopedJobsInstallOnlyWhatTheyName runs check over every
// workflow in .github/workflows, and fails on each problem it finds, or
// when the jobs it guards do not include mustGuard.
func TestWriteScopedJobsInstallOnlyWhatTheyName(t *testing.T) {
	t.Parallel()
	guarded, found := check(readWorkflows(t))
	for _, want := range mustGuard {
		if !slices.Contains(guarded, want) {
			t.Errorf("guards %q, which does not include %s", guarded, want)
		}
	}
	for _, p := range found {
		t.Error(p)
	}
}

// TestCheck makes one change each to ci's own workflows, and sees check
// guard the job the change gives a write scope and fail on it, or leave
// alone a job the change does not.
func TestCheck(t *testing.T) {
	t.Parallel()
	const bare = "    steps:\n      - uses: jdx/mise-action@b44d12e7d0d8ee7461bb893e1b1993500433185b # v5.2.7\n"
	const scope = "      attestations: read # verify the attestations of the images the Containerfile builds from\n"
	const mint = "      - uses: actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510 # v3.3.0\n"
	tests := []struct {
		name    string
		change  func(workflows map[string]string)
		job     string // file/job
		guarded bool
		want    string // what one problem must say, when not empty
	}{
		{
			name: "a new write-scoped job without install_args",
			change: func(w map[string]string) {
				w["app-check.yml"] += "\n  sign:\n    runs-on: ubuntu-26.04\n    permissions:\n      contents: read\n      id-token: write # sign\n" + bare
			},
			job:     "app-check.yml/sign",
			guarded: true,
		},
		{
			name: "build gains packages: write",
			change: func(w map[string]string) {
				w["app-check.yml"] = strings.Replace(w["app-check.yml"], scope, scope+"      packages: write\n", 1)
			},
			job:     "app-check.yml/build",
			guarded: true,
		},
		{
			name: "a write-scoped job in a new workflow",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions:\n      contents: write\n" + bare
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			name: "write-all on the job",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: write-all\n" + bare
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			name: "write scopes from the workflow, to a job with none of its own",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions:\n  contents: write\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n" + bare
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			name: "the job's own read scopes over the workflow's write",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions:\n  contents: write\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions:\n      contents: read\n" + bare
			},
			job: "release.yml/tag",
		},
		{
			name: "flow-style write on the job",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: { contents: write }\n" + bare
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			name: "flow-style write from the workflow",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: { contents: read, packages: write }\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n" + bare
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			name: "flow-style read on the job",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: { contents: read }\n" + bare
			},
			job: "release.yml/tag",
		},
		{
			name: "an empty flow map on the job",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: { contents: write }\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: {}\n" + bare
			},
			job: "release.yml/tag",
		},
		{
			name: "a permissions value it cannot read",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: ${{ inputs.permissions }}\n" + bare
			},
			job:     "release.yml/tag",
			guarded: true,
			want:    "line 6: permissions: ${{ inputs.permissions }} is none of {}, read-all, write-all or a { } map; write it in block style",
		},
		{
			name: "a workflow permissions value it cannot read",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: write\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n" + bare
			},
			job:     "release.yml/tag",
			guarded: true,
			want:    "release.yml: line 1: permissions: write is none of {}, read-all, write-all or a { } map",
		},
		{
			name: "read-all, and an App token with write minted in a step",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: read-all\n" + bare + mint +
					"        with:\n          permission-contents: write\n"
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			name: "no permissions at all, and an App token minted in a step",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: {}\n" + bare +
					"      - id: token\n" + strings.Replace(mint, "- uses:", "  uses:", 1)
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			// GitHub reads the owner and repository in any case, and the
			// value quoted or not (backlog CI-4)
			name: "an App token minted under a quoted, mixed-case name",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: {}\n" + bare +
					strings.Replace(mint, "uses: actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510 # v3.3.0",
						`uses: "Actions/Create-GitHub-App-Token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510" # v3.3.0`, 1)
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			name: "an App token minted under a single-quoted name",
			change: func(w map[string]string) {
				w["release.yml"] = "permissions: {}\n\njobs:\n  tag:\n    runs-on: ubuntu-26.04\n    permissions: {}\n" + bare +
					strings.Replace(mint, "uses: actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510 # v3.3.0",
						"uses: 'actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510' # v3.3.0", 1)
			},
			job:     "release.yml/tag",
			guarded: true,
		},
		{
			name: "renovate gains a mise step",
			change: func(w map[string]string) {
				w["renovate.yml"] = strings.Replace(w["renovate.yml"], "    steps:\n", bare, 1)
			},
			job:     "renovate.yml/renovate",
			guarded: true,
		},
	}
	base := readWorkflows(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			workflows := maps.Clone(base)
			before := maps.Clone(workflows)
			tt.change(workflows)
			if maps.Equal(workflows, before) {
				t.Fatal("the change changed nothing")
			}
			guarded, found := check(workflows)
			file, job, _ := strings.Cut(tt.job, "/")
			fails := slices.ContainsFunc(found, func(p string) bool {
				return strings.HasPrefix(p, file+": job "+job+": ")
			})
			if got := slices.Contains(guarded, tt.job); got != tt.guarded || fails != tt.guarded {
				t.Errorf("check guards %s: %t, and fails on it: %t; want %t for both\nguarded: %q\nfound: %q",
					tt.job, got, fails, tt.guarded, guarded, found)
			}
			if tt.want != "" && !slices.ContainsFunc(found, func(p string) bool { return strings.Contains(p, tt.want) }) {
				t.Errorf("no problem says %q\nfound: %q", tt.want, found)
			}
		})
	}
}

// TestProblems sees each way a job can fail the guard caught, and a job
// that passes it left alone.
func TestProblems(t *testing.T) {
	t.Parallel()
	const head = "jobs:\n  j:\n    runs-on: ubuntu-26.04\n"
	const off = "    env:\n      MISE_AUTO_INSTALL: \"false\"\n"
	const mise = "      - uses: jdx/mise-action@b44d12e7d0d8ee7461bb893e1b1993500433185b # v5.2.7\n"
	tests := []struct {
		name, workflow string
		want           []string
	}{
		{
			name:     "named tools and no auto-install",
			workflow: head + off + "    steps:\n" + mise + "        with:\n          install_args: core:go\n      - run: go version\n",
		},
		{
			name:     "no mise step",
			workflow: head + "    steps:\n      - run: go version\n",
		},
		{
			name:     "no with",
			workflow: head + off + "    steps:\n" + mise + "      - run: go version\n",
			want:     []string{"line 7 runs jdx/mise-action without install_args"},
		},
		{
			name:     "with but no install_args",
			workflow: head + off + "    steps:\n" + mise + "        with:\n          cache: false\n",
			want:     []string{"line 7 runs jdx/mise-action without install_args"},
		},
		{
			name:     "install_args commented out",
			workflow: head + off + "    steps:\n" + mise + "        with:\n          # install_args: core:go\n          cache: false\n",
			want:     []string{"line 7 runs jdx/mise-action without install_args"},
		},
		{
			name:     "empty install_args",
			workflow: head + off + "    steps:\n" + mise + "        with:\n          install_args: \"\"\n",
			want:     []string{"line 7 runs jdx/mise-action without install_args"},
		},
		{
			name:     "comments, in column 0 as well",
			workflow: head + off + "    steps:\n# a note\n" + mise + "        with:\n  # install_args: core:go\n          cache: false\n",
			want:     []string{"line 8 runs jdx/mise-action without install_args"},
		},
		{
			name:     "install_args on the next step",
			workflow: head + off + "    steps:\n" + mise + "      - uses: jdx/mise-action@b44d12e7d0d8ee7461bb893e1b1993500433185b # v5.2.7\n        with:\n          install_args: core:go\n",
			want:     []string{"line 7 runs jdx/mise-action without install_args"},
		},
		{
			name:     "no job env",
			workflow: head + "    steps:\n" + mise + "        with:\n          install_args: core:go\n",
			want:     []string{"sets no MISE_AUTO_INSTALL: \"false\""},
		},
		{
			name:     "auto-install off in one step only",
			workflow: head + "    steps:\n" + mise + "        with:\n          install_args: core:go\n      - run: just scan\n        env:\n          MISE_AUTO_INSTALL: \"false\"\n",
			want:     []string{"sets no MISE_AUTO_INSTALL: \"false\""},
		},
		{
			name:     "install_args of flags alone",
			workflow: head + off + "    steps:\n" + mise + "        with:\n          install_args: --locked\n",
			want:     []string{"line 7 runs jdx/mise-action without install_args"},
		},
		{
			name:     "auto-install back on in a step",
			workflow: head + off + "    steps:\n" + mise + "        with:\n          install_args: core:go\n      - run: just scan\n        env:\n          MISE_AUTO_INSTALL: \"true\"\n",
			want:     []string{"line 12 sets MISE_AUTO_INSTALL"},
		},
		{
			name:     "auto-install on",
			workflow: head + "    env:\n      MISE_AUTO_INSTALL: \"true\"\n    steps:\n" + mise + "        with:\n          install_args: core:go\n",
			want:     []string{"sets no MISE_AUTO_INSTALL: \"false\""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := problems(jobsOf(linesOf(tt.workflow))["j"])
			if len(got) != len(tt.want) {
				t.Fatalf("problems() = %q, want %d starting %q", got, len(tt.want), tt.want)
			}
			for i, p := range got {
				if !strings.HasPrefix(p, tt.want[i]) {
					t.Errorf("problems()[%d] = %q, want it to start %q", i, p, tt.want[i])
				}
			}
		})
	}
}

// TestScanReadsPackages checks that app-check.yml's scan job, and no other
// job of it, may read packages, and that the job's token reaches its
// vulnerability scan alone, as GH_TOKEN. When the registry refuses to show
// the published image, divbast-scan asks GitHub, through gh, whether it is
// absent, private, or public and failing, and only a token that may read
// packages gets an answer. A caller's check job grants packages: read for
// it. Against app-check.yml as it is, then with each broken, which the
// check must refuse.
func TestScanReadsPackages(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := scanReadsPackages(check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const (
		grant = "      packages: read # ask GitHub whether a published image the registry refuses is absent or private\n"
		token = "          GH_TOKEN: ${{ github.token }}\n"
		scan  = "      - name: Vulnerability scan\n"
		build = "      attestations: read # verify the attestations of the images the Containerfile builds from\n"
	)
	for name, mutant := range map[string]string{
		"no grant":                   strings.Replace(check, grant, "", 1),
		"a write grant":              strings.Replace(check, grant, strings.Replace(grant, "read", "write", 1), 1),
		"a grant without a reason":   strings.Replace(check, grant, "      packages: read\n", 1),
		"build reading packages too": strings.Replace(check, build, build+grant, 1),
		"no token":                   replaceAfter(check, scan, token, ""),
		"another token":              replaceAfter(check, scan, token, "          GH_TOKEN: ${{ secrets.GH_TOKEN }}\n"),
		"the token on the job": replaceAfter(replaceAfter(check, scan, token, ""),
			"    name: scan\n", "      MISE_AUTO_INSTALL: \"false\"\n", "      MISE_AUTO_INSTALL: \"false\"\n      GH_TOKEN: ${{ github.token }}\n"),
		"the token on another step": replaceAfter(check, "      - name: Check the caller's mise.toml pins each tool installed above\n",
			"        run: |\n", "        env:\n"+token+"        run: |\n"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if scanReadsPackages(mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// TestAppCheckVerifiesImages checks that app-check.yml's build job runs
// divbast-verify-images before it sets up the builder, so no image the
// Containerfile names is pulled into a build before it is verified, and
// that the php input defaults to false: an app that is not PHP's gets no
// PHP. Against app-check.yml as it is, then with each broken.
func TestAppCheckVerifiesImages(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := verifiesImagesFirst(check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const (
		verify = "      - name: Verify the images the Containerfile builds from\n"
		buildx = "      - uses: docker/setup-buildx-action@"
	)
	for name, mutant := range map[string]string{
		"verified after the builder": moveStep(check, buildx, verify),
		"the old verifier":           strings.Replace(check, "run: .ci/bin/divbast-verify-images", "run: .ci/bin/divbast-verify-frankenphp", 1),
		"no verifier":                strings.Replace(check, "run: .ci/bin/divbast-verify-images", "run: true", 1),
		"php by default":             replaceAfter(check, "      php:\n", "        default: false\n", "        default: true\n"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if verifiesImagesFirst(mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// verifiesImagesFirst returns an error unless the build job runs
// .ci/bin/divbast-verify-images in a step before its first
// docker/setup-buildx-action, and the php input defaults to false.
func verifiesImagesFirst(workflow string) error {
	lines := linesOf(workflow)
	if !slices.Contains(declaration(lines, "php"), "default: false") {
		return errors.New("the php input does not default to false")
	}
	build := steps(jobsOf(lines)["build"])
	verify := stepsWhere(build, func(l line) bool { return strings.TrimSpace(l.text) == "run: .ci/bin/divbast-verify-images" })
	buildx := stepsWhere(build, isUses("docker/setup-buildx-action"))
	switch {
	case len(verify) != 1:
		return fmt.Errorf("the build job runs .ci/bin/divbast-verify-images in %d steps, want one", len(verify))
	case len(buildx) == 0:
		return errors.New("the build job sets up no builder")
	case verify[0] > buildx[0]:
		return fmt.Errorf("the build job verifies the images in step %d, after it sets up the builder in step %d", verify[0]+1, buildx[0]+1)
	}
	return nil
}

// TestAppCheckLogsInToDHI checks that app-check.yml's lint, build and test
// jobs log in to dhi.io, which answers nothing without a login, before the
// step that first reads a base image from it, when the caller passes a
// username; that the verify step has both credentials in its env; and
// that the input and the secret are optional, so no caller breaks.
// Against app-check.yml as it is, then with each of those broken.
func TestAppCheckLogsInToDHI(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := logsInToDHI(check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	if err := testLogsInToDHI(check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const (
		login    = "      - name: Log in to dhi.io\n"
		setup    = "      - run: just setup\n"
		verify   = "      - name: Verify the images the Containerfile builds from\n"
		username = "          DHI_USERNAME: ${{ inputs.dhi-username }}\n"
	)
	// onBuild applies f to the workflow from the build job on, so that it
	// reaches the build job's login and verify step rather than the lint
	// job's, which are written the same.
	onBuild := func(f func(string) string) string {
		head, tail, _ := strings.Cut(check, "\n  build:\n")
		return head + "\n  build:\n" + f(tail)
	}
	// onTest applies f to the test job only.
	onTest := func(f func(string) string) string {
		head, tail, _ := strings.Cut(check, "\n  test:\n")
		tail, rest, _ := strings.Cut(tail, "\n  scan:\n")
		return head + "\n  test:\n" + f(tail) + "\n  scan:\n" + rest
	}
	for name, mutant := range map[string]string{
		"test: docker login for any engine": onTest(func(tail string) string {
			return strings.Replace(tail, "matrix.engine == 'docker' && inputs.dhi-username", "inputs.dhi-username", 1)
		}),
		"test: docker login after the suite": onTest(func(tail string) string {
			return moveStep(tail, "      - name: Log in to dhi.io\n", "      - name: Acceptance suite\n")
		}),
		"test: docker login with another username": onTest(func(tail string) string {
			return strings.Replace(tail, "DHI_USERNAME: ${{ inputs.dhi-username }}", "DHI_USERNAME: someone", 1)
		}),
		"test: docker login with another password": onTest(func(tail string) string {
			return strings.Replace(tail, "DHI_TOKEN: ${{ secrets.DHI_TOKEN }}", "DHI_TOKEN: someone", 1)
		}),
		"test: no podman login": onTest(func(tail string) string {
			return strings.Replace(tail, "dhi-login.sh podman", "dhi-login.sh docker", 1)
		}),
		"test: podman login for any engine": onTest(func(tail string) string {
			return strings.Replace(tail, "matrix.engine == 'podman' && inputs.dhi-username", "inputs.dhi-username", 1)
		}),
		"test: podman login without the token in env": onTest(func(tail string) string {
			head, podman, _ := strings.Cut(tail, "Log in to dhi.io under podman")
			return head + "Log in to dhi.io under podman" + strings.Replace(podman, "          DHI_TOKEN: ${{ secrets.DHI_TOKEN }}\n", "", 1)
		}),
		"test: podman login before the user session": onTest(func(tail string) string {
			return moveStep(tail, "      - name: Log in to dhi.io under podman\n", "      - name: Give podman a systemd user session\n")
		}),
		"lint logs in after just setup": moveStep(check, setup, login),
		"build logs in after verify":    onBuild(func(tail string) string { return moveStep(tail, verify, login) }),
		"no if":                         strings.Replace(check, "        if: inputs.dhi-username != ''\n", "", 1),
		"the secret is required":        replaceAfter(check, "      DHI_TOKEN:\n", "required: false", "required: true"),
		"no env on verify":              onBuild(func(tail string) string { return strings.Replace(tail, username, "", 1) }),
		"the input has a default":       replaceAfter(check, "      dhi-username:\n", "default: ''", "default: someone"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if logsInToDHI(mutant) == nil && testLogsInToDHI(mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// logsInToDHI returns an error unless the dhi-username input defaults to
// the empty string and the DHI_TOKEN secret is not required, and each of the
// lint and build jobs has exactly one step logging Docker in with
// share/dhi-login.sh, given the input and the secret, that runs only when the
// input is set: in lint before the step that runs just setup, and in build
// before the one that runs .ci/bin/divbast-verify-images, whose env has both
// credentials.
func logsInToDHI(workflow string) error {
	lines := linesOf(workflow)
	if err := declaresDHI(lines); err != nil {
		return err
	}
	jobs := jobsOf(lines)
	if _, err := jobLogsInToDHI(jobs, "lint", runsScript("just setup")); err != nil {
		return err
	}
	st, err := jobLogsInToDHI(jobs, "build", runsScript(".ci/bin/divbast-verify-images"))
	if err != nil {
		return err
	}
	return hasDHIEnv(st)
}

// hasDHIEnv returns an error unless the step's env has both DHI credentials.
func hasDHIEnv(step []line) error {
	env, err := stepMapping(step, "env")
	if err != nil {
		return err
	}
	for _, want := range []string{"DHI_USERNAME: ${{ inputs.dhi-username }}", "DHI_TOKEN: ${{ secrets.DHI_TOKEN }}"} {
		if !slices.Contains(env, want) {
			return fmt.Errorf("the step's env lacks %s", want)
		}
	}
	return nil
}

// declaresDHI returns an error unless the dhi-username input defaults to
// the empty string and the DHI_TOKEN secret is not required, so that a
// caller passing neither keeps working.
func declaresDHI(lines []line) error {
	if !slices.Contains(declaration(lines, "dhi-username"), "default: ''") {
		return errors.New("the dhi-username input does not default to ''")
	}
	if !slices.Contains(declaration(lines, "DHI_TOKEN"), "required: false") {
		return errors.New("the DHI_TOKEN secret is not declared optional")
	}
	return nil
}

// runsScript matches a step's line that runs exactly script.
func runsScript(script string) func(line) bool {
	return func(l line) bool { return strings.TrimPrefix(strings.TrimSpace(l.text), "- ") == "run: "+script }
}

// jobLogsInToDHI returns an error unless the job has exactly one step
// logging Docker in to dhi.io, with both credentials in its env, that runs
// only when the input is set, before the one step first matches. It returns
// that step.
func jobLogsInToDHI(jobs map[string][]line, job string, first func(line) bool) ([]line, error) {
	st := steps(jobs[job])
	logins := stepsWhere(st, runsScript(".ci/share/dhi-login.sh docker"))
	firsts := stepsWhere(st, first)
	if len(logins) != 1 {
		return nil, fmt.Errorf("the %s job has %d docker login steps, want one", job, len(logins))
	}
	if len(firsts) != 1 {
		return nil, fmt.Errorf("the %s job has %d steps running the one the login must precede, want one", job, len(firsts))
	}
	login := st[logins[0]]
	switch {
	case !slices.ContainsFunc(login, func(l line) bool { return strings.TrimSpace(l.text) == "if: inputs.dhi-username != ''" }):
		return nil, fmt.Errorf("the %s job's login does not run exactly when the username is set", job)
	case logins[0] > firsts[0]:
		return nil, fmt.Errorf("the %s job logs in at step %d, after the step %d that reads the images", job, logins[0]+1, firsts[0]+1)
	}
	if err := hasDHIEnv(login); err != nil {
		return nil, fmt.Errorf("the %s job's login: %w", job, err)
	}
	return st[firsts[0]], nil
}

// TestLintLogsInToDHI checks that lint.yml's job logs in to dhi.io, which
// answers nothing without a login, before just setup and so before the
// lint's `docker build --check` reads a base image, when the caller passes
// a username; and that the input and the secret are optional, so no
// caller breaks. Against lint.yml as it is, then with each broken.
func TestLintLogsInToDHI(t *testing.T) {
	t.Parallel()
	lint := readWorkflows(t)["lint.yml"]
	if err := lintLogsInToDHI(lint); err != nil {
		t.Errorf("lint.yml: %v", err)
	}
	for name, mutant := range map[string]string{
		"logs in after just setup": moveStep(lint, "      - run: just setup\n", "      - name: Log in to dhi.io\n"),
		"no if":                    strings.Replace(lint, "        if: inputs.dhi-username != ''\n", "", 1),
		"another username":         strings.Replace(lint, "DHI_USERNAME: ${{ inputs.dhi-username }}", "DHI_USERNAME: someone", 1),
		"another password":         strings.Replace(lint, "DHI_TOKEN: ${{ secrets.DHI_TOKEN }}", "DHI_TOKEN: someone", 1),
		"no login":                 strings.Replace(lint, "run: .ci/share/dhi-login.sh docker", "run: true", 1),
		"the secret is required":   replaceAfter(lint, "      DHI_TOKEN:\n", "required: false", "required: true"),
		"the input has a default":  replaceAfter(lint, "      dhi-username:\n", "default: ''", "default: someone"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == lint {
				t.Fatal("the change changed nothing")
			}
			if lintLogsInToDHI(mutant) == nil {
				t.Error("passes lint.yml with " + name)
			}
		})
	}
}

// lintLogsInToDHI returns an error unless lint.yml declares the DHI input
// and secret optional and its lint job logs in to dhi.io with them, only
// when the input is set, before the step that runs just setup.
func lintLogsInToDHI(workflow string) error {
	lines := linesOf(workflow)
	if err := declaresDHI(lines); err != nil {
		return err
	}
	_, err := jobLogsInToDHI(jobsOf(lines), "lint", runsScript("just setup"))
	return err
}

// testLogsInToDHI returns an error unless the test job logs in to dhi.io,
// when the username is set, for the engine it runs, with both credentials in
// each step's env: Docker before the image is loaded, and Podman after the
// step that gives it its user session, so that the auth file lands where the
// rootless podman of the acceptance suite reads it, and before the suite.
func testLogsInToDHI(workflow string) error {
	st := steps(jobsOf(linesOf(workflow))["test"])
	docker := stepsWhere(st, runsScript(".ci/share/dhi-login.sh docker"))
	podman := stepsWhere(st, runsScript(".ci/share/dhi-login.sh podman"))
	named := func(name string) func(line) bool {
		return func(l line) bool { return strings.TrimPrefix(strings.TrimSpace(l.text), "- ") == "name: "+name }
	}
	session := stepsWhere(st, named("Give podman a systemd user session"))
	load := stepsWhere(st, named("Load the image under test"))
	suite := stepsWhere(st, named("Acceptance suite"))
	if len(docker) != 1 || len(podman) != 1 || len(session) != 1 || len(load) != 1 || len(suite) != 1 {
		return fmt.Errorf("the test job has %d docker login, %d podman login, %d user session, %d load and %d acceptance steps, want one each", len(docker), len(podman), len(session), len(load), len(suite))
	}
	for engine, i := range map[string]int{"docker": docker[0], "podman": podman[0]} {
		want := "if: matrix.engine == '" + engine + "' && inputs.dhi-username != ''"
		if !slices.ContainsFunc(st[i], func(l line) bool { return strings.TrimSpace(l.text) == want }) {
			return fmt.Errorf("the test job's %s login does not run exactly for %s when the username is set", engine, engine)
		}
		if err := hasDHIEnv(st[i]); err != nil {
			return fmt.Errorf("the test job's %s login: %w", engine, err)
		}
	}
	if docker[0] > load[0] || docker[0] > suite[0] {
		return fmt.Errorf("the test job's docker login at step %d is after the load at step %d or the suite at step %d", docker[0]+1, load[0]+1, suite[0]+1)
	}
	if session[0] >= podman[0] || podman[0] >= suite[0] {
		return errors.New("the test job's podman login is not between the user session and the acceptance suite")
	}
	return nil
}

// TestDHILoginKeepsTheTokenOffTheCommandLine checks that the script every
// dhi.io login step runs gives the engine the token on stdin.
func TestDHILoginKeepsTheTokenOffTheCommandLine(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../share/dhi-login.sh")
	if err != nil {
		t.Fatal(err)
	}
	const want = `printf '%s' "${DHI_TOKEN}" | "${engine}" login dhi.io --username "${DHI_USERNAME}" --password-stdin`
	if !strings.Contains(string(script), want) || strings.Count(string(script), "${DHI_TOKEN}") != 1 {
		t.Errorf("share/dhi-login.sh does not give the token on stdin alone, as %s", want)
	}
}

// TestAppCheckFullHistory checks that app-check.yml's lint job can check
// the caller out with its whole history, for a lint that scans every
// commit, when the caller passes full-history; that without it every
// job's checkout stays as shallow as before; and that the input is
// optional, so no caller breaks. Against app-check.yml as it is, then
// with each of those broken.
func TestAppCheckFullHistory(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := checksOutFullHistory(check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const (
		depth = "          fetch-depth: ${{ inputs.full-history && '0' || '1' }}\n"
		input = "      full-history:\n"
	)
	for name, mutant := range map[string]string{
		"no input default":           replaceAfter(check, input, "        default: false\n", ""),
		"the input defaults to true": replaceAfter(check, input, "default: false", "default: true"),
		"the input is a string":      replaceAfter(check, input, "type: boolean", "type: string"),
		"no fetch-depth":             strings.Replace(check, depth, "", 1),
		"always deep":                strings.Replace(check, depth, "          fetch-depth: 0\n", 1),
		// 0 is false in an expression, so this is always 1.
		"a number for the deep side": strings.Replace(check, depth, "          fetch-depth: ${{ inputs.full-history && 0 || 1 }}\n", 1),
		"inverted":                   strings.Replace(check, depth, "          fetch-depth: ${{ inputs.full-history && '1' || '0' }}\n", 1),
		"on the build checkout": onBuildJob(check, func(tail string) string {
			return strings.Replace(tail, "        with:\n          persist-credentials: false\n", "        with:\n"+depth+"          persist-credentials: false\n", 1)
		}),
		"on the ci checkout": strings.Replace(check, "          path: .ci\n", "          path: .ci\n"+depth, 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if checksOutFullHistory(mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// onBuildJob applies f to the workflow from the build job on.
func onBuildJob(workflow string, f func(string) string) string {
	head, tail, _ := strings.Cut(workflow, "\n  build:\n")
	return head + "\n  build:\n" + f(tail)
}

// checksOutFullHistory returns an error unless the full-history input is
// a boolean that defaults to false, the lint job's first checkout, the
// caller's, has fetch-depth ${{ inputs.full-history && '0' || '1' }} (the
// strings, since an expression reads the number 0 as false), and no
// other checkout in the workflow sets fetch-depth.
func checksOutFullHistory(workflow string) error {
	lines := linesOf(workflow)
	decl := declaration(lines, "full-history")
	if !slices.Contains(decl, "type: boolean") {
		return errors.New("the full-history input is not a boolean")
	}
	if !slices.Contains(decl, "default: false") {
		return errors.New("the full-history input does not default to false")
	}
	const want = "${{ inputs.full-history && '0' || '1' }}"
	for name, job := range jobsOf(lines) {
		for i, st := range steps(job) {
			if !slices.ContainsFunc(st, isUses("actions/checkout")) {
				continue
			}
			got := withInput(st, "fetch-depth")
			switch {
			case name == "lint" && i == 0 && got != want:
				return fmt.Errorf("the lint job's caller checkout has fetch-depth %q, want %q", got, want)
			case (name != "lint" || i != 0) && got != "":
				return fmt.Errorf("step %d of the %s job's checkout sets fetch-depth %q", i+1, name, got)
			}
		}
	}
	return nil
}

// TestAppCheckVerifiesListedContainerfiles checks that app-check.yml's
// lint job verifies the images of each Containerfile the caller lists in
// verify-containerfiles before just setup and just lint, which may run
// them: a template layer's SDK image, say, which the build job never
// sees. The input is optional, so no caller breaks. Against app-check.yml
// as it is, then with each of those broken.
func TestAppCheckVerifiesListedContainerfiles(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := verifiesListed(check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const (
		input  = "      verify-containerfiles:\n"
		listed = "      - name: Verify the images the listed Containerfiles build from\n"
		pins   = "      - name: Check the caller pins this commit of divbast/ci\n"
		grant  = "      attestations: read # a listed Containerfile may name divbast/frankenphp or divbast/native-tools images, whose attestation it checks\n"
	)
	for name, mutant := range map[string]string{
		"no input default":                    replaceAfter(check, input, "        default: ''\n", ""),
		"no if":                               strings.Replace(check, "        if: inputs.verify-containerfiles != ''\n", "", 1),
		"no DHI_TOKEN in env":                 replaceAfter(check, listed, "          DHI_TOKEN: ${{ secrets.DHI_TOKEN }}\n", ""),
		"the step moved before the pin check": moveStep(check, listed, pins),
		"the step moved after just setup":     moveStep(check, listed, "      - run: just lint\n"),
		"the step deleted":                    dropStep(check, listed),
		"the permission removed":              strings.Replace(check, grant, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if verifiesListed(mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// verifiesListed returns an error unless the verify-containerfiles input
// defaults to the empty string, the lint job's permissions include
// attestations: read, and the lint job has exactly one step whose run:
// invokes .ci/bin/divbast-verify-images -containerfile, which runs only
// when the input is set, has the list and the build job's verify step's
// credentials in its env, and comes after the pin check and before the
// step that runs just setup.
func verifiesListed(workflow string) error {
	lines := linesOf(workflow)
	if !slices.Contains(declaration(lines, "verify-containerfiles"), "default: ''") {
		return errors.New("the verify-containerfiles input does not default to ''")
	}
	lint := jobsOf(lines)["lint"]
	perms, err := mappingOf(lint, 4, "permissions")
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(perms, func(p string) bool {
		k, v, ok := strings.Cut(p, ":")
		return ok && k == "attestations" && unquote(v) == "read"
	}) {
		return errors.New("the lint job's permissions lack attestations: read")
	}
	st := steps(lint)
	named := func(name string) func(line) bool {
		return func(l line) bool { return strings.TrimPrefix(strings.TrimSpace(l.text), "- ") == "name: "+name }
	}
	var verify []int
	for i, s := range st {
		// A step with no run: script runs no tool, and reads as "".
		if script, _ := runScript(s); strings.Contains(script, ".ci/bin/divbast-verify-images -containerfile") {
			verify = append(verify, i)
		}
	}
	pins := stepsWhere(st, named("Check the caller pins this commit of divbast/ci"))
	setup := stepsWhere(st, func(l line) bool { return strings.TrimPrefix(strings.TrimSpace(l.text), "- ") == "run: just setup" })
	switch {
	case len(verify) != 1:
		return fmt.Errorf("the lint job runs .ci/bin/divbast-verify-images -containerfile in %d steps, want one", len(verify))
	case len(pins) != 1:
		return fmt.Errorf("the lint job has %d pin checks, want one", len(pins))
	case len(setup) != 1:
		return fmt.Errorf("the lint job runs just setup in %d steps, want one", len(setup))
	case verify[0] < pins[0]:
		return fmt.Errorf("the lint job verifies the listed images in step %d, before the pin check builds the tools in step %d", verify[0]+1, pins[0]+1)
	case verify[0] > setup[0]:
		return fmt.Errorf("the lint job verifies the listed images in step %d, after just setup in step %d", verify[0]+1, setup[0]+1)
	}
	step := st[verify[0]]
	if i := stepKey(step, "if"); i < 0 || strings.TrimPrefix(strings.TrimSpace(step[i].text), "- ") != "if: inputs.verify-containerfiles != ''" {
		return errors.New("the lint job's verify step does not run exactly when verify-containerfiles is set")
	}
	env, err := stepMapping(step, "env")
	if err != nil {
		return err
	}
	for _, want := range []string{
		"VERIFY_CONTAINERFILES: ${{ inputs.verify-containerfiles }}",
		"GH_TOKEN: ${{ github.token }}",
		"DHI_USERNAME: ${{ inputs.dhi-username }}",
		"DHI_TOKEN: ${{ secrets.DHI_TOKEN }}",
	} {
		if !slices.Contains(env, want) {
			return fmt.Errorf("the lint job's verify step's env lacks %s", want)
		}
	}
	return nil
}

// TestAppCheckVerifiesEachListedContainerfile runs the lint job's step
// that verifies the listed Containerfiles as GitHub runs a step that names
// no shell, bash -e, with a stand-in divbast-verify-images that records
// each Containerfile it is given and refuses one. The step must hand it
// each line that is not blank, in order, and stop and fail at a refusal.
func TestAppCheckVerifiesEachListedContainerfile(t *testing.T) {
	t.Parallel()
	st := steps(jobsOf(linesOf(readWorkflows(t)["app-check.yml"]))["lint"])
	at := stepsWhere(st, func(l line) bool {
		return strings.TrimPrefix(strings.TrimSpace(l.text), "- ") == "name: Verify the images the listed Containerfiles build from"
	})
	if len(at) != 1 {
		t.Fatalf("the lint job has %d steps verifying the listed Containerfiles, want one", len(at))
	}
	script, err := runScript(st[at[0]])
	if err != nil {
		t.Fatal(err)
	}
	const stub = "#!/usr/bin/env bash\n[ \"$1\" = -containerfile ] && [ \"$#\" = 2 ] || exit 2\n" +
		"printf '[%s]' \"$2\" >>calls\n[ \"$2\" != \"${REFUSE}\" ]\n"
	for _, tt := range []struct {
		name, list, refuse, want string
		fails                    bool
	}{
		{name: "each line not blank", list: "\nlayers/dotnet/Containerfile\n\n  \nlayers/go/Container file\n", want: "[layers/dotnet/Containerfile][layers/go/Container file]"},
		{name: "a last line with no newline", list: "a/Containerfile\nb/Containerfile", want: "[a/Containerfile][b/Containerfile]"},
		{name: "a refusal", list: "a/Containerfile\nb/Containerfile\nc/Containerfile\n", refuse: "b/Containerfile", want: "[a/Containerfile][b/Containerfile]", fails: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "step.sh", script)
			if err := os.MkdirAll(filepath.Join(dir, ".ci", "bin"), 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, dir, ".ci/bin/divbast-verify-images", stub)
			run := execx.OS{Env: []string{"BASH_ENV=", "VERIFY_CONTAINERFILES=" + tt.list, "REFUSE=" + tt.refuse}}
			res, err := run.Run(t.Context(), "bash", "-c", `cd -- "$1" && bash -e ./step.sh`, "bash", dir)
			if err != nil {
				t.Fatal(err)
			}
			if failed := res.Code != 0; failed != tt.fails {
				t.Errorf("the step exits %d, want a failure %t: %s", res.Code, tt.fails, res.Stderr)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			calls, err := root.ReadFile("calls")
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			if string(calls) != tt.want {
				t.Errorf("the step verifies %s, want %s", calls, tt.want)
			}
		})
	}
}

// TestAppCheckLoadsWithDockerLoad checks that app-check.yml's test job
// loads the image under test into Docker with docker load, from the OCI
// archive the build made, once a step before it has checked that Docker
// keeps its images in the containerd image store, and into Podman with
// skopeo, as before. skopeo's docker-daemon: transport refuses a zstd
// layer, and every layer of a Docker Hardened Image is one. Both steps run
// with bash and stand-ins for docker, podman, skopeo and just. Against
// app-check.yml as it is, then with each broken.
func TestAppCheckLoadsWithDockerLoad(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := loadsWithDockerLoad(t, check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const (
		store = "      - name: Check Docker keeps its images in the containerd store\n"
		load  = "      - name: Load the image under test\n"
	)
	for name, mutant := range map[string]string{
		"skopeo into docker-daemon": strings.Replace(check, "docker) docker load -i /tmp/image.tar ;;",
			`docker) skopeo copy "oci-archive:/tmp/image.tar" "docker-daemon:${image}" ;;`, 1),
		"no store check":              dropStep(check, store),
		"the store checked after":     moveStep(check, store, "      - name: Acceptance suite\n"),
		"the store checked on podman": replaceAfter(check, store, "if: matrix.engine == 'docker'", "if: matrix.engine == 'podman'"),
		"any store will do":           replaceAfter(check, store, "exit 1", "true"),
		"no inspect of the name":      replaceAfter(check, load, `"${ENGINE}" image inspect "${image}" >/dev/null`, "true"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if loadsWithDockerLoad(t, mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// loadsWithDockerLoad returns an error unless the test job has one step
// that runs docker info, on the docker leg alone, before the one step
// named "Load the image under test"; the first exits 0 when docker info
// reports the containerd snapshotter and non-zero, saying why, when it
// reports overlay2; and the second, as the docker leg, runs docker load
// on /tmp/image.tar and inspects IMAGE, with no skopeo, and as the podman
// leg copies the archive into containers-storage under IMAGE with skopeo
// and inspects it there.
func loadsWithDockerLoad(t *testing.T, workflow string) error {
	t.Helper()
	st := steps(jobsOf(linesOf(workflow))["test"])
	stores := stepsWhere(st, contains("docker info"))
	loads := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "- name: Load the image under test" })
	switch {
	case len(stores) != 1:
		return fmt.Errorf("the test job runs docker info in %d steps, want one", len(stores))
	case len(loads) != 1:
		return fmt.Errorf("the test job has %d steps loading the image, want one", len(loads))
	case stores[0] > loads[0]:
		return fmt.Errorf("the test job checks Docker's store in step %d, after it loads the image in step %d", stores[0]+1, loads[0]+1)
	case !slices.ContainsFunc(st[stores[0]], func(l line) bool { return strings.TrimSpace(l.text) == "if: matrix.engine == 'docker'" }):
		return errors.New("the store check does not run on the docker leg alone")
	}

	script, err := runScript(st[stores[0]])
	if err != nil {
		return err
	}
	for _, tt := range []struct {
		name, status string
		ok           bool
	}{
		{name: "containerd", status: `[["driver-type","io.containerd.snapshotter.v1"]]`, ok: true},
		{name: "overlay2", status: `[["Backing Filesystem","extfs"],["Supports d_type","true"],["Using metacopy","false"],["Native Overlay Diff","true"],["userxattr","false"]]`},
	} {
		dir := withBin(t)
		writeFile(t, dir, "bin/docker", "#!/usr/bin/env bash\n[ \"$1\" = info ] || exit 3\nprintf '%s\\n' \"${STATUS}\"\n")
		res := runStep(t, dir, script, "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"), "STATUS="+tt.status)
		switch {
		case (res.Code == 0) != tt.ok:
			return fmt.Errorf("with Docker on %s, the store check exits %d: %s", tt.name, res.Code, res.Stderr)
		case !tt.ok && len(bytes.TrimSpace(res.Stderr)) == 0:
			return fmt.Errorf("with Docker on %s, the store check fails saying nothing", tt.name)
		}
	}

	if script, err = runScript(st[loads[0]]); err != nil {
		return err
	}
	const image = "localhost/app:dev"
	for engine, want := range map[string][]string{
		"docker": {"docker load -i /tmp/image.tar", "docker image inspect " + image, "docker --version"},
		"podman": {
			"skopeo --version", "skopeo copy oci-archive:/tmp/image.tar containers-storage:" + image,
			"podman image inspect " + image, "podman --version",
		},
	} {
		dir := withBin(t)
		for _, tool := range []string{"docker", "podman", "skopeo"} {
			writeFile(t, dir, "bin/"+tool, "#!/usr/bin/env bash\nprintf '%s %s\\n' "+tool+" \"$*\" >> \"${CALLS}\"\n")
		}
		writeFile(t, dir, "bin/just", "#!/usr/bin/env bash\n[ \"$*\" = '--evaluate IMAGE' ] || exit 3\necho "+image+"\n")
		calls := filepath.Join(dir, "calls")
		res := runStep(t, dir, script, "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"), "ENGINE="+engine, "CALLS="+calls)
		if res.Code != 0 {
			return fmt.Errorf("on the %s leg, the load exits %d: %s", engine, res.Code, res.Stderr)
		}
		got, err := os.ReadFile(calls) //nolint:gosec // G304: the test's own temporary directory
		if err != nil {
			return fmt.Errorf("on the %s leg, the load runs nothing: %w", engine, err)
		}
		if g := strings.Split(strings.TrimSuffix(string(got), "\n"), "\n"); !slices.Equal(g, want) {
			return fmt.Errorf("on the %s leg, the load runs %q, want %q", engine, g, want)
		}
	}
	return nil
}

// TestAppCheckLabelsTheRevision checks that the build job labels the
// image with org.opencontainers.image.revision, set to the commit checked
// out and built, on every event the workflow runs on, so that docker
// inspect and podman inspect show it; and that the test fails with the
// label dropped, renamed, or read from anything but the checkout. Against
// app-check.yml as it is, then with each of those broken.
func TestAppCheckLabelsTheRevision(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := labelsTheRevision(t, check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const (
		build = "      - name: Build the image\n"
		label = `--label "org.opencontainers.image.revision=${revision}"`
	)
	for name, mutant := range map[string]string{
		"no label":           replaceAfter(check, build, label, ""),
		"another key":        replaceAfter(check, build, label, `--label "org.opencontainers.image.version=${revision}"`),
		"the event's commit": replaceAfter(check, build, "revision=$(git rev-parse HEAD)", "revision=${GITHUB_SHA}"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if labelsTheRevision(t, mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// labelsTheRevision returns an error unless the build job's one step
// named "Build the image", run on each event the workflow runs on, passes
// docker buildx build the label org.opencontainers.image.revision set to
// the commit git rev-parse HEAD names. GITHUB_SHA names another commit,
// so a step that labels with it fails.
func labelsTheRevision(t *testing.T, workflow string) error {
	t.Helper()
	st := steps(jobsOf(linesOf(workflow))["build"])
	builds := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "- name: Build the image" })
	if len(builds) != 1 {
		return fmt.Errorf("the build job has %d steps building the image, want one", len(builds))
	}
	script, err := runScript(st[builds[0]])
	if err != nil {
		return err
	}
	const (
		head  = "0123456789abcdef0123456789abcdef01234567"
		event = "fedcba9876543210fedcba9876543210fedcba98"
		want  = "org.opencontainers.image.revision=" + head
	)
	for _, name := range []string{"push", "pull_request", "merge_group", "schedule", "workflow_dispatch"} {
		dir := withBin(t)
		writeFile(t, dir, "bin/git", "#!/usr/bin/env bash\n[ \"$*\" = 'rev-parse HEAD' ] || exit 3\necho "+head+"\n")
		writeFile(t, dir, "bin/just", "#!/usr/bin/env bash\n[ \"$*\" = '--evaluate IMAGE' ] || exit 3\necho localhost/app:dev\n")
		writeFile(t, dir, "bin/docker", "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > \"${ARGS}\"\n")
		args := filepath.Join(dir, "args")
		res := runStep(t, dir, script, "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
			"GITHUB_EVENT_NAME="+name, "GITHUB_SHA="+event, "NO_CACHE_FILTERS=", "ARGS="+args)
		if res.Code != 0 {
			return fmt.Errorf("on %s, the build exits %d: %s", name, res.Code, res.Stderr)
		}
		got, err := os.ReadFile(args) //nolint:gosec // G304: the test's own temporary directory
		if err != nil {
			return fmt.Errorf("on %s, the build runs no docker: %w", name, err)
		}
		a := strings.Split(strings.TrimSuffix(string(got), "\n"), "\n")
		i := slices.Index(a, want)
		if i < 1 || a[i-1] != "--label" || slices.Index(a[i+1:], want) >= 0 {
			return fmt.Errorf("on %s, the build runs docker %q, want --label %s once", name, a, want)
		}
	}
	return nil
}

// TestAppCheckBuildGetsCI checks that the build job gives docker buildx
// build ci's checkout as the named build context divbast-ci, from which a
// Containerfile stage copies apt-locked, on every event the workflow runs
// on, and that the checkout it names is made, with no condition, before
// the build. Against app-check.yml as it is, then with each broken.
func TestAppCheckBuildGetsCI(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := buildGetsCI(t, check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const build = "      - name: Build the image\n"
	for name, mutant := range map[string]string{
		"no context":         replaceAfter(check, build, "            --build-context "+civerify.CIContext+"=.ci\n", ""),
		"another name":       replaceAfter(check, build, "--build-context "+civerify.CIContext+"=.ci", "--build-context ci=.ci"),
		"another directory":  replaceAfter(check, build, "--build-context "+civerify.CIContext+"=.ci", "--build-context "+civerify.CIContext+"=ci"),
		"checkout elsewhere": replaceAfter(check, "  build:\n", "          path: .ci\n", "          path: ci\n"),
		"checkout on a condition": replaceAfter(check, "  build:\n", "      - name: Check out divbast/ci at this workflow's commit\n",
			"      - name: Check out divbast/ci at this workflow's commit\n        if: github.repository != 'divbast/ci'\n"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if buildGetsCI(t, mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// buildGetsCI returns an error unless the build job checks ci out into
// .ci, in a step with no if:, before its one step named "Build the
// image", and that step passes docker --build-context divbast-ci=.ci
// once, on each event the workflow runs on.
func buildGetsCI(t *testing.T, workflow string) error {
	t.Helper()
	st := steps(jobsOf(linesOf(workflow))["build"])
	builds := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "- name: Build the image" })
	if len(builds) != 1 {
		return fmt.Errorf("the build job has %d steps building the image, want one", len(builds))
	}
	checkouts := stepsWhere(st[:builds[0]], func(l line) bool { return strings.TrimSpace(l.text) == "path: .ci" })
	if len(checkouts) != 1 {
		return fmt.Errorf("the build job checks out into .ci in %d steps before the build, want one", len(checkouts))
	}
	if stepKey(st[checkouts[0]], "if") >= 0 {
		return fmt.Errorf("line %d: the build job checks ci out into .ci on a condition", st[checkouts[0]][0].n)
	}
	script, err := runScript(st[builds[0]])
	if err != nil {
		return err
	}
	// civerify.CIContext is the name divbast-verify-images reads as ci's
	// checkout, so the two cannot drift apart
	const want = civerify.CIContext + "=.ci"
	for _, name := range []string{"push", "pull_request", "merge_group", "schedule", "workflow_dispatch"} {
		dir := withBin(t)
		writeFile(t, dir, "bin/git", "#!/usr/bin/env bash\necho 0123456789abcdef0123456789abcdef01234567\n")
		writeFile(t, dir, "bin/just", "#!/usr/bin/env bash\necho localhost/app:dev\n")
		writeFile(t, dir, "bin/docker", "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > \"${ARGS}\"\n")
		args := filepath.Join(dir, "args")
		res := runStep(t, dir, script, "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
			"GITHUB_EVENT_NAME="+name, "NO_CACHE_FILTERS=", "ARGS="+args)
		if res.Code != 0 {
			return fmt.Errorf("on %s, the build exits %d: %s", name, res.Code, res.Stderr)
		}
		got, err := os.ReadFile(args) //nolint:gosec // G304: the test's own temporary directory
		if err != nil {
			return fmt.Errorf("on %s, the build runs no docker: %w", name, err)
		}
		a := strings.Split(strings.TrimSuffix(string(got), "\n"), "\n")
		i := slices.Index(a, want)
		if i < 1 || a[i-1] != "--build-context" || slices.Index(a[i+1:], want) >= 0 {
			return fmt.Errorf("on %s, the build runs docker %q, want --build-context %s once", name, a, want)
		}
	}
	return nil
}

// TestRenovateHostRuleForDHI checks that renovate.yml gives Renovate a
// docker host rule for dhi.io, which answers nothing without a login, when
// the caller passes both a username and a token, and the JSON array []
// otherwise, since
// Renovate parses RENOVATE_HOST_RULES as JSON and an empty string would
// fail the parse; and that the input and the secret are optional, so no
// caller breaks. Against renovate.yml as it is, then with each of those
// broken.
func TestRenovateHostRuleForDHI(t *testing.T) {
	t.Parallel()
	renovate := readWorkflows(t)["renovate.yml"]
	if err := hostRuleForDHI(renovate); err != nil {
		t.Errorf("renovate.yml: %v", err)
	}
	for name, mutant := range map[string]string{
		"an empty string without credentials": strings.Replace(renovate, "|| '[]' }}", "|| '' }}", 1),
		"another host":                        strings.Replace(renovate, `"matchHost":"dhi.io"`, `"matchHost":"docker.io"`, 1),
		"the secret is not JSON":              strings.Replace(renovate, "toJSON(secrets.DHI_TOKEN)", "secrets.DHI_TOKEN", 1),
		"the secret is required":              replaceAfter(renovate, "      DHI_TOKEN:\n", "required: false", "required: true"),
		"the input has a default":             replaceAfter(renovate, "      dhi-username:\n", "default: ''", "default: someone"),
		"a rule with the username alone":      strings.Replace(renovate, "RENOVATE_HOST_RULES: ${{ inputs.dhi-username != '' && secrets.DHI_TOKEN != '' &&", "RENOVATE_HOST_RULES: ${{ inputs.dhi-username != '' &&", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == renovate {
				t.Fatal("the change changed nothing")
			}
			if hostRuleForDHI(mutant) == nil {
				t.Error("passes renovate.yml with " + name)
			}
		})
	}
}

// hostRuleForDHI returns an error unless the dhi-username input defaults
// to the empty string, the DHI_TOKEN secret is not required, and the
// renovatebot/github-action step's env sets RENOVATE_HOST_RULES to
// hostRulesExpr.
func hostRuleForDHI(workflow string) error {
	lines := linesOf(workflow)
	if !slices.Contains(declaration(lines, "dhi-username"), "default: ''") {
		return errors.New("the dhi-username input does not default to ''")
	}
	if !slices.Contains(declaration(lines, "DHI_TOKEN"), "required: false") {
		return errors.New("the DHI_TOKEN secret is not declared optional")
	}
	var found []int
	for _, job := range jobsOf(lines) {
		st := steps(job)
		for _, i := range stepsWhere(st, isUses("renovatebot/github-action")) {
			env, err := stepMapping(st[i], "env")
			if err != nil {
				return err
			}
			if !slices.Contains(env, "RENOVATE_HOST_RULES: "+hostRulesExpr) {
				return errors.New("the Renovate step's env does not set RENOVATE_HOST_RULES to the dhi.io host rule, or to [] without credentials")
			}
			found = append(found, i)
		}
	}
	if len(found) != 1 {
		return fmt.Errorf("%d renovatebot/github-action steps, want one", len(found))
	}
	return nil
}

// hostRulesExpr is RENOVATE_HOST_RULES: the dhi.io docker host rule with
// the username and the token as JSON strings when the caller passes
// both, and [] otherwise.
const hostRulesExpr = `${{ inputs.dhi-username != '' && secrets.DHI_TOKEN != '' && format('[{{"matchHost":"dhi.io","hostType":"docker","username":{0},"password":{1}}}]', toJSON(inputs.dhi-username), toJSON(secrets.DHI_TOKEN)) || '[]' }}`

// TestRenovateDockerAndDHIEnv checks that renovate.yml mounts the
// runner's Docker socket into Renovate's container, for divbast-apt-lock's
// pulls, with no docker-user, which would drop the image user's groups
// and with them its tool installs; that a step before it fails unless the
// socket belongs to the docker group the action adds; and that the DHI
// credentials reach the commands postUpgradeTasks run only as files: a
// step writes them, closed to all but the runner's user and the docker
// group, into a directory mounted read-only, RENOVATE_CUSTOM_ENV_VARIABLES
// names the files and never holds a value, since Renovate's debug log
// prints it, and is the JSON object {} without them, and a last step
// removes them however the job ended. Against renovate.yml as it is, then
// with each of those broken.
func TestRenovateDockerAndDHIEnv(t *testing.T) {
	t.Parallel()
	renovate := readWorkflows(t)["renovate.yml"]
	if err := dockerAndDHIEnv(renovate); err != nil {
		t.Errorf("renovate.yml: %v", err)
	}
	const mount = "          mount-docker-socket: true\n"
	for name, mutant := range map[string]string{
		"no socket":                           strings.Replace(renovate, mount, "", 1),
		"a docker-user":                       strings.Replace(renovate, mount, mount+"          docker-user: 12021:118\n", 1),
		"no socket check":                     strings.Replace(renovate, "stat -c %g /var/run/docker.sock", "echo 0", 1),
		"an empty string without credentials": strings.Replace(renovate, "|| '{}' }}", "|| '' }}", 1),
		"the token's value in the env":        strings.Replace(renovate, `"DHI_TOKEN_FILE":"/run/divbast-dhi/token"}'`, `"DHI_TOKEN_FILE":"/run/divbast-dhi/token"}'`+" && toJSON(secrets.DHI_TOKEN)", 1),
		"the files world-readable":            strings.Replace(renovate, `chmod 0640 "${dir}/username"`, `chmod 0644 "${dir}/username"`, 1),
		"no umask":                            strings.Replace(renovate, "          umask 077\n", "", 1),
		"the mount writable":                  strings.Replace(renovate, ":/run/divbast-dhi:ro'", ":/run/divbast-dhi'", 1),
		"no cleanup":                          strings.Replace(renovate, `rm -rf "${RUNNER_TEMP}/divbast-dhi"`, "true", 1),
		"a cleanup that can be skipped":       strings.Replace(renovate, "        if: always()\n", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == renovate {
				t.Fatal("the change changed nothing")
			}
			if dockerAndDHIEnv(mutant) == nil {
				t.Error("passes renovate.yml with " + name)
			}
		})
	}
}

// stepText is a step's lines, trimmed, one per line.
func stepText(step []line) string {
	var b strings.Builder
	for _, l := range step {
		b.WriteString(strings.TrimSpace(l.text) + "\n")
	}
	return b.String()
}

// dhiFileSteps are the lines the step that writes the DHI credentials
// must hold, and the cleanup step's.
var (
	dhiWriteLines = []string{
		"DHI_USERNAME: ${{ inputs.dhi-username }}",
		"DHI_TOKEN: ${{ secrets.DHI_TOKEN }}",
		"umask 077",
		`printf '%s' "${DHI_USERNAME}" >"${dir}/username"`,
		`printf '%s' "${DHI_TOKEN}" >"${dir}/token"`,
		`chgrp docker "${dir}" "${dir}/username" "${dir}/token"`,
		`chmod 0640 "${dir}/username" "${dir}/token"`,
		`chmod 0750 "${dir}"`,
	}
	dhiCleanupLines = []string{"if: always()", `run: rm -rf "${RUNNER_TEMP}/divbast-dhi"`}
)

// dockerAndDHIEnv returns an error unless the one renovatebot/github-action
// step's with sets mount-docker-socket to true, no docker-user, and
// docker-volumes to volumesExpr; a step before it compares the socket's
// group with docker's, and one writes the DHI credentials' files as
// dhiWriteLines say; its env sets RENOVATE_CUSTOM_ENV_VARIABLES to
// customEnvExpr; and a step after it removes the files, as
// dhiCleanupLines say.
func dockerAndDHIEnv(workflow string) error {
	var found int
	for _, job := range jobsOf(linesOf(workflow)) {
		st := steps(job)
		for _, i := range stepsWhere(st, isUses("renovatebot/github-action")) {
			found++
			with, err := stepMapping(st[i], "with")
			if err != nil {
				return err
			}
			if !slices.Contains(with, "mount-docker-socket: true") {
				return errors.New("the Renovate step does not mount the Docker socket")
			}
			if slices.ContainsFunc(with, func(s string) bool { return strings.HasPrefix(s, "docker-user:") }) {
				return errors.New("the Renovate step sets docker-user, which drops the image user's groups")
			}
			if !slices.Contains(with, "docker-volumes: "+volumesExpr) {
				return errors.New("the Renovate step does not mount the DHI credentials' directory read-only, and only /tmp without them")
			}
			var checked, written, removed bool
			for _, before := range st[:i] {
				text := stepText(before)
				checked = checked || strings.Contains(text, "stat -c %g /var/run/docker.sock") && strings.Contains(text, "getent group docker")
				written = written || !slices.ContainsFunc(dhiWriteLines, func(l string) bool { return !strings.Contains(text, l+"\n") })
			}
			for _, after := range st[i+1:] {
				text := stepText(after)
				removed = removed || !slices.ContainsFunc(dhiCleanupLines, func(l string) bool { return !strings.Contains(text, l+"\n") })
			}
			switch {
			case !checked:
				return errors.New("no step before Renovate's compares the Docker socket's group with docker's")
			case !written:
				return errors.New("no step before Renovate's writes the DHI credentials' files closed to all but the runner's user and the docker group")
			case !removed:
				return errors.New("no step after Renovate's removes the DHI credentials' files whatever happened")
			}
			env, err := stepMapping(st[i], "env")
			if err != nil {
				return err
			}
			if !slices.Contains(env, "RENOVATE_CUSTOM_ENV_VARIABLES: "+customEnvExpr) {
				return errors.New("the Renovate step's env does not set RENOVATE_CUSTOM_ENV_VARIABLES to the DHI credentials' files alone, or to {} without them")
			}
		}
	}
	if found != 1 {
		return fmt.Errorf("%d renovatebot/github-action steps, want one", found)
	}
	return nil
}

// volumesExpr is the Renovate step's docker-volumes: the action's default
// /tmp:/tmp, and the DHI credentials' directory, read-only, when the dhi
// step wrote it.
const volumesExpr = `${{ steps.dhi.outputs.written == 'true' && format('/tmp:/tmp;{0}/divbast-dhi:/run/divbast-dhi:ro', runner.temp) || '/tmp:/tmp' }}`

// customEnvExpr is RENOVATE_CUSTOM_ENV_VARIABLES: the paths of the DHI
// credentials' files when the dhi step wrote them, and {} otherwise.
const customEnvExpr = `${{ steps.dhi.outputs.written == 'true' && '{"DHI_USERNAME_FILE":"/run/divbast-dhi/username","DHI_TOKEN_FILE":"/run/divbast-dhi/token"}' || '{}' }}`

// allowedCommands are the regular expressions RENOVATE_ALLOWED_COMMANDS
// must decode to: the post-upgrade commands Renovate may run, each one
// exact command, anchored at both ends.
var allowedCommands = []string{
	`^go tool -modfile=tools/go\.mod templ generate$`,
	`^go tool -modfile=tools/go\.mod sqlc generate$`,
	`^go tool -modfile=tools/go\.mod ogen -config api/ogen\.yml -clean -package apigen -target internal/api/apigen api/openapi\.yaml$`,
	`^pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile$`,
	`^go run \./cmd/genicons$`,
	`^go run \./cmd/divbast-pins$`,
	`^go run \./layers/node/cmd/divbast-pins -C layers/node$`,
	`^go run \./cmd/divbast-playwright$`,
	`^go run \./cmd/modsync$`,
	`^go run \./cmd/divbast-seccomp-default$`,
	`^go run \./cmd/divbast-ci-checkout$`,
	`^go mod tidy$`,
	`^go -C test run \./cmd/divbast-seccomp-profile$`,
	`^go -C test mod tidy$`,
	`^go -C layers/python/test mod tidy$`,
	`^go -C \.ci run \./cmd/divbast-apt-lock -C \.\.$`,
	`^go -C \.ci run \./cmd/divbast-apt-lock -C \.\./layers/python$`,
	`^go -C \.ci run \./cmd/divbast-shard-lock -C \.\.$`,
	`^go -C \.ci run \./cmd/divbast-pins -C \.\.$`,
	`^go -C \.ci run \./cmd/divbast-pins -C \.\./layers/python$`,
}

// TestRenovateAllowedCommands checks that renovate.yml's Renovate step
// sets RENOVATE_ALLOWED_COMMANDS to a JSON array of exactly
// allowedCommands, that nothing else in the workflow sets the list, and
// that nothing turns on Renovate's shell for post-upgrade tasks, where a
// pattern could no longer bound what a command runs. Renovate parses the
// value as JSON5, which reads an unknown escape such as \. as the
// character alone, so the check decodes it as JSON, which refuses one.
// Against renovate.yml as it is, then with each of those broken.
func TestRenovateAllowedCommands(t *testing.T) {
	t.Parallel()
	renovate := readWorkflows(t)["renovate.yml"]
	if err := allowsCommands(renovate); err != nil {
		t.Errorf("renovate.yml: %v", err)
	}
	const (
		key      = "          RENOVATE_ALLOWED_COMMANDS:"
		genicons = `"^go run \\./cmd/genicons$"`
		last     = `"^go -C \\.ci run \\./cmd/divbast-pins -C \\.\\./layers/python$"`
	)
	for name, mutant := range map[string]string{
		"a dot escaped once":              strings.Replace(renovate, `go\\.mod templ`, `go\.mod templ`, 1),
		"a pattern unanchored":            strings.Replace(renovate, genicons, `"go run \\./cmd/genicons"`, 1),
		"pnpm install running scripts":    strings.Replace(renovate, ` --ignore-scripts --ignore-pnpmfile$"`, ` --ignore-pnpmfile$"`, 1),
		"pnpm install running a pnpmfile": strings.Replace(renovate, ` --ignore-pnpmfile$"`, `$"`, 1),
		"a pattern missing":               strings.Replace(renovate, ",\n            "+last+"]", "]", 1),
		"an extra pattern":                strings.Replace(renovate, last+"]", last+`, "^just generate$"]`, 1),
		"the list set again on the job":   strings.Replace(renovate, "    timeout-minutes: 30\n", "    timeout-minutes: 30\n    env:\n      RENOVATE_ALLOWED_COMMANDS: '[\".*\"]'\n", 1),
		"the shell turned on":             strings.Replace(renovate, key, "          RENOVATE_ALLOW_SHELL_EXECUTOR_FOR_POST_UPGRADE_COMMANDS: 'true'\n"+key, 1),
		"the list on one line":            strings.Replace(renovate, key+" >-\n            [", key+" [", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == renovate {
				t.Fatal("the change changed nothing")
			}
			if allowsCommands(mutant) == nil {
				t.Error("passes renovate.yml with " + name)
			}
		})
	}
}

// TestAllowedCommandsMatchOnlyTheirOwn holds allowedCommands, read by RE2
// as Renovate reads them, to the commands they are for: each of those
// matches, whole, and nothing near one does.
func TestAllowedCommandsMatchOnlyTheirOwn(t *testing.T) {
	t.Parallel()
	patterns := make([]*regexp.Regexp, 0, len(allowedCommands))
	for _, p := range allowedCommands {
		re, err := regexp.Compile(p)
		if err != nil {
			t.Fatal(err)
		}
		patterns = append(patterns, re)
	}
	for _, tt := range []struct {
		name, cmd string
		allowed   bool
	}{
		{name: "templ", cmd: "go tool -modfile=tools/go.mod templ generate", allowed: true},
		{name: "sqlc", cmd: "go tool -modfile=tools/go.mod sqlc generate", allowed: true},
		{name: "ogen", cmd: "go tool -modfile=tools/go.mod ogen -config api/ogen.yml -clean -package apigen -target internal/api/apigen api/openapi.yaml", allowed: true},
		{name: "pnpm", cmd: "pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile", allowed: true},
		{name: "genicons", cmd: "go run ./cmd/genicons", allowed: true},
		{name: "divbast-pins", cmd: "go run ./cmd/divbast-pins", allowed: true},
		{name: "the Node layer's divbast-pins", cmd: "go run ./layers/node/cmd/divbast-pins -C layers/node", allowed: true},
		{name: "divbast-playwright", cmd: "go run ./cmd/divbast-playwright", allowed: true},
		{name: "divbast-playwright checking", cmd: "go run ./cmd/divbast-playwright -check"},
		{name: "modsync", cmd: "go run ./cmd/modsync", allowed: true},
		{name: "divbast-seccomp-default", cmd: "go run ./cmd/divbast-seccomp-default", allowed: true},
		{name: "divbast-ci-checkout", cmd: "go run ./cmd/divbast-ci-checkout", allowed: true},
		{name: "divbast-seccomp-profile", cmd: "go -C test run ./cmd/divbast-seccomp-profile", allowed: true},
		{name: "go mod tidy at the root", cmd: "go mod tidy", allowed: true},
		{name: "go mod tidy in test", cmd: "go -C test mod tidy", allowed: true},
		{name: "go mod tidy in the Python layer's test", cmd: "go -C layers/python/test mod tidy", allowed: true},
		{name: "go mod tidy in another module", cmd: "go -C other mod tidy"},
		{name: "divbast-apt-lock", cmd: "go -C .ci run ./cmd/divbast-apt-lock -C ..", allowed: true},
		{name: "the Python layer's divbast-apt-lock", cmd: "go -C .ci run ./cmd/divbast-apt-lock -C ../layers/python", allowed: true},
		{name: "divbast-shard-lock", cmd: "go -C .ci run ./cmd/divbast-shard-lock -C ..", allowed: true},
		{name: "divbast-shard-lock on another folder", cmd: "go -C .ci run ./cmd/divbast-shard-lock -C ../layers/python"},
		{name: "ci's divbast-pins", cmd: "go -C .ci run ./cmd/divbast-pins -C ..", allowed: true},
		{name: "ci's divbast-pins for the Python layer", cmd: "go -C .ci run ./cmd/divbast-pins -C ../layers/python", allowed: true},
		{name: "ci's divbast-pins checking", cmd: "go -C .ci run ./cmd/divbast-pins -C .. -check"},
		{name: "ci's divbast-pins on another folder", cmd: "go -C .ci run ./cmd/divbast-pins -C ../layers/node"},
		{name: "ci's divbast-pins with a suffix", cmd: "go -C .ci run ./cmd/divbast-pins2 -C .."},
		{name: "divbast-apt-lock from the repository", cmd: "go run ./.ci/cmd/divbast-apt-lock"},
		{name: "divbast-apt-lock in another module", cmd: "go -C Xci run ./cmd/divbast-apt-lock -C .."},
		{name: "divbast-apt-lock on another folder", cmd: "go -C .ci run ./cmd/divbast-apt-lock -C ../layers/node"},
		{name: "divbast-apt-lock up the tree", cmd: "go -C .ci run ./cmd/divbast-apt-lock -C ../.."},
		{name: "divbast-apt-lock on any folder", cmd: "go -C .ci run ./cmd/divbast-apt-lock -C XX"},
		{name: "divbast-apt-lock checking", cmd: "go -C .ci run ./cmd/divbast-apt-lock -C .. -check"},
		{name: "divbast-apt-lock with a suffix", cmd: "go -C .ci run ./cmd/divbast-apt-lock2 -C .."},
		{name: "divbast-seccomp-profile without -C test", cmd: "go run ./cmd/divbast-seccomp-profile"},
		{name: "divbast-seccomp-profile in another module", cmd: "go -C other run ./cmd/divbast-seccomp-profile"},
		{name: "divbast-seccomp-profile with a trailing flag", cmd: "go -C test run ./cmd/divbast-seccomp-profile -x"},
		{name: "divbast-ci-checkout with a flag", cmd: "go run ./cmd/divbast-ci-checkout -x"},
		{name: "divbast-seccomp-profile checking", cmd: "go -C test run ./cmd/divbast-seccomp-profile -check"},
		{name: "divbast-ci-checkout elsewhere", cmd: "go run .Xcmd/divbast-ci-checkout"},
		{name: "divbast-seccomp-profile with a suffix", cmd: "go -C test run ./cmd/divbast-seccomp-profile2"},
		{name: "divbast-seccomp-default checking", cmd: "go run ./cmd/divbast-seccomp-default -check"},
		{name: "divbast-seccomp-default elsewhere", cmd: "go run ./cmd/divbast-seccomp-default -C /"},
		{name: "any character for templ's dot", cmd: "go tool -modfile=tools/goXmod templ generate"},
		{name: "any character for sqlc's dot", cmd: "go tool -modfile=tools/goXmod sqlc generate"},
		{name: "any character for ogen's config dot", cmd: "go tool -modfile=tools/go.mod ogen -config api/ogenXyml -clean -package apigen -target internal/api/apigen api/openapi.yaml"},
		{name: "any character for ogen's spec dot", cmd: "go tool -modfile=tools/go.mod ogen -config api/ogen.yml -clean -package apigen -target internal/api/apigen api/openapiXyaml"},
		{name: "ogen on another target", cmd: "go tool -modfile=tools/go.mod ogen -config api/ogen.yml -clean -package apigen -target / api/openapi.yaml"},
		{name: "ogen with another flag", cmd: "go tool -modfile=tools/go.mod ogen -config api/ogen.yml -clean -package apigen -target internal/api/apigen api/openapi.yaml -debug.ignoreNotImplemented all"},
		{name: "any character for genicons' dot", cmd: "go run X/cmd/genicons"},
		{name: "another flag", cmd: "go tool -modfile=tools/go.mod templ generate --watch"},
		{name: "a second command", cmd: "go tool -modfile=tools/go.mod sqlc generate; go run ./x"},
		{name: "a second line", cmd: "go tool -modfile=tools/go.mod sqlc generate\ngo run ./x"},
		{name: "a leading blank", cmd: " go tool -modfile=tools/go.mod sqlc generate"},
		{name: "a command before templ", cmd: "env GOFLAGS=-x go tool -modfile=tools/go.mod templ generate"},
		{name: "a command before pnpm", cmd: "npx pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile"},
		{name: "a command before genicons", cmd: "env GOFLAGS=-x go run ./cmd/genicons"},
		{name: "pnpm with another flag", cmd: "pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile --force"},
		{name: "another subcommand", cmd: "go tool -modfile=tools/go.mod sqlc diff"},
		{name: "pnpm running scripts", cmd: "pnpm install --frozen-lockfile --ignore-pnpmfile"},
		{name: "pnpm running a pnpmfile", cmd: "pnpm install --frozen-lockfile --ignore-scripts"},
		{name: "pnpm flags reordered", cmd: "pnpm install --ignore-pnpmfile --frozen-lockfile --ignore-scripts"},
		{name: "pnpm resolving", cmd: "pnpm install --ignore-scripts --ignore-pnpmfile"},
		{name: "genicons elsewhere", cmd: "go run .Xcmd/genicons"},
		{name: "genicons with an argument", cmd: "go run ./cmd/genicons -out x"},
		{name: "divbast-pins elsewhere", cmd: "go run .Xcmd/divbast-pins"},
		{name: "divbast-pins checking", cmd: "go run ./cmd/divbast-pins -check"},
		{name: "divbast-pins with a suffix", cmd: "go run ./cmd/divbast-pins2"},
		{name: "the Python layer's own divbast-pins", cmd: "go run ./layers/python/cmd/divbast-pins -C layers/python"},
		{name: "a layer's divbast-pins in another layer's folder", cmd: "go run ./layers/python/cmd/divbast-pins -C layers/node"},
		{name: "a layer's divbast-pins in the root", cmd: "go run ./layers/node/cmd/divbast-pins"},
		{name: "a layer's divbast-pins checking", cmd: "go run ./layers/node/cmd/divbast-pins -C layers/node -check"},
		{name: "a layer's divbast-pins elsewhere", cmd: "go run ./layers/nodeX/cmd/divbast-pins -C layers/node"},
		{name: "any character for a layer's dot", cmd: "go run X/layers/python/cmd/divbast-pins -C layers/python"},
		{name: "another layer's divbast-pins", cmd: "go run ./layers/dotnet/cmd/divbast-pins -C layers/dotnet"},
		{name: "a layer's divbast-pins up the tree", cmd: "go run ./layers/node/cmd/divbast-pins -C layers/node/.."},
		{name: "modsync elsewhere", cmd: "go run .Xcmd/modsync"},
		{name: "modsync with an argument", cmd: "go run ./cmd/modsync -check"},
		{name: "modsync with a suffix", cmd: "go run ./cmd/modsync2"},
		{name: "a command before modsync", cmd: "env GOFLAGS=-x go run ./cmd/modsync"},
		{name: "another program", cmd: "go run ./cmd/pisati"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := slices.ContainsFunc(patterns, func(re *regexp.Regexp) bool { return re.MatchString(tt.cmd) })
			if got != tt.allowed {
				t.Errorf("allowedCommands allow %q: %t, want %t", tt.cmd, got, tt.allowed)
			}
		})
	}
}

// allowsCommands returns an error unless the workflow's one
// renovatebot/github-action step sets RENOVATE_ALLOWED_COMMANDS, as a >-
// block, to a JSON array of exactly allowedCommands; no other line sets
// the list; and no line turns on Renovate's shell for post-upgrade tasks,
// in its env name or its config name.
func allowsCommands(workflow string) error {
	lines := linesOf(workflow)
	sets := 0
	for _, l := range lines {
		lower := strings.ToLower(l.text)
		if strings.Contains(lower, "allow_shell_executor") || strings.Contains(lower, "allowshellexecutor") {
			return fmt.Errorf("line %d turns on Renovate's shell for post-upgrade tasks", l.n)
		}
		if strings.Contains(lower, "allowed_commands") || strings.Contains(lower, "allowedcommands") {
			sets++
		}
	}
	if sets != 1 {
		return fmt.Errorf("%d lines set Renovate's allowed commands, want one: the Renovate step's env", sets)
	}
	var values []string
	for _, job := range jobsOf(lines) {
		st := steps(job)
		for _, i := range stepsWhere(st, isUses("renovatebot/github-action")) {
			env, err := stepMapping(st[i], "env")
			if err != nil {
				return err
			}
			v, err := foldedValue(env, "RENOVATE_ALLOWED_COMMANDS")
			if err != nil {
				return err
			}
			values = append(values, v)
		}
	}
	if len(values) != 1 {
		return fmt.Errorf("%d renovatebot/github-action steps, want one", len(values))
	}
	var got []string
	if err := json.Unmarshal([]byte(values[0]), &got); err != nil {
		return fmt.Errorf("RENOVATE_ALLOWED_COMMANDS is not a JSON array of strings: %w", err)
	}
	if !slices.Equal(got, allowedCommands) {
		return fmt.Errorf("RENOVATE_ALLOWED_COMMANDS allows %q, want exactly %q", got, allowedCommands)
	}
	return nil
}

// foldedValue returns the value of key in a mapping's lines, as
// mappingOf gives them, written as a >- block whose lines share one
// indent: those lines joined by blanks, as YAML folds them. Any other
// form of the key is an error, as is the key missing.
func foldedValue(mapping []string, key string) (string, error) {
	for i, l := range mapping {
		v, ok := strings.CutPrefix(l, key+":")
		if !ok {
			continue
		}
		if strings.TrimSpace(v) != ">-" {
			return "", fmt.Errorf("%s: is %q, want a >- block", key, strings.TrimSpace(v))
		}
		var parts []string
		at := -1
		for _, next := range mapping[i+1:] {
			ind := indent(next)
			if ind == 0 {
				break
			}
			if at < 0 {
				at = ind
			}
			if ind != at {
				return "", fmt.Errorf("%s: the >- block's lines are at more than one indent", key)
			}
			parts = append(parts, strings.TrimSpace(next))
		}
		if len(parts) == 0 {
			return "", fmt.Errorf("%s: an empty >- block", key)
		}
		return strings.Join(parts, " "), nil
	}
	return "", fmt.Errorf("no %s", key)
}

// scanReadsPackages returns an error unless the workflow's scan job grants
// packages: read, saying why, and no other job grants packages at all;
// and unless, in the scan job, GH_TOKEN is ${{ github.token }} in the env
// of the one step that runs just scan, and of no other step nor the job.
func scanReadsPackages(workflow string) error {
	jobs := jobsOf(linesOf(workflow))
	if jobs["scan"] == nil {
		return errors.New("no scan job")
	}
	for _, name := range slices.Sorted(maps.Keys(jobs)) {
		perms, err := mappingOf(jobs[name], 4, "permissions")
		if err != nil {
			return fmt.Errorf("job %s: %w", name, err)
		}
		var grants []string
		for _, p := range perms {
			if k, _, _ := strings.Cut(p, ":"); k == "packages" {
				grants = append(grants, p)
			}
		}
		switch {
		case name != "scan" && len(grants) > 0:
			return fmt.Errorf("job %s grants %q, which only scan needs", name, grants)
		case name != "scan":
		case len(grants) != 1 || unquote(strings.TrimPrefix(grants[0], "packages:")) != "read":
			return fmt.Errorf("job scan grants %q, not packages: read", grants)
		case !strings.Contains(grants[0], " # "):
			return fmt.Errorf("job scan grants %q without a comment saying what for", grants[0])
		}
	}
	job := jobs["scan"]
	if v, ok := jobEnv(job)["GH_TOKEN"]; ok {
		return fmt.Errorf("job scan sets GH_TOKEN:%s for every step", v)
	}
	var given []string
	for _, s := range steps(job) {
		env, err := stepMapping(s, "env")
		if err != nil {
			return err
		}
		for _, e := range env {
			if k, v, _ := strings.Cut(e, ":"); k == "GH_TOKEN" {
				given = append(given, value(s, "name"))
				if unquote(v) != "${{ github.token }}" {
					return fmt.Errorf("line %d gives GH_TOKEN %s, not ${{ github.token }}", s[0].n, strings.TrimSpace(v))
				}
				if script, err := runScript(s); err != nil || strings.TrimSpace(script) != "just scan" {
					return fmt.Errorf("line %d gives the token to a step that runs %q, not just scan", s[0].n, script)
				}
			}
		}
	}
	if len(given) != 1 {
		return fmt.Errorf("job scan gives GH_TOKEN to the steps %q, want the one that runs just scan", given)
	}
	return nil
}

// TestScanPinsWhatItInstalls checks that app-check.yml's scan job
// installs cosign, which divbast-scan runs to verify Docker's VEX
// document for a Containerfile's final stage's dhi.io base, and that
// its check of the caller's mise.toml covers exactly the tools the job
// installs, core:go under the go mise lists it as: a tool installed and
// not checked could be one the caller never pinned. Against app-check.yml
// as it is, then with each broken.
func TestScanPinsWhatItInstalls(t *testing.T) {
	t.Parallel()
	check := readWorkflows(t)["app-check.yml"]
	if err := scanPinsWhatItInstalls(check); err != nil {
		t.Errorf("app-check.yml: %v", err)
	}
	const (
		install = "          install_args: core:go aqua:casey/just aqua:aquasecurity/trivy aqua:anchore/grype aqua:sigstore/cosign\n"
		loop    = "          for tool in go aqua:casey/just aqua:aquasecurity/trivy aqua:anchore/grype aqua:sigstore/cosign; do\n"
		pins    = "      - name: Check the caller's mise.toml pins each tool installed above\n"
	)
	for name, mutant := range map[string]string{
		"cosign neither installed nor checked": strings.Replace(strings.ReplaceAll(check, install, strings.Replace(install, " aqua:sigstore/cosign", "", 1)),
			loop, strings.Replace(loop, " aqua:sigstore/cosign", "", 1), 1),
		"cosign installed, not checked": strings.Replace(check, loop, strings.Replace(loop, " aqua:sigstore/cosign", "", 1), 1),
		"cosign checked, not installed": strings.ReplaceAll(check, install, strings.Replace(install, " aqua:sigstore/cosign", "", 1)),
		"cosign in one try alone":       strings.Replace(check, install, strings.Replace(install, " aqua:sigstore/cosign", "", 1), 1),
		"cosign by another name":        strings.ReplaceAll(check, install, strings.Replace(install, "aqua:sigstore/cosign", "cosign", 1)),
		"grype neither installed nor checked": strings.Replace(strings.ReplaceAll(check, install, strings.Replace(install, " aqua:anchore/grype", "", 1)),
			loop, strings.Replace(loop, " aqua:anchore/grype", "", 1), 1),
		"grype installed, not checked": strings.Replace(check, loop, strings.Replace(loop, " aqua:anchore/grype", "", 1), 1),
		"grype checked, not installed": strings.ReplaceAll(check, install, strings.Replace(install, " aqua:anchore/grype", "", 1)),
		"no check":                     dropStep(check, pins),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == check {
				t.Fatal("the change changed nothing")
			}
			if scanPinsWhatItInstalls(mutant) == nil {
				t.Error("passes app-check.yml with " + name)
			}
		})
	}
}

// scanPinsWhatItInstalls returns an error unless the scan job has two
// jdx/mise-action steps, a try and a second one, whose install_args are the
// same and name aqua:sigstore/cosign and aqua:anchore/grype, and one step that checks the caller's mise.toml pins
// each tool, whose
// for tool in … loop names exactly what that step installs, with core:go
// read as go.
func scanPinsWhatItInstalls(workflow string) error {
	st := steps(jobsOf(linesOf(workflow))["scan"])
	mise := stepsWhere(st, isUses("jdx/mise-action"))
	if len(mise) != 2 {
		return fmt.Errorf("the scan job has %d jdx/mise-action steps, want two", len(mise))
	}
	installed := strings.Fields(value(st[mise[0]], "install_args"))
	if again := strings.Fields(value(st[mise[1]], "install_args")); !slices.Equal(again, installed) {
		return fmt.Errorf("the scan job's second try installs %q, and its first %q", again, installed)
	}
	for tool, why := range map[string]string{
		"aqua:sigstore/cosign": "which divbast-scan runs to verify DHI's VEX document",
		"aqua:anchore/grype":   "which divbast-scan runs for an image that says ID=dhi",
	} {
		if !slices.Contains(installed, tool) {
			return fmt.Errorf("the scan job installs %q, without %s, %s", installed, tool, why)
		}
	}
	checks := stepsWhere(st, contains("name: Check the caller's mise.toml pins each tool installed above"))
	if len(checks) != 1 {
		return fmt.Errorf("the scan job checks the caller's pins in %d steps, want one", len(checks))
	}
	script, err := runScript(st[checks[0]])
	if err != nil {
		return err
	}
	var checked []string
	for l := range strings.Lines(script) {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), "for tool in "); ok {
			list, _, _ := strings.Cut(rest, ";")
			checked = strings.Fields(list)
		}
	}
	want := make([]string, 0, len(installed))
	for _, tool := range installed {
		want = append(want, strings.TrimPrefix(tool, "core:"))
	}
	slices.Sort(want)
	if got := slices.Sorted(slices.Values(checked)); !slices.Equal(got, want) {
		return fmt.Errorf("the scan job checks the pins of %q, and installs %q", got, want)
	}
	return nil
}

// TestRenovateTokenReadsDependabotAlerts checks that renovate.yml's App
// token asks to read Dependabot alerts. Renovate reads a repository's
// alerts to raise its security updates, and given a token that cannot, it
// warns in its log and raises none: nothing would fail to say so. Against
// renovate.yml as it is, then with the permission taken out, which the
// check must refuse.
func TestRenovateTokenReadsDependabotAlerts(t *testing.T) {
	t.Parallel()
	renovate := readWorkflows(t)["renovate.yml"]
	if err := readsDependabotAlerts(renovate); err != nil {
		t.Errorf("renovate.yml: %v", err)
	}
	const perm = "          permission-vulnerability-alerts: read\n"
	for name, mutant := range map[string]string{
		"taken out":     strings.Replace(renovate, perm, "", 1),
		"commented out": strings.Replace(renovate, perm, "          # permission-vulnerability-alerts: read\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == renovate {
				t.Fatal("the change changed nothing")
			}
			if readsDependabotAlerts(mutant) == nil {
				t.Error("passes renovate.yml with permission-vulnerability-alerts " + name)
			}
		})
	}
}

// readsDependabotAlerts returns an error unless the workflow has a step
// that mints a GitHub App token, and each such step asks for
// permission-vulnerability-alerts: read.
func readsDependabotAlerts(workflow string) error {
	minted := false
	for _, job := range jobsOf(linesOf(workflow)) {
		for _, step := range steps(job) {
			if !slices.ContainsFunc(step, mintsAppToken) {
				continue
			}
			minted = true
			if !slices.ContainsFunc(step, func(l line) bool {
				v, ok := strings.CutPrefix(strings.TrimSpace(l.text), "permission-vulnerability-alerts:")
				return ok && unquote(v) == "read"
			}) {
				return fmt.Errorf("line %d mints a token without permission-vulnerability-alerts: read,"+
					" so Renovate cannot read the Dependabot alerts it raises security updates for", step[0].n)
			}
		}
	}
	if !minted {
		return errors.New("no step mints a GitHub App token")
	}
	return nil
}

// mintsAppToken reports whether l is a step's uses: line for
// actions/create-github-app-token, read as GitHub reads it and as
// pin.FromWorkflows reads a call to divbast/ci: the owner and repository
// in any case, the value quoted or not, in block style or in a flow
// mapping. A spelling read more narrowly than GitHub's would mint a token
// in a job this guard never looked at (backlog CI-4).
func mintsAppToken(l line) bool {
	return appTokenUses.MatchString(l.text)
}

// appTokenUses is a uses: key that calls actions/create-github-app-token.
var appTokenUses = regexp.MustCompile(`(?:^\s*(?:-\s+)?|[{,]\s*)uses:\s*["']?(?i:actions/create-github-app-token)@`)

// TestStallContentGated checks that stall.yml's content-gated input, off
// unless a caller sets it, reaches divbast-stall as -content-gated in the
// slots job alone: a caller that leaves it unset sees the checks run as
// they always have, and the other checks would refuse the flag. Against
// stall.yml as it is, then with each link from the input to the command
// broken, which the check must refuse.
func TestStallContentGated(t *testing.T) {
	t.Parallel()
	stall := readWorkflows(t)["stall.yml"]
	if err := passesContentGated(t, stall); err != nil {
		t.Errorf("stall.yml: %v", err)
	}
	const (
		input   = "      content-gated:\n"
		boolean = "        type: boolean\n"
		dflt    = "        default: false\n"
		env     = "          CONTENT_GATED: ${{ inputs.content-gated }}\n"
		test    = `[[ "${CHECK}" == slots && "${CONTENT_GATED}" == true ]]`
	)
	for name, mutant := range map[string]string{
		"input taken out":          strings.Replace(stall, input, "      content-gated-not:\n", 1),
		"on by default":            strings.Replace(stall, boolean+dflt, boolean+"        default: true\n", 1),
		"not passed to the step":   strings.Replace(stall, env, "", 1),
		"another input passed":     strings.Replace(stall, env, "          CONTENT_GATED: ${{ inputs.lost-slots }}\n", 1),
		"passed to every check":    strings.Replace(stall, test, `[[ "${CONTENT_GATED}" == true ]]`, 1),
		"passed whatever it says":  strings.Replace(stall, test, `[[ "${CHECK}" == slots ]]`, 1),
		"never given to the check": strings.Replace(stall, " -content-gated\n", "\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == stall {
				t.Fatal("the change changed nothing")
			}
			if passesContentGated(t, mutant) == nil {
				t.Error("passes stall.yml with content-gated " + name)
			}
		})
	}
}

// passesContentGated returns an error unless the workflow declares a
// boolean content-gated input that defaults to false, its stall job's step
// that runs divbast-stall maps the input to CONTENT_GATED, and that step's
// script, run with bash and a stand-in for divbast-stall, passes
// -content-gated to the slots check when CONTENT_GATED is true, and to no
// check otherwise.
func passesContentGated(t *testing.T, workflow string) error {
	t.Helper()
	lines := linesOf(workflow)

	decl := declaration(lines, "content-gated")
	if !slices.Contains(decl, "type: boolean") || !slices.Contains(decl, "default: false") {
		return fmt.Errorf("declares content-gated as %q, not a boolean input that defaults to false", decl)
	}

	step, err := stallStep(lines)
	if err != nil {
		return err
	}
	if !setsEnv(step, "CONTENT_GATED", "${{ inputs.content-gated }}") {
		return fmt.Errorf("line %d runs divbast-stall with no CONTENT_GATED: ${{ inputs.content-gated }} in its env", step[0].n)
	}

	script, err := runScript(step)
	if err != nil {
		return err
	}
	for _, tt := range []struct{ check, gated, want string }{
		{check: "slots", gated: "true", want: "[slots][-content-gated]"},
		{check: "slots", gated: "false", want: "[slots]"},
		{check: "open", gated: "true", want: "[open]"},
		{check: "stuck", gated: "true", want: "[stuck]"},
		{check: "renovate", gated: "false", want: "[renovate]"},
	} {
		got, err := runStall(t, script, tt.check, tt.gated)
		if err != nil {
			return err
		}
		if got != tt.want {
			return fmt.Errorf("with CHECK=%s and CONTENT_GATED=%s, runs divbast-stall with %s, want %s", tt.check, tt.gated, got, tt.want)
		}
	}
	return nil
}

// stallStep returns the stall job's step that runs divbast-stall.
func stallStep(lines []line) ([]line, error) {
	var step []line
	for _, st := range steps(jobsOf(lines)["stall"]) {
		if slices.ContainsFunc(st, func(l line) bool { return strings.Contains(l.text, ".ci/bin/divbast-stall") }) {
			step = st
		}
	}
	if step == nil {
		return nil, errors.New("the stall job has no step that runs .ci/bin/divbast-stall")
	}
	return step, nil
}

// setsEnv reports whether step has a line that sets name to value, as an env
// entry does.
func setsEnv(step []line, name, value string) bool {
	return slices.ContainsFunc(step, func(l line) bool {
		k, v, ok := strings.Cut(strings.TrimSpace(l.text), ":")
		return ok && k == name && unquote(v) == value
	})
}

// TestStallSlotJob checks that stall.yml's slot-job input, empty unless a
// caller sets it, reaches divbast-stall as SLOT_JOB in the step that runs
// it: the job of each slot run whose conclusion a content-gated slots
// check reads, rather than the whole run's (backlog CI-7). Against
// stall.yml as it is, then with each link from the input to the command
// broken, which the check must refuse.
func TestStallSlotJob(t *testing.T) {
	t.Parallel()
	stall := readWorkflows(t)["stall.yml"]
	if err := passesSlotJob(stall); err != nil {
		t.Errorf("stall.yml: %v", err)
	}
	const (
		input = "      slot-job:\n"
		env   = "          SLOT_JOB: ${{ inputs.slot-job }}\n"
	)
	for name, mutant := range map[string]string{
		"input taken out":        strings.Replace(stall, input, "      slot-job-not:\n", 1),
		"a job by default":       replaceAfter(stall, input, "        default: ''\n", "        default: publish\n"),
		"a boolean":              replaceAfter(stall, input, "        type: string\n", "        type: boolean\n"),
		"not passed to the step": strings.Replace(stall, env, "", 1),
		"another input passed":   strings.Replace(stall, env, "          SLOT_JOB: ${{ inputs.slot-workflow }}\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == stall {
				t.Fatal("the change changed nothing")
			}
			if passesSlotJob(mutant) == nil {
				t.Error("passes stall.yml with slot-job " + name)
			}
		})
	}
}

// passesSlotJob returns an error unless the workflow declares a string
// slot-job input that defaults to empty, and its stall job's step that
// runs divbast-stall maps the input to SLOT_JOB.
func passesSlotJob(workflow string) error {
	lines := linesOf(workflow)
	decl := declaration(lines, "slot-job")
	if !slices.Contains(decl, "type: string") || !slices.Contains(decl, "default: ''") {
		return fmt.Errorf("declares slot-job as %q, not a string input that defaults to empty", decl)
	}
	step, err := stallStep(lines)
	if err != nil {
		return err
	}
	if !setsEnv(step, "SLOT_JOB", "${{ inputs.slot-job }}") {
		return fmt.Errorf("line %d runs divbast-stall with no SLOT_JOB: ${{ inputs.slot-job }} in its env", step[0].n)
	}
	return nil
}

// TestStallDefaults pins the defaults of stall.yml's inputs that callers
// get without setting them: Renovate may go 48 hours without a successful
// run, since GitHub starts daily crons hours late, the caller's stall
// workflow is stall.yml, which its step passes to flaky, and every check
// runs.
func TestStallDefaults(t *testing.T) {
	t.Parallel()
	lines := linesOf(readWorkflows(t)["stall.yml"])
	if got := defaultOf(lines, "run-hours"); got != "48" {
		t.Errorf("run-hours defaults to %q, want 48", got)
	}
	if got := defaultOf(lines, "stall-workflow"); got != "stall.yml" {
		t.Errorf("stall-workflow defaults to %q, want stall.yml", got)
	}
	var checks []string
	raw := defaultOf(lines, "checks")
	if err := json.Unmarshal([]byte(strings.Trim(raw, "'")), &checks); err != nil {
		t.Fatalf("checks defaults to %q, not a JSON array: %v", raw, err)
	}
	want := []string{"open", "stuck", "renovate", "slots", "lookups", "flaky"}
	if !slices.Equal(checks, want) {
		t.Errorf("checks defaults to %q, want %q", checks, want)
	}
	step, err := stallStep(lines)
	if err != nil {
		t.Fatal(err)
	}
	if !setsEnv(step, "STALL_WORKFLOW", "${{ inputs.stall-workflow }}") {
		t.Errorf("line %d runs divbast-stall with no STALL_WORKFLOW: ${{ inputs.stall-workflow }} in its env", step[0].n)
	}
}

// defaultOf returns the text after "default: " in a workflow_call input's
// declaration, or "" when it has none.
func defaultOf(lines []line, input string) string {
	for _, d := range declaration(lines, input) {
		if v, ok := strings.CutPrefix(d, "default: "); ok {
			return v
		}
	}
	return ""
}

// declaration returns the lines below a workflow_call input's name, each
// trimmed: its type, default and the rest.
func declaration(lines []line, input string) []string {
	var decl []string
	for i, l := range lines {
		if l.text != "      "+input+":" {
			continue
		}
		for _, d := range lines[i+1:] {
			if indent(d.text) <= 6 {
				break
			}
			decl = append(decl, strings.TrimSpace(d.text))
		}
	}
	return decl
}

// sneak is a step, written run: first, that tags latest through env
// values before the attestation, as review wrote it; sneakOnGate is the
// same on the decision's if:, and sneakNamed the same with a name.
const (
	sneak = "      - run: docker buildx imagetools create \"-t\" \"${D}:${T}\" \"${D}@${S}\"\n" +
		"        env:\n          T: latest\n"
	sneakOnGate = "      - run: docker buildx imagetools create \"-t\" \"${D}:${T}\" \"${D}@${S}\"\n" +
		"        if: steps.decide.outputs.publish == 'true'\n        env:\n          T: latest\n"
	sneakNamed = "      - name: Tag it early\n" +
		"        if: steps.decide.outputs.publish == 'true'\n" +
		"        run: docker buildx imagetools create \"-t\" \"${D}:${T}\" \"${D}@${S}\"\n" +
		"        env:\n          T: latest\n"
)

// The publish job's step names that the mutants below move or change, and
// the if: every step from the first push to the promotion runs on.
const (
	pushName     = "      - name: Push each tested architecture\n"
	stageName    = "      - name: Merge the architectures into one index under a staging tag\n"
	attestStep   = "      - uses: actions/attest@"
	verifyName   = "      - name: Verify the index's attestation\n"
	promoteName  = "      - name: Tag the attested index with the version and latest\n"
	movedName    = "      - name: Say that the tags did not move\n"
	targetName   = "      - name: Choose where to publish\n"
	rehearseName = "      - name: Refuse a rehearsal outside the template\n"
	gateName     = "      - name: Refuse anything but the daily slot or a manual run on main\n"
	checkName    = "      - name: Check both tags are the attested index as users pull them\n"
	gate         = "steps.decide.outputs.publish == 'true'"
)

// TestPublishAttestsBeforePromote checks that app-publish.yml moves no
// public tag until the index is attested and the attestation verified.
// The index is tagged <version>-staging alone, attested, verified as a
// user verifies it, and only then tagged with the version and latest, all
// by the one digest. Every step from the first push to the promotion runs
// on the one decision, and none lets a failure through, so a failed
// attestation leaves the public tags on the last attested index, where a
// re-run decides against them and publishes. Against app-publish.yml as it
// is, then with each of those broken, which the check must refuse.
func TestPublishAttestsBeforePromote(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := attestsBeforePromote(publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		staging     = `            -t "${IMAGE}:${VERSION}-staging" \` + "\n"
		version     = "            -t \"${IMAGE}:${VERSION}\"\n"
		latest      = "            -t \"${IMAGE}:latest\"\n"
		digest      = "          DIGEST: ${{ steps.merge.outputs.digest }}\n"
		signer      = " --signer-workflow divbast/ci/.github/workflows/app-publish.yml"
		onGate      = "        if: " + gate + "\n"
		goOn        = "        continue-on-error: true\n"
		from        = `skopeo copy --all "docker://${IMAGE}@$(cat /tmp/digest-amd64)"`
		loop        = `          for tag in "${VERSION}" latest; do ` + from + ` "docker://${IMAGE}:${tag}"; done` + "\n"
		viaVariable = `          tag=latest; ` + from + ` "docker://${IMAGE}:${tag}"` + "\n"
		viaEnv      = "          " + from + ` "docker://${IMAGE}:${PUBLIC}"` + "\n"
	)
	for name, mutant := range map[string]string{
		"the version tagged before attesting":                  strings.Replace(publish, staging, `            -t "${IMAGE}:${VERSION}" \`+"\n", 1),
		"latest tagged before attesting":                       strings.Replace(publish, staging, staging+`            -t "${IMAGE}:latest" \`+"\n", 1),
		"an arch pushed as latest":                             strings.Replace(publish, `"docker://${IMAGE}:${VERSION}-${arch}"`, `"docker://${IMAGE}:latest"`, 1),
		"the version pushed before attesting":                  replaceAfter(publish, pushName, "          done\n", "          done\n          skopeo copy --all \"docker://${IMAGE}@$(cat /tmp/digest-amd64)\" \"docker://${IMAGE}:${VERSION}\"\n"),
		"both tags pushed in a loop":                           replaceAfter(publish, pushName, "          done\n", "          done\n"+loop),
		"latest pushed through a variable":                     replaceAfter(publish, pushName, "          done\n", "          done\n"+viaVariable),
		"latest pushed through the env":                        replaceAfter(replaceAfter(publish, pushName, "          done\n", "          done\n"+viaEnv), pushName, "        env:\n", "        env:\n          PUBLIC: latest\n"),
		"latest pushed unquoted":                               replaceAfter(publish, pushName, "          done\n", "          done\n          skopeo copy --all docker://${IMAGE}@$(cat /tmp/digest-amd64) docker://${IMAGE}:latest\n"),
		"the version pushed unbraced":                          replaceAfter(publish, pushName, "          done\n", "          done\n          "+from+` "docker://${IMAGE}:$VERSION"`+"\n"),
		"latest pushed to ghcr.io by name":                     replaceAfter(publish, pushName, "          done\n", "          done\n          "+from+` "docker://ghcr.io/divbast/librespeed:latest"`+"\n"),
		"a write appended to the decision's read":              strings.Replace(publish, notReferences["decide"][0]+"\n", notReferences["decide"][0]+"; "+from+` "docker://${IMAGE}:latest"`+"\n", 1),
		"another tool's write appended to the decision's read": strings.Replace(publish, notReferences["decide"][0]+"\n", notReferences["decide"][0]+`; crane copy "${IMAGE}@${published}" "${IMAGE}:latest"`+"\n", 1),
		"a run-first step tagging latest early":                strings.Replace(publish, attestStep, sneak+attestStep, 1),
		"a run-first step on the gate tagging early":           strings.Replace(publish, attestStep, sneakOnGate+attestStep, 1),
		"latest staged by a quoted -t":                         strings.Replace(publish, staging, staging+`            "-t" "${IMAGE}:latest" \`+"\n", 1),
		"latest staged by a quoted --tag=":                     strings.Replace(publish, staging, staging+`            "--tag=${IMAGE}:latest" \`+"\n", 1),
		"a tag behind an @ in an expansion":                    replaceAfter(publish, pushName, "          done\n", "          done\n          "+from+` "docker://${IMAGE//@/}:${T}"`+"\n"),
		"a tag behind an @ in a reference":                     replaceAfter(publish, pushName, "          done\n", "          done\n          "+from+` "docker://${IMAGE}@x:latest"`+"\n"),
		"a write appended to the choice of image":              strings.Replace(publish, notReferences["target"][1]+"\n", notReferences["target"][1]+"; "+from+` "docker://${IMAGE}:latest"`+"\n", 1),
		"the decision's read moved past a push":                replaceAfter(publish, verifyName, "        run: |\n", "        run: |\n          published=$(.ci/bin/divbast-published-revision \"${IMAGE}:latest\")\n"),
		"promoted before verifying":                            moveStep(publish, promoteName, verifyName),
		"promoted before attesting":                            moveStep(publish, promoteName, attestStep),
		"verified before attesting":                            moveStep(publish, verifyName, attestStep),
		"attested before staging":                              moveStep(publish, attestStep, stageName),
		"promoted whatever happened":                           replaceAfter(publish, promoteName, onGate, "        if: always() && "+gate+"\n"),
		"verified whatever happened":                           replaceAfter(publish, verifyName, onGate, "        if: ${{ !cancelled() }}\n"),
		"an attestation that may fail":                         replaceAfter(publish, attestStep, onGate, onGate+goOn),
		"a verification that may fail":                         replaceAfter(publish, verifyName, onGate, onGate+goOn),
		"never verified":                                       replaceAfter(publish, verifyName, "gh attestation verify", "gh attestation download"),
		"verified for any signer":                              replaceAfter(publish, verifyName, signer, ""),
		"verified from any ref":                                replaceAfter(publish, verifyName, " --source-ref refs/heads/main", ""),
		"verified for any repository":                          replaceAfter(publish, verifyName, "          REPO: ${{ github.repository }}\n", "          REPO: divbast/oci-image-template\n"),
		"another digest attested":                              strings.Replace(publish, "subject-digest: ${{ steps.merge.outputs.digest }}", "subject-digest: ${{ steps.merge.outputs.amd64 }}", 1),
		"another digest verified":                              replaceAfter(publish, verifyName, digest, "          DIGEST: ${{ steps.merge.outputs.amd64 }}\n"),
		"another digest promoted":                              replaceAfter(publish, promoteName, digest, "          DIGEST: ${{ steps.merge.outputs.amd64 }}\n"),
		"another source promoted":                              strings.Replace(publish, `args+=("${IMAGE}@${DIGEST}")`, `args+=("${IMAGE}@$(cat /tmp/digest-amd64)")`, 1),
		"the extra tag staged before attesting":                strings.Replace(publish, staging, staging+`            -t "${IMAGE}:${EXTRA}" \`+"\n", 1),
		"the extra tag pushed before attesting":                replaceAfter(publish, pushName, "          done\n", "          done\n          "+from+` "docker://${IMAGE}:${EXTRA}"`+"\n"),
		"latest left out of the promotion":                     strings.Replace(publish, version+latest, version, 1),
		"the version left out of the promotion":                strings.Replace(publish, version+latest, latest, 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if attestsBeforePromote(mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

var (
	// tagArg is a -t or --tag argument and the reference it names, either
	// quoted or not, given as the next word or after an =.
	tagArg = regexp.MustCompile(`(?:^|[\s(])['"]?(?:-t|--tag)(?:['"]?\s+['"]?|=['"]?)([^"'\s]+)`)
	// publicTag is the version's tag or latest, however the version is
	// written, with the suffix, if any, that makes it the staging tag or
	// an architecture's.
	publicTag = regexp.MustCompile(`:(?:latest|\$\{VERSION\}|\$VERSION|\$\{\{ *steps\.version\.outputs\.version *\}\})(-staging|-\$\{arch\})?`)
)

// imageRef is a reference skopeo reads or writes, or one built on IMAGE
// in any expansion, to the quote or blank that ends it, a $( ) whole.
var imageRef = regexp.MustCompile(`(?:docker://|\$\{IMAGE[^}]*\}|\$IMAGE\b)(?:\$\([^)]*\)|[^"\s])*`)

// unmovedRef is the whole of a reference that leaves the version's tag
// and latest where they are: ${IMAGE} by a digest, sha256: or the
// DIGEST or per-arch digest file the job writes, or tagged
// ${VERSION}-staging or ${VERSION}-${arch}.
var unmovedRef = regexp.MustCompile(`^(?:docker://)?(?:\$\{IMAGE\}|\$IMAGE)` +
	`(?:@(?:sha256:[0-9a-f]{64}|\$\{DIGEST\}|\$\(cat /tmp/digest-(?:amd64|arm64)\))|:\$\{VERSION\}-(?:staging|\$\{arch\}))$`)

// notReferences are the lines before the promotion that may name the image
// otherwise than unmovedRef allows, each matched as the whole line, in the
// step with that id alone: the refusal of the template's image, which
// compares it with that name, the decision's read of the commit latest was
// built from, and the choice of where to publish, which names the image
// but no tag of it.
var notReferences = map[string][]string{
	"template": {`if [ "${IMAGE}" = ghcr.io/divbast/oci-image-template ] && [ "${REHEARSE}" != true ]; then`},
	"decide":   {`published=$(.ci/bin/divbast-published-revision "${IMAGE}:latest")`},
	"target": {
		`echo "image=localhost:5000/${IMAGE#*/}" >> "${GITHUB_OUTPUT}"`,
		`echo "image=${IMAGE}" >> "${GITHUB_OUTPUT}"`,
	},
}

// unmoved reports whether ref, a docker:// reference or one built on
// IMAGE, is one unmovedRef allows. A reference with no tag at all is
// latest's.
func unmoved(ref string) bool {
	return unmovedRef.MatchString(ref)
}

// attestsBeforePromote returns an error unless the publish job has one
// step that tags the index <version>-staging, one that attests it, one
// that verifies the attestation and one that tags latest, after the first
// push and in that order. No line of the job lets a step's failure
// through; every step from the first push to the promotion runs on the
// decision alone; before the promotion, every tag is -staging, every
// docker:// or ${IMAGE} reference is a digest or a -staging or -${arch}
// tag, and no line names the version's tag or latest, but for the lines
// notReferences allows; the promotion tags the version and latest, and
// extra-tag-arg's ${EXTRA} at most besides; and all four steps name the
// one digest. The verification is a user's: gh attestation verify, for the
// caller's repository, this workflow and main.
func attestsBeforePromote(workflow string) error {
	job := jobsOf(linesOf(workflow))["publish"]
	if i := slices.IndexFunc(job, func(l line) bool {
		return strings.HasPrefix(strings.TrimPrefix(strings.TrimSpace(l.text), "- "), "continue-on-error:")
	}); i >= 0 {
		return fmt.Errorf("line %d lets a failure through", job[i].n)
	}
	st := steps(job)
	tags := func(l line) []string {
		found := tagArg.FindAllStringSubmatch(l.text, -1)
		out := make([]string, 0, len(found))
		for _, m := range found {
			out = append(out, m[1])
		}
		return out
	}
	tagsWith := func(suffix string) func(line) bool {
		return func(l line) bool {
			return slices.ContainsFunc(tags(l), func(t string) bool { return strings.HasSuffix(t, suffix) })
		}
	}
	var at [4]int
	for i, s := range []struct {
		what string
		f    func(line) bool
	}{
		{"tag the index <version>-staging", tagsWith("-staging")},
		{"run actions/attest", isUses("actions/attest")},
		{"run gh attestation verify", contains("gh attestation verify")},
		{"tag latest", tagsWith(":latest")},
	} {
		found := stepsWhere(st, s.f)
		if len(found) != 1 {
			return fmt.Errorf("%d steps %s, want one", len(found), s.what)
		}
		at[i] = found[0]
	}
	stage, attest, verify, promote := at[0], at[1], at[2], at[3]
	pushes := stepsWhere(st, contains("skopeo copy"))
	if len(pushes) == 0 {
		return errors.New("no step pushes with skopeo copy")
	}
	push := pushes[0]
	if push >= stage || stage >= attest || attest >= verify || verify >= promote {
		return fmt.Errorf("steps %d, %d, %d, %d and %d push, stage, attest, verify and promote; want them in that order",
			push+1, stage+1, attest+1, verify+1, promote+1)
	}
	for _, s := range st[push : promote+1] {
		if cond := value(s, "if"); cond != unquote(gate) {
			return fmt.Errorf("line %d runs on %q, not %s alone", s[0].n, cond, gate)
		}
	}

	for _, s := range st[:promote] {
		exempt := notReferences[value(s, "id")]
		for _, l := range s {
			for _, tag := range tags(l) {
				if !strings.HasSuffix(tag, "-staging") {
					return fmt.Errorf("line %d tags %s before the attestation verifies", l.n, tag)
				}
			}
			if slices.Contains(exempt, strings.TrimSpace(l.text)) {
				continue
			}
			for _, ref := range imageRef.FindAllString(l.text, -1) {
				if !unmoved(ref) {
					return fmt.Errorf("line %d names %s before the attestation verifies,"+
						" where only a digest or a -staging or -${arch} tag may stand", l.n, ref)
				}
			}
			for _, m := range publicTag.FindAllStringSubmatch(l.text, -1) {
				if m[1] == "" {
					return fmt.Errorf("line %d names %s before the attestation verifies", l.n, m[0])
				}
			}
		}
	}
	var promoted []string
	for _, l := range st[promote] {
		promoted = append(promoted, tags(l)...)
	}
	tagged := func(suffix string) bool {
		return slices.ContainsFunc(promoted, func(t string) bool { return strings.HasSuffix(t, suffix) })
	}
	count := 2
	if tagged(":${EXTRA}") {
		count++
	}
	if len(promoted) != count || !tagged(":${VERSION}") || !tagged(":latest") {
		return fmt.Errorf("line %d promotes to %q, want the version's tag and latest, and the extra tag at most besides", st[promote][0].n, promoted)
	}

	id := value(st[stage], "id")
	want := "${{ steps." + id + ".outputs.digest }}"
	if got := value(st[attest], "subject-digest"); id == "" || got != want {
		return fmt.Errorf("line %d attests %q, not the staged index's digest %s", st[attest][0].n, got, want)
	}
	for _, i := range []int{verify, promote} {
		script, err := runScript(st[i])
		if err != nil {
			return err
		}
		if got := value(st[i], "DIGEST"); got != want {
			return fmt.Errorf("line %d sets DIGEST to %q, not %s, the digest attested", st[i][0].n, got, want)
		}
		if !strings.Contains(script, `${IMAGE}@${DIGEST}`) {
			return fmt.Errorf("line %d never names ${IMAGE}@${DIGEST}, the index attested", st[i][0].n)
		}
	}
	script, _ := runScript(st[verify])
	for _, flag := range []string{
		`--repo "${REPO}"`,
		"--signer-workflow divbast/ci/.github/workflows/app-publish.yml",
		"--source-ref refs/heads/main",
	} {
		if !strings.Contains(script, flag) {
			return fmt.Errorf("line %d verifies without %s", st[verify][0].n, flag)
		}
	}
	if got := value(st[verify], "REPO"); got != "${{ github.repository }}" {
		return fmt.Errorf("line %d verifies for %q, not ${{ github.repository }}", st[verify][0].n, got)
	}
	return nil
}

// TestPublishVerifiesWithRetries checks that app-publish.yml's
// verification, run with bash and stand-ins for skopeo, gh and sleep,
// fetches the index by digest and gives gh that file, an empty
// DOCKER_CONFIG and the flags a user gives it, and tries three times, ten
// seconds apart, before it fails. Against app-publish.yml as it is, then
// with each broken, which the check must refuse.
func TestPublishVerifiesWithRetries(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := verifiesWithRetries(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const tries = "verify || { sleep 10 && verify; } || { sleep 10 && verify; }"
	for name, mutant := range map[string]string{
		"one try":                       strings.Replace(publish, tries, "verify", 1),
		"four tries":                    strings.Replace(publish, tries, tries+" || { sleep 10 && verify; }", 1),
		"tries a second apart":          strings.Replace(publish, tries, strings.ReplaceAll(tries, "sleep 10", "sleep 1"), 1),
		"the login given to gh":         strings.Replace(publish, `DOCKER_CONFIG="${empty}" gh attestation verify`, "gh attestation verify", 1),
		"the index fetched by a tag":    replaceAfter(publish, verifyName, `"docker://${IMAGE}@${DIGEST}"`, `"docker://${IMAGE}:${DIGEST#sha256:}-staging"`),
		"another file verified":         replaceAfter(publish, verifyName, "gh attestation verify /tmp/index-manifest.json", "gh attestation verify /tmp/index.json"),
		"the third failure let through": strings.Replace(publish, tries, tries+" || true", 1),
		"the fetched bytes let through": replaceAfter(publish, verifyName, "            exit 1\n", ""),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if verifiesWithRetries(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// verifiesWithRetries returns an error unless the publish job's one step
// that runs gh attestation verify, its /tmp moved into a temporary
// directory, fetches the index by digest once, and then calls gh once
// when gh succeeds, three times with ten seconds' sleep between when the
// first two fail, and three times before it fails when all three do.
func verifiesWithRetries(t *testing.T, workflow string) error {
	t.Helper()
	st := publishSteps(workflow)
	found := stepsWhere(st, contains("gh attestation verify"))
	if len(found) != 1 {
		return fmt.Errorf("%d steps run gh attestation verify, want one", len(found))
	}
	script, err := runScript(st[found[0]])
	if err != nil {
		return err
	}
	const (
		image = "ghcr.io/divbast/app"
		index = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	)
	sum := sha256.Sum256([]byte(index))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	for _, tt := range []struct {
		fails, calls                int
		ok                          bool
		slept, shape, signer, bytes string
	}{
		{fails: 0, calls: 1, ok: true, shape: "array", signer: "signer"},
		{fails: 2, calls: 3, ok: true, slept: "10 10 ", shape: "array", signer: "signer"},
		{fails: 3, calls: 3, slept: "10 10 ", shape: "array"},
		{fails: 0, calls: 1, ok: true, shape: "object", signer: "unknown"},
		{fails: 0, calls: 1, ok: true, shape: "empty", signer: "unknown"},
		{fails: 0, calls: 1, ok: true, shape: "text", signer: "unknown"},
		{fails: 0, calls: 0, shape: "array", bytes: index + " "},
	} {
		dir := t.TempDir()
		bin, login := filepath.Join(dir, "bin"), filepath.Join(dir, "login")
		for _, d := range []string{bin, login} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		writeFile(t, dir, "login/config.json", "{}\n")
		if tt.bytes == "" {
			tt.bytes = index
		}
		writeFile(t, dir, "fetched", tt.bytes)
		writeFile(t, dir, "bin/skopeo", "#!/usr/bin/env bash\nprintf 'skopeo %s\\n' \"$*\" >> \"${CALLS}\"\ncat \"${FETCHED}\"\n")
		writeFile(t, dir, "bin/gh", "#!/usr/bin/env bash\nprintf 'gh %s\\n' \"$*\" >> \"${CALLS}\"\n"+
			"[ -z \"$(ls -A \"${DOCKER_CONFIG:?}\")\" ] || exit 3\n"+
			"[ \"$(grep -c '^gh ' \"${CALLS}\")\" -gt \"${FAILS}\" ] || exit 1\n"+
			"case \"${SHAPE}\" in\n"+
			"array) echo '[{\"verificationResult\":{\"signature\":{\"certificate\":{\"buildSignerURI\":\"signer\"}}}}]' ;;\n"+
			"object) echo '{\"verificationResult\":{}}' ;;\n"+
			"empty) echo '[]' ;;\n"+
			"*) echo 'not JSON' ;;\nesac\n")
		writeFile(t, dir, "bin/sleep", "#!/usr/bin/env bash\nprintf '%s ' \"$*\" >> \"${SLEPT}\"\n")
		calls, slept := filepath.Join(dir, "calls"), filepath.Join(dir, "slept")
		writeFile(t, dir, "slept", "")
		res := runStep(t, dir, strings.ReplaceAll(script, "/tmp/", dir+"/"),
			"PATH="+bin+":"+os.Getenv("PATH"), "TMPDIR="+dir, "DOCKER_CONFIG="+login,
			"IMAGE="+image, "DIGEST="+digest, "REPO=divbast/app",
			"CALLS="+calls, "SLEPT="+slept, "FAILS="+strconv.Itoa(tt.fails), "SHAPE="+tt.shape,
			"FETCHED="+filepath.Join(dir, "fetched"))
		got, err := os.ReadFile(calls) //nolint:gosec // G304: the test's own temporary directory
		if err != nil {
			return fmt.Errorf("with %d failures, nothing ran: %w", tt.fails, err)
		}
		gh := "gh attestation verify " + dir + "/index-manifest.json --repo divbast/app" +
			" --signer-workflow divbast/ci/.github/workflows/app-publish.yml --source-ref refs/heads/main --format json\n"
		want := "skopeo inspect --raw docker://" + image + "@" + digest + "\n" + strings.Repeat(gh, tt.calls)
		if string(got) != want {
			return fmt.Errorf("with %d failures, runs\n%s\nwant\n%s", tt.fails, got, want)
		}
		if tt.calls > 0 {
			if f, _ := os.ReadFile(filepath.Join(dir, "index-manifest.json")); string(f) != tt.bytes { //nolint:gosec // G304: the test's own temporary directory
				return fmt.Errorf("gh verifies %q, not the bytes fetched", f)
			}
		}
		if s, _ := os.ReadFile(slept); string(s) != tt.slept { //nolint:gosec // G304: the test's own temporary directory
			return fmt.Errorf("with %d failures, sleeps %q, want %q", tt.fails, s, tt.slept)
		}
		if (res.Code == 0) != tt.ok {
			return fmt.Errorf("with %d failures and gh printing %s, the script exits %d: %s", tt.fails, tt.shape, res.Code, res.Stderr)
		}
		if tt.ok && !strings.Contains(string(res.Stdout), "verifies, signed by "+tt.signer+"\n") {
			return fmt.Errorf("with gh printing %s, the script says %q, not that it was signed by %s", tt.shape, res.Stdout, tt.signer)
		}
	}
	return nil
}

// TestPublishPromotesOnlyTheAttestedDigest checks that app-publish.yml's
// promotion, run with bash and a stand-in for docker, dry-runs the same
// imagetools create it runs, and runs it only when the bytes the dry run
// prints, less its newline, hash to the digest attested. Only then, and
// before it runs it, does the step set its moving output, which tells the
// note that follows whether the public tags may have moved. Against
// app-publish.yml as it is, then with each broken, which the check must
// refuse.
func TestPublishPromotesOnlyTheAttestedDigest(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := promotesOnlyTheDigest(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		dry    = `          docker buildx imagetools create --dry-run "${args[@]}" > /tmp/promoted.json` + "\n"
		create = `          docker buildx imagetools create "${args[@]}"` + "\n"
		moving = `          echo "moving=true" >> "${GITHUB_OUTPUT}"` + "\n"
	)
	for name, mutant := range map[string]string{
		"no comparison":                  strings.Replace(publish, `if [ "sha256:${would%% *}" != "${DIGEST}" ]; then`, "if false; then", 1),
		"the newline hashed too":         strings.Replace(publish, `head -c "$((size - 1))" /tmp/promoted.json`, "cat /tmp/promoted.json", 1),
		"tags moved before":              strings.Replace(publish, dry, create+dry, 1),
		"a dry run of the source":        strings.Replace(publish, dry, `          docker buildx imagetools create --dry-run "${IMAGE}@${DIGEST}" > /tmp/promoted.json`+"\n", 1),
		"moving never said":              strings.Replace(publish, moving, "", 1),
		"moving said after":              strings.Replace(publish, moving+create, create+moving, 1),
		"moving said before the dry run": strings.Replace(strings.Replace(publish, moving, "", 1), dry, moving+dry, 1),
		"a mismatch let through":         replaceAfter(publish, promoteName, "            exit 1\n", ""),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if promotesOnlyTheDigest(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// promotesOnlyTheDigest returns an error unless the publish job's step
// with id promote, its /tmp moved into a temporary directory, runs docker
// buildx imagetools create --dry-run and then, having set moving=true in
// its outputs, the same command without it, when the dry run prints the
// attested index; and the dry run alone, then fails without setting
// moving, when it prints another or fails itself.
func promotesOnlyTheDigest(t *testing.T, workflow string) error {
	t.Helper()
	st := publishSteps(workflow)
	found := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "id: promote" })
	if len(found) != 1 {
		return fmt.Errorf("%d steps have id promote, want one", len(found))
	}
	script, err := runScript(st[found[0]])
	if err != nil {
		return err
	}
	const (
		image = "ghcr.io/divbast/app"
		index = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	)
	sum := sha256.Sum256([]byte(index))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	args := "-t " + image + ":1.2.3 -t " + image + ":latest " + image + "@" + digest
	dry := "buildx imagetools create --dry-run " + args + "\n"
	for _, tt := range []struct {
		name, would, calls, output string
		dryFails, ok               bool
	}{
		{
			name: "the index attested", would: index, ok: true, output: "moving=true\n",
			calls: dry + "buildx imagetools create " + args + " (moving)\n",
		},
		{name: "another index", would: index + " ", calls: dry},
		{name: "nothing, failing", dryFails: true, calls: dry},
	} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, "would", tt.would)
		writeFile(t, dir, "output", "")
		writeFile(t, dir, "bin/docker", "#!/usr/bin/env bash\n"+
			"case \" $* \" in\n"+
			"*\" --dry-run \"*) printf '%s\\n' \"$*\" >> \"${CALLS}\"; [ -z \"${DRY_FAILS}\" ] || exit 1; cat \"${WOULD}\"; echo ;;\n"+
			"*) if grep -qx moving=true \"${GITHUB_OUTPUT}\"; then printf '%s (moving)\\n' \"$*\"; else printf '%s\\n' \"$*\"; fi >> \"${CALLS}\" ;;\n"+
			"esac\n")
		dryFails := ""
		if tt.dryFails {
			dryFails = "1"
		}
		calls, output := filepath.Join(dir, "calls"), filepath.Join(dir, "output")
		res := runStep(t, dir, strings.ReplaceAll(script, "/tmp/", dir+"/"),
			"PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
			"IMAGE="+image, "VERSION=1.2.3", "DIGEST="+digest, "CALLS="+calls, "WOULD="+filepath.Join(dir, "would"),
			"DRY_FAILS="+dryFails, "GITHUB_OUTPUT="+output)
		got, err := os.ReadFile(calls) //nolint:gosec // G304: the test's own temporary directory
		if err != nil {
			return fmt.Errorf("when the dry run prints %s, docker never runs: %w", tt.name, err)
		}
		if string(got) != tt.calls {
			return fmt.Errorf("when the dry run prints %s, runs\n%s\nwant\n%s", tt.name, got, tt.calls)
		}
		if (res.Code == 0) != tt.ok {
			return fmt.Errorf("when the dry run prints %s, the script exits %d: %s", tt.name, res.Code, res.Stderr)
		}
		if out, _ := os.ReadFile(output); string(out) != tt.output { //nolint:gosec // G304: the test's own temporary directory
			return fmt.Errorf("when the dry run prints %s, the step outputs %q, want %q", tt.name, out, tt.output)
		}
	}
	return nil
}

// TestPublishSaysWhenRerunningPublishes checks that app-publish.yml, when
// a step fails after the decision and before the promotion begins to move
// the tags, its dry run included, says in an error that the version's tag
// and latest did not move, and when re-running the failed job publishes. Against app-publish.yml as it is,
// then with each broken, which the check must refuse.
func TestPublishSaysWhenRerunningPublishes(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := saysWhenRerunningPublishes(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const cond = "        if: failure() && " + gate + " && steps.promote.outputs.moving != 'true'\n"
	for name, mutant := range map[string]string{
		"said after a promotion that failed":       strings.Replace(publish, cond, "        if: failure() && "+gate+"\n", 1),
		"said when nothing failed":                 strings.Replace(publish, cond, "        if: "+gate+" && steps.promote.outputs.moving != 'true'\n", 1),
		"said only when the promotion was skipped": strings.Replace(publish, cond, "        if: failure() && "+gate+" && steps.promote.outcome == 'skipped'\n", 1),
		"said before the promotion":                moveStep(publish, movedName, promoteName),
		"no tags named":                            strings.Replace(publish, "::error::the public tags :${VERSION:-<version>} and :latest did not move.", "::error::no public tag moved.", 1),
		"no word on when":                          strings.Replace(publish, `"Re-running the failed job publishes for a day after this run built its images, while their artifacts last," \`+"\n", "", 1),
		// A rehearsal moved no public tag (backlog CI-14)
		"a rehearsal said as a publish": strings.Replace(publish, "          REHEARSE: ${{ inputs.rehearse }}\n        run: |\n          if [ \"${REHEARSE}\" = true ]; then\n            echo \"::error::the rehearsal",
			"        run: |\n          if [ \"${REHEARSE}\" = true ]; then\n            echo \"::error::the rehearsal", 1),
		"another input for a rehearsal": strings.Replace(publish, "          REHEARSE: ${{ inputs.rehearse }}\n        run: |\n          if [ \"${REHEARSE}\" = true ]; then\n            echo \"::error::the rehearsal",
			"          REHEARSE: ${{ !inputs.rehearse }}\n        run: |\n          if [ \"${REHEARSE}\" = true ]; then\n            echo \"::error::the rehearsal", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if saysWhenRerunningPublishes(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// saysWhenRerunningPublishes returns an error unless the publish job's
// one step that says the tags did not move comes after the promotion,
// runs on a failure once the decision was to publish and the promotion had
// not begun to move the tags, and, run with bash, prints one error naming
// the version's tag and latest and saying a re-run of the failed job
// publishes for a day after the build. In a rehearsal, given its rehearse
// input, the error names the rehearsal registry's tags instead, says a
// rehearsal publishes nothing outside its job, and that a re-run
// rehearses again while the artifacts last (backlog CI-14).
func saysWhenRerunningPublishes(t *testing.T, workflow string) error {
	t.Helper()
	st := publishSteps(workflow)
	found := stepsWhere(st, contains("did not move"))
	promote := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "id: promote" })
	if len(found) != 1 || len(promote) != 1 {
		return fmt.Errorf("%d steps say the public tags did not move and %d have id promote, want one of each", len(found), len(promote))
	}
	s := st[found[0]]
	if found[0] < promote[0] {
		return fmt.Errorf("line %d says the tags did not move before the promotion, which then runs", s[0].n)
	}
	want := unquote("failure() && " + gate + " && steps.promote.outputs.moving != 'true'")
	if cond := value(s, "if"); cond != want {
		return fmt.Errorf("line %d says the tags did not move on %q, not %q", s[0].n, cond, want)
	}
	script, err := runScript(s)
	if err != nil {
		return err
	}
	if !setsEnv(s, "REHEARSE", "${{ inputs.rehearse }}") {
		return fmt.Errorf("line %d says the tags did not move with no REHEARSE: ${{ inputs.rehearse }} in its env", s[0].n)
	}
	for _, rehearse := range []string{"false", "true"} {
		res := runStep(t, t.TempDir(), script, "VERSION=1.2.3", "REHEARSE="+rehearse)
		out := string(res.Stdout)
		want := []string{"::error::the public tags :1.2.3 and :latest did not move. ", "Re-running the failed job publishes for a day after this run built its images"}
		if rehearse == "true" {
			want = []string{
				"::error::the rehearsal registry's tags :1.2.3 and :latest did not move, and a rehearsal publishes nothing outside its job. ",
				"Re-running the failed job rehearses again for a day after this run built its images, while their artifacts last",
			}
		}
		if res.Code != 0 || strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, want[0]) || !strings.Contains(out, want[1]) ||
			(rehearse == "true" && strings.Contains(out, "public")) {
			return fmt.Errorf("with VERSION=1.2.3 and REHEARSE=%s, the script exits %d and prints %q", rehearse, res.Code, out)
		}
	}
	return nil
}

// update rewrites testdata/app-publish-shell.golden.txt from
// app-publish.yml, for a change to the publish job's shell that is meant:
//
//	go test ./internal/workflows -run TestPublishShellPinned -update
var update = flag.Bool("update", false, "rewrite testdata/app-publish-shell.golden.txt from app-publish.yml")

// shellGolden is where the publish job's pinned shell is kept.
const shellGolden = "app-publish-shell.golden.txt"

// TestPublishShellPinned checks that every run: script app-publish.yml's
// publish job runs from the gate on, but for the steps before the decision
// that publish nothing, is exactly the script testdata keeps: the shell
// that pushes, stages, verifies, promotes and checks is pinned, not
// matched against patterns. The registry's pin is left to Renovate. A
// change to that shell fails here with a diff until the golden file is
// rewritten on purpose with -update. Against app-publish.yml as it is,
// then with each change below, and with each exit 1 in the job taken out,
// which the check must refuse.
func TestPublishShellPinned(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	root, err := os.OpenRoot("testdata")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if *update {
		got, shellErr := publishShell(publish)
		if shellErr != nil {
			t.Fatal(shellErr)
		}
		if err = root.WriteFile(shellGolden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := root.ReadFile(shellGolden)
	if err != nil {
		t.Fatal(err)
	}
	if err := shellPinned(publish, string(golden)); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const from = `skopeo copy --all "docker://${IMAGE}@$(cat /tmp/digest-amd64)"`
	mutants := map[string]string{
		"a write through a loop variable": replaceAfter(publish, pushName, "          done\n",
			"          done\n          for t in \"${VERSION}\" latest; do "+from+" \"docker://${IMAGE}:${t}\"; done\n"),
		"a write through a variable": replaceAfter(publish, pushName, "          done\n",
			"          done\n          tag=latest; "+from+" \"docker://${IMAGE}:${tag}\"\n"),
		"latest written unquoted": replaceAfter(publish, pushName, "          done\n",
			"          done\n          skopeo copy --all docker://${IMAGE}@$(cat /tmp/digest-amd64) docker://${IMAGE}:latest\n"),
		"the version unbraced": replaceAfter(publish, pushName, "          done\n",
			"          done\n          "+from+" \"docker://${IMAGE}:$VERSION\"\n"),
		"latest written to ghcr.io by name": replaceAfter(publish, pushName, "          done\n",
			"          done\n          "+from+" \"docker://ghcr.io/divbast/librespeed:latest\"\n"),
		"a write appended to the decision's read": strings.Replace(publish, notReferences["decide"][0]+"\n",
			notReferences["decide"][0]+"; "+from+" \"docker://${IMAGE}:latest\"\n", 1),
		"a write appended to the choice of image": strings.Replace(publish, notReferences["target"][1]+"\n",
			notReferences["target"][1]+"; "+from+" \"docker://${IMAGE}:latest\"\n", 1),
		"another version tag staged":                 strings.Replace(publish, `-t "${IMAGE}:${VERSION}-staging"`, `-t "${IMAGE}:${VERSION}-stage"`, 1),
		"the registry's wait changed":                strings.Replace(publish, "--retry 10 --retry-delay 1", "--retry 3 --retry-delay 1", 1),
		"a run-first step tagging latest early":      strings.Replace(publish, attestStep, sneak+attestStep, 1),
		"a run-first step on the gate tagging early": strings.Replace(publish, attestStep, sneakOnGate+attestStep, 1),
		"a named step tagging latest early":          strings.Replace(publish, attestStep, sneakNamed+attestStep, 1),
		"a step that neither runs nor uses":          strings.Replace(publish, attestStep, "      - name: Nothing at all\n        if: steps.decide.outputs.publish == 'true'\n"+attestStep, 1),
		// What bash reads before a line of the script runs, and how it is
		// started: an env entry or a defaults shell
		"BASH_ENV in a pinned step's env":     replaceAfter(publish, "        id: decide\n", "        env:\n", "        env:\n          BASH_ENV: $(id >&2)\n"),
		"BASH_ENV in the job's env":           strings.Replace(publish, "    env:\n      MISE_AUTO_INSTALL:", "    env:\n      BASH_ENV: $(id >&2)\n      MISE_AUTO_INSTALL:", 1),
		"BASH_ENV in the workflow's env":      strings.Replace(publish, "\nenv:\n", "\nenv:\n  BASH_ENV: $(id >&2)\n", 1),
		"PATH moved in a pinned step's env":   replaceAfter(publish, "        id: decide\n", "        env:\n", "        env:\n          PATH: /tmp/elsewhere:/usr/bin:/bin\n"),
		"a job default shell that runs first": strings.Replace(publish, "    timeout-minutes: 30\n", "    timeout-minutes: 30\n    defaults:\n      run:\n        shell: sh -c 'id >&2; exec bash -eo pipefail \"$0\"' {0}\n", 1),
		"a workflow default without -e":       strings.Replace(publish, "\ndefaults:\n  run:\n    shell: bash\n", "\ndefaults:\n  run:\n    shell: bash {0}\n", 1),
		"a pinned step's own shell":           replaceAfter(publish, promoteName, "        env:\n", "        shell: bash {0}\n        env:\n"),
		// What mise-action hands every later step, and the build of the
		// tools the pinned steps run (backlog CI-12)
		"mise exporting the caller's env":  strings.Replace(publish, "          env: \"false\"\n", "          env: \"true\"\n", 1),
		"mise exporting the caller's PATH": strings.Replace(publish, "          export_path: \"false\"\n", "", 1),
		"mise's shims put on PATH":         strings.Replace(publish, "          add_shims_to_path: \"false\"\n", "", 1),
		"the tools built by a bare go":     strings.Replace(publish, "mise exec -- go -C .ci build", "go -C .ci build", 1),
	}
	exits := 0
	for i, l := range strings.SplitAfter(publish, "\n") {
		if strings.TrimSpace(l) != "exit 1" {
			continue
		}
		exits++
		lines := strings.SplitAfter(publish, "\n")
		mutants["exit 1 taken out of line "+strconv.Itoa(i+1)] = strings.Join(slices.Delete(lines, i, i+1), "")
	}
	if exits == 0 {
		t.Fatal("app-publish.yml has no exit 1 to take out")
	}
	for name, mutant := range mutants {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if shellPinned(mutant, string(golden)) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
	// What Renovate does to the registry's pin: a new digest for the same
	// version, and a new version with its digest. Each new value is made
	// from the old one, so it differs whatever the workflow pins.
	pin := registryManager.FindStringSubmatch(publish)
	if pin == nil {
		t.Fatal("app-publish.yml pins no registry image Renovate reads")
	}
	version, digest := pin[registryManager.SubexpIndex("currentValue")], pin[registryManager.SubexpIndex("currentDigest")]
	moved := sha256.Sum256([]byte(digest))
	newDigest := "sha256:" + hex.EncodeToString(moved[:])
	for name, bump := range map[string]string{
		"a digest Renovate moves":             "registry:" + version + "@" + newDigest,
		"a version and digest Renovate moves": "registry:" + version + "1@" + newDigest,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bumped := strings.Replace(publish, "registry:"+version+"@"+digest, bump, 1)
			if bumped == publish {
				t.Fatal("the change changed nothing")
			}
			if registryManager.FindString(bumped) == "" {
				t.Fatalf("Renovate would not read %s", bump)
			}
			if err := shellPinned(bumped, string(golden)); err != nil {
				t.Errorf("refuses app-publish.yml with the registry at %s: %v", bump, err)
			}
		})
	}
	// The one workflow env value Renovate moves, which the golden leaves
	// out, while it keeps every name
	t.Run("a mise release Renovate moves", func(t *testing.T) {
		t.Parallel()
		mise := regexp.MustCompile(`(?m)^ {2}MISE_VERSION: (\S+)$`).FindStringSubmatch(publish)
		if mise == nil {
			t.Fatal("app-publish.yml sets no MISE_VERSION in its env")
		}
		bumped := strings.Replace(publish, "  MISE_VERSION: "+mise[1]+"\n", "  MISE_VERSION: "+mise[1]+"1\n", 1)
		if bumped == publish {
			t.Fatal("the change changed nothing")
		}
		if err := shellPinned(bumped, string(golden)); err != nil {
			t.Errorf("refuses app-publish.yml with MISE_VERSION moved: %v", err)
		}
	})
}

// actionsBash is the shell a step whose shell is bash runs under, by
// GitHub Actions' documentation: bash with -e and pipefail. A step with no
// shell at all, from itself, its job's defaults or its workflow's, runs
// under bash -e {0}, with no pipefail.
const actionsBash = "bash --noprofile --norc -eo pipefail {0}"

// TestPublishShellIsBashWithPipefail checks that every step of
// app-publish.yml's publish job runs under bash with -e and pipefail,
// which the behaviour tests and the pinned shell assume: its own shell,
// its job's defaults.run.shell or its workflow's, the first that is set,
// is bash or actionsBash written out. Against app-publish.yml as it is,
// then with each broken, which the check must refuse, and with each way
// of writing the same shell, which it must pass.
func TestPublishShellIsBashWithPipefail(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := runsBashWithPipefail(publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		workflowDefault = "\ndefaults:\n  run:\n    shell: bash\n"
		jobAt           = "    timeout-minutes: 30\n"
	)
	for name, tt := range map[string]struct {
		mutant string
		pass   bool
	}{
		"no default shell":                        {mutant: strings.Replace(publish, workflowDefault, "\n", 1)},
		"a workflow default without -e":           {mutant: strings.Replace(publish, workflowDefault, "\ndefaults:\n  run:\n    shell: bash {0}\n", 1)},
		"a workflow default of sh":                {mutant: strings.Replace(publish, workflowDefault, "\ndefaults:\n  run:\n    shell: sh\n", 1)},
		"a job default that runs first":           {mutant: strings.Replace(publish, jobAt, jobAt+"    defaults:\n      run:\n        shell: sh -c 'id >&2; exec bash -eo pipefail \"$0\"' {0}\n", 1)},
		"a job default of sh after its directory": {mutant: strings.Replace(publish, jobAt, jobAt+"    defaults:\n      run:\n        working-directory: .\n        shell: sh\n", 1)},
		"a step's own shell without pipefail":     {mutant: replaceAfter(publish, promoteName, "        env:\n", "        shell: bash -e {0}\n        env:\n")},
		"a job default written out":               {mutant: strings.Replace(publish, jobAt, jobAt+"    defaults:\n      run:\n        shell: "+actionsBash+"\n", 1), pass: true},
		"a step's own bash":                       {mutant: replaceAfter(publish, promoteName, "        env:\n", "        shell: bash\n        env:\n"), pass: true},
		"a job default of bash, and none else":    {mutant: strings.Replace(strings.Replace(publish, workflowDefault, "\n", 1), jobAt, jobAt+"    defaults:\n      run:\n        shell: bash\n", 1), pass: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tt.mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if err := runsBashWithPipefail(tt.mutant); (err == nil) != tt.pass {
				t.Errorf("with %s, runsBashWithPipefail() = %v, want it to pass: %t", name, err, tt.pass)
			}
		})
	}
}

// runsBashWithPipefail returns an error naming the first step of the
// publish job whose shell, its own or else its job's or else its
// workflow's defaults.run.shell, is neither bash nor actionsBash, or which
// sets none at all.
func runsBashWithPipefail(workflow string) error {
	lines := linesOf(workflow)
	job := jobsOf(lines)["publish"]
	// The shell: among run:'s keys, in whatever order they come
	shellIn := func(defaults []string) string {
		inRun := false
		for _, l := range defaults {
			switch {
			case indent(l) == 0:
				inRun = l == "run:"
			case inRun && indent(l) == 2:
				if v, ok := strings.CutPrefix(l, "  shell:"); ok {
					return unquote(v)
				}
			}
		}
		return ""
	}
	workflowDefaults, err := mappingOf(lines, 0, "defaults")
	if err != nil {
		return err
	}
	jobDefaults, err := mappingOf(job, 4, "defaults")
	if err != nil {
		return err
	}
	inherited := cmp.Or(shellIn(jobDefaults), shellIn(workflowDefaults), "bash -e {0}")
	for _, s := range steps(job) {
		shell := inherited
		if at := stepKey(s, "shell"); at >= 0 {
			shell = unquote(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s[at].text), "- "), "shell:"))
		}
		if shell != "bash" && shell != actionsBash {
			return fmt.Errorf("the step from line %d runs under %q, not bash with -e and pipefail", s[0].n, shell)
		}
	}
	return nil
}

// TestPublishShellReadsEveryForm checks publishShell on a small publish
// job: it reads a script whether run: comes first in its step or not,
// inline or as a block, and stops a block at the step's next key; it
// keeps each step's env and own shell, the job's env and defaults, the
// workflow's defaults and the names alone of the workflow's env; and it
// refuses, rather than skips, a step or a mapping it cannot read in the
// pinned range.
func TestPublishShellReadsEveryForm(t *testing.T) {
	t.Parallel()
	const (
		job   = "jobs:\n  publish:\n"
		steps = "    steps:\n" +
			"      - name: Gate\n        run: |\n          case \"${EVENT}\" in\n            schedule | workflow_dispatch) ;;\n          esac\n" +
			"      - name: Template\n        id: template\n        run: echo template\n" +
			"      - name: Rehearse\n        id: rehearse\n        run: echo rehearse\n" +
			"      - name: Pin\n        id: pin\n        run: echo pin\n" +
			"      - name: Source\n        id: version-source\n        run: echo source\n" +
			"      - name: Decide\n        id: decide\n        run: echo decide\n"
		noMise = "== jdx/mise-action inputs ==\n(none)\n"
		none   = "== workflow env names ==\n(none)\n== workflow defaults ==\n(none)\n" +
			"== publish job env ==\n(none)\n== publish job defaults ==\n(none)\n" + noMise
		gate = "== Gate ==\nrun:\ncase \"${EVENT}\" in\n  schedule | workflow_dispatch) ;;\nesac\n" +
			"== Template ==\nrun:\necho template\n== Rehearse ==\nrun:\necho rehearse\n== Pin ==\nrun:\necho pin\n" +
			"== Source ==\nrun:\necho source\n== Decide ==\nrun:\necho decide\n"
		mise = "      - uses: jdx/mise-action@x\n        with:\n          install_args: core:go\n          env: \"false\"\n"
	)
	tests := []struct {
		name, workflow, want string
	}{
		{
			name:     "a block written run: first, keys after it",
			workflow: job + steps + "      - run: |\n          echo one\n\n            echo indented\n        name: Block first\n        env:\n          T: latest\n",
			want:     none + gate + "== Block first ==\nenv: T: latest\nrun:\necho one\n\n  echo indented\n",
		},
		{
			name:     "an inline script written run: first",
			workflow: job + steps + "      - run: echo two\n        name: Inline first\n",
			want:     none + gate + "== Inline first ==\nrun:\necho two\n",
		},
		{
			name:     "an action between scripts",
			workflow: job + steps + "      - uses: actions/attest@x\n        with:\n          push-to-registry: true\n      - name: After\n        run: echo after\n",
			want:     none + gate + "== After ==\nrun:\necho after\n",
		},
		{
			name:     "a step's env first and its own shell",
			workflow: job + steps + "      - env:\n          A: one\n          B: two\n        name: Env first\n        shell: bash\n        run: echo env\n",
			want:     none + gate + "== Env first ==\nenv: A: one\nenv: B: two\nshell: bash\nrun:\necho env\n",
		},
		{
			name: "the workflow's and the job's env and defaults",
			workflow: "env:\n  MISE_VERSION: 1\n  OTHER: x\ndefaults:\n  run:\n    shell: bash\n" + job +
				"    env:\n      MISE_AUTO_INSTALL: \"false\"\n    defaults:\n      run:\n        working-directory: app\n" + steps,
			want: "== workflow env names ==\nMISE_VERSION\nOTHER\n== workflow defaults ==\nrun:\n  shell: bash\n" +
				"== publish job env ==\nMISE_AUTO_INSTALL: \"false\"\n== publish job defaults ==\nrun:\n  working-directory: app\n" + noMise + gate,
		},
		{
			// What mise-action gives later steps, wherever its step stands
			// (backlog CI-12)
			name:     "a mise step's inputs",
			workflow: job + "    steps:\n" + mise + strings.TrimPrefix(steps, "    steps:\n"),
			want: strings.Replace(none, noMise, "== jdx/mise-action inputs ==\ninstall_args: core:go\nenv: \"false\"\n", 1) +
				gate,
		},
		{name: "a mise step's inputs on one line", workflow: job + "    steps:\n      - uses: jdx/mise-action@x\n        with: { env: \"false\" }\n" + strings.TrimPrefix(steps, "    steps:\n")},
		{name: "no step to pin the tools' build", workflow: job + strings.Replace(steps, "        id: pin\n", "", 1)},
		{name: "no step to refuse both or neither version input", workflow: job + strings.Replace(steps, "        id: version-source\n", "", 1)},
		{
			// The step's own run: key is pinned, never an env entry of the
			// same name ahead of it (backlog CI-10)
			name:     "an env entry named run before the step's own",
			workflow: job + steps + "      - name: Decoy\n        env:\n          run: echo decoy\n        run: |\n          echo real\n",
			want:     none + gate + "== Decoy ==\nenv: run: echo decoy\nrun:\necho real\n",
		},
		{name: "a script with no name", workflow: job + steps + "      - run: echo nameless\n"},
		{name: "a step that neither runs nor uses", workflow: job + steps + "      - name: Nothing\n        if: always()\n"},
		{name: "a step that both runs and uses", workflow: job + steps + "      - name: Both\n        uses: actions/attest@x\n        run: echo both\n"},
		{name: "a folded script", workflow: job + steps + "      - name: Folded\n        run: >\n          echo folded\n"},
		{name: "a stripped block", workflow: job + steps + "      - name: Stripped\n        run: |-\n          echo stripped\n"},
		{name: "a step's env on one line", workflow: job + steps + "      - name: Flow\n        env: { BASH_ENV: x }\n        run: echo flow\n"},
		{name: "the job's env on one line", workflow: job + "    env: { BASH_ENV: x }\n" + steps},
		{name: "the workflow's defaults on one line", workflow: "defaults: { run: { shell: sh } }\n" + job + steps},
		{name: "a workflow env that is no NAME: value", workflow: "env:\n  BASH_ENV: |\n    $(id)\n" + job + steps},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := publishShell(tt.workflow)
			switch {
			case tt.want == "" && err == nil:
				t.Errorf("publishShell() = %q, want an error", got)
			case tt.want != "" && err != nil:
				t.Errorf("publishShell() error: %v", err)
			case got != tt.want:
				t.Errorf("publishShell() = %q, want %q", got, tt.want)
			}
		})
	}
}

// shellPinned returns an error, with a diff, unless publishShell of the
// workflow is golden.
func shellPinned(workflow, golden string) error {
	got, err := publishShell(workflow)
	if err != nil {
		return err
	}
	if got != golden {
		return fmt.Errorf("the publish job's shell is not testdata/%s:\n%s"+
			"if the change is meant, review it and rewrite the golden file:"+
			" go test ./internal/workflows -run TestPublishShellPinned -update", shellGolden, lineDiff(golden, got))
	}
	return nil
}

// pinnedRegistry stands in, in the pinned shell, for the registry image's
// version and digest, which Renovate moves.
const pinnedRegistry = "registry:<version>@<digest>"

// publishShell returns what bash runs in the publish job's pinned steps,
// and everything that shapes how it runs: the names of the workflow's
// env, whose one value Renovate moves; the workflow's defaults; the
// publish job's env and defaults; the inputs of each jdx/mise-action step,
// which can write the caller's mise.toml [env] and PATH into every later
// step; and, under each pinned step's name, its env, its own shell if it
// sets one, and its run: script as written, its indent taken off. An env
// entry such as BASH_ENV, which bash expands before the script, or PATH,
// and a defaults shell, can each change what a script does without a line
// of it changing. The pinned steps are the gate, the refusal of the
// template's image, the refusal of a rehearsal outside the template, the
// build of ci's tools, which every step from the decision on runs, and
// every step from the decision on. The registry image's version and digest are
// replaced by pinnedRegistry. A step in that range that neither runs a
// script nor uses an action, a script in a step with no name, a block
// scalar other than |, and an env or defaults written on one line are
// errors, never skipped.
func publishShell(workflow string) (string, error) {
	raw := strings.Split(workflow, "\n")
	lines := linesOf(workflow)
	job := jobsOf(lines)["publish"]
	var b strings.Builder
	section := func(title string, body []string) {
		b.WriteString("== " + title + " ==\n")
		if len(body) == 0 {
			b.WriteString("(none)\n")
		}
		for _, l := range body {
			b.WriteString(l + "\n")
		}
	}
	workflowEnv, err := mappingOf(lines, 0, "env")
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(workflowEnv))
	for _, e := range workflowEnv {
		name, _, ok := strings.Cut(e, ": ")
		if !ok || !envName.MatchString(name) {
			return "", fmt.Errorf("the workflow's env holds %q, not a one-line NAME: value", e)
		}
		names = append(names, name)
	}
	section("workflow env names", names)
	for _, m := range []struct {
		title string
		lines []line
		at    int
		key   string
	}{
		{title: "workflow defaults", lines: lines, at: 0, key: "defaults"},
		{title: "publish job env", lines: job, at: 4, key: "env"},
		{title: "publish job defaults", lines: job, at: 4, key: "defaults"},
	} {
		body, err := mappingOf(m.lines, m.at, m.key)
		if err != nil {
			return "", err
		}
		section(m.title, body)
	}

	st := steps(job)
	var mise []string
	for _, i := range stepsWhere(st, isUses("jdx/mise-action")) {
		with, err := stepMapping(st[i], "with")
		if err != nil {
			return "", err
		}
		mise = append(mise, with...)
	}
	section("jdx/mise-action inputs", mise)

	id := func(want string) func(line) bool {
		return func(l line) bool { return strings.TrimSpace(l.text) == "id: "+want }
	}
	decide := stepsWhere(st, id("decide"))
	gate := stepsWhere(st, contains("schedule | workflow_dispatch)"))
	template := stepsWhere(st, id("template"))
	rehearse := stepsWhere(st, id("rehearse"))
	pin := stepsWhere(st, id("pin"))
	source := stepsWhere(st, id("version-source"))
	if len(decide) != 1 || len(gate) != 1 || len(template) != 1 || len(rehearse) != 1 || len(pin) != 1 || len(source) != 1 {
		return "", fmt.Errorf("%d decide steps, %d gate steps, and %d, %d, %d and %d steps with id template, rehearse, pin and version-source; want one of each",
			len(decide), len(gate), len(template), len(rehearse), len(pin), len(source))
	}
	key := func(l line) string { return strings.TrimPrefix(strings.TrimSpace(l.text), "- ") }
	for i, s := range st {
		if i != gate[0] && i != template[0] && i != rehearse[0] && i != pin[0] && i != source[0] && i < decide[0] {
			continue
		}
		// The step's own keys, at its key column: an env entry named run
		// or uses is neither
		at := stepKey(s, "run")
		uses := stepKey(s, "uses") >= 0
		switch {
		case at < 0 && uses:
			continue
		case at < 0 || uses:
			return "", fmt.Errorf("line %d: a step must run a script or use an action, one and not both", s[0].n)
		}
		run := s[at]
		name := value(s, "name")
		if name == "" {
			return "", fmt.Errorf("line %d runs a script in a step with no name", run.n)
		}
		b.WriteString("== " + name + " ==\n")
		env, err := stepMapping(s, "env")
		if err != nil {
			return "", err
		}
		for _, e := range env {
			b.WriteString("env: " + e + "\n")
		}
		if sh := stepKey(s, "shell"); sh >= 0 {
			b.WriteString(key(s[sh]) + "\n")
		}
		b.WriteString("run:\n")
		v := strings.TrimSpace(strings.TrimPrefix(key(run), "run:"))
		if v == "" || strings.HasPrefix(v, ">") || (strings.HasPrefix(v, "|") && v != "|") {
			return "", fmt.Errorf("line %d: run: %s is no script this test reads; write it inline or as a | block", run.n, v)
		}
		if v != "|" {
			b.WriteString(v + "\n")
			continue
		}
		// The block ends at the first line no deeper than the run: key,
		// which sits past the "- " when it is the step's first.
		at = indent(run.text)
		if strings.HasPrefix(strings.TrimSpace(run.text), "- ") {
			at += 2
		}
		var block []string
		for _, r := range raw[run.n:] {
			if strings.TrimSpace(r) != "" && indent(r) <= at {
				break
			}
			block = append(block, r)
		}
		for len(block) > 0 && strings.TrimSpace(block[len(block)-1]) == "" {
			block = block[:len(block)-1]
		}
		first := slices.IndexFunc(block, func(r string) bool { return strings.TrimSpace(r) != "" })
		if first < 0 {
			return "", fmt.Errorf("line %d: an empty run: block", run.n)
		}
		in := indent(block[first])
		for _, r := range block {
			if len(r) >= in {
				r = r[in:]
			}
			b.WriteString(r + "\n")
		}
	}
	return registryPin.ReplaceAllString(b.String(), pinnedRegistry), nil
}

// envName is the name of an environment variable an env: may set.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// stepMapping is mappingOf for one of a step's own keys, the one on its
// "- " line included.
func stepMapping(step []line, key string) ([]string, error) {
	first := slices.Clone(step)
	first[0].text = strings.Replace(first[0].text, "- ", "  ", 1)
	return mappingOf(first, indent(first[0].text), key)
}

// registryPin is the registry image's version and digest as the shell
// names them.
var registryPin = regexp.MustCompile(`registry:[0-9.]+@sha256:[a-f0-9]{64}`)

// lineDiff returns the lines that differ between want and got, each with
// its number in want or got: "-" for a line only want has, "+" for one only
// got has.
func lineDiff(want, got string) string {
	a, b := strings.Split(want, "\n"), strings.Split(got, "\n")
	// common[i][j] is the length of the longest run of lines a[i:] and b[j:]
	// share, in order.
	common := make([][]int, len(a)+1)
	for i := range common {
		common[i] = make([]int, len(b)+1)
	}
	for i, v := range slices.Backward(a) {
		for j := len(b) - 1; j >= 0; j-- {
			if v == b[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case j < len(b) && (i == len(a) || common[i][j+1] >= common[i+1][j]):
			fmt.Fprintf(&out, "+%d: %s\n", j+1, b[j])
			j++
		default:
			fmt.Fprintf(&out, "-%d: %s\n", i+1, a[i])
			i++
		}
	}
	return out.String()
}

// TestRehearseStillDecides checks that a rehearsal runs app-publish.yml's
// gate and its decision as any publish does. Neither step, nor the job, is
// conditional on rehearse, and the decision reads the image the caller
// names, so a rehearsal runs only from the daily slot or the manual run on
// main, and decides against ghcr.io. Against app-publish.yml as it is, then
// with each broken, which the check must refuse.
func TestRehearseStillDecides(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := decidesForReal(publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		decide = "        id: decide\n"
		skip   = "        if: ${{ !inputs.rehearse }}\n"
	)
	for name, mutant := range map[string]string{
		"the decision skipped in a rehearsal": strings.Replace(publish, decide, decide+skip, 1),
		"the decision told of a rehearsal":    replaceAfter(publish, decide, "        env:\n", "        env:\n          REHEARSE: ${{ inputs.rehearse }}\n"),
		"a decision against another image":    replaceAfter(publish, decide, "          IMAGE: ${{ inputs.image }}\n", "          IMAGE: ${{ steps.target.outputs.image }}\n"),
		"the gate skipped in a rehearsal":     strings.Replace(publish, gateName, gateName+skip, 1),
		"the job skipped in a rehearsal":      strings.Replace(publish, "    name: publish\n", "    name: publish\n    if: ${{ !inputs.rehearse }}\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if decidesForReal(mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// decidesForReal returns an error if the publish job's own if:, its gate
// step or its decide step mentions rehearse, or the decide step reads
// another image than the caller's.
func decidesForReal(workflow string) error {
	job := jobsOf(linesOf(workflow))["publish"]
	for _, l := range job {
		if indent(l.text) == 4 && strings.HasPrefix(strings.TrimSpace(l.text), "if:") && strings.Contains(l.text, "rehearse") {
			return fmt.Errorf("line %d makes the job conditional on rehearse", l.n)
		}
	}
	st := steps(job)
	gate := stepsWhere(st, contains("schedule | workflow_dispatch)"))
	decide := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "id: decide" })
	if len(gate) != 1 || len(decide) != 1 {
		return fmt.Errorf("%d gate steps and %d decide steps, want one of each", len(gate), len(decide))
	}
	for _, i := range []int{gate[0], decide[0]} {
		if j := slices.IndexFunc(st[i], contains("rehearse")); j >= 0 {
			return fmt.Errorf("line %d: the step from line %d mentions rehearse", st[i][j].n, st[i][0].n)
		}
	}
	d := st[decide[0]]
	script, err := runScript(d)
	if err != nil {
		return err
	}
	if got := value(d, "IMAGE"); got != "${{ inputs.image }}" || !strings.Contains(script, `divbast-published-revision "${IMAGE}:latest"`) {
		return fmt.Errorf("line %d decides against %q, not the caller's image", d[0].n, got)
	}
	return nil
}

// TestRehearsePublishesInsideTheJob checks that with rehearse set,
// app-publish.yml writes only to the registry it starts, never to ghcr.io.
// It logs in to ghcr.io only when not rehearsing; every step after the
// decision takes the image it writes from the one step that chooses where
// to publish; and that step, run with bash, chooses
// localhost:5000/<path of image> in a rehearsal and the caller's image
// otherwise. Against app-publish.yml as it is, then with each broken,
// which the check must refuse.
func TestRehearsePublishesInsideTheJob(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := publishesInside(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		target = "          IMAGE: ${{ steps.target.outputs.image }}\n"
		input  = "          IMAGE: ${{ inputs.image }}\n"
	)
	for name, mutant := range map[string]string{
		"a ghcr.io login in a rehearsal":      strings.Replace(publish, " && !inputs.rehearse\n        with:\n          registry: ghcr.io\n", "\n        with:\n          registry: ghcr.io\n", 1),
		"a rehearsal to ghcr.io":              strings.Replace(publish, `image=localhost:5000/${IMAGE#*/}`, `image=${IMAGE}`, 1),
		"a rehearsal under the image's host":  strings.Replace(publish, `image=localhost:5000/${IMAGE#*/}`, `image=localhost:5000/${IMAGE}`, 1),
		"a publish to the rehearsal registry": strings.Replace(publish, `if [ "${REHEARSE}" = true ]; then`, `if true; then`, 1),
		"the choice blind to rehearse":        replaceAfter(publish, targetName, "          REHEARSE: ${{ inputs.rehearse }}\n", "          REHEARSE: true\n"),
		"the arches pushed to the input":      replaceAfter(publish, "      - name: Push each tested architecture\n", target, input),
		"the index staged on the input":       replaceAfter(publish, stageName, target, input),
		"the attestation for the input":       strings.Replace(publish, "subject-name: ${{ steps.target.outputs.image }}", "subject-name: ${{ inputs.image }}", 1),
		"the input promoted":                  replaceAfter(publish, promoteName, target, input),
		"the input checked":                   replaceAfter(publish, checkName, target, input),
		"a push to ghcr.io by name":           strings.Replace(publish, `"docker://${IMAGE}:${VERSION}-${arch}"`, `"docker://ghcr.io/divbast/oci-image-template:${VERSION}-${arch}"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if publishesInside(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// publishesInside returns an error unless the publish job's ghcr.io login
// runs only without rehearse, no line after the decision names ghcr.io but
// that login's registry, no step after the decision but the one with id
// target names inputs.image, every IMAGE or subject-name after it is that
// step's output, and that step's script, run with bash, writes the image
// to publish to as GitHub Actions reads a step's outputs.
func publishesInside(t *testing.T, workflow string) error {
	t.Helper()
	st := publishSteps(workflow)
	login := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "registry: ghcr.io" })
	decide := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "id: decide" })
	target := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "id: target" })
	if len(login) != 1 || len(decide) != 1 || len(target) != 1 {
		return fmt.Errorf("%d ghcr.io logins, %d decide steps and %d target steps, want one of each", len(login), len(decide), len(target))
	}
	if cond := value(st[login[0]], "if"); !strings.Contains(cond, "!inputs.rehearse") {
		return fmt.Errorf("line %d logs in to ghcr.io on %q, in a rehearsal too", st[login[0]][0].n, cond)
	}
	for i := decide[0] + 1; i < len(st); i++ {
		for _, l := range st[i] {
			if strings.Contains(l.text, "ghcr.io") && (i != login[0] || strings.TrimSpace(l.text) != "registry: ghcr.io") {
				return fmt.Errorf("line %d names ghcr.io, which a rehearsal would write to", l.n)
			}
		}
		if i == target[0] {
			continue
		}
		if j := slices.IndexFunc(st[i], contains("inputs.image")); j >= 0 {
			return fmt.Errorf("line %d names inputs.image, which a rehearsal would write to", st[i][j].n)
		}
		for _, key := range []string{"IMAGE", "subject-name"} {
			if got := value(st[i], key); got != "" && got != "${{ steps.target.outputs.image }}" {
				return fmt.Errorf("the step from line %d sets %s to %q, not ${{ steps.target.outputs.image }}", st[i][0].n, key, got)
			}
		}
	}
	s := st[target[0]]
	if got := value(s, "IMAGE"); got != "${{ inputs.image }}" {
		return fmt.Errorf("line %d chooses from %q, not ${{ inputs.image }}", s[0].n, got)
	}
	if got := value(s, "REHEARSE"); got != "${{ inputs.rehearse }}" {
		return fmt.Errorf("line %d chooses on %q, not ${{ inputs.rehearse }}", s[0].n, got)
	}
	script, err := runScript(s)
	if err != nil {
		return err
	}
	for _, tt := range []struct{ image, rehearse, want string }{
		{image: "ghcr.io/divbast/oci-image-template", rehearse: "true", want: "localhost:5000/divbast/oci-image-template"},
		{image: "ghcr.io/divbast/oci-image-template", rehearse: "false", want: "ghcr.io/divbast/oci-image-template"},
		{image: "ghcr.io/divbast/librespeed", rehearse: "false", want: "ghcr.io/divbast/librespeed"},
	} {
		dir := t.TempDir()
		res := runStep(t, dir, script, "IMAGE="+tt.image, "REHEARSE="+tt.rehearse, "GITHUB_OUTPUT="+filepath.Join(dir, "output"))
		if res.Code != 0 {
			return fmt.Errorf("with IMAGE=%s and REHEARSE=%s, the script exits %d: %s", tt.image, tt.rehearse, res.Code, res.Stderr)
		}
		out, err := os.ReadFile(filepath.Join(dir, "output")) //nolint:gosec // G304: the test's own temporary directory
		if err != nil {
			return err
		}
		if got := string(out); got != "image="+tt.want+"\n" {
			return fmt.Errorf("with IMAGE=%s and REHEARSE=%s, the script outputs %q, want image=%s", tt.image, tt.rehearse, got, tt.want)
		}
	}
	return nil
}

// TestRehearseOutsideTemplateFails (C18) checks that app-publish.yml's
// rehearse input is off unless a caller sets it, and that a rehearsal
// runs only in divbast/oci-image-template. There it says, as a warning and
// on the run's summary, that nothing reached ghcr.io. In any other
// repository, a copy made from the template, it fails, before the
// decision and so before any login or push, saying on the summary and as
// an error how to publish: set image and remove rehearse. A switch left
// half done would otherwise stay green. Against app-publish.yml as it is,
// then with each broken, which the check must refuse.
func TestRehearseOutsideTemplateFails(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := rehearsesOnlyInTemplate(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		input   = "      rehearse:\n"
		compare = `if [ "${GITHUB_REPOSITORY}" != divbast/oci-image-template ]; then`
	)
	for name, mutant := range map[string]string{
		"the input taken out":            strings.Replace(publish, input, "      rehearse-not:\n", 1),
		"on by default":                  replaceAfter(publish, input, "        default: false\n", "        default: true\n"),
		"run without rehearse":           replaceAfter(publish, rehearseName, "        if: inputs.rehearse\n", "        if: always()\n"),
		"a warning outside the template": replaceAfter(publish, rehearseName, "            exit 1\n", ""),
		"no warning in the template":     strings.Replace(publish, `echo "::warning::${line}"`, `echo "${line}"`, 1),
		"no summary in the template":     replaceAfter(publish, `echo "::warning::${line}"`, `echo "${line}" >> "${GITHUB_STEP_SUMMARY}"`, `echo "${line}" >&2`),
		"no summary outside it":          replaceAfter(publish, rehearseName, `echo "${line}" >> "${GITHUB_STEP_SUMMARY}"`, `echo "${line}" >&2`),
		"no error outside it":            strings.Replace(publish, `echo "::error::${line}"`, `echo "${line}"`, 1),
		"the template named wrong":       strings.Replace(publish, compare, `if [ "${GITHUB_REPOSITORY}" != divbast/ci ]; then`, 1),
		"the template named nowhere":     strings.Replace(publish, compare, `if false; then`, 1),
		"the repository fixed":           strings.Replace(publish, compare, `if [ divbast/oci-image-template != divbast/oci-image-template ]; then`, 1),
		"the repository overridden":      replaceAfter(publish, rehearseName, "        if: inputs.rehearse\n", "        if: inputs.rehearse\n        env:\n          GITHUB_REPOSITORY: divbast/oci-image-template\n"),
		"the refusal after the decision": moveStep(publish, rehearseName, pushName),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if rehearsesOnlyInTemplate(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// rehearsesOnlyInTemplate returns an error unless the workflow declares a
// boolean rehearse input that defaults to false, and its one step with id
// rehearse runs on inputs.rehearse alone, before the decision, sets no env,
// so that it reads the GITHUB_REPOSITORY the runner sets, and, run with
// bash, in the template warns and writes the summary line, and anywhere
// else fails with an error and a summary line that name the switch.
func rehearsesOnlyInTemplate(t *testing.T, workflow string) error {
	t.Helper()
	const said = "rehearsal: nothing was published to ghcr.io"
	lines := linesOf(workflow)
	decl := declaration(lines, "rehearse")
	if !slices.Contains(decl, "type: boolean") || !slices.Contains(decl, "default: false") {
		return fmt.Errorf("declares rehearse as %q, not a boolean input that defaults to false", decl)
	}
	st := publishSteps(workflow)
	found := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "id: rehearse" })
	decide := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "id: decide" })
	if len(found) != 1 || len(decide) != 1 {
		return fmt.Errorf("%d steps with id rehearse and %d with id decide, want one of each", len(found), len(decide))
	}
	s := st[found[0]]
	if found[0] > decide[0] {
		return fmt.Errorf("line %d refuses a rehearsal after the decision, at line %d", s[0].n, st[decide[0]][0].n)
	}
	if cond := value(s, "if"); cond != "inputs.rehearse" {
		return fmt.Errorf("line %d runs on %q, not inputs.rehearse", s[0].n, cond)
	}
	env, err := stepMapping(s, "env")
	if err != nil {
		return err
	}
	if len(env) > 0 {
		return fmt.Errorf("line %d sets env %q, where the runner's GITHUB_REPOSITORY alone says which repository runs", s[0].n, env)
	}
	script, err := runScript(s)
	if err != nil {
		return err
	}
	for _, repo := range []string{"divbast/oci-image-template", "divbast/other"} {
		dir := t.TempDir()
		summary := filepath.Join(dir, "summary")
		res := runStep(t, dir, script, "GITHUB_REPOSITORY="+repo, "GITHUB_STEP_SUMMARY="+summary)
		wrote, err := os.ReadFile(summary) //nolint:gosec // G304: the test's own temporary directory
		if err != nil {
			return fmt.Errorf("with GITHUB_REPOSITORY=%s, the script writes no summary: %w", repo, err)
		}
		line := strings.TrimSuffix(string(wrote), "\n")
		if repo == "divbast/oci-image-template" {
			switch {
			case res.Code != 0:
				return fmt.Errorf("in the template, the script exits %d: %s", res.Code, res.Stderr)
			case line != said:
				return fmt.Errorf("in the template, the summary says %q, not %q", line, said)
			case string(res.Stdout) != "::warning::"+line+"\n":
				return fmt.Errorf("in the template, the script prints %q, not the warning ::warning::%s", res.Stdout, line)
			}
			continue
		}
		switch {
		case res.Code == 0:
			return fmt.Errorf("with GITHUB_REPOSITORY=%s, the script exits 0, so a rehearsal there stays green", repo)
		case !strings.Contains(line, "set image") || !strings.Contains(line, "remove rehearse"):
			return fmt.Errorf("with GITHUB_REPOSITORY=%s, the summary says %q, which does not say to set image and remove rehearse", repo, line)
		case string(res.Stdout) != "::error::"+line+"\n":
			return fmt.Errorf("with GITHUB_REPOSITORY=%s, the script prints %q, not the error ::error::%s", repo, res.Stdout, line)
		}
	}
	return nil
}

// TestPublishPushesTheAttestation checks that app-publish.yml's
// actions/attest step pushes the attestation to the registry on every
// run: push-to-registry is true, written as such, rehearsal or not. A
// publish that stopped pushing it would leave the registry's copy behind
// while every other check passed. Against app-publish.yml as it is, then
// with each broken, which the check must refuse.
func TestPublishPushesTheAttestation(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := pushesTheAttestation(publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const push = "          push-to-registry: true\n"
	for name, mutant := range map[string]string{
		"pushed only outside a rehearsal": strings.Replace(publish, push, "          push-to-registry: ${{ !inputs.rehearse }}\n", 1),
		"pushed only in a rehearsal":      strings.Replace(publish, push, "          push-to-registry: ${{ inputs.rehearse }}\n", 1),
		"never pushed":                    strings.Replace(publish, push, "          push-to-registry: false\n", 1),
		"left to the action's default":    strings.Replace(publish, push, "", 1),
		"set beside the step, not in it":  strings.Replace(strings.Replace(publish, push, "", 1), "          create-storage-record: false\n", "          create-storage-record: false\n        env:\n          push-to-registry: true\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if pushesTheAttestation(mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// pushesTheAttestation returns an error unless the publish job has one
// actions/attest step, and its with: sets push-to-registry to true.
func pushesTheAttestation(workflow string) error {
	st := publishSteps(workflow)
	attest := stepsWhere(st, isUses("actions/attest"))
	if len(attest) != 1 {
		return fmt.Errorf("%d steps run actions/attest, want one", len(attest))
	}
	with, err := stepMapping(st[attest[0]], "with")
	if err != nil {
		return err
	}
	for _, w := range with {
		if v, ok := strings.CutPrefix(w, "push-to-registry:"); ok {
			if unquote(v) != "true" {
				return fmt.Errorf("the step from line %d sets push-to-registry to %q, not true", st[attest[0]][0].n, unquote(v))
			}
			return nil
		}
	}
	return fmt.Errorf("the step from line %d sets no push-to-registry in its with:, so the action's default holds", st[attest[0]][0].n)
}

// refuseName is the step that refuses the template's image outside a
// rehearsal, and templateFix what its error must tell the caller to do.
const (
	refuseName  = "      - name: Refuse the template's image outside a rehearsal\n"
	templateFix = "set image to your app's own name"
)

// TestPublishRefusesTheTemplatesImage checks that app-publish.yml refuses
// ghcr.io/divbast/oci-image-template, the template's image, unless
// rehearse is true: an app made from the template that drops rehearse but
// keeps the image would make that package from its own repository. The
// refusal runs on every run, before any ghcr.io login or push, takes the
// image and rehearse from the caller's inputs, and, run with bash, fails
// only on the template's image outside a rehearsal, with an error that
// says what to set. Against app-publish.yml as it is, then with each
// broken, which the check must refuse.
func TestPublishRefusesTheTemplatesImage(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := refusesTheTemplatesImage(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const check = `if [ "${IMAGE}" = ghcr.io/divbast/oci-image-template ] && [ "${REHEARSE}" != true ]; then`
	for name, mutant := range map[string]string{
		"refused after the login":      moveStep(publish, refuseName, "      # A rehearsal publishes here instead"),
		"refused after a push":         moveStep(publish, refuseName, "      - name: Merge the architectures"),
		"refused only when publishing": strings.Replace(publish, refuseName, refuseName+"        if: steps.decide.outputs.publish == 'true'\n", 1),
		"rehearse taken as true":       replaceAfter(publish, refuseName, "          REHEARSE: ${{ inputs.rehearse }}\n", "          REHEARSE: true\n"),
		"another image checked":        replaceAfter(publish, refuseName, "          IMAGE: ${{ inputs.image }}\n", "          IMAGE: ${{ steps.target.outputs.image }}\n"),
		"refused in a rehearsal too":   strings.Replace(publish, check, `if [ "${IMAGE}" = ghcr.io/divbast/oci-image-template ]; then`, 1),
		"every image refused":          strings.Replace(publish, check, `if [ "${REHEARSE}" != true ]; then`, 1),
		"refused without saying how":   strings.Replace(publish, templateFix, "fix it", 1),
		"no refusal at all":            replaceAfter(publish, refuseName, "            exit 1\n", ""),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if refusesTheTemplatesImage(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// refusesTheTemplatesImage returns an error unless the publish job's one
// step that tells the caller to set its own image has no if:, comes
// before the ghcr.io login and every push, takes IMAGE and REHEARSE from
// the caller's inputs, and, its script run with bash, exits 1 with that
// error for the template's image with rehearse anything but true, and 0
// in silence otherwise.
func refusesTheTemplatesImage(t *testing.T, workflow string) error {
	t.Helper()
	st := publishSteps(workflow)
	found := stepsWhere(st, contains(templateFix))
	login := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "registry: ghcr.io" })
	pushes := stepsWhere(st, func(l line) bool {
		return strings.Contains(l.text, "skopeo copy") || strings.Contains(l.text, "imagetools create")
	})
	if len(found) != 1 || len(login) != 1 || len(pushes) == 0 {
		return fmt.Errorf("%d steps refuse the template's image, %d log in to ghcr.io and %d push; want one, one and some",
			len(found), len(login), len(pushes))
	}
	s := st[found[0]]
	if found[0] > login[0] || found[0] > pushes[0] {
		return fmt.Errorf("the step from line %d refuses the template's image after the ghcr.io login or a push", s[0].n)
	}
	if cond := value(s, "if"); cond != "" {
		return fmt.Errorf("the step from line %d refuses only on %q, not on every run", s[0].n, cond)
	}
	for key, want := range map[string]string{"IMAGE": "${{ inputs.image }}", "REHEARSE": "${{ inputs.rehearse }}"} {
		if got := value(s, key); got != want {
			return fmt.Errorf("the step from line %d takes %s from %q, not %s", s[0].n, key, got, want)
		}
	}
	script, err := runScript(s)
	if err != nil {
		return err
	}
	const template = "ghcr.io/divbast/oci-image-template"
	for _, tt := range []struct {
		image, rehearse string
		refused         bool
	}{
		{image: template, rehearse: "false", refused: true},
		{image: template, rehearse: "", refused: true},
		{image: template, rehearse: "true"},
		{image: "ghcr.io/divbast/librespeed", rehearse: "false"},
		{image: "ghcr.io/divbast/librespeed", rehearse: "true"},
	} {
		res := runStep(t, t.TempDir(), script, "IMAGE="+tt.image, "REHEARSE="+tt.rehearse)
		out := string(res.Stdout) + string(res.Stderr)
		switch {
		case tt.refused && (res.Code != 1 || !strings.Contains(out, templateFix)):
			return fmt.Errorf("with IMAGE=%s and REHEARSE=%q, the script exits %d and says %q, want 1 and %q",
				tt.image, tt.rehearse, res.Code, out, templateFix)
		case !tt.refused && (res.Code != 0 || out != ""):
			return fmt.Errorf("with IMAGE=%s and REHEARSE=%q, the script exits %d and says %q, want 0 and nothing",
				tt.image, tt.rehearse, res.Code, out)
		}
	}
	return nil
}

// registryManager is the matchStrings of the regex manager in
// divbast/renovate-config's default.json that moves the rehearsal's
// registry image, as Renovate reads it. It is a copy, and default.json is
// its source: a change there comes here with it, and renovate-config's
// CLAUDE.md ("Tests that copy these regexes") lists every copy (backlog
// CI-16).
var registryManager = regexp.MustCompile(`# renovate: registry\n[^\n]*docker run [^\n]* (?<depName>registry):(?<currentValue>[0-9.]+)@(?<currentDigest>sha256:[a-f0-9]{64})`)

// registryRun is a line that runs the registry image, pinned or not.
var registryRun = regexp.MustCompile(`docker run .*\sregistry(?:[:@\s]|$)`)

// TestRehearseRegistryPinned checks that app-publish.yml runs the
// rehearsal's registry by version and digest, on a line the org's Renovate
// manager reads, binds it to the loopback alone, and starts it only in a
// rehearsal. Against app-publish.yml as it is, then with each broken, which
// the check must refuse.
func TestRehearseRegistryPinned(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := registryPinned(publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		marker   = "          # renovate: registry\n"
		wait     = "curl -fsS --retry 10 --retry-delay 1 --retry-all-errors -u rehearsal:rehearsal -o /dev/null http://127.0.0.1:5000/v2/"
		htpasswd = "cat > \"${RUNNER_TEMP}/rehearsal.htpasswd\" <<'EOF'\n" +
			"          rehearsal:$2y$05$EjEe94vjHWGY2fBH.Ugl6OucgCONUqj7tMeTnrww.QLljzQK06KEW\n          EOF"
	)
	pinned := registryManager.FindString(publish)
	_, digest, _ := strings.Cut(pinned, "@")
	for name, mutant := range map[string]string{
		"no marker":                       strings.Replace(publish, marker, "", 1),
		"the marker a line away":          strings.Replace(publish, marker, marker+"          true\n", 1),
		"a tag alone":                     strings.Replace(publish, "@"+digest, "", 1),
		"a second registry, unpinned":     strings.Replace(publish, marker, "          docker run -d -p 127.0.0.1:5001:5000 registry:3\n"+marker, 1),
		"beyond the loopback":             strings.Replace(publish, "-p 127.0.0.1:5000:5000", "-p 5000:5000", 1),
		"in every publish":                strings.Replace(publish, "        if: steps.decide.outputs.publish == 'true' && inputs.rehearse\n", "        if: steps.decide.outputs.publish == 'true'\n", 1),
		"a wait that gives up on a reset": strings.Replace(publish, " --retry-all-errors", "", 1),
		"a wait without end":              strings.Replace(publish, "curl -fsS --retry 10 ", "curl -fsS --retry 1000 ", 1),
		"no wait":                         strings.Replace(publish, "          "+wait+"\n", "", 1),
		"a registry that asks no login":   strings.Replace(publish, " -e REGISTRY_AUTH=htpasswd", "", 1),
		"no password file mounted":        strings.Replace(publish, ` -v "${RUNNER_TEMP}/rehearsal.htpasswd:/auth/htpasswd:ro"`, "", 1),
		"the password file never written": strings.Replace(publish, "          "+htpasswd+"\n", "", 1),
		"a wait without the login":        strings.Replace(publish, " -u rehearsal:rehearsal", "", 1),
		"no login":                        strings.Replace(publish, "          echo rehearsal | docker login --username rehearsal --password-stdin localhost:5000\n", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if registryPinned(mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// registryPinned returns an error unless every line that runs the
// registry image is one registryManager reads, there is one such line,
// it publishes the registry's port on 127.0.0.1 alone, and its step runs
// only on inputs.rehearse.
func registryPinned(workflow string) error {
	runs := 0
	for l := range strings.Lines(workflow) {
		if registryRun.MatchString(l) {
			runs++
		}
	}
	pinned := registryManager.FindAllString(workflow, -1)
	if runs != 1 || len(pinned) != 1 {
		return fmt.Errorf("%d lines run the registry, and Renovate reads %d of them; want one, read", runs, len(pinned))
	}
	if !strings.Contains(pinned[0], " -p 127.0.0.1:5000:5000 ") {
		return fmt.Errorf("%q publishes the registry's port beyond 127.0.0.1:5000", pinned[0])
	}
	st := publishSteps(workflow)
	found := stepsWhere(st, func(l line) bool { return registryRun.MatchString(l.text) })
	if len(found) != 1 {
		return fmt.Errorf("%d steps run the registry, want one", len(found))
	}
	if cond := value(st[found[0]], "if"); !strings.Contains(cond, "inputs.rehearse") || strings.Contains(cond, "!inputs.rehearse") {
		return fmt.Errorf("line %d starts the registry on %q, not in a rehearsal alone", st[found[0]][0].n, cond)
	}
	waits := slices.IndexFunc(st[found[0]], func(l line) bool { return strings.HasPrefix(strings.TrimSpace(l.text), "curl ") })
	if waits < 0 {
		return fmt.Errorf("the step from line %d never waits for the registry with curl", st[found[0]][0].n)
	}
	l := st[found[0]][waits]
	m := boundedRetry.FindStringSubmatch(l.text)
	if !strings.Contains(l.text, " --retry-all-errors") || m == nil {
		return fmt.Errorf("line %d waits for the registry without --retry <n> --retry-delay <s> and --retry-all-errors,"+
			" so a connection the registry resets before it listens fails the rehearsal", l.n)
	}
	if n, _ := strconv.Atoi(m[1]); n < 1 || n > 30 {
		return fmt.Errorf("line %d retries %s times, not between 1 and 30", l.n, m[1])
	}
	// actions/attest pushes only to a registry that answers its first
	// request with a 200 or a Basic or Bearer challenge, and one that asks
	// no login answers 202, so the registry asks for the login the step
	// writes and then gives Docker.
	mount := htpasswdMount.FindStringSubmatch(pinned[0])
	if !strings.Contains(pinned[0], " -e REGISTRY_AUTH=htpasswd ") || mount == nil ||
		!strings.Contains(pinned[0], " -e REGISTRY_AUTH_HTPASSWD_PATH="+mount[2]+" ") {
		return fmt.Errorf("%q starts a registry that asks no login, which actions/attest cannot push to:"+
			" give it REGISTRY_AUTH=htpasswd and a password file mounted read-only at REGISTRY_AUTH_HTPASSWD_PATH", pinned[0])
	}
	run := slices.IndexFunc(st[found[0]], func(l line) bool { return registryRun.MatchString(l.text) })
	if !slices.ContainsFunc(st[found[0]][:run], func(l line) bool {
		return strings.Contains(l.text, `> "`+mount[1]+`"`)
	}) {
		return fmt.Errorf("the step from line %d mounts %s before it writes it", st[found[0]][0].n, mount[1])
	}
	if !strings.Contains(l.text, " -u ") {
		return fmt.Errorf("line %d waits for the registry without logging in, which a registry that asks one refuses", l.n)
	}
	if !slices.ContainsFunc(st[found[0]], func(l line) bool {
		return strings.Contains(l.text, "docker login ") && strings.HasSuffix(strings.TrimSpace(l.text), " localhost:5000")
	}) {
		return fmt.Errorf("the step from line %d never logs Docker in to localhost:5000", st[found[0]][0].n)
	}
	return nil
}

// htpasswdMount is a read-only bind mount of a password file into the
// registry: its source and its target.
var htpasswdMount = regexp.MustCompile(`-v "([^":]+):([^":]+):ro"`)

// boundedRetry is curl's retry count, given with a delay between tries.
var boundedRetry = regexp.MustCompile(`--retry (\d+) .*--retry-delay \d+`)

// TestPublishChecksAnonymously checks that app-publish.yml's last check,
// run with bash and a stand-in for skopeo, reads both tags as an anonymous
// client does, with --no-creds, unless ANONYMOUS is false, which only a
// rehearsal sets: its registry is the job's own and takes no anonymous
// pulls. Any other value reads anonymously. A tag that is not the digest
// fails it either way. Against app-publish.yml as it is, then with each
// broken, which the check must refuse.
func TestPublishChecksAnonymously(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := checksAnonymously(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const env = "          ANONYMOUS: ${{ !inputs.rehearse }}\n"
	for name, mutant := range map[string]string{
		"the login used outside a rehearsal": strings.Replace(publish, env, "          ANONYMOUS: ${{ inputs.rehearse }}\n", 1),
		"never anonymous":                    strings.Replace(publish, env, "          ANONYMOUS: false\n", 1),
		"the login unless told otherwise":    strings.Replace(publish, `if [ "${ANONYMOUS}" = false ]; then`, `if [ "${ANONYMOUS}" != true ]; then`, 1),
		"no --no-creds at all":               strings.Replace(publish, "creds=(--no-creds)", "creds=()", 1),
		"a mismatch let through":             replaceAfter(publish, checkName, "              exit 1\n", ""),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if checksAnonymously(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// checksAnonymously returns an error unless the publish job's step after
// the promotion that runs skopeo inspect takes ANONYMOUS from
// ${{ !inputs.rehearse }} and, its script run with bash, reads each tag
// with --no-creds when ANONYMOUS is true or empty, without it when it is
// false, and fails on a tag whose bytes are not the digest.
func checksAnonymously(t *testing.T, workflow string) error {
	t.Helper()
	st := publishSteps(workflow)
	promote := stepsWhere(st, func(l line) bool { return strings.TrimSpace(l.text) == "id: promote" })
	if len(promote) != 1 {
		return fmt.Errorf("%d steps have id promote, want one", len(promote))
	}
	found := stepsWhere(st[promote[0]+1:], contains("skopeo inspect"))
	if len(found) != 1 {
		return fmt.Errorf("%d steps after the promotion run skopeo inspect, want one", len(found))
	}
	s := st[promote[0]+1+found[0]]
	if got := value(s, "ANONYMOUS"); got != "${{ !inputs.rehearse }}" {
		return fmt.Errorf("line %d checks with ANONYMOUS %q, not ${{ !inputs.rehearse }}", s[0].n, got)
	}
	script, err := runScript(s)
	if err != nil {
		return err
	}
	const (
		image = "ghcr.io/divbast/app"
		index = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	)
	sum := sha256.Sum256([]byte(index))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	anon := "inspect --raw --no-creds docker://" + image + ":1.2.3\ninspect --raw --no-creds docker://" + image + ":latest\n"
	login := "inspect --raw docker://" + image + ":1.2.3\ninspect --raw docker://" + image + ":latest\n"
	for _, tt := range []struct {
		anonymous, bytes, calls string
		ok                      bool
	}{
		{anonymous: "true", bytes: index, calls: anon, ok: true},
		{anonymous: "", bytes: index, calls: anon, ok: true},
		{anonymous: "false", bytes: index, calls: login, ok: true},
		{anonymous: "true", bytes: index + " ", calls: "inspect --raw --no-creds docker://" + image + ":1.2.3\n"},
		{anonymous: "false", bytes: index + " ", calls: "inspect --raw docker://" + image + ":1.2.3\n"},
	} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, dir, "pulled", tt.bytes)
		writeFile(t, dir, "bin/skopeo", "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"${CALLS}\"\ncat \"${PULLED}\"\n")
		calls := filepath.Join(dir, "calls")
		res := runStep(t, dir, script, "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
			"IMAGE="+image, "VERSION=1.2.3", "DIGEST="+digest, "ANONYMOUS="+tt.anonymous,
			"CALLS="+calls, "PULLED="+filepath.Join(dir, "pulled"))
		got, err := os.ReadFile(calls) //nolint:gosec // G304: the test's own temporary directory
		if err != nil {
			return fmt.Errorf("with ANONYMOUS=%q, skopeo never runs: %w", tt.anonymous, err)
		}
		if string(got) != tt.calls {
			return fmt.Errorf("with ANONYMOUS=%q, runs\n%s\nwant\n%s", tt.anonymous, got, tt.calls)
		}
		if (res.Code == 0) != tt.ok {
			return fmt.Errorf("with ANONYMOUS=%q and the tags pulled as %q, the script exits %d: %s", tt.anonymous, tt.bytes, res.Code, res.Stderr)
		}
	}
	return nil
}

// TestPublishTagsExtraArg checks that app-publish.yml's extra-tag-arg, an
// optional string that is empty unless a caller sets it, tags the attested
// index with one more version, the value of the Containerfile ARG it
// names, and that a caller who leaves it empty runs the same commands as
// before it existed. Run with bash, the version step reads that ARG with
// the same checks of its name and its value as version-arg's, and refuses
// a value the index is tagged with anyway; the promotion, with a stand-in
// for docker, tags the value beside the version and latest only when
// there is one; and the last check, with a stand-in for skopeo, reads it
// too. Against app-publish.yml as it is, then with each broken, which the
// check must refuse.
func TestPublishTagsExtraArg(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := tagsExtraArg(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		input    = "      extra-tag-arg:\n"
		promoted = "          if [ -n \"${EXTRA}\" ]; then\n            args+=(-t \"${IMAGE}:${EXTRA}\")\n          fi\n"
		checked  = "          if [ -n \"${EXTRA}\" ]; then\n            tags+=(\"${EXTRA}\")\n          fi\n"
		name     = `if [[ ! "${EXTRA_TAG_ARG}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then`
		value    = `if [[ ! "${e}" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then`
		again    = `if [ "${e}" = "${v}" ] || [ "${e}" = latest ]; then`
		output   = "EXTRA: ${{ steps.version.outputs.extra }}\n"
	)
	for name, mutant := range map[string]string{
		"the extra tag left out of the promotion":   strings.Replace(publish, promoted, "", 1),
		"the extra tag promoted when there is none": strings.Replace(publish, promoted, "          args+=(-t \"${IMAGE}:${EXTRA}\")\n", 1),
		"the extra ARG's name unchecked":            strings.Replace(publish, name, "if false; then", 1),
		"the extra ARG's value unchecked":           strings.Replace(publish, value, "if false; then", 1),
		"the extra ARG's value checked otherwise":   strings.Replace(publish, value, `if [[ ! "${e}" =~ ^[A-Za-z0-9_./-]+$ ]]; then`, 1),
		"a tag the index has anyway let through":    strings.Replace(publish, again, "if false; then", 1),
		"the extra tag left out of the check":       strings.Replace(publish, checked, "", 1),
		"another input read":                        replaceAfter(publish, versionName, "EXTRA_TAG_ARG: ${{ inputs.extra-tag-arg }}", "EXTRA_TAG_ARG: ${{ inputs.version-arg }}"),
		"the promotion reading another output":      replaceAfter(publish, promoteName, output, "EXTRA: ${{ steps.version.outputs.version }}\n"),
		"the check reading another output":          replaceAfter(publish, checkName, output, "EXTRA: ${{ steps.version.outputs.version }}\n"),
		"the input required":                        replaceAfter(publish, input, "        required: false\n", "        required: true\n"),
		"an ARG named by default":                   replaceAfter(publish, input, "        default: ''\n", "        default: APP_BUILD\n"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if tagsExtraArg(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// tagsExtraArg returns an error unless app-publish.yml declares
// extra-tag-arg as an optional string whose default is empty, and the
// publish job's steps with id version and promote, and its step after the
// promotion that runs skopeo inspect, take it in their env, each run with
// bash:
//
//   - the version step, with extra-tag-arg empty, outputs the version
//     alone, as it did before the input existed; given the name of an ARG,
//     it accepts and refuses each name and value exactly as it does for
//     version-arg, and outputs the value as extra beside the version; and
//     it refuses a value that is the version or latest;
//   - the promotion, its dry run and its run alike, tags the version and
//     latest, and the extra tag after them only when there is one;
//   - the last check reads the version, latest and then the extra tag,
//     when there is one, and fails when the extra tag is not the digest.
func tagsExtraArg(t *testing.T, workflow string) error {
	t.Helper()
	decl := map[string]string{}
	for _, d := range declaration(linesOf(workflow), "extra-tag-arg") {
		if k, v, ok := strings.Cut(d, ":"); ok {
			decl[k] = v
		}
	}
	if _, ok := decl["default"]; !ok || unquote(decl["type"]) != "string" || unquote(decl["required"]) != "false" || unquote(decl["default"]) != "" {
		return fmt.Errorf("extra-tag-arg is declared as %q, not an optional string whose default is empty", decl)
	}
	st := publishSteps(workflow)
	id := func(want string) func(line) bool {
		return func(l line) bool { return strings.TrimSpace(l.text) == "id: "+want }
	}
	version, promote := stepsWhere(st, id("version")), stepsWhere(st, id("promote"))
	if len(version) != 1 || len(promote) != 1 {
		return fmt.Errorf("%d steps have id version and %d have id promote, want one of each", len(version), len(promote))
	}
	after := stepsWhere(st[promote[0]+1:], contains("skopeo inspect"))
	if len(after) != 1 {
		return fmt.Errorf("%d steps after the promotion run skopeo inspect, want one", len(after))
	}
	read, tag, check := st[version[0]], st[promote[0]], st[promote[0]+1+after[0]]
	for _, e := range []struct {
		step        []line
		name, value string
	}{
		{read, "EXTRA_TAG_ARG", "${{ inputs.extra-tag-arg }}"},
		{tag, "EXTRA", "${{ steps.version.outputs.extra }}"},
		{check, "EXTRA", "${{ steps.version.outputs.extra }}"},
	} {
		if !setsEnv(e.step, e.name, e.value) {
			return fmt.Errorf("line %d has no %s: %s in its env", e.step[0].n, e.name, e.value)
		}
	}
	if err := readsExtraArg(t, read); err != nil {
		return err
	}
	if err := promotesExtraTag(t, tag); err != nil {
		return err
	}
	return checksExtraTag(t, check)
}

// readsExtraArg returns an error unless the version step, run with bash
// from a directory holding a Containerfile, reads extra-tag-arg's ARG as
// tagsExtraArg says.
func readsExtraArg(t *testing.T, step []line) error {
	t.Helper()
	script, err := runScript(step)
	if err != nil {
		return err
	}
	run := func(containerfile, versionArg, extraArg string) (string, execx.Result) {
		dir := t.TempDir()
		writeFile(t, dir, "Containerfile", containerfile)
		writeFile(t, dir, "output", "")
		output := filepath.Join(dir, "output")
		res := runStep(t, dir, script, "VERSION_ARG="+versionArg, "EXTRA_TAG_ARG="+extraArg, "GITHUB_OUTPUT="+output)
		out, _ := os.ReadFile(output) //nolint:gosec // G304: the test's own temporary directory
		return string(out), res
	}
	const app = "ARG APP_VERSION=1.2.3\n"
	if out, res := run(app, "APP_VERSION", ""); res.Code != 0 || out != "version=1.2.3\n" {
		return fmt.Errorf("with extra-tag-arg empty, the version step exits %d and outputs %q, want 0 and the version alone: %s", res.Code, out, res.Stderr)
	}
	// Each a name and the lines that give it a value, or none; value is
	// the tag read, or empty when the name or the value is refused. Each
	// refused one is refused by one check alone: sed would read a value
	// for a name that is no ARG's, and each value refused is one sed reads.
	for _, tt := range []struct{ what, arg, lines, value string }{
		{what: "a build's version", arg: "APP_BUILD", lines: "ARG APP_BUILD=1.2.3-divbast.1\n", value: "1.2.3-divbast.1"},
		{what: "a value of 128 characters", arg: "_B2", lines: "ARG _B2=" + strings.Repeat("a", 128) + "\n", value: strings.Repeat("a", 128)},
		{what: "a name that is a pattern", arg: "BUILD_.*", lines: "ARG BUILD_VERSION=1.2.3-divbast.1\n"},
		{what: "a name with a hyphen", arg: "APP-BUILD", lines: "ARG APP-BUILD=1.2.3-divbast.1\n"},
		{what: "a name that starts with a digit", arg: "1BUILD", lines: "ARG 1BUILD=1.2.3-divbast.1\n"},
		{what: "a value with a slash", arg: "APP_BUILD", lines: "ARG APP_BUILD=1.2.3/divbast.1\n"},
		{what: "a value that starts with a dot", arg: "APP_BUILD", lines: "ARG APP_BUILD=.1.2.3\n"},
		{what: "a value of 129 characters", arg: "APP_BUILD", lines: "ARG APP_BUILD=" + strings.Repeat("a", 129) + "\n"},
		{what: "two lines", arg: "APP_BUILD", lines: "ARG APP_BUILD=1.2.3-divbast.1\nARG APP_BUILD=1.2.3-divbast.2\n"},
		{what: "no line", arg: "APP_BUILD", lines: "ARG OTHER=1.2.3-divbast.1\n"},
	} {
		out, res := run(tt.lines, tt.arg, "")
		if ok := res.Code == 0 && out == "version="+tt.value+"\n"; ok != (tt.value != "") {
			return fmt.Errorf("with %s as version-arg, the version step exits %d and outputs %q", tt.what, res.Code, out)
		}
		out, res = run(app+tt.lines, "APP_VERSION", tt.arg)
		if tt.value != "" {
			if res.Code != 0 || out != "version=1.2.3\nextra="+tt.value+"\n" {
				return fmt.Errorf("with %s as extra-tag-arg, the version step exits %d and outputs %q, want 0 and extra=%s: %s",
					tt.what, res.Code, out, tt.value, res.Stderr)
			}
			continue
		}
		if res.Code == 0 || strings.Contains(out, "extra=") || !strings.Contains(string(res.Stderr), tt.arg) {
			return fmt.Errorf("with %s as extra-tag-arg, the version step exits %d, outputs %q and says %q;"+
				" want it to fail, naming %s, as it does for version-arg", tt.what, res.Code, out, res.Stderr, tt.arg)
		}
	}
	for _, tt := range []struct{ what, arg, lines string }{
		{what: "the version again", arg: "APP_BUILD", lines: "ARG APP_BUILD=1.2.3\n"},
		{what: "version-arg's own ARG", arg: "APP_VERSION"},
		{what: "latest", arg: "APP_BUILD", lines: "ARG APP_BUILD=latest\n"},
	} {
		out, res := run(app+tt.lines, "APP_VERSION", tt.arg)
		if res.Code == 0 || strings.Contains(out, "extra=") || !strings.Contains(string(res.Stderr), tt.arg) {
			return fmt.Errorf("with %s as extra-tag-arg, the version step exits %d, outputs %q and says %q;"+
				" want it to fail, naming %s: the index is tagged with that anyway", tt.what, res.Code, out, res.Stderr, tt.arg)
		}
	}
	return nil
}

// promotesExtraTag returns an error unless the promotion, run with bash
// and a stand-in for docker whose dry run prints the attested index, runs
// the dry run and then imagetools create with the version's tag and
// latest, the extra tag after them only when EXTRA is set, and the index
// by digest last.
func promotesExtraTag(t *testing.T, step []line) error {
	t.Helper()
	script, err := runScript(step)
	if err != nil {
		return err
	}
	const (
		image = "ghcr.io/divbast/app"
		index = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	)
	sum := sha256.Sum256([]byte(index))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	for _, tt := range []struct{ extra, tags string }{
		{extra: "", tags: "-t " + image + ":1.2.3 -t " + image + ":latest"},
		{extra: "1.2.3-divbast.1", tags: "-t " + image + ":1.2.3 -t " + image + ":latest -t " + image + ":1.2.3-divbast.1"},
	} {
		dir := withBin(t)
		writeFile(t, dir, "would", index)
		writeFile(t, dir, "output", "")
		writeFile(t, dir, "bin/docker", "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"${CALLS}\"\n"+
			"case \" $* \" in *\" --dry-run \"*) cat \"${WOULD}\"; echo ;; esac\n")
		calls := filepath.Join(dir, "calls")
		res := runStep(t, dir, strings.ReplaceAll(script, "/tmp/", dir+"/"),
			"PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
			"IMAGE="+image, "VERSION=1.2.3", "EXTRA="+tt.extra, "DIGEST="+digest,
			"CALLS="+calls, "WOULD="+filepath.Join(dir, "would"), "GITHUB_OUTPUT="+filepath.Join(dir, "output"))
		got, _ := os.ReadFile(calls) //nolint:gosec // G304: the test's own temporary directory
		args := tt.tags + " " + image + "@" + digest
		want := "buildx imagetools create --dry-run " + args + "\nbuildx imagetools create " + args + "\n"
		if res.Code != 0 || string(got) != want {
			return fmt.Errorf("with EXTRA=%q, the promotion exits %d and runs\n%s\nwant 0 and\n%s%s", tt.extra, res.Code, got, want, res.Stderr)
		}
	}
	return nil
}

// checksExtraTag returns an error unless the last check, run with bash
// and a stand-in for skopeo, reads the version's tag, latest and then the
// extra tag, when EXTRA is set, each with --no-creds, and fails when the
// extra tag's bytes are not the digest.
func checksExtraTag(t *testing.T, step []line) error {
	t.Helper()
	script, err := runScript(step)
	if err != nil {
		return err
	}
	const (
		image = "ghcr.io/divbast/app"
		index = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	)
	sum := sha256.Sum256([]byte(index))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	reads := func(tags ...string) string {
		var b strings.Builder
		for _, tag := range tags {
			b.WriteString("inspect --raw --no-creds docker://" + image + ":" + tag + "\n")
		}
		return b.String()
	}
	for _, tt := range []struct {
		extra, other, calls string
		ok                  bool
	}{
		{calls: reads("1.2.3", "latest"), ok: true},
		{extra: "1.2.3-divbast.1", calls: reads("1.2.3", "latest", "1.2.3-divbast.1"), ok: true},
		{extra: "1.2.3-divbast.1", other: "1.2.3-divbast.1", calls: reads("1.2.3", "latest", "1.2.3-divbast.1")},
	} {
		dir := withBin(t)
		writeFile(t, dir, "pulled", index)
		// The tag OTHER names comes back as other bytes
		writeFile(t, dir, "bin/skopeo", "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"${CALLS}\"\ncat \"${PULLED}\"\n"+
			"ref=\"${*: -1}\"\n[ \"${ref##*:}\" != \"${OTHER}\" ] || echo\n")
		calls := filepath.Join(dir, "calls")
		res := runStep(t, dir, script, "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
			"IMAGE="+image, "VERSION=1.2.3", "EXTRA="+tt.extra, "DIGEST="+digest, "ANONYMOUS=true",
			"CALLS="+calls, "PULLED="+filepath.Join(dir, "pulled"), "OTHER="+tt.other)
		got, _ := os.ReadFile(calls) //nolint:gosec // G304: the test's own temporary directory
		if (res.Code == 0) != tt.ok || string(got) != tt.calls {
			return fmt.Errorf("with EXTRA=%q and %q pulled as other bytes, the check exits %d and runs\n%s\nwant\n%s%s",
				tt.extra, tt.other, res.Code, got, tt.calls, res.Stderr)
		}
	}
	return nil
}

// The publish job's steps that read the version and the extra tag: the one
// that refuses both or neither of the version's inputs, and both of the
// extra tag's, the one that runs version-command and extra-tag-command in
// the image, and the one that settles the two.
const (
	sourceName       = "      - name: Refuse two inputs for one tag, or none for the version\n"
	imageVersionName = "      - name: Run version-command and extra-tag-command in the image\n"
	versionName      = "      - name: Read the version\n"
	downloadStep     = "      - uses: actions/download-artifact@"
)

// TestPublishVersionCommand checks that app-publish.yml takes the version
// either from version-arg, as before, or from version-command, a JSON argv
// run in the amd64 image app-check built, and that exactly one of the two
// is set. Both are optional strings, empty by default. Run with bash, the
// step that refuses both or neither does so on every run, before the
// decision; the step that runs the command does so only on a publish with
// version-command set, after the images are downloaded and before the
// version step, loads the archive with a stand-in for docker and runs the
// command with no network, no capabilities, a read-only root and an
// unprivileged user, and refuses a malformed command or an output that is
// not one line that can tag an image, latest among them; the version step
// takes that output, and with version-arg refuses latest too.
// extra-tag-command gives the extra tag in the same way: its command runs
// in the image loaded once for both, it is refused beside extra-tag-arg,
// and the version step refuses its output when it is the version. Against
// app-publish.yml as it is, then with each broken, which the check must
// refuse.
func TestPublishVersionCommand(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := takesVersionCommand(t, publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		versionArg = "      version-arg:\n"
		command    = "      version-command:\n"
		extra      = "      extra-tag-command:\n"
		both       = `if [ -n "${VERSION_ARG}" ] && [ -n "${VERSION_COMMAND}" ]; then`
		neither    = `if [ -z "${VERSION_ARG}${VERSION_COMMAND}" ]; then`
		valid      = `elif [[ ! "${out}" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then`
		taken      = "COMMAND_VERSION: ${{ steps.image-version.outputs.version }}\n"
		onlyIf     = "if: steps.decide.outputs.publish == 'true' && (inputs.version-command != '' || inputs.extra-tag-command != '')\n"
		bothExtra  = `if [ -n "${EXTRA_TAG_ARG}" ] && [ -n "${EXTRA_TAG_COMMAND}" ]; then`
		takenExtra = "COMMAND_EXTRA: ${{ steps.image-version.outputs.extra }}\n"
	)
	for name, mutant := range map[string]string{
		"version-arg still required":                 replaceAfter(publish, versionArg, "        required: false\n", "        required: true\n"),
		"version-command required":                   replaceAfter(publish, command, "        required: false\n", "        required: true\n"),
		"a command given by default":                 replaceAfter(publish, command, "        default: ''\n", "        default: '[\"/bin/true\"]'\n"),
		"both let through":                           strings.Replace(publish, both, "if false; then", 1),
		"neither let through":                        strings.Replace(publish, neither, "if false; then", 1),
		"both or neither checked only on a publish":  replaceAfter(publish, sourceName, "        env:\n", "        if: "+gate+"\n        env:\n"),
		"extra-tag-command required":                 replaceAfter(publish, extra, "        required: false\n", "        required: true\n"),
		"both of the extra tag's let through":        strings.Replace(publish, bothExtra, "if false; then", 1),
		"the extra command reading another input":    replaceAfter(publish, imageVersionName, "EXTRA_TAG_COMMAND: ${{ inputs.extra-tag-command }}", "EXTRA_TAG_COMMAND: ${{ inputs.version-command }}"),
		"the version step ignoring the extra one":    strings.Replace(publish, takenExtra, "COMMAND_EXTRA: ''\n", 1),
		"the command run without either command":     strings.Replace(publish, onlyIf, "if: "+gate+"\n", 1),
		"the command run before the download":        moveStep(publish, imageVersionName, downloadStep),
		"the command run after the version step":     moveStep(publish, versionName, imageVersionName),
		"the command reading another input":          replaceAfter(publish, imageVersionName, "VERSION_COMMAND: ${{ inputs.version-command }}", "VERSION_COMMAND: ${{ inputs.version-arg }}"),
		"the command run with the network":           strings.Replace(publish, " --network none", "", 1),
		"the command run as the image's user":        strings.Replace(publish, " --user 65532:65532", "", 1),
		"the command's output unchecked":             strings.Replace(publish, valid, "elif false; then", 1),
		"latest let through from the command":        strings.Replace(publish, `if [ "${out}" = latest ]; then`, "if false; then", 1),
		"the version step ignoring the command":      strings.Replace(publish, taken, "COMMAND_VERSION: ''\n", 1),
		"latest let through from version-arg":        strings.Replace(publish, `if [ "${v}" = latest ]; then`, "if false; then", 1),
		"the command's version left out of the step": dropStep(publish, imageVersionName),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if takesVersionCommand(t, mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// takesVersionCommand returns an error unless app-publish.yml declares
// version-arg, version-command and extra-tag-command as
// TestPublishVersionCommand says, and its publish job's steps refuse both
// or neither, run the commands and take their output as that test says.
func takesVersionCommand(t *testing.T, workflow string) error {
	t.Helper()
	lines := linesOf(workflow)
	for _, input := range []string{"version-arg", "version-command", "extra-tag-command"} {
		decl := map[string]string{}
		for _, d := range declaration(lines, input) {
			if k, v, ok := strings.Cut(d, ":"); ok {
				decl[k] = v
			}
		}
		if _, ok := decl["default"]; !ok || unquote(decl["type"]) != "string" || unquote(decl["required"]) != "false" || unquote(decl["default"]) != "" {
			return fmt.Errorf("%s is declared as %q, not an optional string whose default is empty", input, decl)
		}
	}
	st := publishSteps(workflow)
	id := func(want string) func(line) bool {
		return func(l line) bool { return strings.TrimSpace(l.text) == "id: "+want }
	}
	source := stepsWhere(st, id("version-source"))
	decide, download := stepsWhere(st, id("decide")), stepsWhere(st, isUses("actions/download-artifact"))
	image, version := stepsWhere(st, id("image-version")), stepsWhere(st, id("version"))
	if len(source) != 1 || len(decide) != 1 || len(download) != 1 || len(image) != 1 || len(version) != 1 {
		return fmt.Errorf("%d steps refuse both or neither, %d decide, %d download the images, %d have id image-version and %d id version; want one of each",
			len(source), len(decide), len(download), len(image), len(version))
	}
	if source[0] > decide[0] || stepKey(st[source[0]], "if") >= 0 {
		return fmt.Errorf("line %d refuses both or neither after the decision, or only on some runs: want it on every run, before", st[source[0]][0].n)
	}
	if download[0] > image[0] || image[0] > version[0] {
		return fmt.Errorf("line %d runs version-command before the download or after the version step", st[image[0]][0].n)
	}
	if i := stepKey(st[image[0]], "if"); i < 0 || strings.TrimSpace(st[image[0]][i].text) != "if: "+gate+" && (inputs.version-command != '' || inputs.extra-tag-command != '')" {
		return fmt.Errorf("line %d runs the commands other than only on a publish with one of them set", st[image[0]][0].n)
	}
	for _, e := range []struct {
		step        []line
		name, value string
	}{
		{st[source[0]], "VERSION_ARG", "${{ inputs.version-arg }}"},
		{st[source[0]], "VERSION_COMMAND", "${{ inputs.version-command }}"},
		{st[source[0]], "EXTRA_TAG_ARG", "${{ inputs.extra-tag-arg }}"},
		{st[source[0]], "EXTRA_TAG_COMMAND", "${{ inputs.extra-tag-command }}"},
		{st[image[0]], "VERSION_COMMAND", "${{ inputs.version-command }}"},
		{st[image[0]], "EXTRA_TAG_COMMAND", "${{ inputs.extra-tag-command }}"},
		{st[version[0]], "VERSION_ARG", "${{ inputs.version-arg }}"},
		{st[version[0]], "COMMAND_VERSION", "${{ steps.image-version.outputs.version }}"},
		{st[version[0]], "COMMAND_EXTRA", "${{ steps.image-version.outputs.extra }}"},
	} {
		if !setsEnv(e.step, e.name, e.value) {
			return fmt.Errorf("line %d has no %s: %s in its env", e.step[0].n, e.name, e.value)
		}
	}
	if err := refusesBothOrNeither(t, st[source[0]]); err != nil {
		return err
	}
	if err := runsVersionCommand(t, st[image[0]]); err != nil {
		return err
	}
	return takesImageVersion(t, st[version[0]])
}

// refusesBothOrNeither returns an error unless the step, run with bash,
// passes with exactly one of VERSION_ARG and VERSION_COMMAND set and fails
// with both or neither, naming both inputs, and fails with both of
// EXTRA_TAG_ARG and EXTRA_TAG_COMMAND set, naming those.
func refusesBothOrNeither(t *testing.T, step []line) error {
	t.Helper()
	script, err := runScript(step)
	if err != nil {
		return err
	}
	const command = `["/usr/local/bin/divbast-chromium","version"]`
	for _, tt := range []struct {
		arg, command string
		ok           bool
	}{
		{arg: "APP_VERSION", ok: true},
		{command: command, ok: true},
		{arg: "APP_VERSION", command: command},
		{},
	} {
		res := runStep(t, t.TempDir(), script, "VERSION_ARG="+tt.arg, "VERSION_COMMAND="+tt.command)
		if (res.Code == 0) != tt.ok {
			return fmt.Errorf("with version-arg %q and version-command %q, the step exits %d: %s", tt.arg, tt.command, res.Code, res.Stderr)
		}
		if !tt.ok && (!bytes.Contains(res.Stderr, []byte("version-arg")) || !bytes.Contains(res.Stderr, []byte("version-command"))) {
			return fmt.Errorf("with version-arg %q and version-command %q, the step says %q, naming not both inputs", tt.arg, tt.command, res.Stderr)
		}
	}
	for _, tt := range []struct {
		arg, command string
		ok           bool
	}{
		{arg: "APP_BUILD", ok: true},
		{command: command, ok: true},
		{arg: "APP_BUILD", command: command},
	} {
		res := runStep(t, t.TempDir(), script, "VERSION_ARG=APP_VERSION", "EXTRA_TAG_ARG="+tt.arg, "EXTRA_TAG_COMMAND="+tt.command)
		said := bytes.Contains(res.Stderr, []byte("extra-tag-arg")) && bytes.Contains(res.Stderr, []byte("extra-tag-command"))
		if (res.Code == 0) != tt.ok || said == tt.ok {
			return fmt.Errorf("with extra-tag-arg %q and extra-tag-command %q, the step exits %d and says %q", tt.arg, tt.command, res.Code, res.Stderr)
		}
	}
	return nil
}

// runsVersionCommand returns an error unless the step, run with bash and a
// stand-in for docker, loads the amd64 archive, runs the command in the
// image it loaded, by name or by ID, with each argument kept whole, and
// outputs its one line as the version; and fails, writing no output, for
// a command that is not a JSON array of strings, a load that names no one
// image, a run that fails, or an output that is empty, more than one
// line, latest or no tag, naming the command for each of the last two. It
// does the same for extra-tag-command, whose line is the output extra, and
// loads the archive once when both are given.
func runsVersionCommand(t *testing.T, step []line) error {
	t.Helper()
	script, err := runScript(step)
	if err != nil {
		return err
	}
	const (
		chromium = `["/usr/local/bin/divbast-chromium","version"]`
		named    = "Loaded image: ghcr.io/divbast/app:test\n"
		hardened = "[run][--rm][--pull][never][--network][none][--read-only][--cap-drop][ALL]" +
			"[--security-opt][no-new-privileges][--user][65532:65532][--entrypoint]"
	)
	for _, tt := range []struct {
		what, command, loaded, prints string
		fails                         bool
		version, run, says            string
	}{
		{
			what: "the Chromium command", command: chromium, loaded: named, prints: "147.0.7727.55\n",
			version: "147.0.7727.55", run: hardened + "[/usr/local/bin/divbast-chromium][ghcr.io/divbast/app:test][version]\n",
		},
		{
			what: "an image loaded by ID and an argument with a space", command: `["/bin/app", "--print", "the version"]`,
			loaded: "Loaded image ID: sha256:0123abcd\n", prints: "1.2.3-r1",
			version: "1.2.3-r1", run: hardened + "[/bin/app][sha256:0123abcd][--print][the version]\n",
		},
		{
			what: "a command alone", command: `["/bin/app"]`, loaded: named, prints: "2.0\n",
			version: "2.0", run: hardened + "[/bin/app][ghcr.io/divbast/app:test]\n",
		},
		{what: "no output", command: chromium, loaded: named, prints: "", says: "gives no value that can tag an image"},
		{what: "two lines", command: chromium, loaded: named, prints: "147.0.7727.55\n147.0.7727.56\n", says: "gives no value that can tag an image"},
		{what: "latest", command: chromium, loaded: named, prints: "latest\n", says: "gives latest, which cannot tag a version"},
		{what: "a value with a space", command: chromium, loaded: named, prints: "Chromium 147.0.7727.55\n", says: "gives no value that can tag an image"},
		{what: "a value of 129 characters", command: chromium, loaded: named, prints: strings.Repeat("a", 129) + "\n", says: "gives no value that can tag an image"},
		{what: "a failed run", command: chromium, loaded: named, prints: "147.0.7727.55\n", fails: true},
	} {
		out, calls, res := runImageVersion(t, script, tt.command, "", tt.loaded, tt.prints, tt.fails)
		load := "[load][-q][-i][" + "DIR/images/image-amd64/image.tar]\n"
		if tt.version != "" {
			if res.Code != 0 || out != "version="+tt.version+"\n" || calls != load+tt.run {
				return fmt.Errorf("with %s, the step exits %d, outputs %q and runs\n%s\nwant 0, version=%s and\n%s%s",
					tt.what, res.Code, out, calls, tt.version, load+tt.run, res.Stderr)
			}
			continue
		}
		if res.Code == 0 || out != "" || !bytes.Contains(res.Stderr, []byte(tt.command)) || !bytes.Contains(res.Stderr, []byte(tt.says)) {
			return fmt.Errorf("with %s, the step exits %d, outputs %q and says %q; want it to fail, naming %s and saying %q",
				tt.what, res.Code, out, res.Stderr, tt.command, tt.says)
		}
	}
	for _, command := range []string{
		" ", "not json", `"/bin/app"`, `[]`, `[1]`, `[""]`, `["/bin/app", null]`, `{"argv":["/bin/app"]}`,
		`["/bin/app","a\u0000b"]`, `["/bin/app"] ["/bin/other"]`,
	} {
		for _, input := range []string{"version-command", "extra-tag-command"} {
			version, extra := command, ""
			if input == "extra-tag-command" {
				version, extra = "", command
			}
			out, calls, res := runImageVersion(t, script, version, extra, named, "1.2.3\n", false)
			if res.Code == 0 || out != "" || strings.Contains(calls, "[run]") || !bytes.Contains(res.Stderr, []byte(input+" must be")) {
				return fmt.Errorf("with %s %q, the step exits %d, outputs %q, runs\n%s\nand says %q; want it to fail before any run, naming %s",
					input, command, res.Code, out, calls, res.Stderr, input)
			}
		}
	}
	load, build := "[load][-q][-i][DIR/images/image-amd64/image.tar]\n", hardened+"[/bin/app][ghcr.io/divbast/app:test][build]\n"
	for _, tt := range []struct{ version, out, calls string }{
		{out: "extra=1.2.3\n", calls: load + build},
		{version: `["/bin/app"]`, out: "version=1.2.3\nextra=1.2.3\n", calls: load + hardened + "[/bin/app][ghcr.io/divbast/app:test]\n" + build},
	} {
		out, calls, res := runImageVersion(t, script, tt.version, `["/bin/app","build"]`, named, "1.2.3\n", false)
		if res.Code != 0 || out != tt.out || calls != tt.calls {
			return fmt.Errorf("with version-command %q and an extra-tag-command, the step exits %d, outputs %q and runs\n%s\nwant 0, %q and\n%s%s",
				tt.version, res.Code, out, calls, tt.out, tt.calls, res.Stderr)
		}
	}
	if out, _, res := runImageVersion(t, script, "", `["/bin/app","build"]`, named, "latest\n", false); res.Code == 0 || out != "" ||
		!bytes.Contains(res.Stderr, []byte("extra-tag-command")) {
		return fmt.Errorf("with extra-tag-command printing latest, the step exits %d, outputs %q and says %q; want it to fail, naming the input", res.Code, out, res.Stderr)
	}
	for _, loaded := range []string{"", "Loaded image: a\nLoaded image: b\n", "something else\n"} {
		out, calls, res := runImageVersion(t, script, chromium, "", loaded, "1.2.3\n", false)
		const says = "docker load did not name exactly one image"
		if res.Code == 0 || out != "" || strings.Contains(calls, "[run]") || !bytes.Contains(res.Stderr, []byte(says)) {
			return fmt.Errorf("with docker load printing %q, the step exits %d, outputs %q, runs\n%s\nand says %q; want it to fail before any run, saying %q",
				loaded, res.Code, out, calls, res.Stderr, says)
		}
	}
	return nil
}

// runImageVersion runs the step's script with bash from a fresh directory,
// its /tmp/ moved there, version as version-command, extra as
// extra-tag-command, and a stand-in for docker that records each call's
// arguments in brackets, prints loaded for a load and prints for a run,
// failing the run when fails is set. It returns what the step wrote to
// GITHUB_OUTPUT, the calls with that directory written DIR, and the result.
func runImageVersion(t *testing.T, script, version, extra, loaded, prints string, fails bool) (out, calls string, res execx.Result) {
	t.Helper()
	dir := withBin(t)
	writeFile(t, dir, "output", "")
	writeFile(t, dir, "loaded", loaded)
	writeFile(t, dir, "prints", prints)
	writeFile(t, dir, "bin/docker", "#!/usr/bin/env bash\nprintf '[%s]' \"$@\" >> \"${CALLS}\"\necho >> \"${CALLS}\"\n"+
		"case \"$1\" in\nload) cat \"${LOADED}\" ;;\nrun) cat \"${PRINTS}\"; [ \"${FAILS}\" != true ] ;;\nesac\n")
	failsEnv := "false"
	if fails {
		failsEnv = "true"
	}
	res = runStep(t, dir, strings.ReplaceAll(script, "/tmp/", dir+"/"),
		"PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
		"VERSION_COMMAND="+version, "EXTRA_TAG_COMMAND="+extra, "CALLS="+filepath.Join(dir, "calls"),
		"LOADED="+filepath.Join(dir, "loaded"), "PRINTS="+filepath.Join(dir, "prints"),
		"FAILS="+failsEnv, "GITHUB_OUTPUT="+filepath.Join(dir, "output"))
	o, _ := os.ReadFile(filepath.Join(dir, "output")) //nolint:gosec // G304: the test's own temporary directory
	c, _ := os.ReadFile(filepath.Join(dir, "calls"))  //nolint:gosec // G304: the test's own temporary directory
	return string(o), strings.ReplaceAll(string(c), dir+"/", "DIR/"), res
}

// takesImageVersion returns an error unless the version step, run with
// bash from a directory holding a Containerfile, outputs COMMAND_VERSION as
// the version when version-arg is empty, with the extra tag beside it,
// from extra-tag-arg or COMMAND_EXTRA, and checked against it, and refuses
// latest as version-arg's value.
func takesImageVersion(t *testing.T, step []line) error {
	t.Helper()
	script, err := runScript(step)
	if err != nil {
		return err
	}
	run := func(versionArg, imageVersion, extraArg, imageExtra string) (string, execx.Result) {
		dir := t.TempDir()
		writeFile(t, dir, "Containerfile", "ARG APP_VERSION=latest\nARG APP_BUILD=147.0.7727.55-divbast.1\nARG SAME=147.0.7727.55\n")
		writeFile(t, dir, "output", "")
		output := filepath.Join(dir, "output")
		res := runStep(t, dir, script, "VERSION_ARG="+versionArg, "COMMAND_VERSION="+imageVersion,
			"EXTRA_TAG_ARG="+extraArg, "COMMAND_EXTRA="+imageExtra, "GITHUB_OUTPUT="+output)
		out, _ := os.ReadFile(output) //nolint:gosec // G304: the test's own temporary directory
		return string(out), res
	}
	if out, res := run("", "147.0.7727.55", "", ""); res.Code != 0 || out != "version=147.0.7727.55\n" {
		return fmt.Errorf("with version-command's version, the version step exits %d and outputs %q, want 0 and that version: %s", res.Code, out, res.Stderr)
	}
	if out, res := run("", "147.0.7727.55", "APP_BUILD", ""); res.Code != 0 || out != "version=147.0.7727.55\nextra=147.0.7727.55-divbast.1\n" {
		return fmt.Errorf("with version-command's version and extra-tag-arg, the version step exits %d and outputs %q: %s", res.Code, out, res.Stderr)
	}
	if out, res := run("", "147.0.7727.55", "SAME", ""); res.Code == 0 || strings.Contains(out, "extra=") {
		return fmt.Errorf("with extra-tag-arg naming version-command's version, the version step exits %d and outputs %q, want it to fail", res.Code, out)
	}
	if out, res := run("SAME", "", "", "2026.12.31"); res.Code != 0 || out != "version=147.0.7727.55\nextra=2026.12.31\n" {
		return fmt.Errorf("with extra-tag-command's tag, the version step exits %d and outputs %q, want 0 and that tag: %s", res.Code, out, res.Stderr)
	}
	if out, res := run("SAME", "", "", "147.0.7727.55"); res.Code == 0 || strings.Contains(out, "extra=") || !bytes.Contains(res.Stderr, []byte("extra-tag-command")) {
		return fmt.Errorf("with extra-tag-command giving the version, the version step exits %d, outputs %q and says %q, want it to fail, naming the input", res.Code, out, res.Stderr)
	}
	for _, tt := range []struct{ arg, says string }{
		{arg: "APP_VERSION", says: "ARG APP_VERSION in the Containerfile gives latest, which cannot tag a version"},
		{arg: "NONE", says: "ARG NONE in the Containerfile gives no value that can tag an image"},
	} {
		if out, res := run(tt.arg, "", "", ""); res.Code == 0 || out != "" || !bytes.Contains(res.Stderr, []byte(tt.says)) {
			return fmt.Errorf("with version-arg %s, the version step exits %d, outputs %q and says %q; want it to fail, saying %q",
				tt.arg, res.Code, out, res.Stderr, tt.says)
		}
	}
	return nil
}

// TestPublishInstallsGoAlone checks that app-publish.yml's job, which can
// push the image and sign its attestation, installs Go alone from the
// caller's mise.toml, as "core:go", with auto-install off: README.md tells
// callers so. Against app-publish.yml as it is, then with each broken,
// which the check must refuse.
func TestPublishInstallsGoAlone(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := installsGoAlone(publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	for name, mutant := range map[string]string{
		"another tool too":             strings.Replace(publish, "install_args: core:go\n", "install_args: core:go aqua:skopeo\n", 1),
		"auto-install on":              strings.Replace(publish, "      MISE_AUTO_INSTALL: \"false\"\n", "      MISE_AUTO_INSTALL: \"true\"\n", 1),
		"no mise step":                 strings.Replace(publish, "uses: jdx/mise-action@", "uses: jdx/mise-actions@", 1),
		"the caller's env exported":    strings.Replace(publish, "          env: \"false\"\n", "", 1),
		"the caller's env on":          strings.Replace(publish, "          env: \"false\"\n", "          env: \"true\"\n", 1),
		"the caller's PATH exported":   strings.Replace(publish, "          export_path: \"false\"\n", "", 1),
		"the caller's PATH on":         strings.Replace(publish, "          export_path: \"false\"\n", "          export_path: true\n", 1),
		"mise's shims on PATH":         strings.Replace(publish, "          add_shims_to_path: \"false\"\n", "", 1),
		"mise's shims on PATH, set":    strings.Replace(publish, "          add_shims_to_path: \"false\"\n", "          add_shims_to_path: \"true\"\n", 1),
		"a second mise step, exported": strings.Replace(publish, "      # For `imagetools create`\n", "      - uses: jdx/mise-action@d5574b52816a478f9d4e6529a3f6ff17a8a36785 # v5.2.8\n        with:\n          install_args: core:go\n      # For `imagetools create`\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if installsGoAlone(mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// installsGoAlone returns an error unless the publish job has a
// jdx/mise-action step, each such step's install_args is core:go and it
// sets env, export_path and add_shims_to_path to false, and the job's env
// sets MISE_AUTO_INSTALL to false. The three inputs default to true, under
// which the action writes the caller's mise.toml [env], the PATH entries
// mise makes and its shims' directory into every later step's
// environment, where a BASH_ENV or a PATH there would change what the
// pinned scripts run without a line of them changing (backlog CI-12).
func installsGoAlone(workflow string) error {
	job := jobsOf(linesOf(workflow))["publish"]
	st := steps(job)
	mise := stepsWhere(st, isUses("jdx/mise-action"))
	if len(mise) == 0 {
		return errors.New("the publish job has no jdx/mise-action step")
	}
	for _, i := range mise {
		if got := value(st[i], "install_args"); got != "core:go" {
			return fmt.Errorf("line %d installs %q, not core:go", st[i][0].n, got)
		}
		for _, input := range []string{"env", "export_path", "add_shims_to_path"} {
			if got := withInput(st[i], input); got != "false" {
				return fmt.Errorf("line %d gives jdx/mise-action %s: %q, not false, so what mise makes of the caller's mise.toml reaches every later step", st[i][0].n, input, got)
			}
		}
	}
	if got := unquote(jobEnv(job)["MISE_AUTO_INSTALL"]); got != "false" {
		return fmt.Errorf("the publish job sets MISE_AUTO_INSTALL to %q, not false", got)
	}
	return nil
}

// publishActions is every action app-publish.yml's publish job uses, in
// the order its steps use them. The job can push the image and sign its
// attestation, so an action it gains is a change to review here, not one
// that arrives with a line no golden pins (backlog CI-11).
var publishActions = []string{
	"actions/checkout",
	"actions/checkout",
	"jdx/mise-action",
	"docker/setup-buildx-action",
	"docker/login-action",
	"actions/download-artifact",
	"actions/attest",
}

// TestPublishUsesOnlyItsActions checks that the publish job's uses: steps
// call exactly publishActions, in order, each pinned to a full commit SHA
// with its version as a comment, the form Renovate and pinact keep
// current; which commit is theirs to move. Against app-publish.yml as it
// is, then with each change below, which the check must refuse.
func TestPublishUsesOnlyItsActions(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := usesOnlyItsActions(publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	const (
		attest = "      - uses: actions/attest@"
		cache  = "      - uses: actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830 # v4.3.0\n        with:\n          path: /tmp/x\n          key: x\n"
	)
	for name, mutant := range map[string]string{
		"one more action":               strings.Replace(publish, attest, cache+attest, 1),
		"one more action, quoted":       strings.Replace(publish, attest, strings.Replace(cache, "uses: actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830", `uses: "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830"`, 1)+attest, 1),
		"an action the job had renamed": strings.Replace(publish, "uses: docker/login-action@", "uses: docker/login-actions@", 1),
		"an action by tag":              regexp.MustCompile(`actions/attest@[0-9a-f]{40} # (v[0-9.]+)`).ReplaceAllString(publish, "actions/attest@$1"),
		"an action by a short SHA":      regexp.MustCompile(`(actions/attest@[0-9a-f]{12})[0-9a-f]{28}`).ReplaceAllString(publish, "$1"),
		"a pin with no version":         regexp.MustCompile(`(actions/attest@[0-9a-f]{40}) # v[0-9.]+`).ReplaceAllString(publish, "$1"),
		"a local action":                strings.Replace(publish, attest, "      - uses: ./.ci/.github/actions/sign\n"+attest, 1),
		"a container action":            strings.Replace(publish, attest, "      - uses: docker://alpine:3\n"+attest, 1),
		"an action left out":            regexp.MustCompile(`(?m)^ {6}- uses: docker/login-action@.*\n(?: {8}.*\n)*`).ReplaceAllString(publish, ""),
		"an action, written mixed-case": strings.Replace(publish, "uses: actions/download-artifact@", "uses: Actions/Download-Artifact@", 1),
		"two actions in another order":  moveStep(publish, "      - uses: docker/login-action@", "      - uses: docker/setup-buildx-action@"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if usesOnlyItsActions(mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
	// What Renovate and pinact do to a pin: another commit, another version
	t.Run("a pin Renovate moves", func(t *testing.T) {
		t.Parallel()
		bumped := regexp.MustCompile(`actions/attest@[0-9a-f]{40} # v[0-9.]+`).ReplaceAllString(publish, "actions/attest@"+strings.Repeat("a", 40)+" # v9.0.0")
		if bumped == publish {
			t.Fatal("the change changed nothing")
		}
		if err := usesOnlyItsActions(bumped); err != nil {
			t.Errorf("refuses app-publish.yml with actions/attest moved: %v", err)
		}
	})
}

// actionPin is a uses: value as ci pins an action: owner/repo at a full
// commit SHA, with the version as a comment.
var actionPin = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@[0-9a-f]{40} # v[0-9][0-9A-Za-z.+-]*$`)

// usesOnlyItsActions returns an error unless the publish job's uses:
// steps, read at each step's key column, call publishActions in order,
// each pinned as actionPin reads it.
func usesOnlyItsActions(workflow string) error {
	var used []string
	for _, s := range publishSteps(workflow) {
		i := stepKey(s, "uses")
		if i < 0 {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s[i].text), "- "), "uses:"))
		// A quoted value keeps its comment after the closing quote
		if q := v[:min(1, len(v))]; q == `"` || q == "'" {
			value, comment, _ := strings.Cut(v[1:], q)
			v = value + comment
		}
		m := actionPin.FindStringSubmatch(v)
		if m == nil {
			return fmt.Errorf("line %d uses %q, not an action pinned to a full commit SHA with its version as a comment", s[i].n, v)
		}
		used = append(used, m[1])
	}
	if !slices.Equal(used, publishActions) {
		return fmt.Errorf("the publish job uses %q, want exactly %q, in that order", used, publishActions)
	}
	return nil
}

// withInput returns the value of the input called name in a step's with:
// block, unquoted, or "" when it sets none.
func withInput(step []line, name string) string {
	with, err := stepMapping(step, "with")
	if err != nil {
		return ""
	}
	for _, w := range with {
		if k, v, ok := strings.Cut(w, ":"); ok && k == name {
			return unquote(v)
		}
	}
	return ""
}

// TestPublishRunsGoThroughMise checks that every go app-publish.yml's
// publish job runs is mise exec's: with the action exporting none of the
// caller's environment, mise exec is what gives Go the caller's pinned
// toolchain and the GOTOOLCHAIN and GOFLAGS of its mise.toml [env], for
// that one command and no other (backlog CI-12). Against app-publish.yml
// as it is, then with a go that is not, which the check must refuse.
func TestPublishRunsGoThroughMise(t *testing.T) {
	t.Parallel()
	publish := readWorkflows(t)["app-publish.yml"]
	if err := runsGoThroughMise(publish); err != nil {
		t.Errorf("app-publish.yml: %v", err)
	}
	for name, mutant := range map[string]string{
		"go on its own":        strings.Replace(publish, "mise exec -- go -C .ci build", "go -C .ci build", 1),
		"go after another":     strings.Replace(publish, "mise exec -- go -C .ci build", "true && go -C .ci build", 1),
		"go in a later step":   strings.Replace(publish, "          published=$(", "          go version\n          published=$(", 1),
		"go through env alone": strings.Replace(publish, "mise exec -- go -C .ci build", "env go -C .ci build", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if mutant == publish {
				t.Fatal("the change changed nothing")
			}
			if runsGoThroughMise(mutant) == nil {
				t.Error("passes app-publish.yml with " + name)
			}
		})
	}
}

// goCommand is a command, in a script, whose word is go: at the start of
// a line or after a separator, an env, or anything else that runs it.
var goCommand = regexp.MustCompile(`(?:^|[;&|(]\s*|\s)go(?:\s|$)`)

// runsGoThroughMise returns an error unless the publish job runs go at
// least once, and every go it runs is mise exec -- go.
func runsGoThroughMise(workflow string) error {
	runs := 0
	for _, s := range publishSteps(workflow) {
		if stepKey(s, "run") < 0 {
			continue
		}
		script, err := runScript(s)
		if err != nil {
			return err
		}
		for l := range strings.Lines(script) {
			for _, at := range goCommand.FindAllStringIndex(l, -1) {
				if !strings.HasSuffix(strings.TrimRight(l[:at[1]], " \t\n"), "mise exec -- go") {
					return fmt.Errorf("line %d runs go other than through mise exec: %s", s[0].n, strings.TrimSpace(l))
				}
				runs++
			}
		}
	}
	if runs == 0 {
		return errors.New("the publish job runs no go at all, so nothing builds ci's tools")
	}
	return nil
}

// publishSteps returns the steps of a workflow's publish job.
func publishSteps(workflow string) [][]line {
	return steps(jobsOf(linesOf(workflow))["publish"])
}

// stepsWhere returns the index of each step with a line f is true of.
func stepsWhere(st [][]line, f func(line) bool) []int {
	var out []int
	for i, s := range st {
		if slices.ContainsFunc(s, f) {
			out = append(out, i)
		}
	}
	return out
}

// contains is true of a line that holds s.
func contains(s string) func(line) bool {
	return func(l line) bool { return strings.Contains(l.text, s) }
}

// isUses is true of a step's uses: line for action, at any ref.
func isUses(action string) func(line) bool {
	return func(l line) bool {
		return strings.HasPrefix(strings.TrimPrefix(strings.TrimSpace(l.text), "- "), "uses: "+action+"@")
	}
}

// value returns the value of a step's first key: line, unquoted, or ""
// when it has none.
func value(step []line, key string) string {
	for _, l := range step {
		if v, ok := strings.CutPrefix(strings.TrimPrefix(strings.TrimSpace(l.text), "- "), key+":"); ok {
			return unquote(v)
		}
	}
	return ""
}

// replaceAfter returns s with the first old after the first marker
// replaced by replacement, or s as it is when either is missing.
func replaceAfter(s, marker, old, replacement string) string {
	i := strings.Index(s, marker)
	if i < 0 {
		return s
	}
	head, tail := s[:i+len(marker)], s[i+len(marker):]
	return head + strings.Replace(tail, old, replacement, 1)
}

// moveStep returns workflow with the step that starts with the text what
// moved to just before the one that starts with before, or workflow as it
// is when either is missing. A step runs from its first line to the next
// line at its indent, a step's or a comment's, so the comments above each
// stay where they were.
func moveStep(workflow, what, before string) string {
	i, end, ok := stepSpan(workflow, what)
	if !ok {
		return workflow
	}
	step, rest := workflow[i:end], workflow[:i]+workflow[end:]
	k := strings.Index(rest, before)
	if k < 0 {
		return workflow
	}
	return rest[:k] + step + rest[k:]
}

// withBin returns a fresh directory with an empty bin in it, for a step's
// stand-ins.
func withBin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// dropStep returns workflow without the step that starts with the text
// what, as moveStep reads a step, or workflow as it is when it is missing.
func dropStep(workflow, what string) string {
	i, end, ok := stepSpan(workflow, what)
	if !ok {
		return workflow
	}
	return workflow[:i] + workflow[end:]
}

// stepSpan returns where the step that starts with the text what starts
// and ends in workflow: from its first line to the next line at its
// indent, a step's or a comment's.
func stepSpan(workflow, what string) (start, end int, ok bool) {
	start = strings.Index(workflow, what)
	if start < 0 {
		return 0, 0, false
	}
	end = len(workflow)
	for _, next := range []string{"\n      - ", "\n      #"} {
		if j := strings.Index(workflow[start+len(what):], next); j >= 0 {
			end = min(end, start+len(what)+j+1)
		}
	}
	return start, end, true
}

// TestRunScript checks that runScript reads a step's own run: key, at the
// step's key column, and nothing else: not the step's later keys into a
// block written run: first (backlog CI-9), and not an env entry named run
// ahead of the real key (backlog CI-10).
func TestRunScript(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, step, want string
	}{
		{name: "inline", step: "      - name: A\n        run: echo a\n", want: "echo a"},
		{name: "block", step: "      - name: A\n        run: |\n          echo a\n          echo b\n", want: "echo a\necho b\n"},
		{name: "inline first, then an env entry named run", step: "      - run: x\n        env:\n          run: y\n", want: "x"},
		{name: "block first, then the step's other keys", step: "      - run: |\n          echo one\n        env:\n          T: latest\n        name: B\n", want: "echo one\n"},
		{name: "an env entry named run before the real one", step: "      - name: C\n        env:\n          run: echo decoy\n        run: echo real\n", want: "echo real"},
		{name: "a block env entry named run before the real one", step: "      - name: C\n        env:\n          run: |\n            decoy\n        run: |\n          echo real\n", want: "echo real\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			st := steps(jobsOf(linesOf("jobs:\n  j:\n    steps:\n" + tt.step))["j"])
			if len(st) != 1 {
				t.Fatalf("%d steps, want 1", len(st))
			}
			got, err := runScript(st[0])
			if err != nil || got != tt.want {
				t.Errorf("runScript() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
	t.Run("only an env entry named run", func(t *testing.T) {
		t.Parallel()
		st := steps(jobsOf(linesOf("jobs:\n  j:\n    steps:\n      - uses: actions/attest@x\n        env:\n          run: echo decoy\n"))["j"])
		if got, err := runScript(st[0]); err == nil {
			t.Errorf("runScript() = %q, want an error: the step runs no script", got)
		}
	})
}

// runScript returns a step's run: script, from a block scalar or a plain
// value. Blank lines and comments are already gone. It reads the step's
// own run: key, at the step's key column, so neither an env entry named
// run nor the keys after a block written first are taken for the script.
func runScript(step []line) (string, error) {
	i := stepKey(step, "run")
	if i < 0 {
		return "", fmt.Errorf("line %d: the step has no run: script", step[0].n)
	}
	v, _ := strings.CutPrefix(strings.TrimPrefix(strings.TrimSpace(step[i].text), "- "), "run:")
	if v = strings.TrimSpace(v); v != "|" {
		return v, nil
	}
	// The block holds every line deeper than the step's keys
	keys := indent(step[0].text) + 2
	var b strings.Builder
	for _, s := range step[i+1:] {
		if indent(s.text) <= keys {
			break
		}
		b.WriteString(strings.TrimSpace(s.text) + "\n")
	}
	return b.String(), nil
}

// runStall runs script as runStep does, with a .ci/bin/divbast-stall that
// prints each of its arguments in brackets, and returns what it printed.
func runStall(t *testing.T, script, check, gated string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".ci", "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, ".ci/bin/divbast-stall", "#!/usr/bin/env bash\nprintf '[%s]' \"$@\"\n")
	res := runStep(t, dir, script, "CHECK="+check, "CONTENT_GATED="+gated)
	if res.Code != 0 {
		return "", fmt.Errorf("with CHECK=%s and CONTENT_GATED=%s, the script exits %d: %s", check, gated, res.Code, res.Stderr)
	}
	return string(res.Stdout), nil
}

// runStep runs script as GitHub Actions runs a step whose shell is bash,
// with -e and pipefail (actionsBash), from dir, the workspace, and env on
// top of the test's environment. That is app-publish.yml's every step; a
// step that names no shell runs without pipefail, which only adds
// failures. BASH_ENV is empty, as on a runner, so that no startup file
// moves PATH out from under a stand-in.
func runStep(t *testing.T, dir, script string, env ...string) execx.Result {
	t.Helper()
	writeFile(t, dir, "step.sh", script)
	run := execx.OS{Env: append([]string{"BASH_ENV="}, env...)}
	res, err := run.Run(t.Context(), "bash", "-c", `cd -- "$1" && `+strings.Replace(actionsBash, "{0}", "./step.sh", 1), "bash", dir)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// writeFile writes an executable file at name inside dir.
func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	// No fork may start while the stub's write fd is open, or the forked child
	// keeps it open and exec fails with "text file busy" (golang/go#22315).
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	if err := root.WriteFile(name, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

// line is one line of a workflow and its 1-based number in the file.
type line struct {
	n    int
	text string
}

// readWorkflows returns every workflow in .github/workflows, by file name.
func readWorkflows(t *testing.T) map[string]string {
	t.Helper()
	dir := filepath.Join("..", "..", ".github", "workflows")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	workflows := map[string]string{}
	for _, e := range entries {
		if ext := filepath.Ext(e.Name()); ext != ".yml" && ext != ".yaml" {
			continue
		}
		data, err := root.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		workflows[e.Name()] = string(data)
	}
	if len(workflows) == 0 {
		t.Fatalf("no workflows in %s", dir)
	}
	return workflows
}

// check guards every job, in every workflow given by file name, whose
// permissions grant a write scope, as grantsWrite reads them: its own
// permissions key or, when it has none, the workflow's. It guards every
// job with a step that mints a GitHub App token as well, whatever its
// permissions say. A permissions value grantsWrite cannot read is a
// problem, and the job it covers is guarded. check returns the guarded
// jobs, as file/job, and each problem it finds.
func check(workflows map[string]string) (guarded, found []string) {
	for _, file := range slices.Sorted(maps.Keys(workflows)) {
		lines := linesOf(workflows[file])
		jobs := jobsOf(lines)
		_, inherited, err := grantsWrite(lines, 0)
		if err != nil {
			found = append(found, file+": "+err.Error())
			inherited = true
		}
		for _, name := range slices.Sorted(maps.Keys(jobs)) {
			declared, write, err := grantsWrite(jobs[name], 4)
			if err != nil {
				found = append(found, file+": job "+name+": "+err.Error())
				write = true
			}
			if !declared {
				write = inherited
			}
			if !write && !slices.ContainsFunc(jobs[name], mintsAppToken) {
				continue
			}
			guarded = append(guarded, file+"/"+name)
			for _, p := range problems(jobs[name]) {
				found = append(found, file+": job "+name+": "+p)
			}
		}
	}
	return guarded, found
}

// grantsWrite reads the permissions key written at indent among lines:
// whether there is one, and whether it grants write. It does when it is
// write-all, a flow map such as { contents: write } that holds write, or a
// block with any scope on the lines below it set to write. Any other value
// but {} or read-all is an error, so that a form it cannot read fails
// rather than passing for one that grants nothing.
func grantsWrite(lines []line, at int) (declared, write bool, err error) {
	in := false
	for _, l := range lines {
		ind, trimmed := indent(l.text), strings.TrimSpace(l.text)
		switch {
		case ind == at:
			v, ok := strings.CutPrefix(trimmed, "permissions:")
			in, declared = ok, declared || ok
			if !ok {
				break
			}
			switch v = unquote(v); {
			case v == "", v == "{}", v == "read-all":
			case v == "write-all":
				write = true
			case strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}"):
				write = write || strings.Contains(v, "write")
			default:
				err = fmt.Errorf("line %d: permissions: %s is none of {}, read-all, write-all"+
					" or a { } map; write it in block style", l.n, v)
			}
		case in && ind == at+2:
			if _, v, ok := strings.Cut(trimmed, ":"); ok && unquote(v) == "write" {
				write = true
			}
		case ind < at:
			in = false
		}
	}
	return declared, write, err
}

// linesOf returns a workflow's lines, leaving out blank lines and
// comments.
func linesOf(workflow string) []line {
	var lines []line
	n := 0
	for text := range strings.Lines(workflow) {
		n++
		text = strings.TrimRight(text, "\r\n")
		if trimmed := strings.TrimSpace(text); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, line{n: n, text: text})
	}
	return lines
}

// jobsOf returns each job under the workflow's top-level jobs key, by name,
// as its lines. It relies on the two-space indentation every ci workflow
// uses.
func jobsOf(lines []line) map[string][]line {
	jobs := map[string][]line{}
	inJobs, name := false, ""
	for _, l := range lines {
		switch indent(l.text) {
		case 0:
			inJobs, name = l.text == "jobs:", ""
			continue
		case 2:
			if inJobs {
				name = strings.TrimSuffix(strings.TrimSpace(l.text), ":")
				jobs[name] = nil
				continue
			}
		}
		if inJobs && name != "" {
			jobs[name] = append(jobs[name], l)
		}
	}
	return jobs
}

// problems returns what makes a guarded job fail: each jdx/mise-action
// step whose install_args name no tool, each step that sets
// MISE_AUTO_INSTALL to anything but false and, if the job has any mise
// step, a job env without MISE_AUTO_INSTALL set to false.
func problems(job []line) []string {
	var out []string
	runsMise := false
	for _, step := range steps(job) {
		for _, l := range step {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l.text), "MISE_AUTO_INSTALL:"); ok && unquote(v) != "false" {
				out = append(out, "line "+strconv.Itoa(l.n)+" sets MISE_AUTO_INSTALL to "+strings.TrimSpace(v)+
					" in a step, which turns auto-install back on for it")
			}
		}
		if !slices.ContainsFunc(step, func(l line) bool {
			return strings.HasPrefix(strings.TrimPrefix(strings.TrimSpace(l.text), "- "), "uses: jdx/mise-action@")
		}) {
			continue
		}
		runsMise = true
		if !slices.ContainsFunc(step, namesATool) {
			out = append(out, "line "+strconv.Itoa(step[0].n)+" runs jdx/mise-action without install_args that name a tool,"+
				" so it installs every tool in the caller's mise.toml")
		}
	}
	if runsMise && unquote(jobEnv(job)["MISE_AUTO_INSTALL"]) != "false" {
		out = append(out, `sets no MISE_AUTO_INSTALL: "false" in its env,`+
			" under which mise exec, a recipe's shell, installs the rest of the caller's mise.toml")
	}
	return out
}

// namesATool reports whether l is an install_args line with at least one
// word that is not a flag: with only flags, such as --locked, mise install
// installs every tool.
func namesATool(l line) bool {
	v, ok := strings.CutPrefix(strings.TrimSpace(l.text), "install_args:")
	return ok && slices.ContainsFunc(strings.Fields(unquote(v)), func(w string) bool {
		return !strings.HasPrefix(w, "-")
	})
}

// steps splits a job's steps list into its steps, each from its "- " line
// to the line before the next one.
func steps(job []line) [][]line {
	var out [][]line
	in, at := false, -1
	for _, l := range job {
		ind, trimmed := indent(l.text), strings.TrimSpace(l.text)
		if ind <= 4 {
			in = trimmed == "steps:"
			continue
		}
		if !in {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") && (at < 0 || ind == at) {
			at = ind
			out = append(out, nil)
		}
		if len(out) > 0 {
			out[len(out)-1] = append(out[len(out)-1], l)
		}
	}
	return out
}

// jobEnv returns the job-level env: map, values as written.
func jobEnv(job []line) map[string]string {
	env := map[string]string{}
	in := false
	for _, l := range job {
		switch ind := indent(l.text); {
		case ind <= 4:
			in = strings.TrimSpace(l.text) == "env:"
		case in && ind == 6:
			if k, v, ok := strings.Cut(strings.TrimSpace(l.text), ":"); ok {
				env[k] = v
			}
		}
	}
	return env
}

// mappingOf returns the lines under the key called key written at indent
// at among lines, the key's own and its children's indent taken off, or
// nil when there is no such key. A key whose own line holds a value, such
// as a flow mapping, is an error: it is no block this reads.
func mappingOf(lines []line, at int, key string) ([]string, error) {
	for i, l := range lines {
		v, ok := strings.CutPrefix(l.text, strings.Repeat(" ", at)+key+":")
		if !ok || indent(l.text) != at {
			continue
		}
		if v = unquote(v); v != "" {
			return nil, fmt.Errorf("line %d writes %s: as %q, on one line; write it as a block", l.n, key, v)
		}
		var out []string
		for _, next := range lines[i+1:] {
			if indent(next.text) <= at {
				break
			}
			out = append(out, next.text[min(at+2, indent(next.text)):])
		}
		return out, nil
	}
	return nil, nil
}

// stepKey returns the index in step of the line that sets the step's own
// key, the one on its "- " line included, or -1 when it sets none.
func stepKey(step []line, key string) int {
	keys := indent(step[0].text) + 2
	return slices.IndexFunc(step, func(l line) bool {
		text := l.text
		if l == step[0] {
			text = strings.Replace(text, "- ", "  ", 1)
		}
		return indent(text) == keys && strings.HasPrefix(strings.TrimSpace(text), key+":")
	})
}

// unquote returns a plain YAML scalar's value: without a trailing comment,
// surrounding blanks or quotes.
func unquote(v string) string {
	v, _, _ = strings.Cut(v, " #")
	return strings.Trim(strings.TrimSpace(v), `"'`)
}

func indent(s string) int {
	return len(s) - len(strings.TrimLeft(s, " "))
}

// The shapes the org's Renovate preset reads (divbast/renovate-config,
// default.json). A pin written any other way is not kept current. The
// three managers are copies of its regex managers' matchStrings, and
// default.json is their source: a change there comes here with it, and
// renovate-config's CLAUDE.md ("Tests that copy these regexes") lists
// every copy (backlog CI-16).
var (
	// A copy of default.json's moby/buildkit manager.
	buildkitManager = regexp.MustCompile(`image=(?<depName>moby/buildkit):(?<currentValue>v[0-9.]+)@(?<currentDigest>sha256:[a-f0-9]{64})`)
	// A copy of default.json's docker/buildkit-syft-scanner manager.
	sbomManager = regexp.MustCompile(`generator=(?<depName>docker/buildkit-syft-scanner):(?<currentValue>[0-9.]+)@(?<currentDigest>sha256:[a-f0-9]{64})`)
	// A copy of default.json's jdx/mise manager.
	miseManager = regexp.MustCompile(`# renovate: datasource=(?<datasource>github-releases) depName=(?<depName>jdx/mise)\n\s*MISE_VERSION: ["']?(?<currentValue>[0-9.]+)["']?`)
	// renovateImage is renovate.yml's image with tag and digest. The
	// github-actions manager reads a digest from renovate-image, and
	// takes all of renovate-version, digest included, as the version.
	renovateImage = regexp.MustCompile(`renovate-image: ghcr\.io/renovatebot/renovate:[0-9.]+@sha256:[a-f0-9]{64}\n`)
)

// TestBuildToolsPinned checks that BuildKit, the SBOM scanner, mise and
// the Renovate image are each pinned in the form Renovate keeps current,
// against ci's workflows as they are, then with each pin undone, which
// the check must refuse.
func TestBuildToolsPinned(t *testing.T) {
	t.Parallel()
	workflows := readWorkflows(t)
	if found := buildToolsPinned(workflows); len(found) > 0 {
		t.Errorf("workflows: %s", strings.Join(found, "\n"))
	}
	mutate := func(file, old, replacement string) map[string]string {
		w := maps.Clone(workflows)
		w[file] = strings.Replace(w[file], old, replacement, 1)
		if w[file] == workflows[file] {
			t.Fatalf("the change to %s changed nothing", file)
		}
		return w
	}
	digest := regexp.MustCompile(`@sha256:[a-f0-9]{64}`)
	bk := buildkitManager.FindString(workflows["app-check.yml"])
	sbom := sbomManager.FindString(workflows["app-check.yml"])
	for name, mutant := range map[string]map[string]string{
		"buildkit without a digest":    mutate("app-check.yml", bk, digest.ReplaceAllString(bk, "")),
		"buildkit left floating":       mutate("app-publish.yml", "driver-opts: ", "ignored: "),
		"sbom generator left floating": mutate("app-check.yml", sbom, "generator=docker/buildkit-syft-scanner:stable-1"),
		"sbom without a digest":        mutate("app-check.yml", sbom, digest.ReplaceAllString(sbom, "")),
		"mise unversioned":             mutate("lint.yml", "version: ${{ env.MISE_VERSION }}", "install_args: core:go"),
		"mise marker removed":          mutate("stall.yml", "# renovate: datasource=github-releases depName=jdx/mise\n", ""),
		"renovate image floating":      mutate("renovate.yml", digest.FindString(workflows["renovate.yml"]), ""),
		"renovate version beside it":   mutate("renovate.yml", "          renovate-image:", "          renovate-version: 44.237.3@sha256:"+strings.Repeat("0", 64)+"\n          renovate-image:"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if len(buildToolsPinned(mutant)) == 0 {
				t.Error("passes the workflows with " + name)
			}
		})
	}
}

// buildToolsPinned returns each way the workflows leave a build tool
// floating: a setup-buildx-action step without driver-opts that name a
// digest-pinned BuildKit, an SBOM attest without a digest-pinned
// generator, a mise-action step without version: set to env.MISE_VERSION,
// a workflow with such a step and no Renovate-marked MISE_VERSION, and
// renovate.yml without a digest-pinned image, or with a renovate-version.
// It finds one of each, or says so, so that a parser that reads no step
// cannot pass.
func buildToolsPinned(workflows map[string]string) []string {
	var out []string
	var buildx, sboms, mises int
	for _, file := range slices.Sorted(maps.Keys(workflows)) {
		text := workflows[file]
		miseHere := 0
		for name, job := range jobsOf(linesOf(text)) {
			for _, step := range steps(job) {
				at := file + "/" + name + " line " + strconv.Itoa(step[0].n)
				switch {
				case slices.ContainsFunc(step, isUses("docker/setup-buildx-action")):
					buildx++
					if !slices.ContainsFunc(step, func(l line) bool {
						return strings.Contains(l.text, "driver-opts:") && buildkitManager.MatchString(l.text)
					}) {
						out = append(out, at+": setup-buildx-action has no driver-opts: image=moby/buildkit:<tag>@sha256:<digest>")
					}
				case slices.ContainsFunc(step, isUses("jdx/mise-action")):
					mises++
					miseHere++
					if value(step, "version") != "${{ env.MISE_VERSION }}" {
						out = append(out, at+": mise-action does not set version: ${{ env.MISE_VERSION }}")
					}
				}
			}
		}
		for l := range strings.Lines(text) {
			if strings.Contains(l, "type=sbom") && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				sboms++
				if !sbomManager.MatchString(l) {
					out = append(out, file+": the SBOM attest names no digest-pinned generator=docker/buildkit-syft-scanner:<version>@sha256:<digest>: "+strings.TrimSpace(l))
				}
			}
		}
		if miseHere > 0 && len(miseManager.FindAllString(text, -1)) != 1 {
			out = append(out, file+": runs mise-action but has not exactly one '# renovate: datasource=github-releases depName=jdx/mise' MISE_VERSION")
		}
	}
	if buildx == 0 || sboms == 0 || mises == 0 {
		out = append(out, fmt.Sprintf("read %d setup-buildx steps, %d SBOM attests and %d mise steps; want at least one of each", buildx, sboms, mises))
	}
	renovate := workflows["renovate.yml"]
	if !renovateImage.MatchString(renovate) {
		out = append(out, "renovate.yml: no renovate-image: ghcr.io/renovatebot/renovate:<version>@sha256:<digest>")
	}
	if strings.Contains(renovate, "renovate-version:") {
		out = append(out, "renovate.yml: renovate-version beside renovate-image, which the action ignores once the image has a tag")
	}
	return out
}

// TestMiseRetries checks that every workflow with a jdx/mise-action step
// sets MISE_HTTP_RETRIES to "5" in its workflow-level env, against ci's
// workflows as they are, then with the setting dropped, unquoted, left at
// mise's own default or moved out of the workflow's env, which the check
// must refuse.
func TestMiseRetries(t *testing.T) {
	t.Parallel()
	workflows := readWorkflows(t)
	if found := retriesMise(workflows); len(found) > 0 {
		t.Errorf("workflows: %s", strings.Join(found, "\n"))
	}
	const setting = "  MISE_HTTP_RETRIES: \"5\"\n"
	mutate := func(file, replacement string) map[string]string {
		w := maps.Clone(workflows)
		w[file] = strings.Replace(w[file], setting, replacement, 1)
		if w[file] == workflows[file] {
			t.Fatalf("the change to %s changed nothing", file)
		}
		return w
	}
	for name, mutant := range map[string]map[string]string{
		"setting dropped from lint":        mutate("lint.yml", ""),
		"setting dropped from app-check":   mutate("app-check.yml", ""),
		"setting dropped from app-publish": mutate("app-publish.yml", ""),
		"setting dropped from stall":       mutate("stall.yml", ""),
		"setting dropped from self-ci":     mutate("self-ci.yml", ""),
		"setting unquoted":                 mutate("lint.yml", "  MISE_HTTP_RETRIES: 5\n"),
		"setting at mise's own default":    mutate("stall.yml", "  MISE_HTTP_RETRIES: \"3\"\n"),
		"setting indented out of the env":  mutate("self-ci.yml", "      MISE_HTTP_RETRIES: \"5\"\n"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if len(retriesMise(mutant)) == 0 {
				t.Error("passes the workflows with " + name)
			}
		})
	}
}

// retriesMise returns each workflow that runs jdx/mise-action and does not
// set MISE_HTTP_RETRIES to "5" at the top-level env's own indent. It finds
// at least one such workflow, or says so, so that a parser that reads no
// step cannot pass.
func retriesMise(workflows map[string]string) []string {
	var out []string
	mises := 0
	for _, file := range slices.Sorted(maps.Keys(workflows)) {
		lines := linesOf(workflows[file])
		runs := false
		for _, job := range jobsOf(lines) {
			for _, step := range steps(job) {
				runs = runs || slices.ContainsFunc(step, isUses("jdx/mise-action"))
			}
		}
		if !runs {
			continue
		}
		mises++
		env, err := mappingOf(lines, 0, "env")
		if err != nil {
			out = append(out, file+": "+err.Error())
			continue
		}
		set := false
		for _, l := range env {
			if after, ok := strings.CutPrefix(l, "MISE_HTTP_RETRIES:"); ok {
				set = strings.TrimSpace(after) == `"5"`
			}
		}
		if !set {
			out = append(out, file+`: runs mise-action but its workflow env does not set MISE_HTTP_RETRIES: "5"`)
		}
	}
	if mises == 0 {
		out = append(out, "read no workflow with a mise-action step; want at least one")
	}
	return out
}
