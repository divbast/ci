// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package contract

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// minimalHealthCmd is the minimal fixture's health probe, as its
// HEALTHCHECK runs it and as a Podman user passes it.
var minimalHealthCmd = []string{frankenphp, "php-cli", "/usr/local/bin/minimal-health"}

// minimal is the contract of the minimal fixture, testdata/minimal, for
// image: an app with no bootstrap, whose server is PID 1 straight from its
// ENTRYPOINT, and no volume, so /tmp is all it may write.
func minimal(image string) Config {
	return Config{
		Image:      image,
		AppPort:    8080,
		HealthPort: 8081,
		TmpfsSize:  "16m",
		PID1:       []string{frankenphp, "run", "--config", "/etc/frankenphp/Caddyfile"},
		Exec:       []string{frankenphp, "version"},
		HealthCmd:  minimalHealthCmd,
		Healthcheck: Healthcheck{
			Test:        slices.Concat([]string{"CMD"}, minimalHealthCmd),
			Interval:    30 * time.Second,
			Timeout:     10 * time.Second,
			StartPeriod: 60 * time.Second,
			Retries:     3,
		},
		HealthOnly404: []string{"/", "/index.php"},
	}
}

// TestContractMinimal builds the minimal fixture, an image with nothing in
// it but what the contract needs, and checks it passes every check: a
// change to the contract that would fail an app with no bootstrap and no
// volume fails here, before any app sees it. Then it breaks the fixture
// one way at a time, as TestContractMutants breaks LibreSpeed, for the
// checks LibreSpeed has no mutant of.
func TestContractMinimal(t *testing.T) {
	t.Parallel()
	e := integration(t)

	fixture, err := e.Build(t.Context(), t, filepath.Join("testdata", "minimal", "Containerfile"), nil)
	if err != nil {
		t.Fatal(err)
	}
	profile, _ := namespaceProfile(t)
	for _, m := range []mutant{
		{name: "fixture"},
		{
			// Not an image: the fixture run under a declared profile,
			// Docker's default with the namespace syscalls allowed, which
			// every record must hold under, on both engines.
			name:   "seccomp-profile",
			config: func(c *Config) { c.SeccompProfile = profile },
		},
		{
			// Not an image: the declared profile, then a flag that turns
			// seccomp off. The later option wins, and the engine shows
			// both, or the last.
			name: "seccomp-profile-unconfined", loosen: []string{"--security-opt", "seccomp=unconfined"},
			config: func(c *Config) { c.SeccompProfile = profile },
			fails: []failure{
				{checkSeccomp, "PID 1 is confined by a seccomp filter (Seccomp in /proc/1/status)", []string{"0"}},
				{
					checkHostConfig,
					"no security option turns off seccomp, AppArmor or SELinux confinement (HostConfig.SecurityOpt)",
					[]string{"seccomp=unconfined"},
				},
			},
		},
		{
			// Docker and Podman both mount an anonymous volume where the
			// image declares one, writable, whatever the run asked for, and
			// with no noexec.
			name: "volume", dir: "volume",
			fails: []failure{
				{checkNoVolume, volumeRecord, []string{"/data"}},
				{checkNoVolume, mountsRecordWhat, []string{"volume /data"}},
				{checkWritableMounts, "/data is mounted noexec, nosuid and nodev", nil},
			},
		},
		{
			// Not an image: a second tmpfs, writable, that the contract
			// does not grant
			name: "tmpfs", loosen: []string{"--tmpfs", "/run"},
			fails: []failure{{checkNoVolume, mountsRecordWhat, []string{"tmpfs /run"}}},
		},
		{
			// A capability the kernel lets run, which file-capability's
			// exec cannot see
			name: "filecap-permitted", dir: "filecap-permitted",
			fails: []failure{{checkNoFileCapabilityXattr, xattrRecord, []string{"/usr/local/bin/frankenphp"}}},
		},
		{
			// Not an image: the server run in group root, which only what
			// PID 1 holds once it is up can show. The image still names
			// 65532:65532.
			name: "runtime-user", loosen: []string{"--user", "65532:0"},
			fails: []failure{{checkRuntimeUser, runtimeGIDRecord, []string{"0 0 0 0"}}},
		},
		{
			// The health port serves the page at /, which HealthOnly404 lists
			name: "health-port", dir: "health-port",
			fails: []failure{{checkHealthPortOnly, "GET :8081/", []string{"200"}}},
		},
		{
			// A probe that passes and says so, on every check
			name: "health-probe-prints", dir: "health-probe-prints",
			fails: []failure{{checkHealthProbe, "/usr/local/bin/minimal-health prints nothing", []string{"all is well"}}},
		},
		{
			// A probe that always fails. The engine runs it on its own
			// schedule and, once it has failed as often as the engine
			// retries, counted on Docker past the start period and on
			// Podman from its first check, calls the container unhealthy:
			// on Docker some two minutes after it started, within the
			// start period and three intervals.
			name: "unhealthy", dir: "unhealthy",
			fails: []failure{
				{checkHealthProbe, "/usr/local/bin/minimal-health exits 0", []string{"1"}},
				{checkEngineHealthy, engineHealthyRecord, []string{"reports container", "unhealthy"}},
			},
		},
	} {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			runMutant(t, e, fixture, minimal, &m)
		})
	}
}
