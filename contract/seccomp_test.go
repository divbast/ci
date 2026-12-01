// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// withRules returns Docker's default profile, as ci pins it, with change
// applied to its parsed form, written out with tabs as moby/profiles
// writes it.
func withRules(t *testing.T, change func(p map[string]any)) []byte {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(dockerDefaultSeccomp, &p); err != nil {
		t.Fatal(err)
	}
	change(p)
	out, err := json.MarshalIndent(p, "", "\t")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// addRule appends rule to the profile's syscalls.
func addRule(rule map[string]any) func(map[string]any) {
	return func(p map[string]any) {
		p["syscalls"] = append(p["syscalls"].([]any), rule)
	}
}

// rules returns the profile's syscalls, to change one in place.
func rules(p map[string]any) []any { return p["syscalls"].([]any) }

// ruleFor returns the index of the profile's one rule that names name
// alone with action, failing t unless there is exactly one: by what it
// is, so a new default that moves its rules about moves nothing here.
func ruleFor(t *testing.T, p map[string]any, name, action string) int {
	t.Helper()
	found := -1
	for i, r := range rules(p) {
		rule := r.(map[string]any)
		names, _ := rule["names"].([]any)
		if len(names) == 1 && names[0] == name && rule["action"] == action {
			if found >= 0 {
				t.Fatalf("Docker's default has more than one %s rule for %s alone", action, name)
			}
			found = i
		}
	}
	if found < 0 {
		t.Fatalf("Docker's default has no %s rule for %s alone", action, name)
	}
	return found
}

// firstName is the first syscall the default's first rule names.
func firstName(t *testing.T) string {
	t.Helper()
	var p struct {
		Syscalls []struct {
			Names []string `json:"names"`
		} `json:"syscalls"`
	}
	if err := json.Unmarshal(dockerDefaultSeccomp, &p); err != nil || len(p.Syscalls) == 0 || len(p.Syscalls[0].Names) < 2 {
		t.Fatalf("Docker's default has no first rule naming two syscalls or more: %v", err)
	}
	return p.Syscalls[0].Names[0]
}

func allow(names ...string) map[string]any {
	return map[string]any{"names": names, "action": "SCMP_ACT_ALLOW"}
}

func TestDockerDefaultSeccompEmbedded(t *testing.T) {
	t.Parallel()
	// The embedded copy is the file on disk callers read from .ci, and the
	// profile Docker's default really is: it denies what it does not list.
	onDisk, err := os.ReadFile(filepath.Join("seccomp", "docker-default.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, dockerDefaultSeccomp) {
		t.Error("the embedded profile is not seccomp/docker-default.json")
	}
	if !strings.Contains(string(dockerDefaultSeccomp), `"defaultAction": "SCMP_ACT_ERRNO"`) {
		t.Error("the embedded profile does not deny by default")
	}
	// A hand edit to the copy fails here: only cmd/divbast-seccomp-default
	// writes the copy and its sum together.
	if got := fmt.Sprintf("%x", sha256.Sum256(dockerDefaultSeccomp)); got != DockerDefaultSeccompSHA256 {
		t.Errorf("seccomp/docker-default.json has sha256 %s, but DockerDefaultSeccompSHA256 pins %s: "+
			"rewrite it with go run ./cmd/divbast-seccomp-default, never by hand", got, DockerDefaultSeccompSHA256)
	}
}

func TestCheckSeccompProfile(t *testing.T) {
	t.Parallel()
	base := dockerDefaultSeccomp

	tests := []struct {
		name    string
		profile []byte
		want    []string // words the error must hold; nil for none
	}{
		{name: "the default itself", profile: base},
		{name: "every allowed addition", profile: withRules(t, addRule(allow("clone", "clone3", "unshare", "setns", "chroot")))},
		{name: "a subset, one rule each", profile: withRules(t, func(p map[string]any) {
			addRule(allow("unshare"))(p)
			addRule(allow("setns", "chroot"))(p)
		})},
		{
			// Whitespace and key order are not the profile: the engine reads
			// the JSON.
			name: "the default, compacted", profile: func() []byte {
				var v any
				if err := json.Unmarshal(base, &v); err != nil {
					t.Fatal(err)
				}
				out, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}(),
		},
		{
			name: "a syscall not on the list", profile: withRules(t, addRule(allow("clone", "mount"))),
			want: []string{"mount"},
		},
		{
			name:    "an allowed name with another action",
			profile: withRules(t, addRule(map[string]any{"names": []string{"clone"}, "action": "SCMP_ACT_LOG"})),
			want:    []string{"SCMP_ACT_LOG"},
		},
		{
			// Docker reads a single name beside names: a rule could carry a
			// syscall past the list that way.
			name:    "a name field beside names",
			profile: withRules(t, addRule(map[string]any{"names": []string{"clone"}, "name": "mount", "action": "SCMP_ACT_ALLOW"})),
			want:    []string{`"name"`},
		},
		{
			name:    "a rule with no names",
			profile: withRules(t, addRule(map[string]any{"names": []string{}, "action": "SCMP_ACT_ALLOW"})),
			want:    []string{"no syscall"},
		},
		{
			name: "a rule removed",
			profile: withRules(t, func(p map[string]any) {
				i := ruleFor(t, p, "clone3", "SCMP_ACT_ERRNO")
				p["syscalls"] = slices.Delete(rules(p), i, i+1)
			}),
			want: []string{"clone3", "SCMP_ACT_ERRNO", "missing"},
		},
		{
			// The default allows chroot only with CAP_SYS_CHROOT; the rule
			// must stay as it is, and the allowed one sits beside it.
			name: "a rule changed",
			profile: withRules(t, func(p map[string]any) {
				delete(rules(p)[ruleFor(t, p, "chroot", "SCMP_ACT_ALLOW")].(map[string]any), "includes")
			}),
			want: []string{"chroot", "missing"},
		},
		{
			name: "the first rule cut short",
			profile: withRules(t, func(p map[string]any) {
				r := rules(p)[0].(map[string]any)
				r["names"] = r["names"].([]any)[1:]
			}),
			want: []string{firstName(t), "missing"},
		},
		{
			name:    "another default action",
			profile: withRules(t, func(p map[string]any) { p["defaultAction"] = "SCMP_ACT_ALLOW" }),
			want:    []string{"defaultAction"},
		},
		{
			name:    "another architecture map",
			profile: withRules(t, func(p map[string]any) { delete(p, "archMap") }),
			want:    []string{"archMap"},
		},
		{
			// Go's JSON matches a field's name in any case, as the engines
			// read a profile: a second spelling is a second value.
			name:    "a field spelled twice",
			profile: withRules(t, func(p map[string]any) { p["DefaultAction"] = "SCMP_ACT_ALLOW" }),
			want:    []string{"DefaultAction"},
		},
		{name: "not JSON", profile: []byte("defaultAction: SCMP_ACT_ERRNO\n"), want: []string{"JSON"}},
		{name: "JSON, not a profile", profile: []byte(`["clone"]`), want: []string{"JSON"}},
		{name: "empty", profile: nil, want: []string{"JSON"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := CheckSeccompProfile(tt.profile, base, AllowedSeccompAdditions)
			if tt.want == nil {
				if err != nil {
					t.Errorf("CheckSeccompProfile() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckSeccompProfile() = nil, want an error naming %q", tt.want)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("CheckSeccompProfile() = %v, which does not name %q", err, w)
				}
			}
		})
	}
}

func TestAllowedSeccompAdditions(t *testing.T) {
	t.Parallel()
	want := []string{"clone", "clone3", "unshare", "setns", "chroot"}
	if !slices.Equal(AllowedSeccompAdditions, want) {
		t.Errorf("AllowedSeccompAdditions = %q, want %q", AllowedSeccompAdditions, want)
	}
}

// namespaceProfile writes Docker's default with one rule allowing every
// allowed addition, as an image that needs a namespace sandbox declares
// it, and returns its absolute path and its bytes.
func namespaceProfile(t *testing.T) (file string, profile []byte) {
	t.Helper()
	profile = withRules(t, addRule(allow(AllowedSeccompAdditions...)))
	file = filepath.Join(t.TempDir(), "namespaces.json")
	if err := os.WriteFile(file, profile, 0o600); err != nil {
		t.Fatal(err)
	}
	return file, profile
}

func TestLoadSeccompProfile(t *testing.T) {
	t.Parallel()
	file, profile := namespaceProfile(t)

	got, err := loadSeccompProfile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got.path != file || !bytes.Equal(got.content, profile) {
		t.Errorf("loadSeccompProfile() = %q with %d bytes, want %q with %d", got.path, len(got.content), file, len(profile))
	}
	if want := []string{"--security-opt", "seccomp=" + file}; !slices.Equal(got.runFlags(), want) {
		t.Errorf("runFlags() = %q, want %q", got.runFlags(), want)
	}
	var none *seccompProfile
	if flags := none.runFlags(); flags != nil {
		t.Errorf("runFlags() with no profile = %q, want none", flags)
	}

	t.Run("a relative path", func(t *testing.T) {
		t.Parallel()
		// go test runs in the package's directory: a relative path is
		// taken from there, and the engine is given it absolute.
		got, err := loadSeccompProfile(filepath.Join("seccomp", "docker-default.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !filepath.IsAbs(got.path) || !strings.HasSuffix(got.path, filepath.Join("contract", "seccomp", "docker-default.json")) {
			t.Errorf("loadSeccompProfile() path = %q, want it absolute", got.path)
		}
	})

	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "none.json")
		if _, err := loadSeccompProfile(missing); err == nil || !strings.Contains(err.Error(), missing) {
			t.Errorf("loadSeccompProfile() error = %v, want one naming %s", err, missing)
		}
	})

	t.Run("adds a syscall not on the list", func(t *testing.T) {
		t.Parallel()
		file := filepath.Join(t.TempDir(), "mount.json")
		if err := os.WriteFile(file, withRules(t, addRule(allow("mount"))), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadSeccompProfile(file)
		if err == nil || !strings.Contains(err.Error(), "mount") || !strings.Contains(err.Error(), file) {
			t.Errorf("loadSeccompProfile() error = %v, want one naming mount and %s", err, file)
		}
	})
}

// TestCheckRefusesSeccompProfile checks a profile the contract refuses
// fails every check before any container runs.
func TestCheckRefusesSeccompProfile(t *testing.T) {
	t.Setenv("ENGINE", "")
	file := filepath.Join(t.TempDir(), "mount.json")
	if err := os.WriteFile(file, withRules(t, addRule(allow("mount"))), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := minimal("divbast.invalid/never-pulled:latest")
	cfg.SeccompProfile = file
	results := Check(t.Context(), t, &cfg)
	if got, want := checkNames(results), checksFor(&cfg); !slices.Equal(got, want) {
		t.Fatalf("Check() reported %q, want %q", got, want)
	}
	for _, r := range results {
		if r.OK || !strings.Contains(r.Detail, "cannot be checked") || !strings.Contains(r.Detail, "mount") {
			t.Errorf("%s: OK = %t, Detail %q; want a refusal naming mount", r.Check, r.OK, r.Detail)
		}
	}
}

func TestHostConfigSeccompProfile(t *testing.T) {
	t.Parallel()
	file, profile := namespaceProfile(t)
	declared := &seccompProfile{path: file, content: profile}
	compact := func(b []byte) string {
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	const security = "no security option turns off seccomp, AppArmor or SELinux confinement (HostConfig.SecurityOpt)"
	other := withRules(t, addRule(allow("unshare")))

	tests := []struct {
		name    string
		opts    []string
		ok      bool
		found   string // words the finding must hold
		notSeen string // words it must not hold
	}{
		{
			// Docker's CLI reads the file and sends its content, compacted.
			name: "docker", opts: []string{"no-new-privileges", "seccomp=" + compact(profile)}, ok: true,
			found: file, notSeen: "defaultAction",
		},
		{name: "podman", opts: []string{"no-new-privileges", "seccomp=" + file}, ok: true, found: file},
		{name: "no seccomp option", opts: []string{"no-new-privileges"}, found: "no-new-privileges"},
		{name: "another profile's content", opts: []string{"no-new-privileges", "seccomp=" + compact(other)}, found: "unshare"},
		{name: "another path", opts: []string{"no-new-privileges", "seccomp=/elsewhere.json"}, found: "/elsewhere.json"},
		{name: "unconfined", opts: []string{"no-new-privileges", "seccomp=unconfined"}, found: "seccomp=unconfined"},
		{
			name: "the profile, then unconfined", opts: []string{"no-new-privileges", "seccomp=" + file, "seccomp=unconfined"},
			found: "seccomp=unconfined",
		},
		{name: "the profile twice", opts: []string{"no-new-privileges", "seccomp=" + file, "seccomp=" + file}, found: file},
		{
			name: "the profile and apparmor unconfined", opts: []string{"no-new-privileges", "seccomp=" + file, "apparmor=unconfined"},
			found: "apparmor=unconfined",
		},
		{
			name: "the profile and label=disable", opts: []string{"no-new-privileges", "seccomp=" + file, "label=disable"},
			found: "label=disable",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			raw, err := json.Marshal(map[string]any{
				"CapAdd": nil, "Privileged": false, "ReadonlyRootfs": true, "SecurityOpt": tt.opts, "NetworkMode": "divbast-net",
			})
			if err != nil {
				t.Fatal(err)
			}
			records, err := hostConfigRecords(raw, declared)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range records {
				want := r.What != security || tt.ok
				if r.OK != want {
					t.Errorf("%s: OK = %t, want %t (found %q)", r.What, r.OK, want, r.Found)
				}
				if tt.ok && strings.Contains(r.Found, "defaultAction") {
					t.Errorf("%s: found %q, which shows the declared profile's JSON, not its path", r.What, r.Found)
				}
				if r.What != security {
					continue
				}
				if !strings.Contains(r.Expected, file) {
					t.Errorf("%s: expected %q, which does not name the declared profile", r.What, r.Expected)
				}
				if !strings.Contains(r.Found, tt.found) || (tt.notSeen != "" && strings.Contains(r.Found, tt.notSeen)) {
					t.Errorf("%s: found %q, want it to hold %q and not %q", r.What, r.Found, tt.found, tt.notSeen)
				}
			}
		})
	}
}
