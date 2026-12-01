// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package contract

import (
	"bytes"
	_ "embed" // the pinned copy of Docker's default seccomp profile
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// DockerDefaultSeccompTag, DockerDefaultSeccompCommit and
// DockerDefaultSeccompSHA256 pin Docker's default seccomp profile:
// seccomp/default.json in moby/profiles at that tag, the commit it names,
// and the sha256 of seccomp/docker-default.json, beside this file, which
// is that file byte for byte. cmd/divbast-seccomp-default writes the copy
// and the sum, and a test fails when the copy is not the sum's, as after
// an edit by hand. Keep the tag and the commit together and in this order:
// Renovate reads them as one.
const (
	// DockerDefaultSeccompTag names the release. The file is fetched by
	// DockerDefaultSeccompCommit, which cannot move as a tag can, and
	// Renovate moves the two together, then runs
	// cmd/divbast-seccomp-default to rewrite the copy and the sum.
	DockerDefaultSeccompTag    = "seccomp/v0.3.0"
	DockerDefaultSeccompCommit = "4b8214fc4971e06172938a1f1554ccff6647ee80"
	DockerDefaultSeccompSHA256 = "6416b47770785a41ac59073cdc77d9fe98517df2799dc83ef207e622de3053f6"
)

// dockerDefaultSeccomp is seccomp/docker-default.json: what a declared
// profile is checked against.
//
//go:embed seccomp/docker-default.json
var dockerDefaultSeccomp []byte

// AllowedSeccompAdditions are the syscalls a declared seccomp profile may
// allow beyond Docker's default: those a namespace sandbox, such as
// Chromium's, needs to start with no capability at all.
var AllowedSeccompAdditions = []string{"clone", "clone3", "unshare", "setns", "chroot"}

// addedRuleFields are the fields a rule a profile adds may hold. Each
// narrows when the rule applies, or says nothing to the engine. Any other,
// such as the single "name" an engine reads beside "names", could reach a
// syscall the list leaves out.
var addedRuleFields = []string{"names", "action", "args", "includes", "excludes", "comment"}

// CheckSeccompProfile returns nil when profile is base, as JSON, with
// rules added that only allow syscalls in allowed: every field of base
// the same, every rule of base there unchanged, and each rule beyond them
// an SCMP_ACT_ALLOW of names from allowed alone. Whitespace and the order
// of an object's fields do not count; anything else that differs does,
// and the error names each difference.
func CheckSeccompProfile(profile, base []byte, allowed []string) error {
	got, gotRules, err := parseSeccomp(profile)
	if err != nil {
		return fmt.Errorf("the profile: %w", err)
	}
	want, wantRules, err := parseSeccomp(base)
	if err != nil {
		return fmt.Errorf("the base, Docker's default profile: %w", err)
	}

	var errs []error
	fields := slices.Concat(slices.Collect(maps.Keys(got)), slices.Collect(maps.Keys(want)))
	slices.Sort(fields)
	for _, field := range slices.Compact(fields) {
		g, inProfile := got[field]
		w, inBase := want[field]
		switch {
		case !inBase:
			errs = append(errs, fmt.Errorf("the field %q is not in Docker's default profile", field))
		case !inProfile:
			errs = append(errs, fmt.Errorf("the field %q of Docker's default profile is missing", field))
		case g != w:
			errs = append(errs, fmt.Errorf("the field %q is %s, where Docker's default profile has %s", field, clip(g), clip(w)))
		}
	}

	left := make(map[string]int, len(wantRules))
	for _, r := range wantRules {
		left[r.canonical]++
	}
	var added []seccompRule
	for _, r := range gotRules {
		if left[r.canonical] > 0 {
			left[r.canonical]--
			continue
		}
		added = append(added, r)
	}
	for i, r := range wantRules {
		if left[r.canonical] > 0 {
			left[r.canonical]--
			errs = append(errs, fmt.Errorf("rule %d of Docker's default profile, %s, is missing or changed", i+1, r.describe()))
		}
	}
	for _, r := range added {
		if err := r.addition(allowed); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// seccompRule is one rule of a profile's syscalls: its fields, and the
// whole of it in one canonical form, to compare by.
type seccompRule struct {
	fields    map[string]json.RawMessage
	canonical string
}

// parseSeccomp reads a profile: its fields but syscalls, each in its
// canonical form, and its rules.
func parseSeccomp(b []byte) (map[string]string, []seccompRule, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return nil, nil, fmt.Errorf("not a seccomp profile in JSON: %w", err)
	}
	if top == nil {
		return nil, nil, errors.New("not a seccomp profile in JSON: it is null")
	}
	var raw []json.RawMessage
	if s, ok := top["syscalls"]; ok {
		if err := json.Unmarshal(s, &raw); err != nil {
			return nil, nil, fmt.Errorf("its syscalls are not a JSON list of rules: %w", err)
		}
	}
	delete(top, "syscalls")
	fields := make(map[string]string, len(top))
	for k, v := range top {
		c, err := canonical(v)
		if err != nil {
			return nil, nil, fmt.Errorf("its field %q: %w", k, err)
		}
		fields[k] = c
	}
	rules := make([]seccompRule, 0, len(raw))
	for i, r := range raw {
		var f map[string]json.RawMessage
		if err := json.Unmarshal(r, &f); err != nil || f == nil {
			return nil, nil, fmt.Errorf("its rule %d is not a JSON object", i+1)
		}
		c, err := canonical(r)
		if err != nil {
			return nil, nil, fmt.Errorf("its rule %d: %w", i+1, err)
		}
		rules = append(rules, seccompRule{fields: f, canonical: c})
	}
	return fields, rules, nil
}

// canonical is raw with no whitespace, each object's fields sorted and
// each number as it was written.
func canonical(raw []byte) (string, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return "", err
	}
	if d.More() {
		return "", errors.New("more than one JSON value")
	}
	out, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// names returns the syscalls the rule names, or nil when its names are
// not a list of strings.
func (r *seccompRule) names() []string {
	var names []string
	if err := json.Unmarshal(r.fields["names"], &names); err != nil {
		return nil
	}
	return names
}

// action returns the rule's action, or "" when it has none.
func (r *seccompRule) action() string {
	var action string
	if err := json.Unmarshal(r.fields["action"], &action); err != nil {
		return ""
	}
	return action
}

// describe names the rule in an error: its action and its first few
// syscalls.
func (r *seccompRule) describe() string {
	names := r.names()
	shown := strings.Join(names[:min(len(names), 4)], ", ")
	if len(names) > 4 {
		shown += fmt.Sprintf(" and %d more", len(names)-4)
	}
	return fmt.Sprintf("%s for %s", r.action(), shown)
}

// addition returns nil when the rule may be added to Docker's default:
// an SCMP_ACT_ALLOW of syscalls in allowed alone, with no field but
// addedRuleFields.
func (r *seccompRule) addition(allowed []string) error {
	var errs []error
	for _, field := range slices.Sorted(maps.Keys(r.fields)) {
		if !slices.Contains(addedRuleFields, field) {
			errs = append(errs, fmt.Errorf("an added rule holds the field %q: an added rule may hold only %s",
				field, strings.Join(addedRuleFields, ", ")))
		}
	}
	if action := r.action(); action != "SCMP_ACT_ALLOW" {
		errs = append(errs, fmt.Errorf("an added rule's action is %q: an added rule may only be SCMP_ACT_ALLOW", action))
	}
	names := r.names()
	if len(names) == 0 {
		errs = append(errs, errors.New("an added rule names no syscall, as a list of names"))
	}
	for _, name := range names {
		if !slices.Contains(allowed, name) {
			errs = append(errs, fmt.Errorf("an added rule allows %s, which is not one of %s", name, strings.Join(allowed, ", ")))
		}
	}
	return errors.Join(errs...)
}

// clip cuts a canonical JSON value short for an error.
func clip(s string) string {
	if len(s) <= 80 {
		return s
	}
	return s[:80] + "…"
}

// seccompProfile is the profile Config.SeccompProfile declares: where it
// is, absolute, and what it holds.
type seccompProfile struct {
	path    string
	content []byte
}

// loadSeccompProfile reads the profile at name, relative to the working
// directory unless absolute, and returns it once CheckSeccompProfile
// accepts it against Docker's default.
func loadSeccompProfile(name string) (*seccompProfile, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return nil, fmt.Errorf("Config.SeccompProfile, %s: %w", name, err)
	}
	content, err := os.ReadFile(abs) //nolint:gosec // G304: the suite's own Config names the file, in its own repository
	if err != nil {
		return nil, fmt.Errorf("Config.SeccompProfile: %w", err)
	}
	if err := CheckSeccompProfile(content, dockerDefaultSeccomp, AllowedSeccompAdditions); err != nil {
		return nil, fmt.Errorf("Config.SeccompProfile, %s, is not Docker's default profile with only %s allowed beside it: %w",
			abs, strings.Join(AllowedSeccompAdditions, ", "), err)
	}
	return &seccompProfile{path: abs, content: content}, nil
}

// runFlags are the flags that run a container under p, none when p is
// nil.
func (p *seccompProfile) runFlags() []string {
	if p == nil {
		return nil
	}
	return []string{"--security-opt", "seccomp=" + p.path}
}

// is reports whether opt is the security option an engine records for a
// container run under p: Podman's seccomp=<path>, or Docker's
// seccomp=<the profile's JSON>, which its CLI reads from the file and
// compacts. The JSON counts when it is the profile's, as JSON.
func (p *seccompProfile) is(opt string) bool {
	value, ok := strings.CutPrefix(opt, "seccomp=")
	switch {
	case p == nil || !ok:
		return false
	case value == p.path:
		return true
	}
	got, err := canonical([]byte(value))
	if err != nil {
		return false
	}
	want, err := canonical(p.content)
	return err == nil && got == want
}
