// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import "testing"

func TestVersionOrder(t *testing.T) {
	t.Parallel()
	// Each is lower than the next, as PEP 440 orders them
	order := []string{"1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.1", "3.0", "3.12", "50.0.2", "1!0.1"}
	for i := 0; i+1 < len(order); i++ {
		c, err := compareVersions(order[i], order[i+1])
		if err != nil || c >= 0 {
			t.Errorf("compareVersions(%s, %s) = %d, %v; want below 0", order[i], order[i+1], c, err)
		}
	}
	if c, err := compareVersions("3.0", "3.0.0"); err != nil || c != 0 {
		t.Errorf("compareVersions(3.0, 3.0.0) = %d, %v; want 0", c, err)
	}
	// PEP 440's separators around a pre-release, as s3transfer writes
	// <2.0a.0, are one version with none
	for _, v := range []string{"2.0a.0", "2.0.a0", "2.0-a0", "2.0_a_0"} {
		if c, err := compareVersions(v, "2.0a0"); err != nil || c != 0 {
			t.Errorf("compareVersions(%s, 2.0a0) = %d, %v; want 0", v, c, err)
		}
	}
	if ok, err := Satisfies("1.44.13", "<2.0a.0,>=1.37.4"); err != nil || !ok {
		t.Errorf("Satisfies(1.44.13, <2.0a.0,>=1.37.4) = %t, %v; want true", ok, err)
	}
	for spec, want := range map[string]bool{">=3.0": true, "<50": false, ">=80.9.0,<=82.0.1": false, "!=50.0.2": false, "==50.0.2": true} {
		got, err := Satisfies("50.0.2", spec)
		if err != nil || got != want {
			t.Errorf("Satisfies(50.0.2, %q) = %t, %v; want %t", spec, got, err, want)
		}
	}
	// A compatible release, and a prefix match, as upstream's lists write
	for _, tt := range []struct {
		version, spec string
		want          bool
	}{
		{"50.0.2", "~=50.0", true},
		{"50.1", "~=50.0.0", false},
		{"51.0", "~=50.0", false},
		{"9.2.1", "~=9.2", true},
		{"9.3", "~=9.2", true},
		{"10.0", "~=9.2", false},
		{"9.1", "~=9.2", false},
		{"1.16.0", "~=1.16.0", true},
		{"1.16.3", "~=1.16.0", true},
		{"1.17.0", "~=1.16.0", false},
		{"2.0.1", "!=2.0.*", false},
		{"2.0", "!=2.0.*", false},
		{"2.1.0", "!=2.0.*", true},
		{"2.0.0rc1", "==2.0.*", true},
		{"2.10", "==2.1.*", false},
		{"1.0.post1", "==1.*", true},
	} {
		got, err := Satisfies(tt.version, tt.spec)
		if err != nil || got != tt.want {
			t.Errorf("Satisfies(%s, %q) = %t, %v; want %t", tt.version, tt.spec, got, err, tt.want)
		}
	}
	// PEP 440's exclusive comparisons: >V takes no post-release of V, and
	// <V no pre-release of V, unless V is one itself
	for _, tt := range []struct {
		version, spec string
		want          bool
	}{
		{"1.3.0.post0", ">1.3.0", false},
		{"1.3.0.post1", ">1.3.0.post0", true},
		{"1.3.1", ">1.3.0", true},
		{"2.0rc1", "<2.0", false},
		{"2.0rc1", "<2.0rc2", true},
		{"2.0.dev1", "<2.0", false},
		{"1.9", "<2.0", true},
		{"1.3.0.post0", ">=1.3.0", true},
	} {
		got, err := Satisfies(tt.version, tt.spec)
		if err != nil || got != tt.want {
			t.Errorf("Satisfies(%s, %q) = %t, %v; want %t", tt.version, tt.spec, got, err, tt.want)
		}
	}
	for _, spec := range []string{"===50.0.2", "~=50", ">=50.*", "~=50.*"} {
		if _, err := Satisfies("50.0.2", spec); err == nil {
			t.Errorf("Satisfies(50.0.2, %q): nil error, want one naming it", spec)
		}
	}
}
