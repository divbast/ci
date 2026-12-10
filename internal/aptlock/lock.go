// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Generator is the command that writes apt.lock.json, which the lock
// records in its generator key.
const Generator = "divbast-apt-lock"

// Lock is apt.lock.json: for each stage of apt.toml, the inputs it was
// resolved from and the packages it resolved to on each architecture.
type Lock struct {
	// Generator names the command that wrote the lock.
	Generator string
	// Stages maps each stage's name to its locked packages.
	Stages map[string]StageLock
}

// StageLock is one stage's entry in the lock.
type StageLock struct {
	// Inputs is the stage's [Config.InputsHash] when the lock was written.
	Inputs string
	// Arch maps an architecture, amd64 or arm64, to the packages the stage
	// installs or downloads there.
	Arch map[string][]Deb
}

// Deb is one locked package.
type Deb struct {
	// Package is name=version.
	Package string `json:"package"`
	// SHA256 is the hex sha256 of the .deb file, from the index.
	SHA256 string `json:"sha256"`
}

// Marshal encodes l in the canonical layout, the only one [Check]
// accepts:
//
//	{
//	  "generator": "divbast-apt-lock",
//	  "stages": {
//	    "<stage>": {
//	      "amd64": [
//	        {"package": "<name>=<version>", "sha256": "<hex>"},
//	        {"package": "<name>=<version>", "sha256": "<hex>"}
//	      ],
//	      "arm64": [
//	        {"package": "<name>=<version>", "sha256": "<hex>"}
//	      ],
//	      "inputs": "sha256:<hex>"
//	    }
//	  }
//	}
//
// Every object's keys are sorted bytewise; the stages and each stage's
// architectures therefore too, with "inputs" among them in its sorted
// place (after amd64 and arm64).
// Indentation is two spaces per level, with ": " after each key and the
// line breaks shown. Each list element is a whole line of its own: eight
// spaces, then {"package": "...", "sha256": "..."} with exactly those
// spaces, then a comma unless it is the last. The elements are sorted by
// package, then sha256. An empty list is [] and an empty stages object is {}, each on
// its key's line. Strings are encoded as encoding/json writes them. The
// file ends in one newline.
//
// The apt-locked snippet relies on that element line: it reads packages
// out of the lock with sed, one per line.
func Marshal(l *Lock) []byte {
	var b bytes.Buffer
	b.WriteString("{\n")
	fmt.Fprintf(&b, "  %s: %s,\n", quote("generator"), quote(l.Generator))
	b.WriteString(`  "stages": `)
	if len(l.Stages) == 0 {
		b.WriteString("{}\n}\n")
		return b.Bytes()
	}
	b.WriteString("{\n")
	names := slices.Sorted(maps.Keys(l.Stages))
	for i, name := range names {
		s := l.Stages[name]
		fmt.Fprintf(&b, "    %s: {\n", quote(name))
		keys := slices.Sorted(maps.Keys(s.Arch))
		keys = append(keys, "inputs")
		slices.Sort(keys)
		for k, key := range keys {
			fmt.Fprintf(&b, "      %s: ", quote(key))
			if key == "inputs" {
				b.WriteString(quote(s.Inputs))
			} else {
				writeDebs(&b, s.Arch[key])
			}
			if k < len(keys)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString("    }")
		if i < len(names)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("  }\n}\n")
	return b.Bytes()
}

// writeDebs writes a list's value in the canonical layout, from [ to ].
func writeDebs(b *bytes.Buffer, list []Deb) {
	if len(list) == 0 {
		b.WriteString("[]")
		return
	}
	debs := slices.SortedFunc(slices.Values(list), func(x, y Deb) int {
		return cmp.Or(strings.Compare(x.Package, y.Package), strings.Compare(x.SHA256, y.SHA256))
	})
	b.WriteString("[\n")
	for j, d := range debs {
		fmt.Fprintf(b, "        {%s: %s, %s: %s}", quote("package"), quote(d.Package), quote("sha256"), quote(d.SHA256))
		if j < len(debs)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("      ]")
}

// quote encodes s as a JSON string.
func quote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		// A string always encodes.
		panic(fmt.Sprintf("aptlock: encoding %q: %v", s, err))
	}
	return string(b)
}

// Unmarshal decodes an apt.lock.json in any JSON layout. Keys it does not
// know are dropped, so Marshal of the result differs from b: [Check] uses
// that to refuse them.
func Unmarshal(b []byte) (*Lock, error) {
	var raw struct {
		Generator string                                `json:"generator"`
		Stages    map[string]map[string]json.RawMessage `json:"stages"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	l := &Lock{Generator: raw.Generator, Stages: make(map[string]StageLock, len(raw.Stages))}
	var errs []error
	for name, fields := range raw.Stages {
		s := StageLock{Arch: map[string][]Deb{}}
		for key, value := range fields {
			var err error
			if key == "inputs" {
				err = json.Unmarshal(value, &s.Inputs)
			} else {
				var debs []Deb
				err = json.Unmarshal(value, &debs)
				s.Arch[key] = debs
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("stages.%s.%s: %w", name, key, err))
			}
		}
		l.Stages[name] = s
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return l, nil
}
