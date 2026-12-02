// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package harness

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Network creates a network for tb, labelled, and removes it when tb ends.
// An empty name is replaced by a unique one, and an empty subnet leaves the
// engine to choose. Give a subnet to run a container at a fixed IP: a
// container run again on rootless Podman otherwise draws a new address, so
// a server that keys anything on the client's address sees a new client.
//
// internal makes a network with no route out. Network then reads back what
// the engine made, and a network that is not what was asked for is an
// error, as is every failure along the way. It returns the network's name.
// An engine with no subnet left to give is asked again, a second apart,
// for up to two minutes, since the tests running beside this one free
// theirs as they end. [Engine.MakeNetwork] makes one with IPv6 too.
func (e Engine) Network(ctx context.Context, tb testing.TB, name, subnet string, internal bool) (string, error) {
	tb.Helper()
	return e.MakeNetwork(ctx, tb, &NetworkSpec{Name: name, Subnet: subnet, Internal: internal})
}

// NetworkSpec is the network [Engine.MakeNetwork] creates.
type NetworkSpec struct {
	// Name is the network's name, and empty for a unique one.
	Name string
	// Subnet is the IPv4 subnet, such as 10.89.66.0/24, and empty for one
	// the engine chooses.
	Subnet string
	// IPv6 gives the network an IPv6 subnet beside its IPv4 one, and each
	// container on it an address of each family.
	IPv6 bool
	// IPv6Subnet is the IPv6 subnet, such as fd00:d1b5:66::/64, and empty
	// for one the engine chooses: a random /64 of fd00::/8 on both
	// engines. It needs IPv6 set, since Docker 29 drops an IPv6 subnet
	// given without --ipv6 and says nothing.
	IPv6Subnet string
	// Internal makes a network with no route out.
	Internal bool
}

// MakeNetwork creates the network s describes for tb, labelled, and
// removes it when tb ends, as [Engine.Network] does, and returns its name.
// With IPv6 set, it also reads back that the engine enabled IPv6, that
// the network has a subnet of each family, and that each subnet s names
// is one of them. A spec whose subnets are not of the family their field
// names is refused before anything runs. Docker, out of IPv6 subnets,
// says so in the words it uses for IPv4, and is waited for alike.
func (e Engine) MakeNetwork(ctx context.Context, tb testing.TB, s *NetworkSpec) (string, error) {
	tb.Helper()
	if err := s.check(); err != nil {
		return "", err
	}
	name := s.Name
	if name == "" {
		name = uniqueName()
	}
	args := slices.Concat([]string{"network", "create"}, e.labels())
	if s.IPv6 {
		args = append(args, "--ipv6")
	}
	if s.Subnet != "" {
		args = append(args, "--subnet", s.Subnet)
	}
	if s.IPv6Subnet != "" {
		args = append(args, "--subnet", s.IPv6Subnet)
	}
	if s.Internal {
		args = append(args, "--internal")
	}
	if err := e.createNetwork(ctx, append(args, name)); err != nil {
		return "", err
	}
	e.removeOnCleanup(ctx, tb, "network", "rm", name)

	format := "{{.Internal}}"
	if s.IPv6 {
		format = dualStackFormats[e.name]
	}
	out, err := e.output(ctx, "network", "inspect", "--format", format, name)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	if got := strings.Join(fields[:min(1, len(fields))], ""); got != strconv.FormatBool(s.Internal) {
		return "", fmt.Errorf("network %s was created with internal %t, but %s reports internal %q", name, s.Internal, e.name, got)
	}
	if s.IPv6 {
		return name, e.checkDualStack(name, s, fields[1:])
	}
	return name, nil
}

// dualStackFormats is, for each engine, the network inspect format that
// prints whether a network is internal, whether it has IPv6, and each of
// its subnets, all on one line split by blanks: the two engines name the
// fields differently.
var dualStackFormats = map[string]string{
	"docker": "{{.Internal}} {{.EnableIPv6}}{{range .IPAM.Config}} {{.Subnet}}{{end}}",
	"podman": "{{.Internal}} {{.IPv6Enabled}}{{range .Subnets}} {{.Subnet}}{{end}}",
}

// check refuses a spec whose subnets do not fit the fields they are in:
// an IPv6Subnet without IPv6, which Docker 29 drops and says nothing, and,
// with IPv6 set, a Subnet that is not IPv4 or an IPv6Subnet that is not
// IPv6. An IPv4-mapped IPv6 prefix, such as ::ffff:10.89.66.0/120, is an
// IPv4 subnet in IPv6's notation, and is neither. Network, which leaves
// IPv6 unset, passes its subnet on as it always has.
func (s *NetworkSpec) check() error {
	if s.IPv6Subnet != "" && !s.IPv6 {
		return fmt.Errorf("network spec gives IPv6 subnet %s without IPv6: set IPv6 too", s.IPv6Subnet)
	}
	if !s.IPv6 {
		return nil
	}
	for _, sub := range []struct {
		field, value string
		six          bool
	}{{"Subnet", s.Subnet, false}, {"IPv6Subnet", s.IPv6Subnet, true}} {
		if sub.value == "" {
			continue
		}
		p, err := netip.ParsePrefix(sub.value)
		if err != nil {
			return fmt.Errorf("network spec %s %q is not a subnet: %w", sub.field, sub.value, err)
		}
		if p.Addr().Is4In6() || p.Addr().Is6() != sub.six {
			return fmt.Errorf("network spec %s %s is not an %s subnet", sub.field, sub.value, map[bool]string{false: "IPv4", true: "IPv6"}[sub.six])
		}
	}
	return nil
}

// checkDualStack reads fields, what [dualStackFormats] printed after
// whether the network is internal: whether it has IPv6, then its subnets.
// It is an error unless IPv6 is on, there is a subnet of each family, and
// each subnet s names is among them.
func (e Engine) checkDualStack(name string, s *NetworkSpec, fields []string) error {
	if len(fields) == 0 || fields[0] != "true" {
		return fmt.Errorf("network %s was created with IPv6, but %s reports IPv6 %q", name, e.name, strings.Join(fields[:min(1, len(fields))], ""))
	}
	var subnets []netip.Prefix
	for _, f := range fields[1:] {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return fmt.Errorf("%s reports network %s with subnet %q, which is not one: %w", e.name, name, f, err)
		}
		subnets = append(subnets, p.Masked())
	}
	for _, family := range []struct {
		word  string
		six   bool
		asked string
	}{{"IPv4", false, s.Subnet}, {"IPv6", true, s.IPv6Subnet}} {
		if !slices.ContainsFunc(subnets, func(p netip.Prefix) bool { return p.Addr().Is6() == family.six }) {
			return fmt.Errorf("%s reports network %s with subnets %q, and no %s subnet", e.name, name, subnets, family.word)
		}
		if family.asked != "" && !slices.Contains(subnets, netip.MustParsePrefix(family.asked).Masked()) {
			return fmt.Errorf("network %s was created with subnet %s, but %s reports subnets %q", name, family.asked, e.name, subnets)
		}
	}
	return nil
}

// Volume creates a named volume for tb, labelled, and removes it when tb
// ends. An empty name is replaced by a unique one. It returns the volume's
// name, for a [Mount] with Volume set.
func (e Engine) Volume(ctx context.Context, tb testing.TB, name string) (string, error) {
	tb.Helper()
	if name == "" {
		name = uniqueName()
	}
	if _, err := e.output(ctx, slices.Concat([]string{"volume", "create"}, e.labels(), []string{name})...); err != nil {
		return "", err
	}
	e.removeOnCleanup(ctx, tb, "volume", "rm", name)
	return name, nil
}

// networkWithin bounds how long [Engine.Network] waits for a subnet to
// come free.
const networkWithin = 2 * time.Minute

// poolsFull reports whether a network create's stderr says the engine has
// none of its address pools left to give a network, in either engine's
// words: Docker has some thirty by default, and a suite running many
// tests at once, each with a network of its own, can hold them all.
// Docker says the same for IPv6 as for IPv4. Podman never runs out of
// IPv6 subnets: it draws a /64 at random from fd00::/8, and its "failed to
// get random ipv6 subnet" means 10000 draws in a row all fell in subnets
// the host already uses, as when an address on the host covers all of
// fd00::/8. That does not pass as tests end, so it is not matched here,
// and fails at once in Podman's own words.
func poolsFull(stderr []byte) bool {
	return bytes.Contains(stderr, []byte("all predefined address pools have been fully subnetted")) ||
		bytes.Contains(stderr, []byte("could not find free subnet"))
}

// createNetwork runs network create with args, and while the engine has
// no subnet left, runs it again a second later, until networkWithin has
// passed: a test that ends frees its network's subnet.
func (e Engine) createNetwork(ctx context.Context, args []string) error {
	deadline := time.Now().Add(networkWithin)
	for {
		res, err := e.run.RunStdin(ctx, nil, e.name, args...)
		switch {
		case err != nil:
			return err
		case res.Code == 0:
			return nil
		case !poolsFull(res.Stderr) || !time.Now().Before(deadline):
			words := fmt.Errorf("%s %s: exit status %d: %s", e.name, strings.Join(args, " "), res.Code, bytes.TrimSpace(res.Stderr))
			if poolsFull(res.Stderr) {
				return fmt.Errorf("no subnet came free within %s: %w", networkWithin, words)
			}
			return words
		}
		if err := Pause(ctx, time.Second); err != nil {
			return err
		}
	}
}
