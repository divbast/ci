// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"context"
	"io"
	"strings"

	"github.com/divbast/ci/internal/dockerapi"
	"github.com/divbast/ci/internal/execx"
)

// Docker is the Engine of a Docker daemon.
type Docker struct {
	// Client talks to the daemon.
	Client *dockerapi.Client
	// Auth, when not nil, is sent with each pull from its ServerAddress
	// and no other.
	Auth *dockerapi.Auth
}

// registry returns the registry host of an image reference.
func registry(image string) string {
	host, _, ok := strings.Cut(image, "/")
	if !ok || (!strings.ContainsAny(host, ".:") && host != "localhost") {
		return "docker.io"
	}
	return host
}

// Pull pulls image for platform, with Auth when image is on its registry.
func (d *Docker) Pull(ctx context.Context, image, platform string) error {
	var auth *dockerapi.Auth
	if d.Auth != nil && registry(image) == d.Auth.ServerAddress {
		auth = d.Auth
	}
	return d.Client.Pull(ctx, image, platform, auth)
}

// Start creates and starts a container of image for platform, as root,
// that sleeps until it is removed.
func (d *Docker) Start(ctx context.Context, image, platform string) (Container, error) {
	id, err := d.Client.Create(ctx, &dockerapi.ContainerConfig{
		Image: image, Platform: platform, Entrypoint: []string{"sleep", "infinity"}, User: "0",
	})
	if err != nil {
		return nil, err
	}
	c := &dockerContainer{client: d.Client, id: id}
	if err := d.Client.Start(ctx, id); err != nil {
		_ = c.Remove(context.WithoutCancel(ctx)) // the start's error says what matters
		return nil, err
	}
	return c, nil
}

// neverRun is the entrypoint of a container that is never started: the
// daemon refuses to create one of an image with no command at all.
const neverRun = "/divbast-apt-lock-never-runs"

// Create creates a container of image for platform and never starts it.
func (d *Docker) Create(ctx context.Context, image, platform string) (Snapshot, error) {
	id, err := d.Client.Create(ctx, &dockerapi.ContainerConfig{Image: image, Platform: platform, Entrypoint: []string{neverRun}})
	if err != nil {
		return nil, err
	}
	return &dockerContainer{client: d.Client, id: id}, nil
}

// dockerContainer is a container of the daemon.
type dockerContainer struct {
	client *dockerapi.Client
	id     string
}

func (c *dockerContainer) Archive(ctx context.Context, path string) (io.ReadCloser, error) {
	return c.client.GetArchive(ctx, c.id, path)
}

func (c *dockerContainer) Remove(ctx context.Context) error {
	return c.client.Remove(ctx, c.id)
}

func (c *dockerContainer) Exec(ctx context.Context, argv ...string) (execx.Result, error) {
	res, err := c.client.Exec(ctx, c.id, argv)
	return execx.Result{Code: res.Code, Stdout: res.Stdout, Stderr: res.Stderr}, err
}

func (c *dockerContainer) Extract(ctx context.Context, dir string, r io.Reader) error {
	return c.client.PutArchive(ctx, c.id, dir, r)
}
