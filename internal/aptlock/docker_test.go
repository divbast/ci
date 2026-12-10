// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package aptlock

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/divbast/ci/internal/dockerapi"
)

func TestRegistry(t *testing.T) {
	t.Parallel()

	for image, want := range map[string]string{
		"dhi.io/python:3.13-dev@sha256:aa": "dhi.io",
		"debian:13-slim":                   "docker.io",
		"library/debian:13":                "docker.io",
		"ghcr.io/divbast/ffmpeg:1":         "ghcr.io",
		"localhost:5000/x":                 "localhost:5000",
		"localhost/x":                      "localhost",
	} {
		if got := registry(image); got != want {
			t.Errorf("registry(%q) = %q, want %q", image, got, want)
		}
	}
}

func TestDockerPullAuth(t *testing.T) {
	t.Parallel()

	dir, err := os.MkdirTemp("", "aptlock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	sent := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent[r.URL.Query().Get("fromImage")] = r.Header.Get("X-Registry-Auth") != ""
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)

	d := &Docker{Client: dockerapi.New(sock), Auth: &dockerapi.Auth{Username: "u", Password: "p", ServerAddress: "dhi.io"}}
	for _, image := range []string{"dhi.io/python:3", "debian:13-slim", "ghcr.io/divbast/x:1"} {
		if err := d.Pull(t.Context(), image, "linux/amd64"); err != nil {
			t.Fatalf("Pull(%s) error = %v", image, err)
		}
	}
	want := map[string]bool{"dhi.io/python": true, "debian": false, "ghcr.io/divbast/x": false}
	for k, v := range want {
		if sent[k] != v {
			t.Errorf("pull of %s sent auth: %v, want %v", k, sent[k], v)
		}
	}
}
