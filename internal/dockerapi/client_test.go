// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package dockerapi_test

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/divbast/ci/internal/dockerapi"
)

// serve starts h on a Unix socket in a temporary directory and returns a
// client for it.
func serve(t *testing.T, h http.HandlerFunc) *dockerapi.Client {
	t.Helper()
	// macOS limits a socket path to 104 bytes, which t.TempDir can pass.
	dir, err := os.MkdirTemp("", "dockerapi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return dockerapi.New(sock)
}

// frame is one frame of Docker's multiplexed stream.
func frame(stream byte, s string) []byte {
	b := make([]byte, 8, 8+len(s))
	b[0] = stream
	binary.BigEndian.PutUint32(b[4:], uint32(len(s))) //nolint:gosec // G115: a test frame is a few bytes
	return append(b, s...)
}

func TestSocketPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		host    string
		want    string
		wantErr string
	}{
		{host: "", want: "/var/run/docker.sock"},
		{host: "unix:///Users/me/.orbstack/run/docker.sock", want: "/Users/me/.orbstack/run/docker.sock"},
		{host: "tcp://127.0.0.1:2375", wantErr: "only a unix:// socket"},
		{host: "unix://", wantErr: "names no socket"},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			t.Parallel()

			got, err := dockerapi.SocketPath(tt.host)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("SocketPath(%q) error = %v, want one containing %q", tt.host, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("SocketPath(%q) = %q, %v; want %q, nil", tt.host, got, err, tt.want)
			}
		})
	}
}

func TestPull(t *testing.T) {
	t.Parallel()

	var got *http.Request
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(r.Context())
		_, _ = io.WriteString(w, `{"status":"Pulling"}`+"\n"+`{"status":"Digest: sha256:aa"}`+"\n")
	})
	auth := &dockerapi.Auth{Username: "someone", Password: "s3cret", ServerAddress: "dhi.io"}
	digest := "sha256:" + strings.Repeat("a", 64)
	if err := c.Pull(t.Context(), "dhi.io/python:3.13-dev@"+digest, "linux/arm64", auth); err != nil {
		t.Fatalf("Pull() error = %v", err)
	}
	if got.Method != http.MethodPost || !strings.HasSuffix(got.URL.Path, "/images/create") {
		t.Errorf("Pull() sent %s %s, want POST .../images/create", got.Method, got.URL.Path)
	}
	q := got.URL.Query()
	for k, want := range map[string]string{"fromImage": "dhi.io/python", "tag": digest, "platform": "linux/arm64"} {
		if q.Get(k) != want {
			t.Errorf("Pull() query %s = %q, want %q", k, q.Get(k), want)
		}
	}
	raw, err := base64.URLEncoding.DecodeString(got.Header.Get("X-Registry-Auth"))
	if err != nil {
		t.Fatalf("X-Registry-Auth is not base64url: %v", err)
	}
	var a map[string]string
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatalf("X-Registry-Auth is not JSON: %v", err)
	}
	want := map[string]string{"username": "someone", "password": "s3cret", "serveraddress": "dhi.io"}
	if len(a) != len(want) || a["username"] != want["username"] || a["password"] != want["password"] || a["serveraddress"] != want["serveraddress"] {
		t.Errorf("X-Registry-Auth = %v, want %v", a, want)
	}
}

func TestPullNoAuth(t *testing.T) {
	t.Parallel()

	var header []string
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Values("X-Registry-Auth")
		if r.URL.Query().Get("tag") != "13-slim" {
			t.Errorf("tag = %q, want 13-slim", r.URL.Query().Get("tag"))
		}
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	if err := c.Pull(t.Context(), "debian:13-slim", "linux/amd64", nil); err != nil {
		t.Fatalf("Pull() error = %v", err)
	}
	if len(header) != 0 {
		t.Errorf("Pull() without auth sent X-Registry-Auth %q", header)
	}
}

func TestPullErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		h    http.HandlerFunc
		want string
	}{
		{
			name: "in-the-stream",
			h: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"status":"Pulling"}`+"\n"+`{"errorDetail":{"message":"manifest unknown"},"error":"manifest unknown"}`+"\n")
			},
			want: "manifest unknown",
		},
		{
			name: "status",
			h: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"message":"Get \"https://dhi.io/v2/\": 503 Service Unavailable"}`)
			},
			want: "503 Service Unavailable",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c := serve(t, tt.h)
			auth := &dockerapi.Auth{Username: "someone", Password: "s3cret-token", ServerAddress: "dhi.io"}
			err := c.Pull(t.Context(), "dhi.io/python:3", "linux/amd64", auth)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Pull() error = %v, want one containing %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "s3cret-token") {
				t.Errorf("Pull() error %q holds the password", err)
			}
		})
	}
}

func TestContainerLifecycle(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var calls []string
	var created map[string]any
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path[strings.Index(r.URL.Path[1:], "/")+1:]+"?"+r.URL.RawQuery)
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			_ = json.NewDecoder(r.Body).Decode(&created)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"Id":"c1","Warnings":[]}`)
		case strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/wait"):
			_, _ = io.WriteString(w, `{"StatusCode":7}`)
		case strings.HasSuffix(r.URL.Path, "/logs"):
			_, _ = w.Write(append(append(frame(1, "out1\n"), frame(2, "err\n")...), frame(1, "out2\n")...))
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusTeapot)
		}
	})
	ctx := t.Context()
	id, err := c.Create(ctx, &dockerapi.ContainerConfig{
		Image: "img@sha256:" + strings.Repeat("b", 64), Platform: "linux/amd64",
		Entrypoint: []string{"sleep", "infinity"}, User: "0",
	})
	if err != nil || id != "c1" {
		t.Fatalf("Create() = %q, %v; want c1, nil", id, err)
	}
	if created["Image"] != "img@sha256:"+strings.Repeat("b", 64) || created["User"] != "0" {
		t.Errorf("Create() body = %v", created)
	}
	if err = c.Start(ctx, id); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if code, werr := c.Wait(ctx, id); werr != nil || code != 7 {
		t.Errorf("Wait() = %d, %v; want 7, nil", code, werr)
	}
	stdout, stderr, err := c.Logs(ctx, id)
	if err != nil || string(stdout) != "out1\nout2\n" || string(stderr) != "err\n" {
		t.Errorf("Logs() = %q, %q, %v; want the demultiplexed streams", stdout, stderr, err)
	}
	if err := c.Remove(ctx, id); err != nil {
		t.Errorf("Remove() error = %v", err)
	}
	want := []string{
		"POST /containers/create?platform=linux%2Famd64",
		"POST /containers/c1/start?",
		"POST /containers/c1/wait?",
		"GET /containers/c1/logs?stderr=1&stdout=1",
		"DELETE /containers/c1?force=1&v=1",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

func TestExec(t *testing.T) {
	t.Parallel()

	var cmd []string
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/containers/c1/exec"):
			var body struct{ Cmd []string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			cmd = body.Cmd
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"Id":"e1"}`)
		case strings.HasSuffix(r.URL.Path, "/exec/e1/start"):
			w.Header().Set("Content-Type", "application/vnd.docker.multiplexed-stream")
			_, _ = w.Write(append(frame(2, "E: no\n"), frame(1, "Inst x (1 DHI [amd64])\n")...))
		case strings.HasSuffix(r.URL.Path, "/exec/e1/json"):
			_, _ = io.WriteString(w, `{"Running":false,"ExitCode":100}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
	})
	res, err := c.Exec(t.Context(), "c1", []string{"apt-get", "install", "-s", "x"})
	if err != nil {
		t.Fatalf("Exec() error = %v", err)
	}
	if strings.Join(cmd, " ") != "apt-get install -s x" {
		t.Errorf("Exec() ran %q", cmd)
	}
	if res.Code != 100 || string(res.Stdout) != "Inst x (1 DHI [amd64])\n" || string(res.Stderr) != "E: no\n" {
		t.Errorf("Exec() = %+v", res)
	}
}

func TestArchive(t *testing.T) {
	t.Parallel()

	var put []byte
	var putPath string
	c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("path") == "/var/lib/dpkg/status.d":
			w.Header().Set("Content-Type", "application/x-tar")
			tw := tar.NewWriter(w)
			_ = tw.WriteHeader(&tar.Header{Name: "status.d/libc6", Mode: 0o644, Size: 14})
			_, _ = io.WriteString(tw, "Package: libc6")
			_ = tw.Close()
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Could not find the file /nope in container c1"}`)
		case r.Method == http.MethodPut:
			putPath = r.URL.Query().Get("path")
			put, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}
	})
	ctx := t.Context()
	rc, err := c.GetArchive(ctx, "c1", "/var/lib/dpkg/status.d")
	if err != nil {
		t.Fatalf("GetArchive() error = %v", err)
	}
	tr := tar.NewReader(rc)
	h, err := tr.Next()
	if err != nil || h.Name != "status.d/libc6" {
		t.Fatalf("GetArchive() first entry = %v, %v", h, err)
	}
	_ = rc.Close()

	_, err = c.GetArchive(ctx, "c1", "/nope")
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "Could not find the file /nope") {
		t.Errorf("GetArchive(missing) error = %v, want fs.ErrNotExist with the daemon's message", err)
	}

	if err := c.PutArchive(ctx, "c1", "/tmp/w", bytes.NewReader([]byte("tarbytes"))); err != nil {
		t.Fatalf("PutArchive() error = %v", err)
	}
	if putPath != "/tmp/w" || string(put) != "tarbytes" {
		t.Errorf("PutArchive() sent %q to %q", put, putPath)
	}
}

func TestDaemonErrorMessage(t *testing.T) {
	t.Parallel()

	c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"message":"image with reference x was found but does not match the specified platform"}`)
	})
	_, err := c.Create(t.Context(), &dockerapi.ContainerConfig{Image: "x", Platform: "linux/amd64"})
	if err == nil || !strings.Contains(err.Error(), "does not match the specified platform") || !strings.Contains(err.Error(), "409") {
		t.Errorf("Create() error = %v, want the status and the daemon's message", err)
	}
}

func TestMissingSocket(t *testing.T) {
	t.Parallel()

	c := dockerapi.New(filepath.Join(t.TempDir(), "absent.sock"))
	err := c.Pull(t.Context(), "debian:13", "linux/amd64", nil)
	if err == nil || !strings.Contains(err.Error(), "absent.sock") {
		t.Errorf("Pull() error = %v, want one naming the socket", err)
	}
}
