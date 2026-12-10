// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package dockerapi is the small part of Docker Engine's HTTP API that
// divbast-apt-lock needs, spoken over the daemon's Unix socket with the
// standard library alone: pull an image for a platform, create, start,
// wait for, exec in, read the logs of and remove a container, and copy
// files out of and into one.
//
// Every error names the operation and carries the daemon's own message.
// None carries a registry password: it travels only in the
// X-Registry-Auth header of a pull.
package dockerapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// apiVersion is the Engine API version every request asks for: Docker
// 25 and later speak it, and Docker 29 speaks nothing older.
const apiVersion = "v1.44"

// DefaultSocket is the daemon's socket when DOCKER_HOST is unset.
const DefaultSocket = "/var/run/docker.sock"

// maxMessage bounds what an error reads of the daemon's answer.
const maxMessage = 64 << 10

// SocketPath returns the socket a DOCKER_HOST value names: DefaultSocket
// when it is empty, the path of a unix:// URL otherwise. Any other scheme
// is an error: only a local daemon is supported.
func SocketPath(dockerHost string) (string, error) {
	if dockerHost == "" {
		return DefaultSocket, nil
	}
	path, ok := strings.CutPrefix(dockerHost, "unix://")
	switch {
	case !ok:
		return "", fmt.Errorf("DOCKER_HOST %q: only a unix:// socket is supported", dockerHost)
	case path == "":
		return "", fmt.Errorf("DOCKER_HOST %q names no socket", dockerHost)
	}
	return path, nil
}

// Client talks to one Docker daemon.
type Client struct {
	socket string
	http   *http.Client
}

// New returns a client for the daemon listening on socket. It connects
// only when a request is made.
func New(socket string) *Client {
	var d net.Dialer
	return &Client{
		socket: socket,
		http: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "unix", socket)
			},
		}},
	}
}

// Auth is a registry login, sent with a pull.
type Auth struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	ServerAddress string `json:"serveraddress"`
}

// header encodes a as X-Registry-Auth wants it: base64url of its JSON.
func (a *Auth) header() (string, error) {
	b, err := json.Marshal(a) //nolint:gosec // G117: the password is what X-Registry-Auth carries, to the daemon alone
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// do sends a request to the daemon and returns its answer when the status
// is one of ok. Any other status is an error naming op, the status and
// the daemon's message; a 404 also wraps fs.ErrNotExist.
func (c *Client) do(ctx context.Context, op, method, path string, query url.Values, header http.Header, body io.Reader, ok ...int) (*http.Response, error) {
	u := url.URL{Scheme: "http", Host: "docker", Path: "/" + apiVersion + path, RawQuery: query.Encode()}
	if body == nil {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("docker %s: %w", op, err)
	}
	maps.Copy(req.Header, header)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker %s through %s: %w", op, c.socket, err)
	}
	if slices.Contains(ok, resp.StatusCode) {
		return resp, nil
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	err = fmt.Errorf("docker %s: %s: %s", op, resp.Status, message(resp.Body))
	if resp.StatusCode == http.StatusNotFound {
		err = fmt.Errorf("%w: %w", err, fs.ErrNotExist)
	}
	return nil, err
}

// message returns the daemon's error message from an answer's body: the
// message field of its JSON, or the body itself.
func message(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, maxMessage)) // a short read still says something
	var m struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(b, &m) == nil && m.Message != "" {
		return m.Message
	}
	return strings.TrimSpace(string(b))
}

// jsonBody encodes v for a request.
func jsonBody(v any) (io.Reader, http.Header, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, nil, err
	}
	return bytes.NewReader(b), http.Header{"Content-Type": {"application/json"}}, nil
}

// splitRef splits an image reference into the repository and the tag or
// digest a pull asks for. A digest wins over a tag, as docker pull has it.
func splitRef(ref string) (repo, tag string) {
	if name, digest, ok := strings.Cut(ref, "@"); ok {
		ref, tag = name, digest
	}
	slash := strings.LastIndex(ref, "/")
	if colon := strings.LastIndex(ref, ":"); colon > slash {
		if tag == "" {
			tag = ref[colon+1:]
		}
		ref = ref[:colon]
	}
	if tag == "" {
		tag = "latest"
	}
	return ref, tag
}

// Pull pulls ref for platform, such as linux/arm64, sending auth when it
// is not nil. It fails on the daemon's status or on an error the daemon
// reports in its progress stream.
func (c *Client) Pull(ctx context.Context, ref, platform string, auth *Auth) error {
	repo, tag := splitRef(ref)
	header := http.Header{}
	if auth != nil {
		h, err := auth.header()
		if err != nil {
			return fmt.Errorf("docker pull %s: %w", ref, err)
		}
		header.Set("X-Registry-Auth", h)
	}
	q := url.Values{"fromImage": {repo}, "tag": {tag}, "platform": {platform}}
	op := "pull " + ref + " for " + platform
	resp, err := c.do(ctx, op, http.MethodPost, "/images/create", q, header, nil, http.StatusOK)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	dec := json.NewDecoder(resp.Body)
	for {
		var m struct {
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		switch err := dec.Decode(&m); {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return fmt.Errorf("docker %s: reading the progress: %w", op, err)
		case m.ErrorDetail.Message != "":
			return fmt.Errorf("docker %s: %s", op, m.ErrorDetail.Message)
		case m.Error != "":
			return fmt.Errorf("docker %s: %s", op, m.Error)
		}
	}
}

// ContainerConfig is what Create makes a container from.
type ContainerConfig struct {
	// Image is the image reference.
	Image string `json:"Image"`
	// Platform, such as linux/amd64, is the platform the image must be
	// for: the daemon refuses an image pulled for another.
	Platform string `json:"-"`
	// Entrypoint and Cmd override the image's.
	Entrypoint []string `json:"Entrypoint,omitempty"`
	Cmd        []string `json:"Cmd,omitempty"`
	// User overrides the image's user.
	User string `json:"User,omitempty"`
}

// Create creates a container and returns its ID. It does not start it.
func (c *Client) Create(ctx context.Context, cfg *ContainerConfig) (string, error) {
	body, header, err := jsonBody(cfg)
	if err != nil {
		return "", fmt.Errorf("docker create %s: %w", cfg.Image, err)
	}
	op := "create " + cfg.Image + " for " + cfg.Platform
	resp, err := c.do(ctx, op, http.MethodPost, "/containers/create", url.Values{"platform": {cfg.Platform}}, header, body, http.StatusCreated)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil || created.ID == "" {
		return "", fmt.Errorf("docker %s: the daemon answered with no container ID: %w", op, err)
	}
	return created.ID, nil
}

// noContent sends a request whose answer has no body worth reading.
func (c *Client) noContent(ctx context.Context, op, method, path string, q url.Values, ok ...int) error {
	resp, err := c.do(ctx, op, method, path, q, nil, nil, ok...)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Start starts a created container.
func (c *Client) Start(ctx context.Context, id string) error {
	return c.noContent(ctx, "start "+id, http.MethodPost, "/containers/"+id+"/start", nil, http.StatusNoContent, http.StatusNotModified)
}

// Wait waits for a container to stop and returns its exit status.
func (c *Client) Wait(ctx context.Context, id string) (int, error) {
	resp, err := c.do(ctx, "wait "+id, http.MethodPost, "/containers/"+id+"/wait", nil, nil, nil, http.StatusOK)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	var w struct {
		StatusCode int `json:"StatusCode"`
		Error      *struct {
			Message string `json:"Message"`
		} `json:"Error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&w); err != nil {
		return 0, fmt.Errorf("docker wait %s: %w", id, err)
	}
	if w.Error != nil && w.Error.Message != "" {
		return w.StatusCode, fmt.Errorf("docker wait %s: %s", id, w.Error.Message)
	}
	return w.StatusCode, nil
}

// Logs returns everything a container without a TTY wrote to stdout and
// to stderr.
func (c *Client) Logs(ctx context.Context, id string) (stdout, stderr []byte, err error) {
	q := url.Values{"stdout": {"1"}, "stderr": {"1"}}
	resp, err := c.do(ctx, "logs "+id, http.MethodGet, "/containers/"+id+"/logs", q, nil, nil, http.StatusOK)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	var out, errOut bytes.Buffer
	if err := demux(resp.Body, &out, &errOut); err != nil {
		return nil, nil, fmt.Errorf("docker logs %s: %w", id, err)
	}
	return out.Bytes(), errOut.Bytes(), nil
}

// Remove removes a container, running or not, with its anonymous
// volumes.
func (c *Client) Remove(ctx context.Context, id string) error {
	q := url.Values{"force": {"1"}, "v": {"1"}}
	return c.noContent(ctx, "remove "+id, http.MethodDelete, "/containers/"+id, q, http.StatusNoContent)
}

// Result is what a command run by Exec returned.
type Result struct {
	// Code is the exit status.
	Code int
	// Stdout and Stderr are what it wrote.
	Stdout, Stderr []byte
}

// Exec runs argv in a running container, as the container's user, and
// waits for it. A non-zero exit is a result, not an error.
func (c *Client) Exec(ctx context.Context, id string, argv []string) (Result, error) {
	op := "exec " + strings.Join(argv, " ")
	body, header, err := jsonBody(map[string]any{"Cmd": argv, "AttachStdout": true, "AttachStderr": true})
	if err != nil {
		return Result{}, fmt.Errorf("docker %s: %w", op, err)
	}
	resp, err := c.do(ctx, op, http.MethodPost, "/containers/"+id+"/exec", nil, header, body, http.StatusCreated)
	if err != nil {
		return Result{}, err
	}
	var created struct {
		ID string `json:"Id"`
	}
	err = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close() // read-only, so nothing to lose
	if err != nil || created.ID == "" {
		return Result{}, fmt.Errorf("docker %s: the daemon answered with no exec ID: %w", op, err)
	}

	body, header, err = jsonBody(map[string]bool{"Detach": false, "Tty": false})
	if err != nil {
		return Result{}, fmt.Errorf("docker %s: %w", op, err)
	}
	resp, err = c.do(ctx, op, http.MethodPost, "/exec/"+created.ID+"/start", nil, header, body, http.StatusOK)
	if err != nil {
		return Result{}, err
	}
	var out, errOut bytes.Buffer
	err = demux(resp.Body, &out, &errOut)
	_ = resp.Body.Close() // read-only, so nothing to lose
	if err != nil {
		return Result{}, fmt.Errorf("docker %s: %w", op, err)
	}

	resp, err = c.do(ctx, op, http.MethodGet, "/exec/"+created.ID+"/json", nil, nil, nil, http.StatusOK)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = resp.Body.Close() }() // read-only, so nothing to lose
	var inspect struct {
		Running  bool `json:"Running"`
		ExitCode int  `json:"ExitCode"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&inspect); err != nil {
		return Result{}, fmt.Errorf("docker %s: %w", op, err)
	}
	if inspect.Running {
		return Result{}, fmt.Errorf("docker %s: its output ended while it still runs", op)
	}
	return Result{Code: inspect.ExitCode, Stdout: out.Bytes(), Stderr: errOut.Bytes()}, nil
}

// demux splits Docker's multiplexed stream: frames of an 8-byte header,
// the stream (1 stdout, 2 stderr) in its first byte and the payload's
// big-endian length in its last four, then the payload.
func demux(r io.Reader, stdout, stderr io.Writer) error {
	br := bufio.NewReader(r)
	var h [8]byte
	for {
		if _, err := io.ReadFull(br, h[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("reading the output: %w", err)
		}
		var w io.Writer
		switch h[0] {
		case 0, 1:
			w = stdout
		case 2:
			w = stderr
		default:
			return fmt.Errorf("reading the output: a frame for stream %d", h[0])
		}
		if _, err := io.CopyN(w, br, int64(binary.BigEndian.Uint32(h[4:]))); err != nil {
			return fmt.Errorf("reading the output: %w", err)
		}
	}
}

// GetArchive returns a tar stream of path in a container, created or
// running, which the caller closes. A path that does not exist is an
// error wrapping fs.ErrNotExist.
func (c *Client) GetArchive(ctx context.Context, id, path string) (io.ReadCloser, error) {
	resp, err := c.do(ctx, "copy "+path+" out of "+id, http.MethodGet, "/containers/"+id+"/archive", url.Values{"path": {path}}, nil, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// PutArchive extracts the tar stream archive into dir, which must exist,
// in a container.
func (c *Client) PutArchive(ctx context.Context, id, dir string, archive io.Reader) error {
	header := http.Header{"Content-Type": {"application/x-tar"}}
	resp, err := c.do(ctx, "copy into "+dir+" of "+id, http.MethodPut, "/containers/"+id+"/archive", url.Values{"path": {dir}}, header, archive, http.StatusOK)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
