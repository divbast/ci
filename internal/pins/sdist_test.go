// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// tarGz is a .tar.gz holding files, by path.
func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestReadSdistProject reads the pyproject.toml and PKG-INFO at a source
// release's top, never a deeper one, and refuses a file whose sha256 differs from
// the one given for it.
func TestReadSdistProject(t *testing.T) {
	t.Parallel()
	good := tarGz(t, map[string]string{"jq-1.13.0/pyproject.toml": "top", "jq-1.13.0/PKG-INFO": "Name: jq", "jq-1.13.0/deps/pyproject.toml": "deep"})
	none := tarGz(t, map[string]string{"jq-1.13.0/PKG-INFO": "Name: jq", "jq-1.13.0/deps/pyproject.toml": "deep"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(map[string][]byte{"/good.tar.gz": good, "/none.tar.gz": none}[r.URL.Path])
	}))
	t.Cleanup(srv.Close)
	c := &Upstream{Client: srv.Client(), Delays: []time.Duration{}}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	got, err := ReadSdist(t.Context(), c, File{Name: "good.tar.gz", URL: srv.URL + "/good.tar.gz", SHA256: sum(good)})
	if err != nil || string(got.Project) != "top" || string(got.Metadata) != "Name: jq" {
		t.Errorf("ReadSdist() = %q, %q, %v; want the top pyproject.toml and PKG-INFO", got.Project, got.Metadata, err)
	}
	if got, err = ReadSdist(t.Context(), c, File{Name: "none.tar.gz", URL: srv.URL + "/none.tar.gz", SHA256: sum(none)}); err != nil || got.Project != nil {
		t.Errorf("ReadSdist() of a release with no top pyproject.toml = %q, %v; want none, never the deeper one", got.Project, err)
	}
	if _, err = ReadSdist(t.Context(), c, File{Name: "good.tar.gz", URL: srv.URL + "/good.tar.gz", SHA256: sum(none)}); err == nil || !strings.Contains(err.Error(), "the sha256 given for it") {
		t.Errorf("ReadSdist() of a file whose sha256 differs = %v; want an error naming the sha256 given for it", err)
	}
}
