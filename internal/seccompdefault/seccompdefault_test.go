// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package seccompdefault_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/divbast/ci/internal/seccompdefault"
)

const commit = "4b8214fc4971e06172938a1f1554ccff6647ee80"

// profile stands in for moby/profiles' file: what the copy must hold is
// what was served, to the byte, its tabs and its last newline included.
var profile = []byte("{\n\t\"defaultAction\": \"SCMP_ACT_ERRNO\"\n}\n")

// serve answers profile at the path moby/profiles serves it from at
// commit, and 404 anywhere else.
func serve(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+commit+"/seccomp/default.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestURL(t *testing.T) {
	t.Parallel()
	got := seccompdefault.URL(seccompdefault.Source, commit)
	want := "https://raw.githubusercontent.com/moby/profiles/" + commit + "/seccomp/default.json"
	if got != want {
		t.Errorf("URL() = %q, want %q", got, want)
	}
}

func TestFetch(t *testing.T) {
	t.Parallel()

	t.Run("served", func(t *testing.T) {
		t.Parallel()
		srv := serve(t, profile)
		got, err := seccompdefault.Fetch(t.Context(), srv.Client(), seccompdefault.URL(srv.URL, commit))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, profile) {
			t.Errorf("Fetch() = %q, want %q", got, profile)
		}
	})

	t.Run("not found", func(t *testing.T) {
		t.Parallel()
		srv := serve(t, profile)
		url := seccompdefault.URL(srv.URL, "0000000000000000000000000000000000000000")
		_, err := seccompdefault.Fetch(t.Context(), srv.Client(), url)
		if err == nil || !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), url) {
			t.Errorf("Fetch() error = %v, want one naming 404 and %s", err, url)
		}
	})

	t.Run("too large", func(t *testing.T) {
		t.Parallel()
		srv := serve(t, bytes.Repeat([]byte(" "), seccompdefault.MaxSize+1))
		_, err := seccompdefault.Fetch(t.Context(), srv.Client(), seccompdefault.URL(srv.URL, commit))
		if err == nil || !strings.Contains(err.Error(), "bytes") {
			t.Errorf("Fetch() error = %v, want one saying the file is too large", err)
		}
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		srv := serve(t, nil)
		_, err := seccompdefault.Fetch(t.Context(), srv.Client(), seccompdefault.URL(srv.URL, commit))
		if err == nil || !strings.Contains(err.Error(), "empty") {
			t.Errorf("Fetch() error = %v, want one saying the file is empty", err)
		}
	})
}

// openRoot opens a fresh directory as the repository's root.
func openRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func TestWrite(t *testing.T) {
	t.Parallel()
	root := openRoot(t)
	for _, body := range [][]byte{[]byte("stale\n"), profile} {
		if err := seccompdefault.Write(root, body); err != nil {
			t.Fatal(err)
		}
	}
	got, err := root.ReadFile("contract/seccomp/docker-default.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, profile) {
		t.Errorf("the copy holds %q, want %q", got, profile)
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()

	t.Run("same", func(t *testing.T) {
		t.Parallel()
		root := openRoot(t)
		if err := seccompdefault.Write(root, profile); err != nil {
			t.Fatal(err)
		}
		if err := seccompdefault.Compare(root, profile); err != nil {
			t.Errorf("Compare() = %v, want nil", err)
		}
	})

	t.Run("one byte differs", func(t *testing.T) {
		t.Parallel()
		root := openRoot(t)
		// The same JSON, without its last newline: byte for byte, it is
		// not the file.
		if err := seccompdefault.Write(root, bytes.TrimSuffix(profile, []byte("\n"))); err != nil {
			t.Fatal(err)
		}
		err := seccompdefault.Compare(root, profile)
		if !errors.Is(err, seccompdefault.ErrStale) || !strings.Contains(err.Error(), seccompdefault.Copy) {
			t.Errorf("Compare() = %v, want ErrStale naming %s", err, seccompdefault.Copy)
		}
	})

	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		root := openRoot(t)
		err := seccompdefault.Compare(root, profile)
		if err == nil || errors.Is(err, seccompdefault.ErrStale) || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Compare() = %v, want a read error, not ErrStale", err)
		}
	})
}

// pinFile is a stand-in for contract/seccomp.go: the pin's constants,
// aligned as gofumpt aligns them, holding sum.
func pinFile(sum string) string {
	return "package contract\n\nconst (\n" +
		"\tDockerDefaultSeccompTag    = \"seccomp/v0.3.0\"\n" +
		"\tDockerDefaultSeccompCommit = \"" + commit + "\"\n" +
		"\tDockerDefaultSeccompSHA256 = \"" + sum + "\"\n)\n"
}

// writePin writes body as the pin file inside root.
func writePin(t *testing.T, root *os.Root, body string) {
	t.Helper()
	if err := root.MkdirAll("contract", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(seccompdefault.Pin, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSum(t *testing.T) {
	t.Parallel()
	// sha256 of profile, as shasum -a 256 prints it
	const want = "6228180054a475f0a2b70dbdc6173a779d598f0af8ae7dee7a1bf4007a0bb88f"
	if got := seccompdefault.Sum(profile); got != want {
		t.Errorf("Sum() = %q, want %q", got, want)
	}
}

func TestWriteSum(t *testing.T) {
	t.Parallel()
	old, sum := strings.Repeat("0", 64), seccompdefault.Sum(profile)

	t.Run("replaces the sum", func(t *testing.T) {
		t.Parallel()
		root := openRoot(t)
		writePin(t, root, pinFile(old))
		if err := seccompdefault.WriteSum(root, sum); err != nil {
			t.Fatal(err)
		}
		got, err := root.ReadFile(seccompdefault.Pin)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != pinFile(sum) {
			t.Errorf("the pin file holds\n%s\nwant\n%s", got, pinFile(sum))
		}
		pinned, err := seccompdefault.PinnedSum(root)
		if err != nil || pinned != sum {
			t.Errorf("PinnedSum() = %q, %v; want %q", pinned, err, sum)
		}
	})

	for name, body := range map[string]string{
		"no sum":  strings.Replace(pinFile(old), "\tDockerDefaultSeccompSHA256 = \""+old+"\"\n", "", 1),
		"two":     pinFile(old) + "const DockerDefaultSeccompSHA256 = \"" + old + "\"\n",
		"not hex": pinFile(strings.Repeat("g", 64)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := openRoot(t)
			writePin(t, root, body)
			if err := seccompdefault.WriteSum(root, sum); err == nil || !strings.Contains(err.Error(), seccompdefault.Pin) {
				t.Errorf("WriteSum() = %v, want an error naming %s", err, seccompdefault.Pin)
			}
			if _, err := seccompdefault.PinnedSum(root); err == nil {
				t.Error("PinnedSum() = nil error, want one")
			}
			if got, _ := root.ReadFile(seccompdefault.Pin); string(got) != body {
				t.Errorf("the pin file changed to\n%s", got)
			}
		})
	}
}
