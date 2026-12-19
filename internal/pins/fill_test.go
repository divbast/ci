// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// served is what the test server serves at /file, and its sha256.
const served = "the bytes of a release"

func servedSum() string {
	h := sha256.Sum256([]byte(served))
	return hex.EncodeToString(h[:])
}

func TestFillHashes(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/file" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(served))
	}))
	t.Cleanup(srv.Close)

	const other = "0000000000000000000000000000000000000000000000000000000000000000"
	head := "ARG VERSION=v1\nARG FILE_SHA256="
	sums := []Checksum{{Arg: "FILE_SHA256", URL: srv.URL + "/${VERSION}/file"}}
	for _, tt := range []struct {
		name, cf, want, wantErr string
		wantNotes               int
	}{
		{"empty-is-filled", head + "\nFROM x\n", head + servedSum() + "\nFROM x\n", "", 1},
		{"matching-is-unchanged", head + servedSum() + "\n", head + servedSum() + "\n", "", 0},
		{"mismatch-fails", head + other + "\n", "", "FILE_SHA256", 0},
		{"missing-arg-fails", "ARG VERSION=v1\n", "", "FILE_SHA256", 0},
		{"not-found-fails", head + "\n", "", srv.URL + "/v2/file", 0},
		{"one-failure-writes-none", "ARG VERSION=v1\nARG FILE_SHA256=\nARG OTHER_SHA256=\n", "", "OTHER_SHA256", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			missing := Checksum{Arg: "OTHER_SHA256", URL: srv.URL + "/v2/file"}
			f := sums
			switch tt.name {
			case "not-found-fails":
				f = []Checksum{{Arg: "FILE_SHA256", URL: missing.URL}}
			case "one-failure-writes-none":
				f = []Checksum{sums[0], missing}
			}
			up := &Upstream{Client: srv.Client(), Delays: []time.Duration{time.Millisecond, time.Millisecond}}
			out, notes, err := up.FillHashes(t.Context(), []byte(tt.cf), f)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("FillHashes() = %q, %v; want an error naming %q", out, err, tt.wantErr)
				}
				if tt.name != "mismatch-fails" && tt.name != "missing-arg-fails" && !strings.Contains(err.Error(), "404") {
					t.Errorf("error %q does not say 404", err)
				}
				if out != nil || notes != nil {
					t.Errorf("FillHashes() = %q, %q; want nothing, though FILE_SHA256 could be filled", out, notes)
				}
				return
			}
			if err != nil || string(out) != tt.want || len(notes) != tt.wantNotes {
				t.Errorf("FillHashes() = %q, %q, %v; want %q and %d notes", out, notes, err, tt.want, tt.wantNotes)
			}
		})
	}
}

// TestFillHashesRetries is a download the server answers 503 twice, then
// serves: the third attempt sums the checksum, and each retry is logged.
func TestFillHashesRetries(t *testing.T) {
	t.Parallel()
	busy := 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if busy > 0 {
			busy--
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(served))
	}))
	t.Cleanup(srv.Close)
	var log bytes.Buffer
	up := &Upstream{Client: srv.Client(), Delays: []time.Duration{time.Millisecond, time.Millisecond}, Log: &log}
	out, _, err := up.FillHashes(t.Context(), []byte("ARG FILE_SHA256=\n"), []Checksum{{Arg: "FILE_SHA256", URL: srv.URL + "/file"}})
	if err != nil || string(out) != "ARG FILE_SHA256="+servedSum()+"\n" {
		t.Errorf("FillHashes() = %q, %v; want the checksum filled in", out, err)
	}
	if got := log.String(); strings.Count(got, "retrying") != 2 || !strings.Contains(got, "attempt 2 of 3") || !strings.Contains(got, "503") {
		t.Errorf("log = %q; want both retries, naming the attempt and the answer", got)
	}
}

// TestImagePairFromConfig is IMAGE_PAIR as [image_pair] names its ARGs: the
// version, the join and the commit's first seven characters; a commit that
// is not a full one is an error naming its ARG, and so is an empty field.
func TestImagePairFromConfig(t *testing.T) {
	t.Parallel()
	const cf = "ARG CALIBRE_VERSION=9.20.0\nARG CALIBRE_WEB_COMMIT=c9b2e581bca0dc0825241fdfc46221fd941d9d35\nARG IMAGE_PAIR=\n"
	ip := &ImagePair{Version: "CALIBRE_VERSION", Commit: "CALIBRE_WEB_COMMIT", Join: "-cw."}
	if got, err := ip.Value([]byte(cf)); err != nil || got != "9.20.0-cw.c9b2e58" {
		t.Errorf("Value() = %q, %v; want 9.20.0-cw.c9b2e58", got, err)
	}
	short := strings.Replace(cf, "c9b2e581bca0dc0825241fdfc46221fd941d9d35", "c9b2e58", 1)
	if _, err := ip.Value([]byte(short)); err == nil || !strings.Contains(err.Error(), "CALIBRE_WEB_COMMIT") {
		t.Errorf("Value() with a short commit = %v; want an error naming CALIBRE_WEB_COMMIT", err)
	}
	if _, err := (&ImagePair{Version: "CALIBRE_VERSION", Commit: "CALIBRE_WEB_COMMIT"}).Value([]byte(cf)); err == nil || !strings.Contains(err.Error(), "join") {
		t.Errorf("Value() with no join = %v; want an error naming join", err)
	}
}
