// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

// Package dhivex fetches the OpenVEX document Docker publishes for a
// Hardened Image, and verifies it against Docker's key before a scan may
// apply it.
//
// Trivy reads a Docker Hardened Image's Debian packages, Docker's own
// builds versioned …+dhiN, as Debian's, and reports every vulnerability
// Debian has not fixed in them. Docker states, in a document per image,
// which of those its builds are not affected by, keyed by package URL, so
// the statements hold in an image built on one. It publishes them in
// github.com/docker-hardened-images/advisories, each with a Sigstore
// bundle that signs it with the key divbast-verify-images verifies the
// images themselves with:
//
//	vex/<name>/dhi-<name>.vex.json
//	vex/<name>/dhi-<name>.vex.json.sig
//
// A scan applies only the document of the image its final stage builds
// on, [verify.Base], the one whose packages ship. A document is Docker's
// assessment of its own image, and some of its statements name a package
// with no version, so a build stage's document, applied to the runtime,
// would answer for packages Docker never assessed there.
//
// Docker signs every image's document with the same key, so a signature
// says only that Docker wrote it, not which image it is for. Once
// verified, every statement of the document must name the image, and no
// other, among its products, as every statement Docker publishes does;
// the URL alone does not decide whose it is.
//
// Documents are read from main, not a pinned commit: the signature is the
// trust, and a pin would need a person or a Renovate rule to move it.
// Docker has at times changed a document on main without signing it
// again, so when main's document does not verify, the commits that last
// changed it are tried, newest first, each document with the bundle of
// the same commit, and the first pair that verifies is used. A document
// is never applied unverified: when no pair verifies, nothing is.
package dhivex

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/divbast/ci/internal/execx"
	"github.com/divbast/ci/internal/ghapi"
	"github.com/divbast/ci/internal/verify"
)

// Repository is the URL raw.githubusercontent.com serves the advisories
// repository's files under, to anyone, with no token: a branch or a
// commit, then the file's path.
const Repository = ghapi.RawSite + "docker-hardened-images/advisories/"

// Advisories is the URL the documents are under, on the advisories
// repository's main branch.
const Advisories = Repository + "main/vex/"

// Commits is the GitHub API's list of the advisories repository's
// commits, which it answers to anyone, with no token.
const Commits = "https://api.github.com/" + commitsPath

// commitsPath is [Commits]'s path, as gh api takes it.
const commitsPath = "repos/docker-hardened-images/advisories/commits"

// Depth is how many of the commits that last changed a document are
// tried, newest first, when main's does not verify.
const Depth = 20

const (
	// maxSize is the most a fetch reads of one file.
	// dhi-golang.vex.json, the largest in November 2026, is 5.4 MB.
	maxSize = 64 << 20
	// tries is how many times a fetch is tried while each try fails in a
	// way trying again could fix.
	tries = 3
	// perTry bounds each try, its body included.
	perTry = time.Minute
	// firstPause is the pause before the second try, tripled before each
	// try after it.
	firstPause = 10 * time.Second
)

var (
	// ErrName means a dhi.io image's name is not one path segment, as
	// every image Docker publishes is, so names no document.
	ErrName = errors.New("a dhi.io image's name is not one path segment, so no document in DHI's advisories is its")
	// ErrFetch means a document or its bundle could not be fetched.
	ErrFetch = errors.New("could not fetch")
	// ErrNotVerified means cosign did not verify a document against
	// dhi-2.pub, or could not tell.
	ErrNotVerified = errors.New("not verified against dhi-2.pub")
	// ErrWrongImage means a verified document does not say it is the
	// image's: Docker signs every image's document with the same key, so
	// the signature alone cannot say whose it is.
	ErrWrongImage = errors.New("is not that image's document")
	// errAbsent means a fetch was answered 404: the file is not there.
	errAbsent = errors.New("not found")
)

// commitSHA is a commit's full SHA-1, as the GitHub API names one.
var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// segment is one path segment of an image's name, as the OCI distribution
// spec allows one.
var segment = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*$`)

// imagePURL is a product that names a dhi.io image, in any of the three
// forms Docker's statements name theirs: pkg:docker/dhi/<name>,
// pkg:oci/dhi.io%2F<name>, and pkg:oci/<name>?repository_url=dhi.io, each
// with any version and other qualifiers.
var imagePURL = regexp.MustCompile(`^pkg:(?:docker/dhi/([^@?#/]+)|oci/dhi\.io%2[Ff]([^@?#/]+)|oci/([^@?#/%]+)(?:@[^?#]*)?\?(?:[^#]*&)?repository_url=dhi\.io(?:[&#]|$))`)

// cosignWithin bounds a verification. cosign may fetch Sigstore's trusted
// root before it can verify, and one that hangs must not hold the scan
// until the job's own time limit.
const cosignWithin = 2 * time.Minute

// Name returns the name of the dhi.io image r is, aspnetcore for
// dhi.io/aspnetcore, and whether it is one. The error wraps [ErrName],
// and names r's line.
func Name(r verify.Ref) (name string, ok bool, err error) {
	if !verify.IsDHI(r) {
		return "", false, nil
	}
	name = r.Name[len(verify.DHI):]
	if !segment.MatchString(name) {
		return "", false, fmt.Errorf("%w: line %d has %s", ErrName, r.Line, r)
	}
	return name, true, nil
}

// Source is where [Documents] fetches from.
type Source struct {
	// Client sends each request; nil means [http.DefaultClient]. Each try
	// is bounded however the client is set.
	Client *http.Client
	// Base is the URL the documents are under, ending in a slash; empty
	// means [Advisories].
	Base string
	// GH, when set, runs gh, which lists the commits that changed a
	// document through gh api, with gh's own authentication; GitHub
	// answers a client with no token only 60 times an hour from one
	// address, which runners share. Nil lists them from History, with no
	// token. gh api also gives a file under Repository that could not be
	// had from there in all its tries; with nil, nothing else is asked.
	GH execx.Runner
	// History is the URL of the list of the commits that changed a
	// path, as the GitHub API answers it; empty means [Commits].
	History string
	// AtCommit is the URL a commit's files are under, followed by the
	// commit's SHA and the file's path, ending in a slash; empty means
	// [Repository].
	AtCommit string
}

// Commit is the commit of the advisories whose document, and bundle,
// were used because main's document did not verify.
type Commit struct {
	// SHA is the commit's full SHA-1.
	SHA string
	// Date is when it was committed.
	Date time.Time
	// Days is how many whole days old it was when it was used.
	Days int
}

// Path returns the path of dhi.io/<name>'s document in the advisories
// repository.
func Path(name string) string { return "vex/" + name + "/dhi-" + name + ".vex.json" }

// Verifier verifies a document with cosign, against Docker's key.
type Verifier struct {
	// Cosign runs cosign.
	Cosign execx.Runner
	// Key is the path to a file holding [verify.DHIPublicKey], as
	// [verify.WriteDHIKey] writes it.
	Key string
	// Log is where cosign's report goes, its stderr and then its stdout.
	// Nil drops it.
	Log io.Writer
}

// Document fetches the document of dhi.io/<name>, and its bundle, from
// src into dir, verifies the one with the other with v, and returns the
// document's path. When cosign does not verify main's document, it lists
// the last [Depth] commits that changed the document, and tries each,
// newest first, the document with the bundle of the same commit, until
// one verifies: it then returns that document's path and its commit,
// which is nil when main's verified. A commit whose document or bundle
// is not found is passed over. Any failure returns "" and an error that
// names the image, wrapping [ErrName], [ErrFetch] or [ErrNotVerified]
// where one applies, or the error the last try failed with. When no pair
// verifies, the error wraps [ErrNotVerified], and names the document's
// path, how many commits were tried, and what cosign last said.
//
// A fetch is tried again, up to three tries in all, while a try gets no
// answer, takes over a minute, or is answered 429 or 5xx. Any other
// answer but 200 is final, and so is a file over 64 MiB. When the last
// try fails so too, src.GH, if set, is asked for the file, and for every
// later one, since the site is then down for longer than the tries last.
func Document(ctx context.Context, src Source, v Verifier, dir, name string) (string, *Commit, error) {
	path, at, err := document(ctx, src, v, dir, name)
	if err != nil {
		return "", nil, fmt.Errorf("%s%s: %w", verify.DHI, name, err)
	}
	return path, at, nil
}

// document is [Document], with errors that do not name the image.
func document(ctx context.Context, src Source, v Verifier, dir, name string) (string, *Commit, error) {
	if v.Key == "" {
		return "", nil, errors.New("no path to dhi-2.pub, the key that verifies DHI's VEX documents")
	}
	if !segment.MatchString(name) {
		return "", nil, fmt.Errorf("%w: %q", ErrName, name)
	}
	fs := &files{client: cmp.Or(src.Client, http.DefaultClient), gh: src.GH, log: v.Log}
	file := "dhi-" + name + ".vex.json"
	text, err := pair(ctx, fs, v, cmp.Or(src.Base, Advisories)+name+"/", dir, file)
	var at *Commit
	if errors.Is(err, ErrNotVerified) {
		text, at, err = history(ctx, fs, src, v, dir, name, err)
	}
	if err != nil {
		return "", nil, err
	}
	// Read only once verified: what is checked is what Docker signed
	if err := forImage(text, name); err != nil {
		return "", nil, fmt.Errorf("%s %w: %w", file, ErrWrongImage, err)
	}
	return filepath.Join(dir, file), at, nil
}

// pair fetches file and its bundle from under into dir, has v verify the
// one with the other, and returns the document's text once verified.
func pair(ctx context.Context, fs *files, v Verifier, under, dir, file string) ([]byte, error) {
	var text []byte
	for _, f := range []string{file, file + ".sig"} {
		data, err := fs.get(ctx, under+f)
		if err != nil {
			return nil, err
		}
		if err := write(dir, f, data); err != nil {
			return nil, err
		}
		if f == file {
			text = data
		}
	}
	if err := v.verify(ctx, filepath.Join(dir, file)); err != nil {
		return nil, err
	}
	return text, nil
}

// history is [Document] once main's document of dhi.io/<name> has not
// verified, failing with atMain: it tries the last [Depth] commits that
// changed it, newest first, and returns the text of the first document
// that verifies with the bundle of its own commit, and that commit.
func history(ctx context.Context, fs *files, src Source, v Verifier, dir, name string, atMain error) ([]byte, *Commit, error) {
	path := Path(name)
	file := filepath.Base(path)
	commits, err := changed(ctx, fs.client, src, v.Log, path)
	if err != nil {
		return nil, nil, fmt.Errorf("%w, at main, and its history could not be listed: %w", atMain, err)
	}
	// refused is cosign's last refusal, main's until a commit's; a commit
	// missing a file says nothing of the signature, so is only counted
	refused, refusedAt, missing := atMain, "main", 0
	for _, c := range commits {
		text, err := pair(ctx, fs, v, cmp.Or(src.AtCommit, Repository)+c.SHA+"/vex/"+name+"/", dir, file)
		switch {
		case err == nil:
			c.Days = int(time.Since(c.Date) / (24 * time.Hour))
			return text, &c, nil
		case errors.Is(err, ErrNotVerified):
			refused, refusedAt = err, c.SHA[:7]
		case errors.Is(err, errAbsent):
			missing++
		default:
			return nil, nil, fmt.Errorf("%s at %s: %w", path, c.SHA[:7], err)
		}
	}
	return nil, nil, fmt.Errorf("%s %w, at main, nor at any of the %d commits that last changed %s, "+
		"%d of them without the document or its bundle; cosign's last refusal, at %s: %w",
		file, ErrNotVerified, len(commits), path, missing, refusedAt, refused)
}

// changed lists the last [Depth] commits of the advisories' main branch
// that changed path, newest first: through gh when src.GH is set,
// reporting each try that fails to log, or else from src.History.
func changed(ctx context.Context, client *http.Client, src Source, log io.Writer, path string) ([]Commit, error) {
	query := url.Values{"sha": {"main"}, "path": {path}, "per_page": {strconv.Itoa(Depth)}}.Encode()
	var data []byte
	var err error
	if src.GH != nil {
		data, err = listGH(ctx, src.GH, log, commitsPath+"?"+query)
	} else {
		data, _, err = fetch(ctx, client, cmp.Or(src.History, Commits)+"?"+query)
	}
	if err != nil {
		return nil, err
	}
	var listed []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(data, &listed); err != nil {
		return nil, fmt.Errorf("the list of the commits that changed %s is not as GitHub's API answers it: %w", path, err)
	}
	commits := make([]Commit, 0, min(len(listed), Depth))
	for _, l := range listed[:min(len(listed), Depth)] {
		if !commitSHA.MatchString(l.SHA) {
			return nil, fmt.Errorf("the list of the commits that changed %s names %q, not a commit's SHA", path, l.SHA)
		}
		if l.Commit.Committer.Date.IsZero() {
			return nil, fmt.Errorf("the list of the commits that changed %s gives no date for %s", path, l.SHA)
		}
		commits = append(commits, Commit{SHA: l.SHA, Date: l.Commit.Committer.Date})
	}
	return commits, nil
}

// listGH asks gh api for path, as [askGH] does.
func listGH(ctx context.Context, gh execx.Runner, log io.Writer, path string) ([]byte, error) {
	return askGH(ctx, log, path, func() (ghapi.Response, []byte, error) {
		var body json.RawMessage
		resp, err := ghapi.Client{Run: gh}.Get(ctx, path, &body)
		return resp, body, err
	})
}

// askGH calls ask, which asks gh api for what, and returns the body GitHub
// answered 200 with. A 404 is [errAbsent]. A try is made again, up to three in all, after a pause of ten
// seconds and then thirty, each reported to log, while gh gets no answer
// or GitHub answers 429 or 5xx; any other answer is final.
func askGH(ctx context.Context, log io.Writer, what string, ask func() (ghapi.Response, []byte, error)) ([]byte, error) {
	pause := firstPause
	for try := 1; ; try++ {
		resp, body, err := ask()
		var again bool
		switch {
		case err == nil && resp.Status == http.StatusOK:
			return body, nil
		case err != nil:
			again = resp.Status == 0 && ctx.Err() == nil
			err = fmt.Errorf("%w %s through gh: %w", ErrFetch, what, err)
		default:
			again = resp.Status == http.StatusTooManyRequests || resp.Status >= 500
			err = fmt.Errorf("%w %s through gh: GitHub answered %d %s", ErrFetch, what, resp.Status, resp.Message)
			if resp.Status == http.StatusNotFound {
				err = absent{err}
			}
		}
		switch {
		case !again:
			return nil, err
		case try == tries:
			return nil, fmt.Errorf("%w, %d times", err, tries)
		}
		if log != nil {
			if _, werr := fmt.Fprintf(log, "%v; trying again in %s\n", err, pause); werr != nil {
				return nil, fmt.Errorf("write to the log: %w", werr)
			}
		}
		if err := wait(ctx, pause); err != nil {
			return nil, err
		}
		pause *= 3
	}
}

// forImage returns an error, saying why, unless every statement of the OpenVEX document text names dhi.io/<name>, and no
// other image, among its products, as every statement of every document
// Docker publishes does. Without it, any image's document, signed by
// Docker with the same key, would verify as name's, and a statement that
// names no image would hold for any. A document with no statements says
// nothing, and passes.
func forImage(text []byte, name string) error {
	var doc struct {
		Statements []struct {
			Products []struct {
				ID string `json:"@id"`
			} `json:"products"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(text, &doc); err != nil {
		return fmt.Errorf("it is not JSON: %w", err)
	}
	for i, st := range doc.Statements {
		var images []string
		for _, p := range st.Products {
			if m := imagePURL.FindStringSubmatch(p.ID); m != nil {
				if image := verify.DHI + m[1] + m[2] + m[3]; !slices.Contains(images, image) {
					images = append(images, image)
				}
			}
		}
		switch {
		case len(images) == 0:
			return fmt.Errorf("statement %d names no image", i+1)
		case len(images) > 1:
			return fmt.Errorf("statement %d is for %s, not %s%s alone", i+1, strings.Join(images, " and "), verify.DHI, name)
		case images[0] != verify.DHI+name:
			return fmt.Errorf("statement %d is for %s, not %s%s", i+1, images[0], verify.DHI, name)
		}
	}
	return nil
}

// files gets the advisories' files for one [Document].
type files struct {
	client *http.Client
	gh     execx.Runner
	log    io.Writer
	// down is what the raw site's last try failed with, once gh was asked
	// instead: the site is then not asked again.
	down error
}

// get returns the file at addr, from there, or through gh when addr is on
// GitHub's raw site and every try there failed in a way trying again
// could have fixed.
func (fs *files) get(ctx context.Context, addr string) ([]byte, error) {
	viaGH := fs.gh != nil && strings.HasPrefix(addr, ghapi.RawSite)
	if !viaGH || fs.down == nil {
		data, again, err := fetch(ctx, fs.client, addr)
		if err == nil || !again || !viaGH || ctx.Err() != nil {
			return data, err
		}
		fs.down = err
		if fs.log != nil {
			if _, werr := fmt.Fprintf(fs.log, "%v; asking GitHub's API instead\n", err); werr != nil {
				return nil, fmt.Errorf("write to the log: %w", werr)
			}
		}
	}
	data, err := askGH(ctx, fs.log, addr, func() (ghapi.Response, []byte, error) {
		return ghapi.Client{Run: fs.gh}.File(ctx, addr)
	})
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w; and %w", fs.down, err)
	case len(data) > maxSize:
		return nil, tooLarge(addr)
	}
	return data, nil
}

// tooLarge is the error for a file over maxSize.
func tooLarge(addr string) error {
	return fmt.Errorf("%w %s: it is over %d MiB, the most read of one file", ErrFetch, addr, maxSize>>20)
}

// fetch returns the body of addr, trying again while a try fails in a way
// that trying again could fix, and says whether the last one failed so.
func fetch(ctx context.Context, client *http.Client, addr string) (data []byte, again bool, err error) {
	pause := firstPause
	for try := 1; ; try++ {
		data, again, err := fetchOnce(ctx, client, addr)
		switch {
		case err == nil:
			return data, false, nil
		case !again:
			return nil, false, err
		case try == tries:
			return nil, true, fmt.Errorf("%w, %d times", err, tries)
		}
		if err := wait(ctx, pause); err != nil {
			return nil, false, err
		}
		pause *= 3
	}
}

// fetchOnce tries addr once, and says whether a failure is one that
// trying again could fix: no answer, a try that ran past perTry, or 429
// or 5xx. A try the caller's own context ended is said to be one too,
// since the pause before the next try then ends at once with the
// caller's error.
func fetchOnce(ctx context.Context, client *http.Client, addr string) (data []byte, again bool, err error) {
	tryCtx, cancel := context.WithTimeout(ctx, perTry)
	defer cancel()
	req, err := http.NewRequestWithContext(tryCtx, http.MethodGet, addr, http.NoBody)
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("%w %s: %w", ErrFetch, addr, err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, true, fmt.Errorf("%w %s: it answered %s", ErrFetch, addr, resp.Status)
	case resp.StatusCode == http.StatusNotFound:
		return nil, false, absent{fmt.Errorf("%w %s: it answered %s", ErrFetch, addr, resp.Status)}
	case resp.Header.Get("X-Ratelimit-Remaining") != "":
		// GitHub's API, out of answers for a client with no token
		return nil, false, fmt.Errorf("%w %s: it answered %s, x-ratelimit-remaining %s, x-ratelimit-reset %s",
			ErrFetch, addr, resp.Status, resp.Header.Get("X-Ratelimit-Remaining"), resp.Header.Get("X-Ratelimit-Reset"))
	default:
		return nil, false, fmt.Errorf("%w %s: it answered %s", ErrFetch, addr, resp.Status)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	switch {
	case err != nil:
		return nil, true, fmt.Errorf("%w %s: %w", ErrFetch, addr, err)
	case len(data) > maxSize:
		return nil, false, tooLarge(addr)
	}
	return data, false, nil
}

// absent is a fetch answered 404, which is [errAbsent] as well as what
// it wraps.
type absent struct{ error }

func (a absent) Unwrap() error      { return a.error }
func (absent) Is(target error) bool { return target == errAbsent }

// wait waits for d, or until ctx is done, whichever comes first, and
// returns ctx's error if ctx ended the wait.
func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// write writes data to the file name in dir, readable by its owner alone.
func write(dir, name string, data []byte) (err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return root.WriteFile(name, data, 0o600)
}

// verify asks cosign whether Docker signed the document at doc, with the
// bundle beside it, with the key at v.Key, and passes on what it said.
// Any status but 0 is a refusal, and so is a cosign that could not start,
// or ran past cosignWithin, whose Result holds no status at all.
func (v Verifier) verify(ctx context.Context, doc string) error {
	ctx, cancel := context.WithTimeout(ctx, cosignWithin)
	defer cancel()
	res, err := v.Cosign.Run(ctx, "cosign", "verify-blob", "--key", v.Key, "--bundle", doc+".sig", doc)
	if err != nil {
		return fmt.Errorf("cosign verify-blob: %w", err)
	}
	if v.Log != nil {
		if _, err = v.Log.Write(res.Stderr); err == nil {
			_, err = v.Log.Write(res.Stdout)
		}
		if err != nil {
			return fmt.Errorf("write cosign's report: %w", err)
		}
	}
	if res.Code != 0 {
		err := fmt.Errorf("%s %w: cosign verify-blob exited %d", filepath.Base(doc), ErrNotVerified, res.Code)
		if said := lastLine(res.Stderr); said != "" {
			err = fmt.Errorf("%w: %s", err, said)
		}
		return err
	}
	return nil
}

// lastLine returns the last line of text that holds more than blanks,
// trimmed, or "" for none.
func lastLine(text []byte) string {
	lines := strings.Split(strings.TrimSpace(string(text)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
