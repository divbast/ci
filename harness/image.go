// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package harness

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/divbast/ci/internal/decompress"
	"github.com/divbast/ci/internal/execx"
	"github.com/divbast/ci/internal/fetch"
)

// ImageConfig returns the architecture, the user, the HEALTHCHECK and the
// volumes image declares, as its own configuration holds them, pulling it
// first if it is not here.
//
// Docker's image inspect reads all three from that configuration.
// Podman's reads a health check only from an image whose manifest is
// Docker's, and never from one published as OCI, so on Podman they come
// from the configuration blob itself, out of podman save, checked against
// the image ID, which is that blob's digest.
func (e Engine) ImageConfig(ctx context.Context, tb testing.TB, image string) (Config, error) {
	tb.Helper()
	id, err := e.imageID(ctx, tb, image)
	if err != nil {
		return Config{}, err
	}
	if e.name == "podman" {
		return e.savedConfig(ctx, tb, image, id)
	}

	// The same shape as the configuration blob, which is what it reads
	out, err := e.output(ctx, "image", "inspect", "--format", `{"architecture":{{json .Architecture}},"config":{{json .Config}}}`, image)
	if err != nil {
		return Config{}, err
	}
	cfg, err := parseConfigDoc(out)
	if err != nil {
		return Config{}, fmt.Errorf("%s image inspect %s printed what is not a configuration: %w", e.name, image, err)
	}
	return cfg, nil
}

// parseConfigDoc reads an image's configuration as its blob holds it: the
// architecture at the top, and the rest under "config".
func parseConfigDoc(b []byte) (Config, error) {
	var doc struct {
		Architecture string `json:"architecture"`
		Config       Config `json:"config"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return Config{}, err
	}
	doc.Config.Architecture = doc.Architecture
	return doc.Config, nil
}

// imageID returns image's ID, pulling it first if it is not here. The
// pull is a transient external fetch: a registry's server error, which
// neither engine retries itself when it is a 500, has it pulled again, as
// [fetch.Run] says, each time said in tb's log.
func (e Engine) imageID(ctx context.Context, tb testing.TB, image string) (string, error) {
	tb.Helper()
	inspect := []string{"image", "inspect", "--format", "{{.Id}}", image}
	out, err := e.output(ctx, inspect...)
	if err != nil {
		pull := []string{"pull", "-q", image}
		_, perr := fetch.Run(ctx, tbLog{tb}, e.name+" "+strings.Join(pull, " "), func(ctx context.Context, _ int) (execx.Result, error) {
			return e.run.RunStdin(ctx, nil, e.name, pull...)
		})
		if perr != nil {
			return "", fmt.Errorf("image %s is not here (%w), and pulling it failed: %w", image, err, perr)
		}
		if out, err = e.output(ctx, inspect...); err != nil {
			return "", err
		}
	}
	return strings.TrimSpace(string(out)), nil
}

// tbLog is an io.Writer that writes each line it is given to tb's log.
type tbLog struct{ tb testing.TB }

func (l tbLog) Write(p []byte) (int, error) {
	l.tb.Helper()
	l.tb.Logf("%s", strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// FileCapabilities returns the path of every file in image's layers that
// carries a security.capability extended attribute, sorted and each once,
// pulling the image first if it is not here. It reads the layers as the
// engine saves them, and runs nothing, so it sees what no exec can: a
// capability with no effective bit, which the kernel runs as it would any
// other binary, and one on a file nothing runs. A file counts in whichever
// layer holds it, even one a later layer replaces or removes, since that
// layer ships in the image all the same.
//
// A layer is read as [decompress.Reader] reads it: gzip in process, and
// zstd, which every layer of a Docker Hardened Image is, through the zstd
// command, which only a zstd layer needs. A layer it cannot read is an
// error, never a layer with nothing in it: one compressed with zstd on a
// host with no zstd command, say, which the error names.
func (e Engine) FileCapabilities(ctx context.Context, tb testing.TB, image string) ([]string, error) {
	tb.Helper()
	id, err := e.imageID(ctx, tb, image)
	if err != nil {
		return nil, err
	}
	read, err := e.saved(ctx, tb, image, id)
	if err != nil {
		return nil, err
	}
	if read.capsErr != nil {
		return nil, fmt.Errorf("%s save of %s: %w", e.name, image, read.capsErr)
	}
	return slices.Clone(read.caps), nil
}

// saveCache holds what each save has read, by image ID, so an image is
// saved once however often it is asked about: a save writes out the whole
// image. An ID names one image for good, since it is a digest: of its
// configuration on Podman, and of its manifest or index on Docker's
// containerd store.
type saveCache struct {
	mu  sync.Mutex
	ids map[string]*savedImage
}

// savedImage is one image's place in a saveCache. Its lock is held while
// the image is saved, so a check that wants it meanwhile waits for that
// save rather than making another.
type savedImage struct {
	mu   sync.Mutex
	read *saveRead
}

// saveRead is what one save of an image held.
type saveRead struct {
	// cfg is the image's configuration, unless cfgErr says why it could
	// not be read: on Podman only, whose ID for an image is its digest.
	// Docker's image inspect reads it instead.
	cfg    Config
	cfgErr error
	// caps holds the files in its layers that carry a file capability,
	// unless capsErr says why they could not be read.
	caps    []string
	capsErr error
}

func newSaveCache() *saveCache {
	return &saveCache{ids: make(map[string]*savedImage)}
}

// sharedSaves is what every engine EngineFromEnv returns keeps what its
// saves read in: a suite asks it for an engine as often as it likes, and
// contract.Check asks for one each time it runs.
var sharedSaves = newSaveCache()

// image returns the place of the image with ID id, making it if need be.
func (c *saveCache) image(id string) *savedImage {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.ids[id]
	if !ok {
		s = &savedImage{}
		c.ids[id] = s
	}
	return s
}

// savedConfig returns the configuration of the image with ID id, out of
// Podman's docker-archive of it.
func (e Engine) savedConfig(ctx context.Context, tb testing.TB, image, id string) (Config, error) {
	tb.Helper()
	read, err := e.saved(ctx, tb, image, id)
	if err != nil {
		return Config{}, err
	}
	if read.cfgErr != nil {
		return Config{}, read.cfgErr
	}
	return read.cfg.clone(), nil
}

// saved returns what a save of the image with ID id holds, saving it only
// the first time it is asked for that ID. A save that failed is tried
// again the next time, as is one whose layers a caller's context stopped
// it reading.
func (e Engine) saved(ctx context.Context, tb testing.TB, image, id string) (*saveRead, error) {
	tb.Helper()
	if e.saves == nil {
		return e.save(ctx, tb, image, id)
	}
	saved := e.saves.image(id)
	saved.mu.Lock()
	defer saved.mu.Unlock()
	if saved.read == nil {
		read, err := e.save(ctx, tb, image, id)
		if err != nil {
			return nil, err
		}
		saved.read = read
	}
	return saved.read, nil
}

// clone returns a copy of c that shares nothing with it, for a caller to
// change as it likes.
func (c Config) clone() Config {
	if c.Healthcheck != nil {
		hc := *c.Healthcheck
		hc.Test = slices.Clone(hc.Test)
		c.Healthcheck = &hc
	}
	c.Volumes = maps.Clone(c.Volumes)
	return c
}

// save is saved, saving the image every time: Podman as a docker-archive,
// which Docker's save writes without being asked, beside an OCI layout.
func (e Engine) save(ctx context.Context, tb testing.TB, image, id string) (*saveRead, error) {
	tb.Helper()
	dir := tb.TempDir()
	argv := []string{"save", "-o", filepath.Join(dir, "image.tar"), id}
	if e.name == "podman" {
		argv = []string{"save", "-q", "--format", "docker-archive", "-o", filepath.Join(dir, "image.tar"), id}
	}
	if _, err := e.output(ctx, argv...); err != nil {
		return nil, err
	}
	blob, blobErr, read, err := readSave(ctx, e.run, dir, "image.tar")
	if err != nil {
		return nil, fmt.Errorf("%s save of %s: %w", e.name, image, err)
	}
	// A layer read that ctx cut short, zstd's on its way through, says
	// nothing about the image: a failed save, which saved keeps for no one
	if errors.Is(read.capsErr, context.Canceled) || errors.Is(read.capsErr, context.DeadlineExceeded) {
		return nil, fmt.Errorf("%s save of %s: %w", e.name, image, read.capsErr)
	}
	switch {
	case e.name != "podman":
	case blobErr != nil:
		read.cfgErr = fmt.Errorf("%s save of %s: %w", e.name, image, blobErr)
	default:
		read.cfg, read.cfgErr = savedImageConfig(blob, image, id)
	}
	return read, nil
}

// savedImageConfig returns the configuration in blob, which a save of
// image held, unless blob has some other digest than id, the image's ID
// on Podman, or is not a configuration at all.
func savedImageConfig(blob []byte, image, id string) (Config, error) {
	sum := sha256.Sum256(blob)
	if got, want := hex.EncodeToString(sum[:]), strings.TrimPrefix(id, "sha256:"); got != want {
		return Config{}, fmt.Errorf("the save of %s holds a configuration whose digest, %s, is not its ID, %s", image, got, want)
	}
	cfg, err := parseConfigDoc(blob)
	if err != nil {
		return Config{}, fmt.Errorf("the configuration of %s: %w", image, err)
	}
	return cfg, nil
}

// readSave reads the docker-archive file name, in dir, for its
// configuration blob, unless blobErr says why it could not, and the file
// capabilities in its layers, running zstd for a zstd layer. Only
// Podman's save is read for its configuration: Docker 29 names its own
// with no .json, and readIndex keeps none that lacks one. It reads the
// file twice, since manifest.json, which names the rest, may come last,
// as Podman writes it.
func readSave(ctx context.Context, zstd execx.StreamRunner, dir, name string) (blob []byte, blobErr error, read *saveRead, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	idx, err := readIndex(f)
	if err != nil {
		return nil, nil, nil, err
	}
	blob, blobErr = idx.configBlob()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, nil, nil, err
	}
	read = &saveRead{}
	read.caps, read.capsErr = archiveCapabilities(ctx, zstd, f, idx.layers)
	return blob, blobErr, read, nil
}

// maxConfig bounds what readIndex keeps of any one file: an image's
// configuration and the archive's manifest are a few kilobytes, and a
// layer is never kept at all.
const maxConfig = 1 << 20

// archiveIndex is what the first read of a docker-archive found: the one
// image its manifest.json describes, and the small JSON files it holds.
type archiveIndex struct {
	// configPath is the image's configuration's place in the archive,
	// and layers its layers', in order.
	configPath string
	layers     []string
	small      map[string][]byte
}

// readIndex reads a docker-archive, as podman save and docker save write
// it, for its manifest.json, which may come last, and the small JSON files
// beside it.
func readIndex(r io.Reader) (archiveIndex, error) {
	small := make(map[string][]byte)
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return archiveIndex{}, fmt.Errorf("reading the archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size > maxConfig || path.Ext(hdr.Name) != ".json" {
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return archiveIndex{}, fmt.Errorf("reading %s from the archive: %w", hdr.Name, err)
		}
		small[path.Clean(hdr.Name)] = body
	}

	raw, ok := small["manifest.json"]
	if !ok {
		return archiveIndex{}, fmt.Errorf("the archive has no manifest.json, among %q", slices.Sorted(maps.Keys(small)))
	}
	var manifest []struct {
		Config string
		Layers []string
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return archiveIndex{}, fmt.Errorf("the archive's manifest.json: %w", err)
	}
	if len(manifest) != 1 {
		return archiveIndex{}, fmt.Errorf("the archive's manifest.json describes %d images, want 1", len(manifest))
	}
	layers := make([]string, len(manifest[0].Layers))
	for i, l := range manifest[0].Layers {
		layers[i] = path.Clean(l)
	}
	return archiveIndex{configPath: path.Clean(manifest[0].Config), layers: layers, small: small}, nil
}

// configBlob returns the configuration blob the archive's manifest names.
func (a archiveIndex) configBlob() ([]byte, error) {
	blob, ok := a.small[a.configPath]
	if !ok {
		return nil, fmt.Errorf("the archive's manifest.json names the configuration %q, which the archive does not hold", a.configPath)
	}
	return blob, nil
}

// archiveConfig returns the configuration blob of the one image in a
// docker-archive.
func archiveConfig(r io.Reader) ([]byte, error) {
	idx, err := readIndex(r)
	if err != nil {
		return nil, err
	}
	return idx.configBlob()
}

// archiveCapabilities returns the path of every file in layers, entries
// of the docker-archive r, that carries a file capability, sorted and each
// once, running zstd for a zstd layer. A layer the archive lacks is an
// error, as is one it cannot read.
func archiveCapabilities(ctx context.Context, zstd execx.StreamRunner, r io.Reader, layers []string) ([]string, error) {
	want := make(map[string]bool, len(layers))
	for _, l := range layers {
		want[l] = true
	}
	seen := make(map[string]bool, len(layers))
	var caps []string
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %w", err)
		}
		name := path.Clean(hdr.Name)
		if !want[name] || seen[name] {
			continue
		}
		// Docker before 25 saved a layer that repeats one before it as a
		// link to that one: no Docker since does, nor any Podman.
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the layer %s is not a regular file, the one kind of layer this reads", name)
		}
		found, err := layerCapabilities(ctx, zstd, tr)
		if err != nil {
			return nil, fmt.Errorf("the layer %s: %w", name, err)
		}
		caps = append(caps, found...)
		seen[name] = true
	}
	for _, l := range layers {
		if !seen[l] {
			return nil, fmt.Errorf("the archive's manifest.json names the layer %q, which the archive does not hold", l)
		}
	}
	slices.Sort(caps)
	return slices.Compact(caps), nil
}

// fileCapabilityRecord ends the name of the PAX record in which a tar
// carries a file's security.capability extended attribute: SCHILY.xattr.,
// as BuildKit, Buildah and Go write it, or libarchive's LIBARCHIVE.xattr.
// with its value in base64.
const fileCapabilityRecord = ".xattr.security.capability"

// layerCapabilities returns the path of every file in the layer r that
// carries a file capability, in the layer's order. r is the layer as the
// archive holds it: a tar, or one compressed with gzip, as Docker's
// containerd store keeps a layer it built, or with zstd, as it keeps one
// pulled or loaded so, which zstd decompresses.
func layerCapabilities(ctx context.Context, zstd execx.StreamRunner, r io.Reader) (caps []string, err error) {
	layer, how, err := decompress.Reader(ctx, zstd, r)
	if err != nil {
		return nil, readingIt(how, err)
	}
	defer func() {
		// zstd's verdict on the whole layer, once it has run to its end,
		// which counts only when nothing else failed first
		if closeErr := layer.Close(); err == nil && closeErr != nil {
			caps, err = nil, readingIt(how, closeErr)
		}
	}()
	tr := tar.NewReader(layer)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return caps, nil
		}
		if err != nil {
			return nil, readingIt(how, err)
		}
		for key := range hdr.PAXRecords {
			if strings.HasSuffix(key, fileCapabilityRecord) {
				caps = append(caps, path.Clean("/"+hdr.Name))
				break
			}
		}
	}
}

// readingIt is err, which reading a layer gave, saying how the layer was
// read when it was decompressed.
func readingIt(how string, err error) error {
	if how == "" {
		return err
	}
	return fmt.Errorf("reading it %s: %w", how, err)
}

// Build builds containerfile, with its directory as the context and args
// as build arguments, into an image of a unique tag, which it returns, and
// has tb's cleanup remove the image.
//
// Podman builds in Docker's format: its default, OCI, has no place for a
// HEALTHCHECK, and drops the one the base image declares as well as any
// of the Containerfile's own. On Podman, a build shares the image store
// with other builds, in this process and others, and no image is removed
// while it runs, its cleanup's removal among them: see storeLock.
func (e Engine) Build(ctx context.Context, tb testing.TB, containerfile string, args map[string]string) (string, error) {
	tb.Helper()
	tag, _, err := e.build(ctx, tb, containerfile, args, false)
	return tag, err
}

// BuildOutput builds as [Engine.Build] does, with the same labels, tag,
// build arguments, cleanup and hold on Podman's store, but has the engine
// print each step's output, Docker's as plain text, and returns all it
// printed, stdout and stderr as one, in the order it printed them, beside
// the tag. A build that fails returns no tag, and its output beside an
// error naming its exit status, so a suite can check why it failed. A
// step the builder took from its cache prints nothing of its own.
func (e Engine) BuildOutput(ctx context.Context, tb testing.TB, containerfile string, args map[string]string) (tag string, out []byte, err error) {
	tb.Helper()
	return e.build(ctx, tb, containerfile, args, true)
}

// build is [Engine.Build], and with show set [Engine.BuildOutput].
func (e Engine) build(ctx context.Context, tb testing.TB, containerfile string, args map[string]string, show bool) (tag string, out []byte, err error) {
	tb.Helper()
	// Its own variable, which the cleanup reads, and not tag, which a
	// failure sets to ""
	ref := "localhost/" + uniqueName() + ":latest"
	argv := []string{"build", "-q"}
	switch {
	case show && e.name == "docker":
		argv = []string{"build", "--progress", "plain"}
	case show:
		argv = []string{"build"}
	}
	argv = slices.Concat(argv, e.labels(), []string{"-t", ref, "-f", containerfile})
	if e.name == "podman" {
		argv = append(argv, "--format", "docker")
	}
	for _, k := range slices.Sorted(maps.Keys(args)) {
		argv = append(argv, "--build-arg", k+"="+args[k])
	}
	argv = append(argv, filepath.Dir(containerfile))

	// Registered before the build, which may leave the tag behind although
	// it failed.
	// Its wait for the builds beside it has no deadline but theirs, and
	// the removal its own once it can run.
	tb.Cleanup(func() { e.removeImage(context.WithoutCancel(ctx), tb, ref) })
	release, err := e.hold(ctx, false)
	if err != nil {
		return "", nil, fmt.Errorf("%s build: waiting for an image's removal to end: %w", e.name, err)
	}
	defer release()
	if !show {
		res, runErr := e.run.RunStdin(ctx, nil, e.name, argv...)
		if runErr != nil {
			return "", nil, runErr
		}
		if res.Code != 0 {
			return "", nil, fmt.Errorf("%s %s: exit status %d: %s", e.name, strings.Join(argv, " "), res.Code, bytes.TrimSpace(res.Stderr))
		}
		return ref, nil, nil
	}
	var printed bytes.Buffer
	res, err := e.run.RunCombined(ctx, nil, &printed, e.name, argv...)
	if err != nil {
		return "", printed.Bytes(), err
	}
	if res.Code != 0 {
		return "", printed.Bytes(), fmt.Errorf("%s %s: exit status %d, as its output says", e.name, strings.Join(argv, " "), res.Code)
	}
	return ref, printed.Bytes(), nil
}

// ImageLabels returns the labels image carries, as its configuration
// holds them, on either engine: an empty map for an image with none. It
// pulls nothing: an image that is not here is an error.
func (e Engine) ImageLabels(ctx context.Context, image string) (map[string]string, error) {
	out, err := e.output(ctx, "image", "inspect", "--format", "{{json .Config.Labels}}", image)
	if err != nil {
		return nil, err
	}
	labels := map[string]string{}
	if err := json.Unmarshal(bytes.TrimSpace(out), &labels); err != nil {
		return nil, fmt.Errorf("%s image inspect %s printed labels that are not JSON: %w", e.name, image, err)
	}
	if labels == nil {
		// JSON's null, for an image with none
		labels = map[string]string{}
	}
	return labels, nil
}
