// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

package pins

import (
	"context"
	"fmt"
	"strings"

	"github.com/divbast/ci/internal/execx"
)

// UV runs uv on a project directory.
type UV struct {
	// Runner runs uv, with the environment uv is to see.
	Runner execx.Runner
	// Path is the uv to run: "uv" finds the one on PATH, mise's.
	Path string
}

// Lock runs uv lock in dir, which resolves pyproject.toml into uv.lock,
// keeping every version the uv.lock already there allows. A set uv cannot
// resolve fails with uv's own message.
func (u UV) Lock(ctx context.Context, dir string) error {
	return u.run(ctx, dir, "lock", "--quiet")
}

// Check runs uv lock --check --offline in dir: uv.lock must be what
// pyproject.toml resolves to, read from the recorded lock alone.
func (u UV) Check(ctx context.Context, dir string) error {
	return u.run(ctx, dir, "lock", "--check", "--offline", "--quiet")
}

// Export runs uv export in dir, from its uv.lock alone, with no network,
// and returns the requirements it writes, one name==version a line, with
// the marker uv gives it, and no hashes: what is installed, of the groups
// args name.
func (u UV) Export(ctx context.Context, dir string, args ...string) ([]byte, error) {
	return u.output(ctx, dir, append([]string{
		"export", "--frozen", "--offline", "--quiet", "--no-emit-project", "--no-hashes", "--no-annotate", "--no-header",
		"--format", "requirements.txt",
	}, args...)...)
}

func (u UV) run(ctx context.Context, dir string, args ...string) error {
	_, err := u.output(ctx, dir, args...)
	return err
}

// output runs uv with args on the project in dir, and returns what it
// writes to stdout. A uv that exits non-zero is an error holding what it
// wrote.
func (u UV) output(ctx context.Context, dir string, args ...string) ([]byte, error) {
	res, err := u.Runner.Run(ctx, u.Path, append([]string{"--directory", dir}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("uv %s: %w", strings.Join(args, " "), err)
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("uv %s: exit status %d\n%s", strings.Join(args, " "), res.Code, strings.TrimSpace(string(res.Stderr)+string(res.Stdout)))
	}
	return res.Stdout, nil
}
