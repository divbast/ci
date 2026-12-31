# SPDX-License-Identifier: BSD-2-Clause
# SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

set shell := ["mise", "exec", "--", "bash", "-euo", "pipefail", "-c"]
set allow-duplicate-variables

# ci is its own checkout. This definition overrides common.just's ".ci"
ci_dir := "."

import 'just/common.just'

# Tool versions live in mise.toml

default:
    @just --list

# Install the pinned toolchain, and PHPStan from composer.lock
setup:
    #!/usr/bin/env bash
    # Not through the mise exec shell: this is what installs what it runs
    set -euo pipefail
    mise install
    composer install

# Dependencies only because common.just is always here. A repository
# importing it from .ci calls these from a recipe's body instead.

# Every lint gate
lint: actions-check workflow-audit actionlint shell-lint snippet-lint python-lint go-lint reuse-lint containerfile-lint
    # PHP and Composer come from the host, or setup-php in CI: mise's PHP
    # backend compiles PHP from source
    vendor/bin/phpstan analyse --no-progress

# ShellCheck and shfmt over the snippets callers' Containerfiles copy from
# share/, which shell-lint, taking only *.sh, does not see
snippet-lint:
    shellcheck --rcfile .shellcheckrc share/apt-lock/apt-locked share/closure/prune share/closure/libcheck
    shfmt -d share/apt-lock/apt-locked share/closure/prune share/closure/libcheck

# The build-time checks in share/pins that callers' Containerfiles copy,
# formatted as ruff format leaves them, under every ruff rule but the few
# ruff.toml lifts, and type-checked by ty, with no cache written to the
# checkout
python-lint:
    ruff format --no-cache --check share/pins && ruff check --no-cache share/pins && ty check share/pins

# hadolint over every Containerfile here: the contract suite's fixture and
# mutants, which its tests build
containerfile-lint:
    git ls-files -z '*Containerfile' | xargs -0 -r hadolint

test: go-test

# Every gate. Run before committing
ci: lint test
