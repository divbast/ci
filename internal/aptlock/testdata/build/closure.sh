#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

# The overlay script testdata/apt.toml names: its content is one of the
# runtimelibs stage's inputs. It never runs.
set -euo pipefail
echo "closure $*"
