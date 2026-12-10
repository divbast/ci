// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

module github.com/divbast/ci

go 1.27.4

// internal/aptlock reads apt.toml, which people and Renovate edit, and
// must refuse a key it does not know; the standard library has no TOML
// reader. Only internal packages import it, never harness or contract, so
// callers that build those through replace => ./.ci need no go.sum entry.
require github.com/BurntSushi/toml v1.6.0
