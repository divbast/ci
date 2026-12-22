#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

# Log $1, docker or podman, in to dhi.io as DHI_USERNAME with DHI_TOKEN, up
# to 3 times, since dhi.io now and then fails for a moment. The token goes in
# on stdin, never on the command line.
set -euo pipefail

: "${DHI_USERNAME:?}" "${DHI_TOKEN:?}"
engine=$1
for attempt in 1 2 3; do
	if printf '%s' "${DHI_TOKEN}" | "${engine}" login dhi.io --username "${DHI_USERNAME}" --password-stdin; then
		exit 0
	fi
	echo "dhi.io login attempt ${attempt} of 3 failed" >&2
	[[ ${attempt} -eq 3 ]] || sleep 5
done
exit 1
