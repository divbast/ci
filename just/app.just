# SPDX-License-Identifier: BSD-2-Clause
# SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

# Build, test and scan recipes every divbast app repository shares, beside
# common.just, which it needs: an app imports both from its checkout of
# divbast/ci, and defines what these recipes act on.
#
#   set shell := ["mise", "exec", "--", "bash", "-euo", "pipefail", "-c"]
#
#   ENGINE := env_var_or_default("ENGINE", "docker")
#   IMAGE := "localhost/librespeed:dev"
#   ARCHIVE := env_var_or_default("ARCHIVE", "/tmp/librespeed-image.tar")
#   PUBLISHED := env_var_or_default("PUBLISHED", "ghcr.io/divbast/librespeed:latest")
#
#   import? '.ci/just/common.just'
#   import? '.ci/just/app.just'
#
# ENGINE is docker or podman. IMAGE is the local tag the build writes and
# the acceptance suite runs; written as a plain value, as above, it takes
# nothing from the environment, so `just IMAGE=<image> acceptance` tests
# another image. ARCHIVE is where archive writes the image and scan reads
# it, and PUBLISHED is the image scan compares it with. As with
# common.just, the app runs these from a recipe's body, never as a
# dependency.

# What scan unpacks the archive into, and writes beside it
LAYOUT := ARCHIVE + ".layout"
REPORT := ARCHIVE + ".report.json"
SARIF := ARCHIVE + ".sarif"
BASELINE := ARCHIVE + ".published.json"

# Podman builds in Docker's format, as the harness's Build does: Podman's
# default, OCI, has no place for a HEALTHCHECK, and drops the image's.
# Every build is given ci's checkout as the named build context
# divbast-ci, from which a stage copies share/apt-lock/apt-locked; a
# Containerfile that copies nothing from it builds as before.

# Build the image. CI first verifies the images the Containerfile builds from; this does not
build:
    {{ ENGINE }} build {{ if ENGINE == "podman" { "--format docker " } else { "" } }}--build-context divbast-ci={{ ci_dir }} -t {{ IMAGE }} -f Containerfile .

# Run the acceptance suite against the image. go test exits 0 when every
# test skipped, so its events go through divbast-testcount, which prints
# every test's output and a count, and fails unless every package passed a
# test and none failed or skipped. It sees only what go test printed, so a
# go test killed between packages leaves a stream that passes: pipefail,
# set here whatever the caller's shell sets, keeps go test's exit status.
# ci-tools runs first every time, as for scan, so the tool is the one this
# checkout of ci builds and never one an older checkout left in .ci/bin.
# Where test/ is a module of its own, the suite runs from it.
acceptance: ci-tools
    set -o pipefail; ENGINE={{ ENGINE }} IMAGE={{ IMAGE }} go {{ if path_exists(justfile_directory() / "test/go.mod") == "true" { "-C test test -json -count=1 -timeout 90m ./acceptance/..." } else { "test -json -count=1 -timeout 90m ./test/acceptance/..." } }} | {{ ci_dir }}/bin/divbast-testcount

# Build the image, then run the acceptance suite against it
test: build acceptance

# Write the image to ARCHIVE as an OCI archive
archive:
    {{ ENGINE }} image save {{ if ENGINE == "podman" { "--format oci-archive " } else { "" } }}-o {{ ARCHIVE }} {{ IMAGE }}

# An app that argues a finding unreachable does so in an OpenVEX document
# at its root, openvex.json, which scan passes to both of Trivy's scans
# when it is there. trivy refuses a --vex file that is missing, so with no
# such file there is no -vex at all. scan also passes the Containerfile,
# so that both scans apply Docker's signed VEX document for the final
# stage's base, when it is a dhi.io image, fetched and then verified with
# cosign from the app's mise.toml; on any other base, nothing is fetched.

# Fail on a HIGH or CRITICAL vulnerability the published image does not have
scan: ci-tools
    rm -rf {{ LAYOUT }} && mkdir {{ LAYOUT }} && tar xf {{ ARCHIVE }} -C {{ LAYOUT }}
    {{ ci_dir }}/bin/divbast-scan -layout {{ LAYOUT }} -report {{ REPORT }} -published {{ PUBLISHED }} \
        -baseline {{ BASELINE }} -sarif {{ SARIF }} -containerfile Containerfile{{ if path_exists(justfile_directory() / "openvex.json") == "true" { " -vex openvex.json" } else { "" } }}

# The template keeps a Python layer's apt.toml in layers/python, beside
# an app's at the root: divbast-apt-lock -check, offline, fails unless
# each apt.lock.json is in its generator's layout and was written for the
# apt.toml beside it, and the Containerfile beside it pins the images it
# pins. ci-tools runs first, as for scan. divbast-pins -check, which
# needs the network, then fails unless the locks, the Containerfile's
# generated ARGs and the licence files are what python/sources.toml, at
# the root or in layers/python, would have them. divbast-generated-check then
# fails on a value a Renovate post-upgrade command should have written
# and did not, as renovate.json says: an ARG its customManager empties,
# still empty, or a generated file with nothing past its header.

# hadolint and BuildKit's own checks over the Containerfile, each apt.lock.json against its apt.toml, each python/sources.toml's generated files, then the generated values
app-lint: ci-tools
    hadolint Containerfile
    docker build --check --build-context divbast-ci={{ ci_dir }} -f Containerfile .
    for d in . layers/python; do if [[ -e "${d}/apt.toml" ]]; then '{{ ci_dir }}/bin/divbast-apt-lock' -C "${d}" -check; fi; done
    for d in . layers/python; do if [[ -e "${d}/python/sources.toml" ]]; then '{{ ci_dir }}/bin/divbast-pins' -C "${d}" -check; fi; done
    '{{ ci_dir }}/bin/divbast-generated-check'
