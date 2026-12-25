#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Exercises the end-user install path: install.sh against a fixture built from
# target/release/murk (the release binary, as users install it), then a real
# init/add/get roundtrip with the installed binary. Everything it writes goes
# under RUNNER_TEMP, with HOME pointed there too, so it never touches the real
# HOME. Run `cargo build --release` first.
# Run from the repository root: RUNNER_TEMP=$(mktemp -d) bash scripts/install-smoke.sh
set -euo pipefail

tmp=${RUNNER_TEMP:?set RUNNER_TEMP to a scratch directory}
# Ask rustc before HOME moves: rustup finds its toolchains through HOME.
target=$(rustc -vV | sed -n 's/^host: //p')
export HOME="$tmp/home"
mkdir -p "$HOME"
# A key or setting from the caller's shell must not reach the fresh install.
unset "${!MURK_@}"
tag=v0.0.0-smoke
archive="murk-${tag}-${target}.tar.gz"

# Build a fixture shaped like a real GitHub release: a tarball holding
# the murk binary, plus a matching SHA256SUMS.
rel="$tmp/release"
mkdir -p "$rel" "$tmp/stage"
cp target/release/murk "$tmp/stage/murk"
tar czf "$rel/$archive" -C "$tmp/stage" murk
if command -v sha256sum >/dev/null; then
  ( cd "$rel" && sha256sum "$archive" > SHA256SUMS )
else
  ( cd "$rel" && shasum -a 256 "$archive" > SHA256SUMS )
fi

# Install through install.sh as a fresh user would, pointed at the
# fixture instead of github.com. install.sh refuses plain http, so
# the fixture is read over file://.
bindir="$tmp/bin"
mkdir -p "$bindir"
MURK_TAG="$tag" \
MURK_BASE_URL="file://$rel" \
MURK_SKIP_ATTESTATION=1 \
MURK_INSTALL_DIR="$bindir" \
  sh install.sh

# The installed binary must start and complete an encrypt/decrypt
# roundtrip in a clean temp directory with the isolated HOME.
export PATH="$bindir:$PATH"
murk --version
vault="$tmp/vault"
mkdir -p "$vault"
cd "$vault"
printf 'smoke-user\n' | murk init
# shellcheck disable=SC1091 # murk init writes it
. ./.env
printf 'hunter2\n' | murk add SMOKE_KEY
got=$(murk get SMOKE_KEY)
test "$got" = "hunter2"
echo "install smoke passed: install.sh + init/add/get roundtrip"
