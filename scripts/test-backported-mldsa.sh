#!/bin/sh
# test-backported-mldsa.sh
#
# Runs the tests with the BackportedMLDSA trait, against a swift-crypto that has `_MLDSA87`.
#
# Released swift-crypto does not have it, so this sets a SwiftPM mirror for the length of the
# run and removes it afterwards. Nothing it changes is left behind: the mirror file is deleted,
# Package.resolved is put back, and the build goes to its own scratch directory so that the
# ordinary build in .build is not disturbed.
#
# The repository does not commit a mirror. A committed mirror would change what everyone who
# clones it resolves, and the default build must stay on released swift-crypto.
#
# Usage: scripts/test-backported-mldsa.sh [arguments for `swift test`]
#   SWIFTSIGNING_SWIFT_CRYPTO_MIRROR   the swift-crypto to resolve instead (default below)
set -eu

cd "$(dirname "$0")/.."

original="https://github.com/apple/swift-crypto.git"
mirror="${SWIFTSIGNING_SWIFT_CRYPTO_MIRROR:-https://github.com/jpurnell/swift-crypto.git}"
scratch=".build/backported-mldsa"
mirrors_file=".swiftpm/configuration/mirrors.json"

if [ -e "$mirrors_file" ]; then
  echo "test-backported-mldsa: $mirrors_file already exists." >&2
  echo "  This script sets and removes its own mirror and will not touch one it did not make." >&2
  exit 1
fi

mkdir -p "$scratch"
saved_resolved="$scratch/Package.resolved.saved"
cp Package.resolved "$saved_resolved"

restore() {
  rm -f "$mirrors_file"
  cp "$saved_resolved" Package.resolved
  rm -f "$saved_resolved"
}
trap restore EXIT
trap 'exit 130' INT TERM

swift package config set-mirror --original "$original" --mirror "$mirror"
# The pin in Package.resolved is a released version; move it to the newest the mirror offers.
swift package --scratch-path "$scratch" update swift-crypto

# The complete NIST and Wycheproof files are in the checkout; the tests run them when told where.
SWIFTSIGNING_VECTOR_DIRECTORY="$(pwd)/$scratch/checkouts/swift-crypto/Tests/CryptoExtrasVectors" \
  swift test --scratch-path "$scratch" --traits BackportedMLDSA "$@"
