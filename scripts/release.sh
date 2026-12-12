#!/usr/bin/env bash
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "Usage: $0 <version>  (e.g. 0.7.0)" >&2
  exit 1
fi

VERSION="$1"
TAG="v$VERSION"

# Sanity checks
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "ERROR: working tree is dirty — commit or stash first" >&2
  exit 1
fi

if [ "$(git branch --show-current)" != "main" ]; then
  echo "ERROR: must be on main branch" >&2
  exit 1
fi

git fetch -q origin main
if [ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]; then
  echo "ERROR: main differs from origin/main — pull first" >&2
  exit 1
fi

if git tag -l "$TAG" | grep -q .; then
  echo "ERROR: tag $TAG already exists" >&2
  exit 1
fi

# DNSSEC verdicts against public test zones; a FAIL stops the release here.
cargo build --release
rows=(tests/live-zones.txt)
[ -f docs/security/live-zones-gaps.txt ] && rows+=(docs/security/live-zones-gaps.txt)
tests/live-zones.sh "${rows[@]}"

CURRENT=$(grep '^version = ' Cargo.toml | head -1 | sed 's/version = "\(.*\)"/\1/')
echo "Bumping $CURRENT -> $VERSION"

# Bump version
sed -i.bak "s/^version = \"$CURRENT\"/version = \"$VERSION\"/" Cargo.toml
rm -f Cargo.toml.bak
cargo update --workspace

# Nix vendoring follows Cargo.lock directly (flake.nix cargoLock.lockFile,
# #292) — no cargoHash to refresh since the bump commits the updated lockfile.

# Commit, tag, push
git add Cargo.toml Cargo.lock
git commit -m "chore: bump version to $VERSION"
git tag "$TAG"
git push --atomic origin main "$TAG"

echo
echo "Released $TAG — GitHub Actions will build, publish to crates.io, and create the release."
