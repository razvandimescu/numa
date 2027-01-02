#!/usr/bin/env bash
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "Usage: $0 <version>  (e.g. 0.7.0)" >&2
  exit 1
fi

VERSION="$1"
TAG="v$VERSION"

# Sanity checks
for tool in gh komac; do
  command -v "$tool" >/dev/null || { echo "ERROR: $tool not found (brew install $tool)" >&2; exit 1; }
done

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

ZIP=numa-windows-x86_64.zip
URL="https://github.com/razvandimescu/numa/releases/download/$TAG/$ZIP"
NOTES="docs/drafts/release-$VERSION.md"
echo "Waiting up to 20 min for $ZIP, then submitting $TAG to WinGet..."
for _ in $(seq 40); do
  gh release view "$TAG" --json assets,isDraft --jq 'select(.isDraft | not) | .assets[] | select(.state == "uploaded") | .name' 2>/dev/null | grep -x "$ZIP" >/dev/null && break
  sleep 30
done
# WinGet copies the release text, so it has to be final before the submission.
if [ -f "$NOTES" ]; then
  gh release edit "$TAG" --notes-file "$NOTES" || echo "Release notes not updated from $NOTES" >&2
fi
WINGET=(komac update RazvanDimescu.Numa --version "$VERSION" --urls "$URL" --submit)
GITHUB_TOKEN=$(gh auth token) "${WINGET[@]}" \
  || echo "WinGet submission failed. Retry: GITHUB_TOKEN=\$(gh auth token) ${WINGET[*]}" >&2
