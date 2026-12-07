#!/usr/bin/env bash
# Build Wiqa's Rust engine at the pinned commit and put the library in wiqa/_native.
# Used by CI for the tests and for each platform's wheel; also works on a developer machine with Rust.
#   bash scripts/build_engine.sh                        # this machine's platform
#   bash scripts/build_engine.sh x86_64-apple-darwin    # another Rust target (cross build)
set -euo pipefail

# the wiqa-engine commit this release of wiqa uses (https://github.com/wiqa-dev/wiqa-engine)
ENGINE_REF="${ENGINE_REF:-477e77f435801e8fe7f01b2c1ffe44160bab0bb7}"
TARGET="${1:-}"

root="$(cd "$(dirname "$0")/.." && pwd)"
src="$root/.engine"
if [ ! -d "$src/.git" ]; then
  git clone --quiet https://github.com/wiqa-dev/wiqa-engine "$src"
fi
git -C "$src" fetch --quiet origin
git -C "$src" -c advice.detachedHead=false checkout --quiet "$ENGINE_REF"

if [ -n "$TARGET" ]; then
  cargo build --release --manifest-path "$src/Cargo.toml" --target "$TARGET"
  out="$src/target/$TARGET/release"
else
  cargo build --release --manifest-path "$src/Cargo.toml"
  out="$src/target/release"
fi

dest="$root/wiqa/_native"
mkdir -p "$dest"
for name in wiqa_engine.dll libwiqa_engine.so libwiqa_engine.dylib; do
  if [ -f "$dest/$name" ]; then rm "$dest/$name"; fi
done
copied=0
for name in wiqa_engine.dll libwiqa_engine.so libwiqa_engine.dylib; do
  if [ -f "$out/$name" ]; then
    cp "$out/$name" "$dest/"
    echo "engine: $dest/$name"
    copied=1
  fi
done
[ "$copied" = 1 ] || { echo "engine: no library found in $out" >&2; exit 1; }
