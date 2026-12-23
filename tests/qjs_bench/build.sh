#!/usr/bin/env bash
# Build a clean revision without switching or editing either worktree.
set -euo pipefail
features=()
case "${3:-default}" in
    default|compact) ;;
    wide) features=(--features aidbg-expr/wide-bytecode) ;;
    *) echo "expected optional third argument compact or wide" >&2; exit 2 ;;
esac
here=$(cd "$(dirname "$0")" && pwd)
rev=$(git rev-parse --verify "${1:?expected commit}^{commit}")
out=$(realpath -m "${2:?expected new output directory}")
mkdir -p "$(dirname "$out")"
mkdir "$out"
echo "$rev" > "$out/revision"
echo "${3:-default}" > "$out/encoding"
mkdir "$out/src"
git -C "$here" archive "$rev" | tar -x -C "$out/src"
cd "$out/src"
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_TARGET_DIR="$out/target"
export AIDBG_BENCH_OUT="$out"
target=x86_64-unknown-linux-musl
{ rustc -Vv; zig version; } > "$out/toolchain"
gcc -O2 -ftls-model=initial-exec -fPIC -c "$here/counter.c" -o "$out/counter.o"
for sym in malloc calloc realloc free posix_memalign; do
    echo "$sym __wrap_$sym"
done > "$out/rename"
cargo rustc --locked --release --target "$target" -p aidbg-server --bin aidbg-server "${features[@]}" -- -C linker-flavor=gcc -C linker="$here/link.sh"
cp "$out/target/$target/release/aidbg-server" "$out/"
cargo build --locked --release --target "$target" -p aidbg-client --bin aidbg
cp "$out/target/$target/release/aidbg" "$out/"
test -x "$out/aidbg-server-alloc"
