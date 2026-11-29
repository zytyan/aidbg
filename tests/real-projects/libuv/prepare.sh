#!/usr/bin/env bash
set -euo pipefail
source_tree=$(realpath "${1:?pass the libuv v1.50.0 checkout}")
output=$(realpath -m "${2:?pass a new output directory}")
fixture_dir=$(cd "$(dirname "$0")" && pwd)
revision=8fb9cb919489a48880680a56efecff6a7dfb4504
[[ $(git -C "$source_tree" rev-parse HEAD) == "$revision" ]] || { echo "Expected libuv v1.50.0 ($revision)" >&2; exit 1; }
# Build from the pinned commit, independent of local changes to the checkout.
mkdir "$output"
mkdir "$output/author" "$output/author/source"
git -C "$source_tree" archive "$revision" | tar xf - -C "$output/author/source"
src="$output/author/source"
export DEBUGINFOD_URLS=
for profile in dwarf dynamic; do
  kit="$output/$profile"
  build="$output/author/build-$profile"
  mkdir "$kit"
  flags=(-O0 -fno-omit-frame-pointer -fasynchronous-unwind-tables)
  if [[ $profile == dwarf ]]; then flags+=(-g); else flags+=(-g0); fi
  cmake -S "$src" -B "$build" -DLIBUV_BUILD_TESTS=OFF -DLIBUV_BUILD_BENCH=OFF \
    "-DCMAKE_C_FLAGS=${flags[*]}" -DCMAKE_BUILD_TYPE= >"$output/author/cmake-$profile.log" 2>&1 || { cat "$output/author/cmake-$profile.log" >&2; exit 1; }
  cmake --build "$build" --target uv -j4 >"$output/author/build-$profile.log" 2>&1 || { cat "$output/author/build-$profile.log" >&2; exit 1; }
  cp -L "$build/libuv.so.1" "$kit/libuv.so.1"
  "${CC:-cc}" "${flags[@]}" -Wl,--build-id -I"$src/include" "$fixture_dir/driver.c" -L"$kit" \
    '-Wl,-rpath,$ORIGIN' -l:libuv.so.1 -o "$kit/service"
  if [[ $profile == dynamic ]]; then strip --strip-all "$kit/service" "$kit/libuv.so.1"; fi
  for file in "$kit/service" "$kit/libuv.so.1"; do
    sections=$(readelf -SW "$file")
    [[ $sections == *".dynsym "* && $sections == *".eh_frame "* ]] || { echo "Missing dynamic symbols or unwind data in $file" >&2; exit 1; }
    if [[ $profile == dynamic ]]; then
      if [[ $sections =~ \.(debug_|zdebug_|symtab|gnu_debuglink|gnu_debugaltlink) ]]; then echo "Unexpected debug sections in $file" >&2; exit 1; fi
    else
      [[ $sections == *".debug_info "* ]] || { echo "Missing DWARF in $file" >&2; exit 1; }
    fi
    readelf -n "$file" >>"$output/author/build-ids-$profile.log"
  done
  for mode in A B; do
    status=0
    timeout -k 1s 2s "$kit/service" "$mode" >"$output/author/$profile-$mode.log" 2>&1 || status=$?
    expected=0
    if [[ $mode == B ]]; then expected=124; fi
    if [[ $status != "$expected" ]] || ! grep -qx ready "$output/author/$profile-$mode.log"; then
      cat "$output/author/$profile-$mode.log" >&2
      echo "Unexpected $profile $mode status $status (expected $expected)" >&2
      exit 1
    fi
  done
  cp "$fixture_dir/task.txt" "$kit/task.txt"
done
