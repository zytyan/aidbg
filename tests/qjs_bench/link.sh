#!/usr/bin/env bash
# Link the timing binary unchanged. Relink the same LTO object and native
# QuickJS archive with the allocator references redirected for counting.
set -euo pipefail
out=${AIDBG_BENCH_OUT:?}
cc=build/x86_64-musl-cc
"$cc" "$@"
args=("$@")
objects=0
for i in "${!args[@]}"; do
    arg=${args[i]}
    case "$arg" in
        *.rcgu.o)
            objcopy --redefine-syms="$out/rename" "$arg" "$out/unit-$i.o"
            args[i]="$out/unit-$i.o"
            objects=$((objects + 1)) ;;
        */librquickjs_sys-*.rlib)
            # Rust code in this crate is already in the LTO object.
            args[i]="$out/quickjs-alloc.a"
            replaced=yes ;;
        */out)
            path=${arg#-L}
            if [[ -f "$path/libquickjs.a" ]]; then
                objcopy --redefine-syms="$out/rename" "$path/libquickjs.a" "$out/quickjs-alloc.a"
            fi ;;
        -o) args[i+1]="$out/aidbg-server-alloc" ;;
    esac
done
[[ $objects -gt 0 && ${replaced:-} == yes && -s "$out/quickjs-alloc.a" ]]
"$cc" "${args[@]}" "$out/counter.o"
