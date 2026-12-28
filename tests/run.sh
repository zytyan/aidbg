#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 tests/test_benchmark.py

if [[ -n ${AIDBG_TEST_BIN_DIR:-} ]]; then
  binaries=$AIDBG_TEST_BIN_DIR
else
  profile=${AIDBG_TEST_PROFILE:-fast-release}
  case "$profile" in
    dev|debug) profile=dev; directory=debug ;;
    fast-release|release) directory=$profile ;;
    *) printf 'Unknown AIDBG_TEST_PROFILE %q. Use dev, fast-release or release.\n' "$profile" >&2; exit 2 ;;
  esac
  cargo build --locked --bins --profile "$profile"
  binaries="${CARGO_TARGET_DIR:-target}/${CARGO_BUILD_TARGET:+$CARGO_BUILD_TARGET/}$directory"
fi
fixtures=$(mktemp -d)
trap 'rm -rf -- "$fixtures"' EXIT

flags=(-Wall -Wextra -Werror -g -O0 -fno-omit-frame-pointer -pthread)
"${CC:-gcc}" "${flags[@]}" -gdwarf-4 tests/session_fixture.c tests/session_connections.c -ldl -o "$fixtures/gcc-fixture"
"${CC:-gcc}" -Wall -Wextra -Werror -pthread -gdwarf-4 -O1 -fomit-frame-pointer \
  -fasynchronous-unwind-tables -rdynamic tests/session_fixture.c -ldl -o "$fixtures/stripped-fixture"
objcopy --only-keep-debug "$fixtures/stripped-fixture" "$fixtures/manual.debug"
strip --strip-all "$fixtures/stripped-fixture"
"${CC:-gcc}" -O0 -g -shared -fPIC tests/session_link.c -o "$fixtures/session-test.so"
targets=("$fixtures/gcc-fixture")
cpp_targets=(--cpp-types "$fixtures/libstdcxx-fixture")
# Exercise ELF layouts where immutable type names share an RX segment with code.
"${CXX:-g++}" -std=c++17 -g -O0 -Wl,-z,noseparate-code tests/session_stdlib.cc -o "$fixtures/libstdcxx-fixture"
if command -v clang++ >/dev/null && clang++ -std=c++17 -stdlib=libc++ -E -x c++ -include vector /dev/null >/dev/null 2>&1; then
  clang++ -std=c++17 -stdlib=libc++ -g -O0 tests/session_stdlib.cc -o "$fixtures/libcxx-fixture"
  cpp_targets+=(--cpp-types "$fixtures/libcxx-fixture")
fi
make -C tests/debug-cases OUT="$fixtures/cases" "$fixtures/cases"/{D02,D04,D05,D06,D08,D09,D10}
if command -v clang >/dev/null; then
  # Exercise both orders of the full definition and its forward declaration.
  clang "${flags[@]}" -gdwarf-5 tests/session_connections.c tests/session_fixture.c -ldl -o "$fixtures/clang-fixture"
  targets+=("$fixtures/clang-fixture")
fi
if [[ $# == 0 || ${1:-} == --lease ]]; then
  "${CXX:-g++}" -Wall -Wextra -Werror -std=c++17 -g -O1 -pthread -fno-omit-frame-pointer \
    -Wl,--export-dynamic tests/extended_c.cc -o "$fixtures/extended-c"
  checks=(--gdb)
  if command -v strace >/dev/null; then checks+=(--trace); fi
  python3 tests/extended_c.py "$binaries" "$fixtures/extended-c" "${checks[@]}"
  "${CC:-gcc}" "${flags[@]}" -gdwarf-4 tests/inferior.c -o "$fixtures/inferior"
  python3 tests/inferior.py "$binaries" "$fixtures/inferior"
  python3 tests/source_step.py "$binaries"
  python3 tests/async_timing.py "$binaries" "$fixtures/gcc-fixture"
  python3 tests/audit.py "$binaries" "$fixtures/gcc-fixture"
  python3 tests/extended_c_bench.py "$binaries" "$fixtures/extended-c" "$fixtures/times.jsonl" --rounds 1 --arrays 2 --hits 4 --paired
  AIDBG_TEST_BIN_DIR="$binaries" python3 tests/web.py
fi
python3 tests/session.py "$binaries/aidbg" "$binaries/aidbg-server" \
  "${targets[@]}" "${cpp_targets[@]}" --cases "$fixtures/cases" --library "$fixtures/session-test.so" \
  --stripped "$fixtures/stripped-fixture" --debug-image "$fixtures/manual.debug" "$@"

if [[ ${AIDBG_TEST_EXPRESSIONS:-0} == 1 ]]; then
  AIDBG_BIN="$binaries" python3 crates/aidbg-expr/cases/differential.py
fi
