#!/usr/bin/env bash
# mayhem/build.sh — build eve's fuzz harnesses and its own TTS unit tests for the fuzzed modules.
# eve is header-only C++20: "building the project" means compiling its headers into each harness
# TU, so every harness is compiled with $SANITIZER_FLAGS $DEBUG_FLAGS and the library code is
# instrumented. Binaries: /mayhem/fuzz_<t> (libFuzzer) and /mayhem/fuzz_<t>-standalone.
# Unit tests (normal flags, no sanitizers): mayhem-build/tests/<name> (gitignored by upstream's
# `*build*/` rule), run by mayhem/test.sh. Idempotent; needs no network.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

# SIMD level is a compile-time choice in eve. SSE4.2 (x86-64-v2) is on every x86-64 fuzz host
# Mayhem uses; AVX2/AVX-512 are not guaranteed, and -march=native would bake in the build host's.
ARCH_FLAGS="-msse4.2"
CXXSTD="-std=c++20"
OUT="$SRC/mayhem-build"
mkdir -p "$OUT/obj" "$OUT/tests"

TARGETS="combinatorial algo memory math special core"

"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/obj/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"

build_harness() {
  local t="$1"
  local fuzz_cov=""
  # -fsanitize=fuzzer-no-link adds SanCov to the object; only when a libFuzzer engine is in use.
  [ -n "$LIB_FUZZING_ENGINE" ] && fuzz_cov="-fsanitize=fuzzer-no-link"
  "$CXX" $CXXSTD $ARCH_FLAGS -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $fuzz_cov -I"$SRC/include" \
    -c "$SRC/mayhem/harnesses/fuzz_$t.cpp" -o "$OUT/obj/fuzz_$t.o"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/obj/fuzz_$t.o" "$OUT/obj/lsan_off.o" \
    -lm -o "$SRC/fuzz_$t"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/obj/fuzz_$t.o" "$OUT/obj/standalone_main.o" "$OUT/obj/lsan_off.o" \
    -lm -o "$SRC/fuzz_$t-standalone"
}

# Upstream TTS unit tests covering every fuzzed module, built with normal (unsanitized) flags,
# one TU per binary (test/test.hpp supplies main(), so no CMake is needed). Whole directories for
# the modules fuzzed broadly, and, for core/math/algo, the test of each functor a harness calls.
# Upstream's full `ninja unit.exe` suite (762 TUs) is not built: measured in the base image it
# takes ~800 s of compile, a 32-minute cold image build and runs out of memory at -j6 under 12 GB.
# The rest of module/core (~237 TUs), module/math (~141), module/algo (~34) and the api tests
# other than api/compress (~64) are the cut.
TEST_DIRS="memory module/combinatorial module/bessel module/elliptic module/polynomial module/special api/compress"
CORE_FUNCS="abs add average bit_floor copysign countl_zero countr_zero dist div fdim fma frac gcd
  is_less max min minus mul next popcount rem rotl shl shr sub trunc"
MATH_FUNCS="acos acosh agd asin asinh atan atan2 atanh cbrt cos cosd cosh cospi cot csc exp exp10
  exp2 expm1 expmx2 expx2 gd hypot log log10 log1p log2 log_abs logspace_add pow pow_abs powm1
  radinpi rempio2 sec sigmoid sin sinc sincos sind sinh sinpi tan tanh tanpi"
ALGO_FUNCS="all_of any_of copy_if equal fill find find_if inclusive_scan max_element min_element
  mismatch none_of reduce remove_if reverse reverse_copy search set_intersection swap_ranges transform"
list_tests() {
  cd "$SRC/test/unit"
  find $TEST_DIRS -name '*.cpp'
  for f in $CORE_FUNCS; do ls module/core/$f.cpp module/core/${f}_*.cpp 2>/dev/null || true; done
  for f in $MATH_FUNCS; do ls module/math/$f.cpp 2>/dev/null || true; done
  for f in $ALGO_FUNCS; do find module/algo -name "${f}*.cpp"; done
}
TESTS=$(list_tests | LC_ALL=C sort -u)
[ -n "$TESTS" ] || { echo "build.sh: no unit tests found" >&2; exit 1; }
# Parallel test compiles are capped by memory (~3 GB per eve test TU at peak), from the cgroup's
# memory.max when set, else MemAvailable, and never above MAYHEM_JOBS.
mem_kb=$(awk '/MemAvailable/ {print $2}' /proc/meminfo)
if [ -r /sys/fs/cgroup/memory.max ] && [ "$(cat /sys/fs/cgroup/memory.max)" != max ]; then
  cg_kb=$(( $(cat /sys/fs/cgroup/memory.max) / 1024 ))
  [ "$cg_kb" -lt "$mem_kb" ] && mem_kb=$cg_kb
fi
TEST_JOBS=$(( mem_kb / (3 * 1024 * 1024) )); [ "$TEST_JOBS" -ge 1 ] || TEST_JOBS=1
[ "$TEST_JOBS" -le "$MAYHEM_JOBS" ] || TEST_JOBS=$MAYHEM_JOBS
build_test() {
  local rel="$1" name
  name=$(echo "${rel%.cpp}" | tr '/' '.')
  "$CXX" $CXXSTD $ARCH_FLAGS -O1 $COVERAGE_FLAGS -I"$SRC/include" -I"$SRC/test" \
    "$SRC/test/unit/$rel" -lm -o "$OUT/tests/$name"
}
# A stale binary from an earlier, different test list must not be run by test.sh.
rm -f "$OUT"/tests/*

pids=()
rc=0
# Harnesses first (six big ASan TUs), then the tests through a pool of TEST_JOBS compiles.
for t in $TARGETS; do build_harness "$t" & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || rc=1; done
running=0
for rel in $TESTS; do
  if [ "$running" -ge "$TEST_JOBS" ]; then wait -n || rc=1; running=$((running-1)); fi
  build_test "$rel" & running=$((running+1))
done
while [ "$running" -gt 0 ]; do wait -n || rc=1; running=$((running-1)); done
[ "$rc" -eq 0 ] || { echo "build.sh: a harness or test failed to build" >&2; exit 1; }
for t in $TARGETS; do test -x "$SRC/fuzz_$t" && test -x "$SRC/fuzz_$t-standalone"; done
echo "build.sh: built $(echo $TARGETS | wc -w) harnesses and $(echo $TESTS | wc -w) unit tests"
