#!/usr/bin/env bash
#
# mayhem/build.sh — build mcl's fuzz harnesses and its functional test suite.
#
# mcl is built in its PORTABLE configuration (no Xbyak JIT, no x86 bint asm, no LLVM-generated
# asm, no AVX-512 MSM): JIT/asm code is invisible to sanitizers and coverage, and the asm build
# needs python code generators at build time. The library sources the harnesses need are
# compiled straight from src/ (as upstream's own Makefile does into lib/libmcl*.a):
#   src/fp.cpp            Fp/Fr/Ec/pairing + the mclBn* C API (bn.h) + hash-to-curve
#   src/she_c384_256.cpp  SHE C API (she.h)
#   src/bbs.cpp           BBS signatures (bbs.h)
#   src/ecdsa_c.cpp       secp256k1 ECDSA C API (ecdsa.h)
# The ECDSA C API only works in upstream's 256-bit configuration (MCL_FP_BIT=256; its Makefile
# only builds/tests ecdsa_c with MCL_FP_BIT=256 -- with 384 its own ecdsa_c_test fails), so
# fp.cpp + ecdsa_c.cpp are compiled a second time with that configuration for fuzz_ecdsa.
# Objects go under build/ (gitignored upstream) so `git clean -ffdX` removes them.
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

PORTABLE="-DMCL_DONT_USE_XBYAK -DMCL_BINT_ASM=0 -DMCL_USE_LLVM=0 -DMCL_MSM=0"
MCL_DEFS="-DMCL_FP_BIT=384 -DMCL_FR_BIT=256 $PORTABLE"
MCL256_DEFS="-DMCL_FP_BIT=256 -DMCL_FR_BIT=256 $PORTABLE"
LIB_SRCS="fp she_c384_256 bbs"
HARNESSES="fuzz_deserialize fuzz_hash_to_curve fuzz_setstr fuzz_bbs fuzz_she fuzz_bn254 fuzz_vint fuzz_elgamal"

FUZZ_DIR=build/mayhem-fuzz
TEST_DIR=build/mayhem-test
mkdir -p "$FUZZ_DIR" "$TEST_DIR"

# Compile <src> to <obj> with <flags...>, in the background (collected by `wait_all`).
pids=()
bg() { "$@" & pids+=($!); if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait_all; fi; }
wait_all() { local p rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done; pids=(); [ "$rc" -eq 0 ]; }

# 1) The library itself, instrumented with the sanitizers (asserts stay active: no -DNDEBUG).
# -fsanitize=fuzzer-no-link: SanitizerCoverage on the library and harness objects (libFuzzer is
# linked in step 2), so the fuzzer sees edges in mcl itself.
FUZZ_BASE="-O1 -fsanitize=fuzzer-no-link $SANITIZER_FLAGS $DEBUG_FLAGS -Iinclude -Isrc -pthread"
FUZZ_CXXFLAGS="$FUZZ_BASE $MCL_DEFS"
# MCLSHE_WIN_SIZE (include/mcl/she.hpp, default 10) is the window of the tables sheInit()
# precomputes; 10 makes sheInit take ~11 s here (~29 s under libFuzzer), so fuzz_she barely ran.
# 4 only changes speed, not results (upstream's own wasm build uses 8). Test build keeps 10.
for s in $LIB_SRCS; do
  extra=""; [ "$s" = she_c384_256 ] && extra="-DMCLSHE_WIN_SIZE=4"
  bg $CXX $FUZZ_CXXFLAGS $extra -c "src/$s.cpp" -o "$FUZZ_DIR/$s.o"
done
for s in fp ecdsa_c; do
  bg $CXX $FUZZ_BASE $MCL256_DEFS -c "src/$s.cpp" -o "$FUZZ_DIR/${s}_256.o"
done
bg $CXX $FUZZ_BASE $MCL256_DEFS -c mayhem/harnesses/fuzz_ecdsa.cpp -o "$FUZZ_DIR/fuzz_ecdsa.o"
bg $CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$FUZZ_DIR/lsan_off.o"
bg $CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FUZZ_DIR/standalone_main.o"
for h in $HARNESSES; do
  bg $CXX $FUZZ_CXXFLAGS -c "mayhem/harnesses/$h.cpp" -o "$FUZZ_DIR/$h.o"
done
wait_all
FUZZ_LIB="$FUZZ_DIR/fp.o $FUZZ_DIR/she_c384_256.o $FUZZ_DIR/bbs.o $FUZZ_DIR/lsan_off.o"
FUZZ_LIB256="$FUZZ_DIR/fp_256.o $FUZZ_DIR/ecdsa_c_256.o $FUZZ_DIR/lsan_off.o"

# 2) Each harness twice: the libFuzzer binary and the run-once standalone reproducer.
for h in $HARNESSES; do
  bg $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FUZZ_DIR/$h.o" $FUZZ_LIB -pthread -o "$SRC/$h"
  bg $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$FUZZ_DIR/standalone_main.o" "$FUZZ_DIR/$h.o" $FUZZ_LIB -pthread -o "$SRC/$h-standalone"
done
bg $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FUZZ_DIR/fuzz_ecdsa.o" $FUZZ_LIB256 -pthread -o "$SRC/fuzz_ecdsa"
bg $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$FUZZ_DIR/standalone_main.o" "$FUZZ_DIR/fuzz_ecdsa.o" $FUZZ_LIB256 -pthread -o "$SRC/fuzz_ecdsa-standalone"
wait_all

# 3) Upstream's own unit tests (cybozu test framework): every program of upstream's TEST_SRC for
#    MCL_SUF=384_256 on x86-64 in its portable mode (what its CI runs as
#    `make test_ci DEBUG=1 MCL_USE_XBYAK=0 MCL_USE_LLVM=0`), plus ecdsa_c_test in upstream's 256-bit
#    configuration. Normal flags, no sanitizers, and no -DNDEBUG (as upstream's DEBUG=1 CI), so the
#    library's asserts stay active while the oracle runs. Linked as upstream links them: against the
#    mcl library object (plus the SHE / BBS object for their C API tests) and -lgmp -lgmpxx.
TEST_BASE="-O2 -Iinclude -Isrc -Itest -pthread $COVERAGE_FLAGS"
for s in $LIB_SRCS; do
  bg $CXX $TEST_BASE $MCL_DEFS -c "src/$s.cpp" -o "$TEST_DIR/$s.o"
done
for s in fp ecdsa_c; do
  bg $CXX $TEST_BASE $MCL256_DEFS -c "src/$s.cpp" -o "$TEST_DIR/${s}_256.o"
done
wait_all
while read -r t _; do
  case "$t" in
    ecdsa_c_test) bg $CXX $TEST_BASE $MCL256_DEFS "test/$t.cpp" "$TEST_DIR/fp_256.o" "$TEST_DIR/ecdsa_c_256.o" -lgmp -lgmpxx -o "$TEST_DIR/$t" ;;
    she_c384_256_test) bg $CXX $TEST_BASE $MCL_DEFS "test/$t.cpp" "$TEST_DIR/she_c384_256.o" "$TEST_DIR/fp.o" -lgmp -lgmpxx -o "$TEST_DIR/$t" ;;
    bbs_test) bg $CXX $TEST_BASE $MCL_DEFS "test/$t.cpp" "$TEST_DIR/bbs.o" "$TEST_DIR/fp.o" -lgmp -lgmpxx -o "$TEST_DIR/$t" ;;
    *) bg $CXX $TEST_BASE $MCL_DEFS "test/$t.cpp" "$TEST_DIR/fp.o" -lgmp -lgmpxx -o "$TEST_DIR/$t" ;;
  esac
done < mayhem/tests.txt
wait_all
echo "build.sh: done"
