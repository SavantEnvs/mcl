#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Run upstream's own cybozu unit tests (built by build.sh into build/mayhem-test with normal
# flags). Each binary ends with a summary line
#   ctest:name=<bin>, module=<M>, total=<T>, ok=<P>, ng=<F>, exception=<E>
# counting the CYBOZU_TEST_* known-answer assertions; those become the CTRF counts. A binary that
# is missing, exits non-zero or prints no summary counts as one failure.
# mayhem/tests.txt: one program per line, optionally followed by the base its summary counts are
# printed in. modp_test and low_func_test leave std::cout in std::hex (test/low_func_test.cpp:78,
# test/modp_test.cpp:376), so their counts are hexadecimal.
TEST_DIR="$SRC/build/mayhem-test"
passed=0; failed=0
while read -r t base; do
  [ -n "$t" ] || continue
  base=${base:-10}
  bin="$TEST_DIR/$t"
  if [ ! -x "$bin" ]; then echo "test.sh: missing $bin (build.sh should have built it)" >&2; failed=$((failed+1)); continue; fi
  out=$("$bin" 2>&1 </dev/null); rc=$?
  line=$(printf '%s\n' "$out" | grep -a '^ctest:name=' | tail -1)
  echo "$t: rc=$rc ${line:-<no summary>}"
  if [ "$rc" -ne 0 ] || [ -z "$line" ]; then
    printf '%s\n' "$out" | grep -a 'ctest:' | tail -20
    failed=$((failed+1))
  fi
  if [ -n "$line" ]; then
    ok=$(printf '%s' "$line" | sed -n 's/.*ok=\([0-9a-f]*\).*/\1/p')
    ng=$(printf '%s' "$line" | sed -n 's/.*ng=\([0-9a-f]*\).*/\1/p')
    ex=$(printf '%s' "$line" | sed -n 's/.*exception=\([0-9a-f]*\).*/\1/p')
    digits='^[0-9]+$'; [ "$base" = 16 ] && digits='^[0-9a-f]+$'
    if ! [[ "$ok" =~ $digits && "$ng" =~ $digits && "$ex" =~ $digits ]]; then
      echo "test.sh: $t: unparsable counts (base $base): $line" >&2; failed=$((failed+1)); continue
    fi
    passed=$((passed + $base#${ok:-0})); failed=$((failed + $base#${ng:-0} + $base#${ex:-0}))
  fi
done < "$SRC/mayhem/tests.txt"
emit_ctrf "cybozu-test" "$passed" "$failed" 0
