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

# RUN upstream's Boost.Test suite (src/test/*.cpp, built by build.sh as /mayhem/test_blocknet with the project's
# normal flags, no sanitizers). Boost writes a detailed XML report; the root <TestSuite> carries the counts.
#   - util_tests/test_LockDirectory is excluded: it forks a child that SIGSEGVs at exit in this build
#     (waitpid status 139, util_tests.cpp:1197), unrelated to the code under test; reported as skipped.
#   - LC_ALL=C.UTF-8: fs_tests/fsbridge_fstream needs a UTF-8 locale for boost::filesystem path conversion.
# Nothing in the suite needs the network. A neutered binary writes no report, so the run fails.
BIN=/mayhem/test_blocknet
[ -x "$BIN" ] || { echo "missing $BIN (build.sh bug)" >&2; emit_ctrf "boost-test" 0 1 0; exit 1; }
rep=$(mktemp -d)/report.xml
export LC_ALL=C.UTF-8
(cd "$SRC/mayhem/build-tests/src" && "$BIN" --run_test='!util_tests/test_LockDirectory' --log_level=error \
   --report_level=detailed --report_format=XML --report_sink="$rep" --color_output=no)
rc=$?
root=$(grep -o -m1 '<TestSuite name="Bitcoin Test Suite"[^>]*>' "$rep" 2>/dev/null || true)
field() { printf '%s' "$root" | grep -o " $1=\"[0-9]*\"" | grep -o '[0-9]*'; }
if [ -z "$root" ]; then echo "no Boost report produced" >&2; emit_ctrf "boost-test" 0 1 0; exit 1; fi
passed=$(( $(field test_cases_passed) + $(field test_cases_passed_with_warnings) ))
failed=$(( $(field test_cases_failed) + $(field test_cases_aborted) + $(field test_cases_timed_out) ))
skipped=$(field test_cases_skipped)
# the suite has ~300 cases: far fewer passing means the binary did not really run it
if [ "$rc" -ne 0 ] || [ "$passed" -lt 250 ]; then failed=$(( failed + 1 )); fi
emit_ctrf "boost-test" "$passed" "$failed" "$skipped"
