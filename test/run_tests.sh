#!/bin/sh
# Run the tests that do not need Windows: the buffer parsers and the YARA
# rules. The behavioural test (test/sim_crossview.c) needs an elevated
# Windows x64 guest and is not run from here.
set -e

cd "$(dirname "$0")/.."

echo "== parser tests (sanitizers on) =="
CC=${CC:-cc}
$CC -std=c99 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
    -g -o /tmp/vmhide_parse_test test/parse_test.c
/tmp/vmhide_parse_test
rm -f /tmp/vmhide_parse_test

echo
echo "== YARA sample corpus =="
${PYTHON:-python3} test/make_yara_samples.py

echo
echo "Not run here (needs an elevated Windows x64 guest):"
echo "  test/sim_crossview.c   positive control for the cross-view checks"
echo "  vmhide_detect.c        the detector itself"
