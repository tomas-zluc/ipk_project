#!/bin/bash

BIN=./ipk-L4-scan

pass=0
fail=0
test_number=1

run_test() {
    NAME="$1"
    CMD="$2"
    EXPECT="$3"

    echo "======================================"
    echo "Test #$test_number: $NAME"
    echo "--------------------------------------"

    OUTPUT=$(eval $CMD 2>&1)

    echo "$OUTPUT"
    echo ""
    echo "Expected output: $EXPECT"

    if echo "$OUTPUT" | grep -q "$EXPECT"; then
        echo "Result: PASS"
        pass=$((pass+1))
    else
        echo "Result: FAIL"
        fail=$((fail+1))
    fi
    test_number=$((test_number+1))
    echo ""
}

# Load actual tests
source tests/tests.sh

# Final summary
echo "======================================"
echo "FINAL EVALUATION"
echo "--------------------------------------"

total=$((pass + fail))

echo "Passed: $pass"
echo "Failed: $fail"

if [ $total -gt 0 ]; then
    percent=$((pass * 100 / total))
else
    percent=0
fi

echo "Overall: $percent% success"

# Keep exit behavior (important for automation)
if [ $fail -eq 0 ]; then
    exit 0
else
    exit 1
fi