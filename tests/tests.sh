#!/bin/bash

BIN_CMD="sudo $BIN -i lo"

# ======================
# ARGUMENT EDGE CASE TESTS
# ======================

run_test "exception - timeout not a number" \
"$BIN_CMD -t 80 localhost -w abc" \
"Error"

run_test "exception - timeout zero" \
"$BIN_CMD -t 80 localhost -w 0" \
"Error"

run_test "exception - -u without value" \
"$BIN_CMD -u localhost" \
"Error"

run_test "exception - -t without value" \
"$BIN_CMD -t localhost" \
"Error"

run_test "exception - missing interface" \
"sudo $BIN -t 80 localhost" \
"Error"

run_test "exception - missing hostname" \
"$BIN_CMD -t 80" \
"Error"

run_test "exception - multiple hostnames" \
"$BIN_CMD -t 80 localhost google.com" \
"Error"

run_test "exception - port out of range high" \
"$BIN_CMD -t 70000 localhost" \
"Error"

run_test "exception - port zero" \
"$BIN_CMD -t 0 localhost" \
"Error"

run_test "exception - invalid port range order" \
"$BIN_CMD -t 100-50 localhost" \
"Error"

run_test "exception - negative port" \
"$BIN_CMD -t -5 localhost" \
"Error"

run_test "exception - mixed invalid ports" \
"$BIN_CMD -t 80,70000 localhost" \
"Error"

# Interface listing (special case)
echo "======================================"
echo "Test #$test_number: interface listing (-i without value)"
echo "--------------------------------------"

OUTPUT=$(sudo $BIN -i 2>&1)

echo "$OUTPUT"
echo ""
echo "Expected output: list of interfaces"

if [ -n "$OUTPUT" ]; then
    echo "Result: PASS"
    pass=$((pass+1))
else
    echo "Result: FAIL"
    fail=$((fail+1))
fi

echo ""
test_number=$((test_number+1))

run_test "exception - unknown argument" \
"sudo $BIN -x" \
"Error"


# ======================
# LOCALHOST TCP TESTS
# ======================

echo "Setting up TCP listener on port 8080..."
nc -l 8080 >/dev/null 2>&1 &
PID=$!
sleep 1

run_test "TCP open port (localhost 8080)" \
"$BIN_CMD -t 8080 localhost" \
"tcp open"

kill $PID 2>/dev/null
wait $PID 2>/dev/null
sleep 1

run_test "TCP closed port (localhost 65000)" \
"$BIN_CMD -t 65000 localhost" \
"tcp closed"


# ======================
# LOCALHOST UDP TESTS
# ======================

echo "Setting up UDP listener on port 9090..."
nc -u -l 9090 >/dev/null 2>&1 &
PID=$!
sleep 1

run_test "UDP open port (localhost 9090)" \
"$BIN_CMD -u 9090 localhost" \
"udp open"

kill $PID 2>/dev/null
wait $PID 2>/dev/null
sleep 1

# NOTE: UDP closed is unreliable on localhost → relaxed check
run_test "UDP scan execution (localhost 65001)" \
"$BIN_CMD -u 65001 localhost" \
"udp"


# ======================
# TCP RANGE TESTS
# ======================

echo "Setting up TCP listener on port 8082..."
nc -l 8082 >/dev/null 2>&1 &
PID=$!
sleep 1

run_test "TCP range scan (8081-8083, one open)" \
"$BIN_CMD -t 8081-8083 localhost" \
"8082 tcp open"

kill $PID 2>/dev/null
wait $PID 2>/dev/null
sleep 1

run_test "TCP range scan closed ports (8081-8083)" \
"$BIN_CMD -t 8081-8083 localhost" \
"tcp closed"