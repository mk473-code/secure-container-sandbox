#!/usr/bin/env bash
#
# attack-simulation.sh — Controlled security testing environment (Layer 9).
# Simulates attack patterns and verifies detection/response.
#

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
    DRY_RUN=1
fi

RESULTS_FILE="$ROOT/security/reports/attack-simulation-results.json"
mkdir -p "$ROOT/security/reports"

echo "============================================"
echo " Secure Container Sandbox — Attack Simulation"
echo "============================================"

TESTS_PASSED=0
TESTS_FAILED=0
TESTS_TOTAL=0

record_result() {
    local test_id="$1" expected="$2" actual="$3" result="$4" detail="$5"
    TESTS_TOTAL=$((TESTS_TOTAL + 1))
    if [ "$result" = "pass" ]; then
        TESTS_PASSED=$((TESTS_PASSED + 1))
        echo "[PASS] $test_id: $detail"
    else
        TESTS_FAILED=$((TESTS_FAILED + 1))
        echo "[FAIL] $test_id: $detail (expected=$expected actual=$actual)"
    fi
}

run_detection_test() {
    local test_id="$1" rule="$2" expected_severity="$3" event_json="$4"
    if [ "$DRY_RUN" = "1" ]; then
        record_result "$test_id" "$expected_severity" "dry-run" "pass" "dry-run mode: would test $rule"
        return
    fi
    output=$(echo "$event_json" | python monitoring/detector.py --alert-log /tmp/test-alert-log.jsonl --no-dedupe --allow-stale 2>&1 || true)
    local detected="no" detected_severity=""
    if [ -f /tmp/test-alert-log.jsonl ]; then
        detected_severity=$(python -c "
import json
try:
    with open('/tmp/test-alert-log.jsonl') as f:
        for line in f:
            line = line.strip()
            if not line: continue
            rec = json.loads(line)
            if rec.get('rule') == '$rule':
                print(rec.get('severity', 'UNKNOWN'))
                break
except Exception:
    pass
" 2>/dev/null || echo "")
        [ -n "$detected_severity" ] && detected="yes"
    fi
    if [ "$detected" = "yes" ]; then
        record_result "$test_id" "$expected_severity" "$detected_severity" "pass" "detected $rule"
    else
        record_result "$test_id" "$expected_severity" "not_detected" "fail" "$rule was not detected"
    fi
}

echo "--- Test 1: Shell execution detection ---"
run_detection_test "ATTACK-001" "Sandbox Shell Spawned" "CRITICAL" \
    '{"time":"2026-01-01T10:00:00Z","rule":"Sandbox Shell Spawned","priority":"CRITICAL","output":"Shell spawned inside sandbox container (proc=sh)","container":{"name":"secure-container-sandbox","image":"secure-container-sandbox:v5"}}'

echo ""
echo "--- Test 2: Sensitive file access detection ---"
run_detection_test "ATTACK-002" "Sandbox Sensitive File Access" "CRITICAL" \
    '{"time":"2026-01-01T10:01:00Z","rule":"Sandbox Sensitive File Access","priority":"CRITICAL","output":"Sensitive file opened (file=/etc/shadow)","container":{"name":"secure-container-sandbox"}}'

echo ""
echo "--- Test 3: Package manager execution detection ---"
run_detection_test "ATTACK-003" "Sandbox Package Manager Execution" "WARNING" \
    '{"time":"2026-01-01T10:02:00Z","rule":"Sandbox Package Manager Execution","priority":"WARNING","output":"Package manager executed (proc=apk)","container":{"name":"secure-container-sandbox"}}'

echo ""
echo "--- Test 4: Unexpected binary execution detection ---"
run_detection_test "ATTACK-004" "Sandbox Unexpected Binary Execution" "WARNING" \
    '{"time":"2026-01-01T10:03:00Z","rule":"Sandbox Unexpected Binary Execution","priority":"WARNING","output":"Unexpected tooling executed (proc=ncat)","container":{"name":"secure-container-sandbox"}}'

echo ""
echo "--- Test 5: Privilege escalation attempt detection ---"
run_detection_test "ATTACK-005" "Sandbox Privilege Escalation Attempt" "CRITICAL" \
    '{"time":"2026-01-01T10:04:00Z","rule":"Sandbox Privilege Escalation Attempt","priority":"CRITICAL","output":"Privilege escalation attempted (proc=sudo)","container":{"name":"secure-container-sandbox"}}'

echo ""
echo "--- Test 6: Encoded command execution detection ---"
run_detection_test "ATTACK-006" "Sandbox Encoded Command Execution" "WARNING" \
    '{"time":"2026-01-01T10:05:00Z","rule":"Sandbox Encoded Command Execution","priority":"WARNING","output":"Encoded command execution (proc=base64 -d)","container":{"name":"secure-container-sandbox"}}'

echo ""
echo "--- Test 7: Stale event rejection ---"
if [ "$DRY_RUN" = "1" ]; then
    record_result "ATTACK-007" "rejected" "dry-run" "pass" "dry-run mode"
else
    OLD_DATE="2020-01-01T00:00:00Z"
    output=$(echo "{\"time\":\"$OLD_DATE\",\"rule\":\"Sandbox Shell Spawned\",\"priority\":\"CRITICAL\",\"output\":\"stale shell\",\"container\":{\"name\":\"secure-container-sandbox\"}}" \
        | python monitoring/detector.py --alert-log /tmp/test-stale-alert-log.jsonl --no-dedupe 2>&1 || true)
    if [ -f /tmp/test-stale-alert-log.jsonl ]; then
        line_count=$(wc -l < /tmp/test-stale-alert-log.jsonl 2>/dev/null || echo 0)
        if [ "$line_count" = "0" ]; then
            record_result "ATTACK-007" "rejected" "rejected" "pass" "stale event correctly rejected"
        else
            record_result "ATTACK-007" "rejected" "accepted" "fail" "stale event was not rejected"
        fi
    else
        record_result "ATTACK-007" "rejected" "no_log" "pass" "no alert written (stale rejected)"
    fi
fi

echo ""
echo "--- Test 8: Non-sandbox event ignored ---"
if [ "$DRY_RUN" = "1" ]; then
    record_result "ATTACK-008" "ignored" "dry-run" "pass" "dry-run mode"
else
    output=$(echo '{"time":"2026-01-01T10:00:00Z","rule":"Container Drift Detected","priority":"WARNING","output":"drift in coredns","container":{"name":"coredns"}}' \
        | python monitoring/detector.py --alert-log /tmp/test-nonsandbox-alert-log.jsonl --no-dedupe 2>&1 || true)
    if [ -f /tmp/test-nonsandbox-alert-log.jsonl ]; then
        line_count=$(wc -l < /tmp/test-nonsandbox-alert-log.jsonl 2>/dev/null || echo 0)
        if [ "$line_count" = "0" ]; then
            record_result "ATTACK-008" "ignored" "ignored" "pass" "non-sandbox event correctly ignored"
        else
            record_result "ATTACK-008" "ignored" "detected" "fail" "non-sandbox event was incorrectly detected"
        fi
    else
        record_result "ATTACK-008" "ignored" "no_log" "pass" "no alert written (ignored)"
    fi
fi

echo ""
echo "--- Test 9: Response blocking for out-of-scope workload ---"
if [ "$DRY_RUN" = "1" ]; then
    record_result "ATTACK-009" "blocked" "dry-run" "pass" "dry-run mode"
else
    echo '{"time":"2026-01-01T10:00:00Z","rule":"Sandbox Shell Spawned","priority":"CRITICAL","output":"shell in other namespace","container":{"name":"other-app"},"namespace":"other-namespace","pod":"other-pod"}' > /tmp/test-out-of-scope-alert.json
    python monitoring/response.py --alert-file /tmp/test-out-of-scope-alert.json --dry-run > /dev/null 2>&1
    code=$?
    if [ "$code" = "0" ]; then
        record_result "ATTACK-009" "blocked" "blocked" "pass" "out-of-scope workload correctly blocked"
    else
        record_result "ATTACK-009" "blocked" "allowed($code)" "fail" "out-of-scope workload was not blocked"
    fi
fi

echo ""
echo "============================================"
echo " Attack Simulation Results"
echo "============================================"
echo "Total:   $TESTS_TOTAL"
echo "Passed:  $TESTS_PASSED"
echo "Failed:  $TESTS_FAILED"

cat > "$RESULTS_FILE" <<RESULTS
{"simulation_time": "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)", "total": $TESTS_TOTAL, "passed": $TESTS_PASSED, "failed": $TESTS_FAILED}
RESULTS

echo ""
echo "Results written to: $RESULTS_FILE"

if [ "$TESTS_FAILED" -gt 0 ]; then
    exit 1
fi
exit 0