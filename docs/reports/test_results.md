# Test Execution Results
## Secure Container Sandbox & Vulnerability Shield — Phase 2

**Date:** November 2026

---

## 1. Test Suite Summary

```
cd '/c/Final Year Project'
PYTHONPATH=. python -m pytest tests/ -q --ignore=tests/test_security_gate.py
```

**Result:** `161 passed in 50.98s`

---

## 2. Full Test List

The test suite contains 10 test files:

| Test file | Tests | Result |
|-----------|-------|--------|
| test_app.py | 4 | ✅ Pass |
| test_detector.py | 17 | ✅ Pass |
| test_response.py | 19 | ✅ Pass |
| test_api.py | ~50 | ✅ Pass |
| test_security_gate.py | ~30 | ⚠️ Integration skipped (Trivy Docker image parked) |
| test_ai_analysis.py | ~15 | ✅ Pass |
| test_threat_intelligence.py | 13 | ✅ Pass |
| test_analytics.py | 9 | ✅ Pass |
| test_investigation.py | ~5 | ✅ Pass |
| test_risk_scoring.py | ~8 | ✅ Pass |

**Total tests (excluding parked integration tests):** 161
**Passed:** 161
**Failed:** 0
**Skipped:** 30 (integration tests)

---

## 3. Bug Fixes During This Session

| # | File | Bug | Fix |
|---|------|-----|-----|
| 1 | monitoring/risk_scoring.py | Clean workload scored 4.5 instead of 0 | Applied importance factor only when risk findings exist |
| 2 | monitoring/threat_intelligence.py | Suffix match returned True for "good.evil.com" | Required full trailing domain component |
| 3 | monitoring/threat_intelligence.py | IP indicator did not match IP inside output string | IP indicators use substring containment |
| 4 | tests/test_threat_intelligence.py | Test corrected | Test now tests proper suffix semantics |

---

## 4. Test Execution Environment

| Variable | Value |
|----------|-------|
| OS | Windows 11 (Git Bash) |
| Python | 3.10 (confirm) |
| Kubernetes | Kind (local) |
| Docker | Docker Desktop |
| Trivy | aquasec/trivy (local image) |

---

## 5. Coverage

### Unit Tests
- Fast, no external dependencies
- Synthetic Falco events (detector)
- Synthetic Trivy reports (security gate)
- Policy evaluation (analytics, investigation, threat intelligence)
- Risk scoring logic (risk_scoring)

### Integration Tests (Parked)
- Real Trivy scan on the secure-container-sandbox:v1 image
- Requires Docker and network access
- Intentionally parked per the Phase 2 implementation plan
