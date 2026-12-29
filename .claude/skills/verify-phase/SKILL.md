---
name: verify-phase
description: How to build, test and report results for this project with minimal output.
---

1. `npm run build 2>&1 | head -20`
2. `npm test 2>&1 | tail -40`
3. Report: PASS or FAIL, counts, and for up to 3 failures: test name, file:line, one-line cause.

Never paste full logs. Never edit source or weaken a test to make it pass.
