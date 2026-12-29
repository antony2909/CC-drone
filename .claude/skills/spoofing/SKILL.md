---
name: spoofing
description: GPS spoofing detection heuristics, scoring and test scenarios. Use for work in src/detection.
---

Inputs: TELEMETRY and NAV_INTEGRITY (see `docs/protocol.md`). Detectors are pure functions of (state, sample).

Follow the arrow-function and explicit-type conventions in `CLAUDE.md`.

Per drone:
1. Position jump beyond max physical speed.
2. Position delta disagrees with reported velocity.
3. IMU residual: CUSUM, so slow drift accumulates and is caught.
4. Barometer vs GPS altitude divergence (change from baseline).
5. GPS clock offset step.
6. C/N0 too high and too uniform. Weak evidence alone.

Swarm (needs at least 3 drones): inter-drone distances collapse, or all drones shift by the same vector without a command.

- Weighted score with hysteresis: OK, SUSPECT, SPOOFED. One weak indicator never reaches SPOOFED.
- Thresholds in one config file. Each ALERT carries the evidence bitmask.
- Simulator scenarios add realistic noise; test both detections and false positives.
- These are heuristics tested on simulated data, not proof against a capable spoofer. Say so in the README.
