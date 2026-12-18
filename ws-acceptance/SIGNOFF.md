# ws-acceptance sign-off — 2026-12-12
Go stdlib broker: shared-token auth, room isolation, hello-first,
auth before subscribe, session-room routing, non-loopback refusal.
Tests PASS. Known limit: slow consumer stalls its room (stress
2026-12-12); buffered-writer fix parked until real use.
Loopback dev threat model. No TLS/persistence claimed.

## Update — 2026-12-18 (Daniel approved promotion)
Slow-consumer fix promoted from playground broker-mechanic-fix:
per-conn byte-bounded send queue (4 MiB / 1024 frames) + dedicated
writer goroutine + 2s per-frame write deadline + disconnect-on-full
(visible loss, not silent drop). Stress: fast receiver 1000/1000
(was 45/1000), flooder finished ~1.5s (was blocked >15s),
LOAD 19/19, CONCURRENT 500/500, other room alive, race clean.
Limits unchanged: loopback dev, 20-client scale tested, no
TLS/persistence; 4 MiB/conn worst-case queue memory.
