# ws-acceptance sign-off — 2026-12-12
Go stdlib broker: shared-token auth, room isolation, hello-first,
auth before subscribe, session-room routing, non-loopback refusal.
Tests PASS. Known limit: slow consumer stalls its room (stress
2026-12-12); buffered-writer fix parked until real use.
Loopback dev threat model. No TLS/persistence claimed.
