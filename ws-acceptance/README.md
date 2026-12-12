# ws-acceptance (Go)
Local-first WebSocket broker for Operator Pages dashboard events.
Shared-token authentication + room isolation, JSON events
{room, kind, payload}. Stdlib only, zero dependencies.
Loopback dev only unless WS_TOKEN set; non-loopback bind with
dev-default token refuses to start. No TLS, no persistence.
Run: PORT=8080 go run ./cmd/server ; go run ./cmd/harness 127.0.0.1:8080
Test: go test ./... -v
Do now, better later. PROOF NOT PROMISE.
