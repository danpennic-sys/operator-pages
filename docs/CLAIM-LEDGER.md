# Claim Ledger
| Claim | Tag | Evidence |
|---|---|---|
| VeriQuote seal/verify | DEMONSTRATED | 5 tests, cross-verified vs frozen QuantumGuard qg |
| WS broker auth/rooms | DEMONSTRATED | acceptance + gap tests, positive controls |
| QuantumGuard v1 Ed25519 | DEMONSTRATED | CI, vectors, CONTRACT-v1 frozen |
| PQC | OPT-IN, NOT SHIPPED IN V1 | fail-closed side path |
| Revenue / customers | ZERO | active record |
| Price ladder | DECIDED 2026-12-12 | Operator $49 / Command $149 / Agency $399 / Foundry $790; $79/$39 and $490/$1495 retired |
| Ingest-proof wrapper | DEMONSTRATED (local runtime tool, promoted 2026-12-17 at Daniel's approval) | ~/workspace/tools/ingest-proof/; seal outside source, forward claims chained to it, gzip+AES-GCM blob pinned to claim; 18/18 tests incl. 10 red-team attacks, vet clean; PASS = consistency under embedded key only, not identity/truth/time; unpinned key substitution + fabricated snapshot still PASS (documented residuals); Ed25519 only, no PQC; nothing external pushed/posted |
| WS broker slow-consumer isolation | DEMONSTRATED (promoted 2026-12-18 at Daniel approval) | ws-acceptance broker.go per-conn 4 MiB/1024-frame queue + writer goroutine + 2s write deadline + disconnect-on-full; stress fast 1000/1000 (was 45/1000), LOAD 19/19, CONCURRENT 500/500, race clean; loopback dev only, no TLS/persistence |
