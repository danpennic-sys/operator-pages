# Red team — ingest-proof wrapper (2026-12-17)

Contained playground. Every attack below is a test in `redteam_test.go`
(10 attack tests; 18/18 total with the original 8). Fixable attacks now
FAIL; unfixable ones are asserted as PASS-residuals in tests so they can
never be mistaken for guarantees.

## Attacks and outcomes

| # | Attack | v1 result | Fix | Now |
|---|--------|-----------|-----|-----|
| 1 | Key substitution (re-seal chain under attacker key) | PASS, fingerprint only 64-bit | `--pin <fingerprint>` on verify; fingerprint widened to 128-bit | FAIL when pinned; **PASS unpinned (residual)** |
| 2 | Replay (other context / expired / duplicate) | PASS | `context` binding (`--context`), `expires_at` check, random `pack_id` + `detectReplay` | FAIL cross-context/expired; duplicate detectable with receiver state |
| 3 | Pin swap (pin a blob of different plaintext; edit pin; transplant blob) | PASS — pin bound ciphertext only, blob never tied to snapshot | pin v2 carries plaintext hash, checked vs source; AES-GCM AAD = snapshot hash; optional `--key` decrypt-and-compare | FAIL all three |
| 4 | Truncation (blob, signature, hash, pubkey, JSON, snapshot) | mixed; malformed pack = INDETERMINATE | strict lengths/lowercase hex; present-but-malformed = FAIL; size caps | FAIL; truncated JSON = INDETERMINATE (never PASS) |
| 5 | Nonce reuse | random 96-bit nonce, shared key = birthday risk at volume | fresh AES key per blob | keys/nonces/ciphertexts differ per seal (test) |
| 6 | Decompression bomb / oversized inputs | `io.ReadAll` unbounded | 16 MiB decompression cap, pack 1 MiB, snapshot/blob caps, field count/length caps | refused (test: 64 MiB zeros) |
| 7 | Canonicalization injection (`"x\nb=y"` ≡ fields a=x,b=y) | **real forgery: identical canonical form** | length-prefixed v2 canonical + domain separator; duplicate/unknown JSON keys rejected; trailing data rejected | collision separated; injection FAIL |
| 8 | Excerpt laundering (quote/excerpt not in snapshot) | PASS — excerpt never checked | source excerpt and claim `excerpt_quote` must occur in snapshot (whitespace-normalized) | FAIL; **wholly fabricated snapshot still PASSes (residual)** |
| 9 | Time backdating | PASS | future-dating, claim-before-source, fetched-after-seal all FAIL | **consistent backdating still PASSes (residual)** |
| 10 | Chain fork / orphan prev | PASS — `prev_pack_hash` never checked | prev must be source or full prev sequence supplied+verified, else INDETERMINATE; `detectFork` helper | orphan INDETERMINATE; wrong prev FAIL; fork detectable with state |

## Residual limits (honest, not fixable contained)

- **Identity:** without out-of-band fingerprint pinning, anyone can seal
  a self-consistent fake chain. PASS = consistency under embedded key.
- **Fetch truth:** a fabricated snapshot with matching excerpt seals and
  verifies. Sealing proves the excerpt is unaltered since sealing, not
  that it was fetched from the URL, complete, or fairly chosen. Fix
  needs fetch attestation / archive countersignature (out of scope).
- **Time:** `created_at`/`fetched_at` are self-asserted. Backdating a
  whole chain is undetectable without a trusted timestamp (RFC 3161 /
  countersign). Only future-dating and internal inconsistency are caught.
- **Fork/replay detection needs receiver state** (seen prev hashes /
  pack_ids). A single pack cannot prove no sibling exists.
- **Unicode:** no normalization; NFC/NFD variants hash differently
  (fail-closed, but two honest sealers can disagree). Case/punctuation
  in quotes must match snapshot exactly modulo whitespace.
- **Demo key custody:** `demo/snapshot.key` sits beside the blob by
  design and protects nothing. Real custody is separate; key never
  travels with the pack.
- Ed25519 only; no PQC claim. PASS never proves source truth.

## Evidence

- `go vet` clean; `go test ./...` 18/18 pass (8 original + 10 red-team).
- Demo re-sealed under v2: source pack `dbdc9740…3f`, fingerprint
  `de4bbd1506a1ef75f05bbbf6898fbf18`, blob still 694 B (pin v2 is longer:
  it now also carries the plaintext hash).
- Live CLI: claim 3 with `--pin --context --prev --prev --key` → PASS
  exit 0; same without prev chain → INDETERMINATE exit 3; wrong pin →
  FAIL exit 1.
- `main.go` SHA-256 `99f84163…c9528`; `redteam_test.go` `5f09e865…e92437`.

Promotion (real key, real forwarding, claim-ledger entry) needs
Daniel's approval.
