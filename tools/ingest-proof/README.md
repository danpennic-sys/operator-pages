# Ingest-Proof Wrapper (runtime tool)

Promoted from playground 2026-12-17 at Daniel's approval ("Approved put
it in runtime"). Local tool only: no network in the tool itself, nothing
pushed or posted externally. Claim-ledger entry recorded in
`~/workspace/operator-pages/docs/CLAIM-LEDGER.md`.

**What it does:** outside information forwarded *with proof* — seal a
source snapshot once (URL, fetched-at, excerpt, snapshot hash), then seal
each forwarded claim in its own pack linked by hash to that source pack
and chained via `prev_pack_hash`. A receiver verifies offline, free, no
account. Verdicts only: PASS (exit 0) / FAIL (exit 1) / INDETERMINATE
(exit 3).

**Encrypted compressed blob, pinned:** snapshot is gzipped (best
compression, no name/mtime) then AES-256-GCM encrypted with a fresh key
per blob. Each claim pack pins it in one field:
`blob_pin = gz+gcm2:<ciphertext hash b64url>:<bytes>:<plaintext hash b64url>`
(pin binds plaintext too; AES-GCM AAD binds blob to snapshot hash).
Demo snapshot measured: raw 1,121 B → gzip 666 B → ciphertext 694 B
(61.9% of raw; crypto overhead exactly 28 B = 12 nonce + 16 tag).
Pinned claim without blob: INDETERMINATE, never PASS. One flipped
ciphertext byte: FAIL.

## Usage

Binary: `~/workspace/tools/ingest-proof/ingest-proof`
(source alongside: `main.go`, `main_test.go`, `redteam_test.go`,
`REDTEAM.md`; rebuild with `go build -o ingest-proof .` using
`~/workspace/tools/go/bin/go`.)

Demo (needs a `snapshot.txt` in the target dir; generates throwaway
Ed25519 + AES keys, seals source + 3 claim packs, prints the key
fingerprint to pin out-of-band):

    ingest-proof demo <dir>

Verify:

    ingest-proof verify <claim-pack.json> <source-pack.json> <snapshot.txt> [snapshot.bin] \
      [--pin <fingerprint>] [--context <context>] \
      [--prev <pack.json>]... [--key <snapshot.key>]

Smoke-verified at promotion (2026-12-17): demo claims 1–3 PASS;
intact verify PASS exit 0; no-blob INDETERMINATE exit 3; tampered
blob FAIL exit 1; wrong pin FAIL exit 1. Tests 18/18 pass
(8 original + 10 red-team attacks), `go vet` clean.

## Limits (printed on the pack — do not overclaim)

PASS proves consistency under the public key embedded in the pack only.
It does **not** prove signer identity (unpinned key substitution
verifies PASS under an attacker's own key — pin the fingerprint
out-of-band), source truth, trusted fetched-at time, or that the
excerpt was complete/fair. A wholly fabricated snapshot+excerpt and a
consistent whole-chain backdating still PASS; fork/replay detection
needs receiver state. Ed25519 only; no PQC claim. Demo keys are
throwaway and the demo AES key sits beside the blob — it protects
nothing; real key custody is separate and the key never travels with
the pack in production. See `REDTEAM.md` for attacks fixed and
residuals asserted as documented PASSes.
