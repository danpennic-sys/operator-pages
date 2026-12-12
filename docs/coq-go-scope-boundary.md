# Coq Model / Go Verifier — Scope Boundary Note
Status: DRAFT for Daniel approval. Not pushed. 2026-12-11.

## What is established
- Rows C01, C02–C05, C13, C16, C17 reproduced independently on Go 1.19.8
  and Go 1.22.2 against verifier.go cb5d3fb1…75e7, matching source.
- Every divergent/malformed row fails closed: INDETERMINATE
  (E_INCOMPLETE / E_MALFORMED_ENCODING) or FAIL (E_SIG_FAIL).
  No silent PASS observed in any row.
- Coq theorems (enhanced Invariants.v, 7 Qed, no Admitted) rest on five
  Parameters: is_lower_hex, hex_len_ok, base64_decode_ok, sha256_matches,
  ed25519_verify.

## Accepted scope boundaries (D1/D2)
1. Trim semantics: the Coq model has none. Go trims/normalizes certain
   fields before the modeled core. Correspondence covers the core only,
   on pre-trimmed inputs.
2. Size limits: the Coq model has none. Go enforces maxJSONBytes /
   maxPayloadBytes caps (C04/C05). Correspondence assumes size-bounded
   inputs; cap enforcement itself is unmodeled.
3. Encoding strictness: spare-bit and embedded-newline base64 cases are
   Go-side behavior (Option 2). Deferred to a v2 contract revision;
   CONTRACT-v1 behavior unchanged.

## Decisions
- Option 1 (test-only): narrow TestNoSilentPass to authenticate the
  decoded bytes. verifier.go remains frozen. Approved in principle,
  pending Daniel go for PR.
- Option 2 (behavior change): Strict() + separate newline check.
  DEFERRED to v2; not a v1 change.
- Verify-to-Go correspondence: NOT established as a whole. Established
  only for the modeled core under the preconditions above. Any public
  claim must say exactly that.

## Claims discipline
Say: "verdict logic machine-checked in Coq under stated preconditions;
input normalization and size caps enforced in Go and covered by
reproduced test rows."
Never say: "the verifier is formally verified" without the boundary.
