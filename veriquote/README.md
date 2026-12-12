# VeriQuote
Seal field quotes into CONTRACT-v1 bundles; verify offline.
qg keygen --out ~/.veriquote
qg seal --key ~/.veriquote --quote quote.json --photos photos/ --out bundle.vq
qg verify --photos photos/ bundle.vq   # PASS exit 0, FAIL 1, INDETERMINATE 3
Bundles verify with the frozen QuantumGuard verifier (cross-checked).
PASS proves consistency under the embedded key, not signer identity.
Proof over PROMISE.
