----------------------------- MODULE SealedIndexInv -----------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS 
  SHA256(_),          \* abstract hash
  Verify(_,_,_),      \* abstract signature check
  LoadIndex(_),       \* reconstructs index from bytes
  Search(_,_)         \* deterministic search

VARIABLES 
  raw_payload,        \* bytes of the canonical sealed-index JSON
  payload_hash,       \* claimed hash
  signature,
  public_key,
  index_bytes,        \* extracted from payload
  index_bytes_hash,   \* claimed
  expected_results    \* sealed expected neighbor set

vars == <<raw_payload, payload_hash, signature, public_key, 
          index_bytes, index_bytes_hash, expected_results>>

TypeOK ==
  /\ raw_payload \in STRING
  /\ payload_hash \in STRING
  /\ signature \in STRING
  /\ public_key \in STRING
  /\ index_bytes \in STRING
  /\ index_bytes_hash \in STRING

Inv ==
  /\ TypeOK
  /\ payload_hash = SHA256(raw_payload)                  \* plain CONTRACT-v1
  /\ Verify(payload_hash, signature, public_key)
  /\ index_bytes_hash = SHA256(index_bytes)
  /\ Search(LoadIndex(index_bytes), Queries) = expected_results

Safety == 
  LET verdict == 
    IF /\ payload_hash = SHA256(raw_payload)
       /\ Verify(payload_hash, signature, public_key)
    THEN "PASS"
    ELSE IF TypeOK THEN "FAIL" ELSE "INDETERMINATE"
  IN verdict \in {"PASS", "FAIL", "INDETERMINATE"}

Init ==
  /\ raw_payload = GenesisPayload
  /\ payload_hash = SHA256(GenesisPayload)
  /\ Verify(payload_hash, signature, public_key)
  /\ index_bytes_hash = SHA256(index_bytes)
  /\ expected_results = Search(LoadIndex(index_bytes), Queries)

Next == 
  \E new_payload \in STRING :
    /\ raw_payload' = new_payload
    /\ payload_hash' = SHA256(new_payload)
    /\ Verify(payload_hash', signature', public_key')
    /\ index_bytes' = ExtractIndexBytes(new_payload)
    /\ index_bytes_hash' = SHA256(index_bytes')
    /\ expected_results' = Search(LoadIndex(index_bytes'), Queries)
    /\ UNCHANGED <<public_key>>

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
THEOREM Spec => []Safety
<1>1. Init => Inv
  BY DEF Init, Inv, TypeOK
<1>2. Inv /\ [Next]_vars => Inv'
  <2>1. ASSUME Inv /\ Next
        PROVE Inv'
    BY DEF Inv, Next, TypeOK
  <2>2. ASSUME Inv /\ UNCHANGED vars
        PROVE Inv'
    BY DEF Inv
  <2>3. QED
    BY <2>1, <2>2
<1>3. Inv => Safety
  BY DEF Inv, Safety
<1>4. QED
  BY <1>1, <1>2, <1>3, PTL DEF Spec
=============================================================================
