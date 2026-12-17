package main

// Red-team suite: each test is an attack. Fixable attacks must FAIL;
// unfixable ones are asserted as documented residuals (PASS) so nobody
// later mistakes them for guarantees. See REDTEAM.md.

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const t0 = "2026-12-17T20:20:31Z"

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// fullChain builds source+claim in a temp dir with a pinned blob.
func fullChain(t *testing.T) (dir, claimPath, sourcePath, snapPath, blobPath string, pub ed25519.PublicKey, priv ed25519.PrivateKey, snap []byte) {
	t.Helper()
	dir = t.TempDir()
	pub, priv = keys(t)
	snap = []byte("Lead: the widget ships in March. Critics note validity is not truth.\n")
	snapPath = filepath.Join(dir, "snapshot.txt")
	os.WriteFile(snapPath, snap, 0o644)
	blob, aesKey, _, err := sealBlob(snap, blobAAD(hashHex(snap)))
	if err != nil {
		t.Fatal(err)
	}
	blobPath = filepath.Join(dir, "snapshot.bin")
	os.WriteFile(blobPath, blob, 0o644)
	os.WriteFile(filepath.Join(dir, "snapshot.key"), aesKey, 0o600)
	source := seal("source_snapshot", t0, "", map[string]string{
		"url": "https://example.invalid/p", "fetched_at": t0,
		"excerpt": "the widget ships in March", "snapshot_sha256": hashHex(snap),
	}, priv)
	sourcePath = filepath.Join(dir, "source-pack.json")
	writePack(sourcePath, source)
	claim := seal("forwarded_claim", t0, source.PackHash, map[string]string{
		"claim": "Widget ships in March.", "source_pack_hash": source.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
		"context": "ctx-a", "blob_pin": blobPin(blob, snap),
	}, priv)
	claimPath = filepath.Join(dir, "claim-pack.json")
	writePack(claimPath, claim)
	return
}

func TestRTKeySubstitution(t *testing.T) {
	dir, c, s, snap, blob, pub, _, _ := fullChain(t)
	// Attacker re-seals the whole chain under a fresh key.
	_, evil := keys(t)
	snapBytes, _ := os.ReadFile(snap)
	src := seal("source_snapshot", t0, "", map[string]string{
		"url": "https://example.invalid/p", "fetched_at": t0,
		"excerpt": "the widget ships in March", "snapshot_sha256": hashHex(snapBytes),
	}, evil)
	writePack(s, src)
	blobBytes, _ := os.ReadFile(blob)
	cl := seal("forwarded_claim", t0, src.PackHash, map[string]string{
		"claim": "Widget ships in March, guaranteed.", "source_pack_hash": src.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
		"context": "ctx-a", "blob_pin": blobPin(blobBytes, snapBytes),
	}, evil)
	writePack(c, cl)
	// Residual: without a pin this PASSes (documented limit).
	if got := verifyChain(c, s, snap, blob); got != "PASS" {
		t.Fatalf("unpinned key-substitution: want PASS (residual), got %s", got)
	}
	// Fix: fingerprint pinning catches it.
	opts := verifyOptions{PinFingerprint: fingerprint(pub)}
	if got := verifyChainOpts(c, s, snap, blob, opts); got != "FAIL" {
		t.Fatalf("pinned key-substitution: want FAIL, got %s", got)
	}
	_ = dir
}

func TestRTReplay(t *testing.T) {
	_, c, s, snap, blob, _, _, _ := fullChain(t)
	// Replay into a different context: FAIL when context is bound.
	opts := verifyOptions{ExpectedContext: "ctx-b"}
	if got := verifyChainOpts(c, s, snap, blob, opts); got != "FAIL" {
		t.Fatalf("cross-context replay: want FAIL, got %s", got)
	}
	// Same pack received twice: duplicate pack_id detectable with state.
	p, _ := readPack(c)
	if !detectReplay([]Pack{p, p}) {
		t.Fatal("duplicate pack_id not detected")
	}
	// Expired claim replayed later: FAIL.
	_, priv := keys(t)
	src, _ := readPack(s)
	exp := seal("forwarded_claim", t0, src.PackHash, map[string]string{
		"claim": "Widget ships in March.", "source_pack_hash": src.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
		"expires_at": "2026-12-18T00:00:00Z",
	}, priv)
	writePack(c, exp)
	opts = verifyOptions{Now: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)}
	if got := verifyChainOpts(c, s, snap, "", opts); got != "FAIL" {
		t.Fatalf("expired replay: want FAIL, got %s", got)
	}
}

func TestRTPinSwap(t *testing.T) {
	_, c, s, snap, blob, _, priv, snapBytes := fullChain(t)
	src, _ := readPack(s)
	// Attacker seals a claim (even with the real key) pinning a blob of
	// DIFFERENT plaintext: plain-hash in pin must catch it pre-decrypt.
	other := []byte("completely different evidence")
	evilBlob, _, _, _ := sealBlob(other, blobAAD(hashHex(other)))
	cl := seal("forwarded_claim", t0, src.PackHash, map[string]string{
		"claim": "Widget ships in March.", "source_pack_hash": src.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
		"blob_pin": blobPin(evilBlob, other),
	}, priv)
	writePack(c, cl)
	evilPath := filepath.Join(t.TempDir(), "evil.bin")
	os.WriteFile(evilPath, evilBlob, 0o644)
	if got := verifyChain(c, s, snap, evilPath); got != "FAIL" {
		t.Fatalf("pin swap to other plaintext: want FAIL, got %s", got)
	}
	// Editing the pin in place breaks the signature.
	p, _ := readPack(c)
	p.Fields["blob_pin"] = blobPin(evilBlob, snapBytes)
	writePack(c, p)
	if got := verifyChain(c, s, snap, blob); got != "FAIL" {
		t.Fatalf("pin edited post-seal: want FAIL, got %s", got)
	}
	// Blob transplant: real blob decrypted under another snapshot's AAD fails.
	key, _ := os.ReadFile(filepath.Join(filepath.Dir(blob), "snapshot.key"))
	blobBytes, _ := os.ReadFile(blob)
	if _, err := openBlob(blobBytes, key, blobAAD(hashHex(other))); err == nil {
		t.Fatal("transplanted blob must fail AAD check")
	}
}

func TestRTTruncation(t *testing.T) {
	_, c, s, snap, blob, _, _, _ := fullChain(t)
	blobBytes, _ := os.ReadFile(blob)
	for _, n := range []int{0, 12, len(blobBytes) / 2, len(blobBytes) - 1} {
		p := filepath.Join(t.TempDir(), "t.bin")
		os.WriteFile(p, blobBytes[:n], 0o644)
		if got := verifyChain(c, s, snap, p); got != "FAIL" {
			t.Fatalf("blob truncated to %d: want FAIL, got %s", n, got)
		}
	}
	// Truncated signature / pack hash / pubkey: FAIL, not INDETERMINATE.
	orig, _ := readPack(c)
	for _, mutate := range []func(*Pack){
		func(p *Pack) { p.Signature = p.Signature[:64] },
		func(p *Pack) { p.PackHash = p.PackHash[:32] },
		func(p *Pack) { p.PublicKey = p.PublicKey[:32] },
		func(p *Pack) { p.Signature = strings.ToUpper(p.Signature) },
	} {
		p := orig
		mutate(&p)
		if got := verifyPack(p); got != "FAIL" {
			t.Fatalf("truncated/mangled pack: want FAIL, got %s", got)
		}
	}
	// Truncated JSON file: missing-input class, INDETERMINATE, never PASS.
	data, _ := os.ReadFile(c)
	os.WriteFile(c, data[:len(data)/2], 0o644)
	if got := verifyChain(c, s, snap, blob); got != "INDETERMINATE" {
		t.Fatalf("truncated JSON: want INDETERMINATE, got %s", got)
	}
	// Truncated snapshot: FAIL.
	os.WriteFile(snap, []byte("Lead: the widget"), 0o644)
	writePack(c, orig)
	if got := verifyChain(c, s, snap, blob); got != "FAIL" {
		t.Fatalf("truncated snapshot: want FAIL, got %s", got)
	}
}

func TestRTNonceReuse(t *testing.T) {
	plain := []byte("same plaintext sealed twice")
	ct1, k1, _, err := sealBlob(plain, blobAAD(hashHex(plain)))
	if err != nil {
		t.Fatal(err)
	}
	ct2, k2, _, err := sealBlob(plain, blobAAD(hashHex(plain)))
	if err != nil {
		t.Fatal(err)
	}
	// Fresh key per blob: keys and ciphertexts (incl. nonce) must differ.
	if bytes.Equal(k1, k2) || bytes.Equal(ct1, ct2) || bytes.Equal(ct1[:12], ct2[:12]) {
		t.Fatal("blob sealing reused key/nonce/ciphertext")
	}
}

func TestRTDecompressionBomb(t *testing.T) {
	// 64 MiB of zeros gzips to ~64 KiB; encrypt it properly, then the
	// opener must refuse instead of allocating the full expansion.
	var buf bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	gw.Write(make([]byte, 64<<20))
	gw.Close()
	key := make([]byte, 32)
	rand.Read(key)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	ct := gcm.Seal(nonce, nonce, buf.Bytes(), blobAAD("x"))
	if _, err := openBlob(ct, key, blobAAD("x")); err == nil {
		t.Fatal("decompression bomb must be refused")
	}
	// Oversized pack JSON refused at read.
	big := filepath.Join(t.TempDir(), "big.json")
	os.WriteFile(big, bytes.Repeat([]byte(" "), maxPackBytes+1), 0o644)
	if _, err := readPack(big); err == nil {
		t.Fatal("oversized pack must be refused")
	}
}

func TestRTCanonicalization(t *testing.T) {
	_, priv := keys(t)
	// v1 collision: {"a":"x\nb=y"} vs {"a":"x","b":"y"} canonicalized
	// identically. v2 length-prefixing must separate them.
	p1 := seal("forwarded_claim", t0, "", map[string]string{"a": "x\nb=y"}, priv)
	p2 := seal("forwarded_claim", t0, "", map[string]string{"a": "x", "b": "y"}, priv)
	if p1.PackHash == p2.PackHash {
		t.Fatal("canonical collision still present")
	}
	// Injection into a real claim post-seal: FAIL.
	_, c, s, snap, blob, _, _, _ := fullChain(t)
	p, _ := readPack(c)
	p.Fields["claim"] += "\nblob_pin=gz+gcm2:forged"
	writePack(c, p)
	if got := verifyChain(c, s, snap, blob); got != "FAIL" {
		t.Fatalf("newline field injection: want FAIL, got %s", got)
	}
	// Duplicate JSON keys and unknown fields rejected at parse.
	dup := filepath.Join(t.TempDir(), "dup.json")
	os.WriteFile(dup, []byte(`{"kind":"forwarded_claim","kind":"source_snapshot","created_at":"`+t0+`","fields":{},"public_key_hex":"","pack_hash":"","signature_hex":""}`), 0o644)
	if _, err := readPack(dup); err == nil {
		t.Fatal("duplicate JSON keys must be rejected")
	}
	unk := filepath.Join(t.TempDir(), "unk.json")
	os.WriteFile(unk, []byte(`{"kind":"forwarded_claim","created_at":"`+t0+`","fields":{},"public_key_hex":"","pack_hash":"","signature_hex":"","admin":true}`), 0o644)
	if _, err := readPack(unk); err == nil {
		t.Fatal("unknown JSON fields must be rejected")
	}
}

func TestRTExcerptLaundering(t *testing.T) {
	_, c, s, snap, blob, _, priv, snapBytes := fullChain(t)
	src, _ := readPack(s)
	// Claim quote that does not occur in the snapshot: FAIL even when
	// sealed with the real key.
	cl := seal("forwarded_claim", t0, src.PackHash, map[string]string{
		"claim": "Widget ships in February, sources say.", "source_pack_hash": src.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in February",
	}, priv)
	writePack(c, cl)
	if got := verifyChain(c, s, snap, ""); got != "FAIL" {
		t.Fatalf("laundered quote: want FAIL, got %s", got)
	}
	// Source excerpt absent from snapshot: FAIL.
	badSrc := seal("source_snapshot", t0, "", map[string]string{
		"url": "https://example.invalid/p", "fetched_at": t0,
		"excerpt": "never said this", "snapshot_sha256": hashHex(snapBytes),
	}, priv)
	writePack(s, badSrc)
	cl2 := seal("forwarded_claim", t0, badSrc.PackHash, map[string]string{
		"claim": "x", "source_pack_hash": badSrc.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
	}, priv)
	writePack(c, cl2)
	if got := verifyChain(c, s, snap, blob); got != "FAIL" {
		t.Fatalf("laundered source excerpt: want FAIL, got %s", got)
	}
	// Residual: a wholly fabricated snapshot+excerpt pair still PASSes;
	// sealing cannot prove the fetch happened. Documented in REDTEAM.md.
	fakeSnap := []byte("the widget ships in February, definitely\n")
	fakePath := filepath.Join(t.TempDir(), "fake.txt")
	os.WriteFile(fakePath, fakeSnap, 0o644)
	fs := seal("source_snapshot", t0, "", map[string]string{
		"url": "https://example.invalid/p", "fetched_at": t0,
		"excerpt": "the widget ships in February", "snapshot_sha256": hashHex(fakeSnap),
	}, priv)
	writePack(s, fs)
	fc := seal("forwarded_claim", t0, fs.PackHash, map[string]string{
		"claim": "Widget ships in February.", "source_pack_hash": fs.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in February",
	}, priv)
	writePack(c, fc)
	if got := verifyChain(c, s, fakePath, ""); got != "PASS" {
		t.Fatalf("fabricated snapshot residual: want PASS (documented), got %s", got)
	}
}

func TestRTTimeBackdating(t *testing.T) {
	_, c, s, snap, _, _, priv, _ := fullChain(t)
	src, _ := readPack(s)
	mkClaim := func(created string) {
		cl := seal("forwarded_claim", created, src.PackHash, map[string]string{
			"claim": "Widget ships in March.", "source_pack_hash": src.PackHash,
			"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
		}, priv)
		writePack(c, cl)
	}
	// Future-dated: FAIL.
	mkClaim("2999-01-01T00:00:00Z")
	if got := verifyChain(c, s, snap, ""); got != "FAIL" {
		t.Fatalf("future-dated claim: want FAIL, got %s", got)
	}
	// Claim predating its source: FAIL.
	mkClaim("2020-01-01T00:00:00Z")
	if got := verifyChain(c, s, snap, ""); got != "FAIL" {
		t.Fatalf("claim before source: want FAIL, got %s", got)
	}
	// Residual: consistent backdating of the whole chain PASSes; only a
	// trusted timestamp/countersignature fixes this. Documented.
	snapBytes, _ := os.ReadFile(snap)
	old := "2020-01-01T00:00:00Z"
	os_ := seal("source_snapshot", old, "", map[string]string{
		"url": "https://example.invalid/p", "fetched_at": old,
		"excerpt": "the widget ships in March", "snapshot_sha256": hashHex(snapBytes),
	}, priv)
	writePack(s, os_)
	cl := seal("forwarded_claim", old, os_.PackHash, map[string]string{
		"claim": "Widget ships in March.", "source_pack_hash": os_.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
	}, priv)
	writePack(c, cl)
	if got := verifyChain(c, s, snap, ""); got != "PASS" {
		t.Fatalf("backdated chain residual: want PASS (documented), got %s", got)
	}
}

func TestRTChainFork(t *testing.T) {
	dir, c, s, snap, blob, _, priv, _ := fullChain(t)
	src, _ := readPack(s)
	// Claim whose prev points nowhere supplied: INDETERMINATE, never PASS.
	orphan := seal("forwarded_claim", t0, strings.Repeat("ab", 32), map[string]string{
		"claim": "Widget ships in March.", "source_pack_hash": src.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
	}, priv)
	writePack(c, orphan)
	if got := verifyChain(c, s, snap, ""); got != "INDETERMINATE" {
		t.Fatalf("orphan prev: want INDETERMINATE, got %s", got)
	}
	// Two children of the same parent = fork; detectable with state.
	mk := func(text string) Pack {
		return seal("forwarded_claim", t0, src.PackHash, map[string]string{
			"claim": text, "source_pack_hash": src.PackHash,
			"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
		}, priv)
	}
	a, b := mk("version A"), mk("version B")
	if !detectFork([]Pack{a, b}) {
		t.Fatal("fork not detected")
	}
	// Honest sequence with prev supplied: PASS; wrong prev supplied: FAIL.
	second := seal("forwarded_claim", t0, a.PackHash, map[string]string{
		"claim": "follow-up", "source_pack_hash": src.PackHash,
		"source_url": "https://example.invalid/p", "excerpt_quote": "the widget ships in March",
	}, priv)
	aPath := filepath.Join(dir, "a.json")
	writePack(aPath, a)
	bPath := filepath.Join(dir, "b.json")
	writePack(bPath, b)
	writePack(c, second)
	opts := verifyOptions{PrevPackPaths: []string{aPath}}
	if got := verifyChainOpts(c, s, snap, "", opts); got != "PASS" {
		t.Fatalf("honest chain: want PASS, got %s", got)
	}
	opts = verifyOptions{PrevPackPaths: []string{bPath}}
	if got := verifyChainOpts(c, s, snap, "", opts); got != "FAIL" {
		t.Fatalf("forked prev supplied: want FAIL, got %s", got)
	}
	_ = blob
	_ = hex.EncodeToString
}
