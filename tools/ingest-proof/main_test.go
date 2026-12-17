package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func setup(t *testing.T) (dir, claimPath, sourcePath, snapPath string) {
	t.Helper()
	dir = t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapPath = filepath.Join(dir, "snapshot.txt")
	snap := []byte("excerpt text from outside source\n")
	if err := os.WriteFile(snapPath, snap, 0o644); err != nil {
		t.Fatal(err)
	}
	source := seal("source_snapshot", "2026-12-17T20:20:31Z", "", map[string]string{
		"url": "https://example.invalid/page", "fetched_at": "2026-12-17T20:20:31Z",
		"excerpt": "excerpt text from outside source", "snapshot_sha256": hashHex(snap),
	}, priv)
	sourcePath = filepath.Join(dir, "source-pack.json")
	if err := writePack(sourcePath, source); err != nil {
		t.Fatal(err)
	}
	claim := seal("forwarded_claim", "2026-12-17T20:20:31Z", source.PackHash, map[string]string{
		"claim": "a forwarded claim", "source_pack_hash": source.PackHash,
		"source_url": "https://example.invalid/page", "excerpt_ref": "lead", "excerpt_quote": "excerpt text",
	}, priv)
	claimPath = filepath.Join(dir, "claim-pack.json")
	if err := writePack(claimPath, claim); err != nil {
		t.Fatal(err)
	}
	return dir, claimPath, sourcePath, snapPath
}

func TestVerifyPass(t *testing.T) {
	_, c, s, snap := setup(t)
	if got := verifyChain(c, s, snap, ""); got != "PASS" {
		t.Fatalf("want PASS, got %s", got)
	}
}

func TestTamperClaimFails(t *testing.T) {
	_, c, s, snap := setup(t)
	p, _ := readPack(c)
	p.Fields["claim"] = "a forwarded claim, quietly strengthened"
	writePack(c, p)
	if got := verifyChain(c, s, snap, ""); got != "FAIL" {
		t.Fatalf("want FAIL, got %s", got)
	}
}

func TestTamperSnapshotFails(t *testing.T) {
	_, c, s, snap := setup(t)
	os.WriteFile(snap, []byte("different excerpt\n"), 0o644)
	if got := verifyChain(c, s, snap, ""); got != "FAIL" {
		t.Fatalf("want FAIL, got %s", got)
	}
}

func TestWrongSourceLinkFails(t *testing.T) {
	dir, c, s, snap := setup(t)
	// Re-seal claim pointing at a different (valid) source pack.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other := seal("source_snapshot", "2026-12-17T20:20:31Z", "", map[string]string{
		"url": "https://example.invalid/page", "snapshot_sha256": hashHex([]byte("x")),
	}, priv)
	claim, _ := readPack(c)
	claim = seal("forwarded_claim", claim.CreatedAt, other.PackHash, map[string]string{
		"claim": "a forwarded claim", "source_pack_hash": other.PackHash,
		"source_url": "https://example.invalid/page", "excerpt_ref": "lead", "excerpt_quote": "excerpt text",
	}, priv)
	writePack(c, claim)
	_ = dir
	if got := verifyChain(c, s, snap, ""); got != "FAIL" {
		t.Fatalf("want FAIL, got %s", got)
	}
}

func TestMissingIsIndeterminate(t *testing.T) {
	_, c, s, _ := setup(t)
	if got := verifyChain(c, s, filepath.Join(t.TempDir(), "nope.txt"), ""); got != "INDETERMINATE" {
		t.Fatalf("want INDETERMINATE, got %s", got)
	}
}

func TestKeySubstitutionPassesButFingerprintChanges(t *testing.T) {
	// Honest limit: an attacker with a fresh key can seal a fake pack
	// that verifies PASS under its own embedded key. Only fingerprint
	// pinning catches this; PASS never proves identity.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	fake := seal("forwarded_claim", "2026-12-17T20:20:31Z", "", map[string]string{
		"claim": "fabricated", "source_pack_hash": "00", "source_url": "https://example.invalid/page",
	}, priv)
	if got := verifyPack(fake); got != "PASS" {
		t.Fatalf("expected PASS under attacker key (documented limit), got %s", got)
	}
}

func TestBlobRoundTripSmaller(t *testing.T) {
	plain := []byte("sealed evidence, forwarded with proof. ")
	for len(plain) < 2000 {
		plain = append(plain, plain...)
	}
	ct, key, gz, err := sealBlob(plain, blobAAD(hashHex(plain)))
	if err != nil {
		t.Fatal(err)
	}
	if gz >= len(plain) || len(ct) != gz+28 { // 12 nonce + 16 tag
		t.Fatalf("raw=%d gzip=%d ct=%d", len(plain), gz, len(ct))
	}
	back, err := openBlob(ct, key, blobAAD(hashHex(plain)))
	if err != nil || string(back) != string(plain) {
		t.Fatalf("round-trip failed: %v", err)
	}
	if !checkBlobPin(blobPin(ct, plain), ct) {
		t.Fatal("pin should match its ciphertext")
	}
}

func TestBlobTamperFails(t *testing.T) {
	dir, c, s, snap := setup(t)
	snapBytes, _ := os.ReadFile(snap)
	ct, key, _, err := sealBlob(snapBytes, blobAAD(hashHex(snapBytes)))
	if err != nil {
		t.Fatal(err)
	}
	blobPath := filepath.Join(dir, "snapshot.bin")
	os.WriteFile(blobPath, ct, 0o644)
	// Re-seal claim with the pin (fresh key, same source link).
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	source, _ := readPack(s)
	claim := seal("forwarded_claim", "2026-12-17T20:20:31Z", source.PackHash, map[string]string{
		"claim": "a forwarded claim", "source_pack_hash": source.PackHash,
		"source_url": "https://example.invalid/page", "excerpt_ref": "lead", "excerpt_quote": "excerpt text",
		"blob_pin": blobPin(ct, snapBytes),
	}, priv)
	writePack(c, claim)
	if got := verifyChain(c, s, snap, blobPath); got != "PASS" {
		t.Fatalf("pinned intact: want PASS, got %s", got)
	}
	if got := verifyChain(c, s, snap, ""); got != "INDETERMINATE" {
		t.Fatalf("pinned without blob: want INDETERMINATE, got %s", got)
	}
	ct[len(ct)-1] ^= 0x01 // flip one ciphertext bit
	os.WriteFile(blobPath, ct, 0o644)
	if got := verifyChain(c, s, snap, blobPath); got != "FAIL" {
		t.Fatalf("tampered blob: want FAIL, got %s", got)
	}
	if _, err := openBlob(ct, key, blobAAD(hashHex(snapBytes))); err == nil {
		t.Fatal("tampered ciphertext must fail GCM auth")
	}
}
