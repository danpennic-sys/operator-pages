// Ingest-proof wrapper (playground prototype, contained, local only).
//
// Hypothesis: outside information can be forwarded with proof if every
// forwarded claim is sealed in a pack that links, by hash, to a sealed
// source snapshot (URL, fetched-at, excerpt, snapshot hash). A receiver
// can then verify offline that (a) the claim pack is unaltered since
// sealing and (b) it points at exactly the source snapshot sealed with it.
//
// Hardened v2 after red-team (see REDTEAM.md): length-prefixed canonical
// encoding (no newline field injection), strict pack parsing (size caps,
// duplicate/unknown JSON keys rejected), excerpt/quote must actually occur
// in the snapshot, prev-pack chain must be supplied or the verdict is
// INDETERMINATE, blob pin binds ciphertext AND plaintext hash, AES-GCM AAD
// binds blob to the snapshot hash, fresh AES key per blob (nonce reuse
// across blobs is harmless), bounded decompression, optional fingerprint
// pin + context binding + expiry.
//
// Limits (printed, claims discipline): PASS proves consistency under the
// public key embedded in the pack. It does NOT prove signer identity
// (pin the fingerprint out-of-band), that the source told the truth, that
// fetched-at/created-at are trusted time (backdating is possible; only
// future-dating and internal inconsistency are caught), that the excerpt
// was complete/fair, or that the snapshot was really fetched from the URL.
// Ed25519 only; no PQC claim.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	maxPackBytes     = 1 << 20  // 1 MiB per pack JSON
	maxSnapshotBytes = 16 << 20 // 16 MiB snapshot / decompressed blob
	maxBlobBytes     = maxSnapshotBytes + (1 << 20)
	maxFields        = 64
	maxFieldKeyLen   = 64
	maxFieldValLen   = 64 << 10
	clockSkew        = 5 * time.Minute
)

// Pack is the sealed unit. Payload is canonicalized with length-prefixed
// fields (v2) and hashed; signature is Ed25519 over the raw 32-byte
// SHA-256 of the canonical payload, mirroring CONTRACT-v1 shape.
type Pack struct {
	Kind      string            `json:"kind"` // source_snapshot | forwarded_claim
	CreatedAt string            `json:"created_at"`
	Fields    map[string]string `json:"fields"`
	PrevPack  string            `json:"prev_pack_hash,omitempty"`
	PublicKey string            `json:"public_key_hex"`
	PackHash  string            `json:"pack_hash"`
	Signature string            `json:"signature_hex"`
}

// canonical v2: domain separator + length-prefixed components. A value
// containing "\nkey=value" can no longer collide with a real field
// (the v1 newline-joined encoding allowed exactly that forgery).
func canonical(p Pack) []byte {
	var b bytes.Buffer
	b.WriteString("operatorpages/ingest-proof/v2\n")
	writeLP := func(s string) {
		fmt.Fprintf(&b, "%d:", len(s))
		b.WriteString(s)
		b.WriteByte('\n')
	}
	writeLP(p.Kind)
	writeLP(p.CreatedAt)
	writeLP(p.PrevPack)
	writeLP(p.PublicKey)
	keys := make([]string, 0, len(p.Fields))
	for k := range p.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(&b, "fields=%d\n", len(keys))
	for _, k := range keys {
		writeLP(k)
		writeLP(p.Fields[k])
	}
	return b.Bytes()
}

func hashHex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// fingerprint is 128 bits of the public-key hash (v1 demo printed 64).
func fingerprint(pub ed25519.PublicKey) string { return hashHex(pub)[:32] }

func seal(kind, createdAt, prev string, fields map[string]string, priv ed25519.PrivateKey) Pack {
	pub := priv.Public().(ed25519.PublicKey)
	f := make(map[string]string, len(fields)+1)
	for k, v := range fields {
		f[k] = v
	}
	if f["pack_id"] == "" { // replay/audit handle; uniqueness is receiver state
		id := make([]byte, 16)
		if _, err := rand.Read(id); err == nil {
			f["pack_id"] = hex.EncodeToString(id)
		}
	}
	p := Pack{Kind: kind, CreatedAt: createdAt, Fields: f, PrevPack: prev,
		PublicKey: hex.EncodeToString(pub)}
	digest := sha256.Sum256(canonical(p))
	p.PackHash = hex.EncodeToString(digest[:])
	p.Signature = hex.EncodeToString(ed25519.Sign(priv, digest[:]))
	return p
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// verifyPack returns PASS / FAIL. Present-but-malformed is FAIL, never
// INDETERMINATE (that verdict is reserved for missing inputs).
func verifyPack(p Pack) string {
	if p.Kind != "source_snapshot" && p.Kind != "forwarded_claim" {
		return "FAIL"
	}
	if _, err := time.Parse(time.RFC3339, p.CreatedAt); err != nil {
		return "FAIL"
	}
	if !isLowerHex(p.PublicKey, 64) || !isLowerHex(p.Signature, 128) || !isLowerHex(p.PackHash, 64) {
		return "FAIL"
	}
	if p.PrevPack != "" && !isLowerHex(p.PrevPack, 64) {
		return "FAIL"
	}
	if len(p.Fields) == 0 || len(p.Fields) > maxFields {
		return "FAIL"
	}
	for k, v := range p.Fields {
		if len(k) == 0 || len(k) > maxFieldKeyLen || len(v) > maxFieldValLen {
			return "FAIL"
		}
		for _, r := range k {
			if unicode.IsControl(r) || r == '=' {
				return "FAIL"
			}
		}
	}
	pub, _ := hex.DecodeString(p.PublicKey)
	sig, _ := hex.DecodeString(p.Signature)
	digest := sha256.Sum256(canonical(p))
	if hex.EncodeToString(digest[:]) != p.PackHash {
		return "FAIL"
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), digest[:], sig) {
		return "FAIL"
	}
	return "PASS"
}

// --- Encrypted compressed snapshot blob ---
// gzip BestCompression (no name/mtime), then AES-256-GCM under a FRESH
// random key per blob, random 12-byte nonce prepended, 16-byte tag.
// Fresh key per blob makes nonce reuse across blobs harmless. AAD binds
// the ciphertext to the snapshot hash, so a blob cannot be transplanted
// onto a different snapshot. Overhead: 28 bytes.
func blobAAD(snapshotSHA256Hex string) []byte {
	return []byte("operatorpages/ingest-proof/v2/blob:" + snapshotSHA256Hex)
}

func sealBlob(plain, aad []byte) (ciphertext, key []byte, gzSize int, err error) {
	if len(plain) > maxSnapshotBytes {
		return nil, nil, 0, fmt.Errorf("snapshot too large")
	}
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, nil, 0, err
	}
	if _, err := gw.Write(plain); err != nil {
		return nil, nil, 0, err
	}
	if err := gw.Close(); err != nil {
		return nil, nil, 0, err
	}
	gzSize = buf.Len()
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, 0, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, 0, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, 0, err
	}
	return gcm.Seal(nonce, nonce, buf.Bytes(), aad), key, gzSize, nil
}

func openBlob(ciphertext, key, aad []byte) ([]byte, error) {
	if len(ciphertext) > maxBlobBytes {
		return nil, fmt.Errorf("blob too large")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize()+gcm.Overhead() {
		return nil, fmt.Errorf("blob too short")
	}
	gz, err := gcm.Open(nil, ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():], aad)
	if err != nil {
		return nil, err // tampered/transplanted ciphertext: GCM auth fails
	}
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	// Bounded decompression: a gzip bomb errors instead of exhausting RAM.
	out, err := io.ReadAll(io.LimitReader(gr, maxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxSnapshotBytes {
		return nil, fmt.Errorf("decompressed blob exceeds %d bytes (bomb guard)", maxSnapshotBytes)
	}
	return out, nil
}

// blobPin v2 binds ciphertext hash+size AND plaintext hash, so a pin
// swapped to a blob of different content is caught against the source
// pack's snapshot hash even before any decryption.
func blobPin(ciphertext, plain []byte) string {
	ct := sha256.Sum256(ciphertext)
	pt := sha256.Sum256(plain)
	return "gz+gcm2:" + base64.RawURLEncoding.EncodeToString(ct[:]) +
		":" + strconv.Itoa(len(ciphertext)) +
		":" + base64.RawURLEncoding.EncodeToString(pt[:])
}

func parseBlobPin(pin string) (ctHashB64 string, size int, plainHashHex string, ok bool) {
	parts := strings.Split(pin, ":")
	if len(parts) != 4 || parts[0] != "gz+gcm2" {
		return "", 0, "", false
	}
	size, err := strconv.Atoi(parts[2])
	if err != nil || size < 0 {
		return "", 0, "", false
	}
	pt, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(pt) != 32 {
		return "", 0, "", false
	}
	ct, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(ct) != 32 {
		return "", 0, "", false
	}
	return parts[1], size, hex.EncodeToString(pt), true
}

func checkBlobPin(pin string, ciphertext []byte) bool {
	ctHashB64, size, _, ok := parseBlobPin(pin)
	if !ok || size != len(ciphertext) {
		return false
	}
	h := sha256.Sum256(ciphertext)
	return ctHashB64 == base64.RawURLEncoding.EncodeToString(h[:])
}

func writePack(path string, p Pack) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func readFileCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, max)
	}
	return data, nil
}

// readPack is strict: size cap, unknown fields rejected, trailing data
// rejected, duplicate JSON keys (top level and inside fields) rejected —
// a pack must mean the same thing to every parser.
func readPack(path string) (Pack, error) {
	var p Pack
	data, err := readFileCapped(path, maxPackBytes)
	if err != nil {
		return p, err
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return p, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	if dec.More() {
		return p, fmt.Errorf("trailing data after pack JSON")
	}
	return p, nil
}

func rejectDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := ktok.(string)
				if seen[key] {
					return fmt.Errorf("duplicate JSON key %q", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		}
		return nil
	}
	return walk()
}

// normalizeWS collapses whitespace so a quote wrapped across lines in
// the snapshot still matches; it does not fold case or punctuation.
func normalizeWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

type verifyOptions struct {
	PinFingerprint  string // if set, both packs must match this signer fingerprint
	ExpectedContext string // if set, claim fields["context"] must equal it (anti-replay)
	PrevPackPaths   []string
	BlobKeyPath     string // if set, blob is decrypted and must equal snapshot
	Now             time.Time
}

func verifyChain(claimPath, sourcePath, snapshotPath, blobPath string) string {
	return verifyChainOpts(claimPath, sourcePath, snapshotPath, blobPath, verifyOptions{})
}

func verifyChainOpts(claimPath, sourcePath, snapshotPath, blobPath string, opts verifyOptions) string {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	claim, err := readPack(claimPath)
	if err != nil {
		return "INDETERMINATE"
	}
	source, err := readPack(sourcePath)
	if err != nil {
		return "INDETERMINATE"
	}
	snap, err := readFileCapped(snapshotPath, maxSnapshotBytes)
	if err != nil {
		return "INDETERMINATE"
	}
	if verifyPack(claim) != "PASS" || verifyPack(source) != "PASS" {
		return "FAIL"
	}
	if claim.Kind != "forwarded_claim" || source.Kind != "source_snapshot" {
		return "FAIL"
	}
	// Signer pinning: the only defense against key substitution.
	if opts.PinFingerprint != "" {
		for _, p := range []Pack{claim, source} {
			pub, _ := hex.DecodeString(p.PublicKey)
			if fingerprint(ed25519.PublicKey(pub)) != opts.PinFingerprint {
				return "FAIL"
			}
		}
	}
	// Required fields, cross-links.
	if source.Fields["url"] == "" || source.Fields["snapshot_sha256"] == "" ||
		source.Fields["excerpt"] == "" || claim.Fields["claim"] == "" ||
		claim.Fields["excerpt_quote"] == "" {
		return "FAIL"
	}
	if claim.Fields["source_pack_hash"] != source.PackHash {
		return "FAIL"
	}
	if claim.Fields["source_url"] != source.Fields["url"] {
		return "FAIL"
	}
	if hashHex(snap) != source.Fields["snapshot_sha256"] {
		return "FAIL"
	}
	// Excerpt laundering guard: sealed excerpt and the claim's quote
	// must actually occur in the sealed snapshot.
	snapNorm := normalizeWS(string(snap))
	if !strings.Contains(snapNorm, normalizeWS(source.Fields["excerpt"])) ||
		!strings.Contains(snapNorm, normalizeWS(claim.Fields["excerpt_quote"])) {
		return "FAIL"
	}
	// Time sanity (backdating into the past remains possible — residual).
	claimAt, _ := time.Parse(time.RFC3339, claim.CreatedAt)
	sourceAt, _ := time.Parse(time.RFC3339, source.CreatedAt)
	if claimAt.After(now.Add(clockSkew)) || sourceAt.After(now.Add(clockSkew)) {
		return "FAIL" // future-dated
	}
	if claimAt.Before(sourceAt) {
		return "FAIL" // claim predates its source
	}
	if fetched, err := time.Parse(time.RFC3339, source.Fields["fetched_at"]); err == nil {
		if fetched.After(sourceAt.Add(clockSkew)) {
			return "FAIL" // fetched after sealing: inconsistent
		}
	}
	if exp := claim.Fields["expires_at"]; exp != "" {
		expAt, err := time.Parse(time.RFC3339, exp)
		if err != nil || now.After(expAt) {
			return "FAIL"
		}
	}
	// Anti-replay context binding.
	if opts.ExpectedContext != "" && claim.Fields["context"] != opts.ExpectedContext {
		return "FAIL"
	}
	// Chain: prev must be the source, or the full prev sequence must be
	// supplied and verify link-by-link back to the source. Otherwise
	// INDETERMINATE, never PASS (v1 ignored prev entirely).
	if claim.PrevPack != source.PackHash {
		if len(opts.PrevPackPaths) == 0 {
			return "INDETERMINATE"
		}
		prevPacks := make([]Pack, 0, len(opts.PrevPackPaths))
		for _, pp := range opts.PrevPackPaths {
			p, err := readPack(pp)
			if err != nil {
				return "INDETERMINATE"
			}
			if verifyPack(p) != "PASS" || p.Fields["source_pack_hash"] != source.PackHash {
				return "FAIL"
			}
			prevPacks = append(prevPacks, p)
		}
		// prevPacks ordered oldest-first; walk from claim backwards.
		expect := claim.PrevPack
		for i := len(prevPacks) - 1; i >= 0; i-- {
			if prevPacks[i].PackHash != expect {
				return "FAIL"
			}
			expect = prevPacks[i].PrevPack
		}
		if expect != source.PackHash {
			return "FAIL"
		}
	}
	// Blob pin.
	if pin, ok := claim.Fields["blob_pin"]; ok {
		_, _, plainHashHex, pinOK := parseBlobPin(pin)
		if !pinOK {
			return "FAIL"
		}
		if plainHashHex != source.Fields["snapshot_sha256"] {
			return "FAIL" // pin swapped to different plaintext
		}
		if blobPath == "" {
			return "INDETERMINATE"
		}
		blob, err := readFileCapped(blobPath, maxBlobBytes)
		if err != nil {
			return "INDETERMINATE"
		}
		if !checkBlobPin(pin, blob) {
			return "FAIL"
		}
		if opts.BlobKeyPath != "" {
			key, err := readFileCapped(opts.BlobKeyPath, 1024)
			if err != nil {
				return "INDETERMINATE"
			}
			plain, err := openBlob(blob, key, blobAAD(source.Fields["snapshot_sha256"]))
			if err != nil || hashHex(plain) != source.Fields["snapshot_sha256"] {
				return "FAIL"
			}
		}
	}
	return "PASS"
}

// detectFork reports whether two distinct packs claim the same parent.
// A single pack cannot prove no fork exists; receivers must keep the
// set of prev hashes they have accepted (residual, documented).
func detectFork(packs []Pack) bool {
	byPrev := map[string]string{}
	for _, p := range packs {
		if p.PrevPack == "" {
			continue
		}
		if other, seen := byPrev[p.PrevPack]; seen && other != p.PackHash {
			return true
		}
		byPrev[p.PrevPack] = p.PackHash
	}
	return false
}

// detectReplay reports duplicate pack_id values in a received set.
func detectReplay(packs []Pack) bool {
	seen := map[string]bool{}
	for _, p := range packs {
		id := p.Fields["pack_id"]
		if id == "" {
			continue
		}
		if seen[id] {
			return true
		}
		seen[id] = true
	}
	return false
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: ingest-proof <demo|verify> [args]")
		os.Exit(3)
	}
	switch os.Args[1] {
	case "demo":
		dir := "demo"
		if len(os.Args) > 2 {
			dir = os.Args[2]
		}
		if err := runDemo(dir); err != nil {
			fmt.Println("INDETERMINATE:", err)
			os.Exit(3)
		}
	case "verify":
		// verify <claim> <source> <snapshot> [blob] [--pin FP] [--context C]
		//        [--prev pack.json]... [--key snapshot.key]
		args := os.Args[2:]
		var positional []string
		var opts verifyOptions
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "--pin", "--context", "--prev", "--key":
				if i+1 >= len(args) {
					fmt.Println("INDETERMINATE: flag needs a value")
					os.Exit(3)
				}
				i++
				switch args[i-1] {
				case "--pin":
					opts.PinFingerprint = args[i]
				case "--context":
					opts.ExpectedContext = args[i]
				case "--prev":
					opts.PrevPackPaths = append(opts.PrevPackPaths, args[i])
				case "--key":
					opts.BlobKeyPath = args[i]
				}
			default:
				positional = append(positional, args[i])
			}
		}
		if len(positional) != 3 && len(positional) != 4 {
			fmt.Println("INDETERMINATE: verify needs claim pack, source pack, snapshot file, optional blob")
			os.Exit(3)
		}
		blobPath := ""
		if len(positional) == 4 {
			blobPath = positional[3]
		}
		verdict := verifyChainOpts(positional[0], positional[1], positional[2], blobPath, opts)
		fmt.Println(verdict)
		switch verdict {
		case "PASS":
			os.Exit(0)
		case "FAIL":
			os.Exit(1)
		default:
			os.Exit(3)
		}
	default:
		fmt.Println("INDETERMINATE: unknown command")
		os.Exit(3)
	}
}

func runDemo(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader) // throwaway playground key
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)

	snapshotPath := filepath.Join(dir, "snapshot.txt")
	snap, err := readFileCapped(snapshotPath, maxSnapshotBytes)
	if err != nil {
		return fmt.Errorf("snapshot missing (demo input): %w", err)
	}
	snapHash := hashHex(snap)
	blob, aesKey, gzSize, err := sealBlob(snap, blobAAD(snapHash))
	if err != nil {
		return err
	}
	blobPath := filepath.Join(dir, "snapshot.bin")
	if err := os.WriteFile(blobPath, blob, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "snapshot.key"), aesKey, 0o600); err != nil {
		return err
	}
	roundTrip, err := openBlob(blob, aesKey, blobAAD(snapHash))
	if err != nil || !bytes.Equal(roundTrip, snap) {
		return fmt.Errorf("blob round-trip failed: %v", err)
	}
	pin := blobPin(blob, snap)
	fmt.Printf("snapshot sizes: raw=%d gzip=%d ciphertext=%d (%.1f%% of raw) pin=%s\n",
		len(snap), gzSize, len(blob), 100*float64(len(blob))/float64(len(snap)), pin)

	excerpt := "Content Credentials are cryptographically signed metadata structures, known as C2PA manifests, that provide a verifiable record of a digital asset's provenance and modification history."
	now := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)

	source := seal("source_snapshot", now, "", map[string]string{
		"url":             "https://en.wikipedia.org/wiki/Content_Credentials",
		"title":           "Content Credentials",
		"fetched_at":      now,
		"page_crawled_at": "2026-12-17T09:23:00Z",
		"excerpt":         excerpt,
		"excerpt_ref":     "lead paragraph of fetched text",
		"snapshot_sha256": snapHash,
		"limits":          "PASS=consistency under embedded key only; not identity, not source truth, fetched_at untrusted",
	}, priv)
	if err := writePack(filepath.Join(dir, "source-pack.json"), source); err != nil {
		return err
	}
	fmt.Printf("source pack sealed  hash=%s\n", source.PackHash)
	fmt.Printf("key fingerprint (pin out-of-band): %s\n", fingerprint(pub))

	claims := []struct{ text, quote, ref string }{
		{"C2PA manifests provide a verifiable record of a digital asset's provenance and modification history.", excerpt, "lead paragraph"},
		{"Latest C2PA release shown on the page is 2.5, dated October 9, 2026.", "Latest release: 2.5, October 9, 2026", "infobox, Latest release"},
		{"Critics argue cryptographic validity is not a guarantee of objective truth; the system certifies metadata history, not factual accuracy.", "cryptographic validity is not a guarantee of objective truth", "Criticism and limitations"},
	}
	prev := source.PackHash
	var prevPaths []string
	for i, c := range claims {
		claim := seal("forwarded_claim", now, prev, map[string]string{
			"claim":            c.text,
			"source_pack_hash": source.PackHash,
			"source_url":       source.Fields["url"],
			"excerpt_quote":    c.quote,
			"excerpt_ref":      c.ref,
			"context":          "playground-demo",
			"forwarded_by":     "playground demo (throwaway key)",
			"blob_pin":         pin,
		}, priv)
		name := filepath.Join(dir, fmt.Sprintf("claim-%d-pack.json", i+1))
		if err := writePack(name, claim); err != nil {
			return err
		}
		verdict := verifyChainOpts(name, filepath.Join(dir, "source-pack.json"), snapshotPath, blobPath,
			verifyOptions{PinFingerprint: fingerprint(pub), ExpectedContext: "playground-demo",
				PrevPackPaths: prevPaths, BlobKeyPath: filepath.Join(dir, "snapshot.key")})
		fmt.Printf("claim %d forwarded   hash=%s verify=%s\n", i+1, claim.PackHash, verdict)
		prev = claim.PackHash
		prevPaths = append(prevPaths, name)
	}
	return nil
}
