// VeriQuote: seal field quotes into CONTRACT-v1 bundles (QuantumGuard v1).
// Payload is the canonical quote manifest; signature is Ed25519 over the
// raw 32-byte SHA-256 payload hash, exactly as the frozen verifier expects.
package veriquote

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type LineItem struct {
	ID          string  `json:"id"`
	Description string  `json:"description"`
	Quantity    float64 `json:"quantity"`
	UnitPrice   float64 `json:"unit_price"`
}
type Media struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Manifest struct {
	Version    string     `json:"version"`
	OperatorID string     `json:"operator_id"`
	QuoteTotal float64    `json:"quote_total"`
	Currency   string     `json:"currency"`
	LineItems  []LineItem `json:"line_items"`
	Media      []Media    `json:"media"`
	CreatedAt  string     `json:"created_at"`
}
type Bundle struct {
	Version     string `json:"version"`
	Payload     string `json:"payload"`
	PayloadHash string `json:"payload_hash"`
	Signature   string `json:"signature"`
	PublicKey   string `json:"public_key"`
	Alg         string `json:"alg"`
}
type Quote struct {
	QuoteTotal float64    `json:"quote_total"`
	Currency   string     `json:"currency"`
	LineItems  []LineItem `json:"line_items"`
}

func Keygen(dir string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.key"), []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.pub"), []byte(hex.EncodeToString(pub)), 0o644); err != nil {
		return "", err
	}
	return hex.EncodeToString(pub), nil
}

func loadKey(dir string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(filepath.Join(dir, "identity.key"))
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("bad identity key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func totalOf(items []LineItem) float64 {
	t := 0.0
	for _, li := range items {
		t += li.Quantity * li.UnitPrice
	}
	return math.Round(t*100) / 100
}

func Seal(keyDir, quotePath, photosDir string) (Bundle, Manifest, error) {
	priv, err := loadKey(keyDir)
	if err != nil {
		return Bundle{}, Manifest{}, err
	}
	qb, err := os.ReadFile(quotePath)
	if err != nil {
		return Bundle{}, Manifest{}, err
	}
	var q Quote
	if err := json.Unmarshal(qb, &q); err != nil {
		return Bundle{}, Manifest{}, fmt.Errorf("quote.json: %w", err)
	}
	if q.Currency == "" {
		q.Currency = "USD"
	}
	if math.Abs(totalOf(q.LineItems)-q.QuoteTotal) > 0.005 {
		return Bundle{}, Manifest{}, fmt.Errorf("line items sum %.2f != quote_total %.2f", totalOf(q.LineItems), q.QuoteTotal)
	}
	var media []Media
	if photosDir != "" {
		entries, err := os.ReadDir(photosDir)
		if err != nil {
			return Bundle{}, Manifest{}, err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(photosDir, e.Name()))
			if err != nil {
				return Bundle{}, Manifest{}, err
			}
			sum := sha256.Sum256(data)
			media = append(media, Media{Path: "photos/" + e.Name(), SHA256: hex.EncodeToString(sum[:])})
		}
		sort.Slice(media, func(i, j int) bool { return media[i].Path < media[j].Path })
	}
	if media == nil {
		media = []Media{}
	}
	pub := priv.Public().(ed25519.PublicKey)
	m := Manifest{
		Version: "CONTRACT-v1", OperatorID: hex.EncodeToString(pub)[:16],
		QuoteTotal: q.QuoteTotal, Currency: q.Currency, LineItems: q.LineItems,
		Media: media, CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return Bundle{}, Manifest{}, err
	}
	if len(payload) > 512<<10 {
		return Bundle{}, Manifest{}, fmt.Errorf("manifest exceeds CONTRACT-v1 payload limit")
	}
	hash := sha256.Sum256(payload)
	sig := ed25519.Sign(priv, hash[:])
	return Bundle{
		Version: "1", Payload: base64.StdEncoding.EncodeToString(payload),
		PayloadHash: hex.EncodeToString(hash[:]), Signature: hex.EncodeToString(sig),
		PublicKey: hex.EncodeToString(pub), Alg: "ed25519",
	}, m, nil
}

// Verify returns PASS / FAIL / INDETERMINATE, mirroring CONTRACT-v1 rules,
// plus VeriQuote checks: media digests (when photosDir given) and total binding.
func Verify(bundleData []byte, photosDir string) (string, string, *Manifest) {
	var b Bundle
	dec := json.NewDecoder(strings.NewReader(string(bundleData)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return "INDETERMINATE", "E_MALFORMED_JSON", nil
	}
	if b.Version == "" || b.Payload == "" || b.PayloadHash == "" || b.Signature == "" || b.PublicKey == "" || b.Alg == "" {
		return "INDETERMINATE", "E_INCOMPLETE", nil
	}
	if b.Version != "1" {
		return "INDETERMINATE", "E_UNSUPPORTED_VERSION", nil
	}
	if b.Alg != "ed25519" {
		return "INDETERMINATE", "E_UNSUPPORTED_ALG", nil
	}
	payload, err := base64.StdEncoding.DecodeString(b.Payload)
	if err != nil {
		return "INDETERMINATE", "E_MALFORMED_ENCODING", nil
	}
	hash := sha256.Sum256(payload)
	if hex.EncodeToString(hash[:]) != b.PayloadHash {
		return "FAIL", "E_HASH_MISMATCH", nil
	}
	pub, err1 := hex.DecodeString(b.PublicKey)
	sig, err2 := hex.DecodeString(b.Signature)
	if err1 != nil || err2 != nil || len(pub) != 32 || len(sig) != 64 {
		return "INDETERMINATE", "E_MALFORMED_ENCODING", nil
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), hash[:], sig) {
		return "FAIL", "E_SIG_FAIL", nil
	}
	var m Manifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return "INDETERMINATE", "E_MALFORMED_JSON", nil
	}
	if math.Abs(totalOf(m.LineItems)-m.QuoteTotal) > 0.005 {
		return "FAIL", "E_TOTAL_MISMATCH", &m
	}
	if photosDir != "" {
		for _, md := range m.Media {
			data, err := os.ReadFile(filepath.Join(photosDir, filepath.Base(md.Path)))
			if err != nil {
				return "FAIL", "E_MEDIA_MISSING:" + md.Path, &m
			}
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != md.SHA256 {
				return "FAIL", "E_MEDIA_MISMATCH:" + md.Path, &m
			}
		}
	}
	return "PASS", "OK", &m
}

func HTMLPack(m Manifest, b Bundle) string {
	var rows strings.Builder
	for _, li := range m.LineItems {
		fmt.Fprintf(&rows, "<tr><td>%s</td><td>%s</td><td>%g</td><td>%.2f</td></tr>", li.ID, li.Description, li.Quantity, li.UnitPrice)
	}
	var media strings.Builder
	for _, md := range m.Media {
		fmt.Fprintf(&media, "<li>%s — sha256 %s</li>", md.Path, md.SHA256)
	}
	return fmt.Sprintf(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>VeriQuote Evidence Pack</title></head><body>
<h1>Sealed Quote — Proof over Promise</h1>
<p>Operator %s · %s · Total %.2f %s</p>
<table border="1"><tr><th>ID</th><th>Description</th><th>Qty</th><th>Unit</th></tr>%s</table>
<h2>Media digests</h2><ul>%s</ul>
<p>Verify offline: <code>qg verify bundle.vq</code> — PASS proves consistency under the embedded key, not signer identity.</p>
<p>Public key: %s<br>Payload hash: %s</p>
</body></html>`, m.OperatorID, m.CreatedAt, m.QuoteTotal, m.Currency, rows.String(), media.String(), b.PublicKey, b.PayloadHash)
}
