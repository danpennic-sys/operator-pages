package veriquote

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	if _, err := Keygen(filepath.Join(dir, "id")); err != nil {
		t.Fatal(err)
	}
	photos := filepath.Join(dir, "photos")
	os.MkdirAll(photos, 0o755)
	os.WriteFile(filepath.Join(photos, "roof.jpg"), []byte("fake-jpeg-bytes"), 0o644)
	quote := filepath.Join(dir, "quote.json")
	os.WriteFile(quote, []byte(`{"quote_total":14200,"currency":"USD","line_items":[{"id":"L1","description":"Tear-off","quantity":28,"unit_price":85},{"id":"L2","description":"Shingles","quantity":28,"unit_price":210},{"id":"L3","description":"Disposal","quantity":1,"unit_price":5940}]}`), 0o644)
	return filepath.Join(dir, "id"), quote, photos
}

func TestSealVerifyPass(t *testing.T) {
	id, quote, photos := fixture(t)
	b, _, err := Seal(id, quote, photos)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(b)
	v, code, m := Verify(data, photos)
	if v != "PASS" || m.QuoteTotal != 14200 {
		t.Fatalf("%s %s", v, code)
	}
}
func TestTamperedPhotoFails(t *testing.T) {
	id, quote, photos := fixture(t)
	b, _, _ := Seal(id, quote, photos)
	os.WriteFile(filepath.Join(photos, "roof.jpg"), []byte("altered"), 0o644)
	data, _ := json.Marshal(b)
	if v, _, _ := Verify(data, photos); v != "FAIL" {
		t.Fatalf("want FAIL got %s", v)
	}
}
func TestTamperedBundleFails(t *testing.T) {
	id, quote, photos := fixture(t)
	b, _, _ := Seal(id, quote, photos)
	b.PayloadHash = "00" + b.PayloadHash[2:]
	data, _ := json.Marshal(b)
	if v, _, _ := Verify(data, ""); v != "FAIL" {
		t.Fatalf("want FAIL got %s", v)
	}
}
func TestIncompleteIndeterminate(t *testing.T) {
	if v, code, _ := Verify([]byte(`{"version":"1"}`), ""); v != "INDETERMINATE" || code != "E_INCOMPLETE" {
		t.Fatalf("%s %s", v, code)
	}
}
func TestTotalMismatchRejectedAtSeal(t *testing.T) {
	id, _, photos := fixture(t)
	bad := filepath.Join(t.TempDir(), "q.json")
	os.WriteFile(bad, []byte(`{"quote_total":999,"line_items":[{"id":"L1","description":"x","quantity":1,"unit_price":1}]}`), 0o644)
	if _, _, err := Seal(id, bad, photos); err == nil {
		t.Fatal("seal must reject total mismatch")
	}
}
