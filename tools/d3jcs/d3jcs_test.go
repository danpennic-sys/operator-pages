package d3jcs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestVectorsR02(t *testing.T) {
	raw, err := os.ReadFile("testdata/cag-jcs-sha256-r0.2.vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != "251b4dc3a7e498967dfaf9616d59e63e433ad8dc017b585087762079b31fce61" {
		t.Fatal("fixture swapped or edited; refusing to run")
	}
	var doc struct {
		Vectors []map[string]interface{} `json:"vectors"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	pass := 0
	for _, v := range doc.Vectors {
		name := v["id"].(string)
		var ok bool
		if rawIn, isReject := v["raw_input"].(string); isReject {
			_, err := Admit([]byte(rawIn))
			ok = err != nil
		} else if name == "record-d3-minimal" {
			b, _ := json.Marshal(v["input"])
			rec, err := Admit(b)
			if err == nil {
				h, herr := rec.ComputeHash()
				ok = herr == nil && h == v["sha256_prefixed"].(string)
			}
		} else if name == "record-appendix-b2-hash-only" {
			jcs, err := EmitJCS(v["input"], 0)
			if err == nil {
				h := sha256.New()
				h.Write(Prefix)
				h.Write(jcs)
				ok = hex.EncodeToString(h.Sum(nil)) == v["sha256_prefixed"].(string)
			}
		} else if v["record_admission"] == "reject" {
			_, err := EmitJCS(v["input"], 0)
			ok = err != nil
		} else {
			jcs, err := EmitJCS(v["input"], 0)
			if err == nil {
				sum := sha256.Sum256(jcs)
				ok = hex.EncodeToString(sum[:]) == v["sha256"].(string) &&
					string(jcs) == v["canonical"].(string)
			}
		}
		if !ok {
			t.Errorf("vector failed: %s", name)
		} else {
			pass++
		}
	}
	if pass != 17 {
		t.Fatalf("vectors %d/17", pass)
	}
}

func TestRedTeam(t *testing.T) {
	base := `{"id":"x","schema":"s","admitted_at":"2026-12-21T23:11:55Z","type":"t","payload":{},"canon":"jcs-sha256-r0.1","prev":"` + strings.Repeat("0", 64) + `"}`
	reject := map[string]string{
		"unknown":        strings.Replace(base, `"prev"`, `"approved_by_client":true,"prev"`, 1),
		"deep":           strings.Repeat("[", 100000) + strings.Repeat("]", 100000),
		"lone-surrogate": `{"a":"\ud800"}`,
		"escape-dup":     `{"a":1,"\u0061":2}`,
		"genesis":        strings.Replace(base, strings.Repeat("0", 64), "GENESIS", 1),
		"upper-prev":     strings.Replace(base, strings.Repeat("0", 64), strings.Repeat("A", 64), 1),
		"trailing":       "{} {}",
	}
	for name, raw := range reject {
		if _, err := Admit([]byte(raw)); err == nil {
			t.Errorf("%s admitted, want reject", name)
		}
	}
	if err := RejectForbiddenTokens([]byte(`{"a":"\ud83d\ude00"}`)); err != nil {
		t.Errorf("surrogate pair rejected: %v", err)
	}
	rec, err := Admit([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Seal(); err != nil {
		t.Fatal(err)
	}
}
