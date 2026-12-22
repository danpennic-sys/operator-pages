// Package d3jcs: OP-EVIDENCE-001 D-3 record + jcs-sha256-r0.1.
// Hash = SHA-256(prefix || JCS(record, hash removed, canon kept)).
// Raw-token rejection before any value is built. Go twin of the Rust
// evidence_core::d3_jcs module; same vectors, same verdicts.
package d3jcs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var Prefix = []byte("OP-EVIDENCE-RECORD-v1\n")

const Canon = "jcs-sha256-r0.1"
const MaxDepth = 128
const maxInt = (1 << 53) - 1

type Record struct {
	ID          string          `json:"id"`
	Schema      string          `json:"schema"`
	AdmittedAt  string          `json:"admitted_at"`
	Type        string          `json:"type"`
	Payload     json.RawMessage `json:"payload,omitempty"`
	PayloadRef  string          `json:"payload_ref,omitempty"`
	Canon       string          `json:"canon"`
	Hash        string          `json:"hash,omitempty"`
	Prev        string          `json:"prev"`
	Label       string          `json:"label,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
}

var coreFields = map[string]bool{
	"id": true, "schema": true, "admitted_at": true, "type": true,
	"payload": true, "payload_ref": true, "canon": true, "hash": true,
	"prev": true, "label": true, "metadata": true,
}

// Admit is the full gate: raw scan, unknown-field rejection, validation.
func Admit(raw []byte) (*Record, error) {
	if err := RejectForbiddenTokens(raw); err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, err
	}
	for k := range top {
		if !coreFields[k] {
			return nil, fmt.Errorf("unknown field %q", k)
		}
	}
	var r Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

func is64Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (r *Record) Validate() error {
	if r.Canon != Canon {
		return fmt.Errorf("unsupported canon: %s", r.Canon)
	}
	if !strings.HasSuffix(r.AdmittedAt, "Z") {
		return fmt.Errorf("admitted_at not RFC 3339 UTC")
	}
	if _, err := time.Parse(time.RFC3339, r.AdmittedAt); err != nil {
		return fmt.Errorf("admitted_at not RFC 3339 UTC")
	}
	if (r.Payload == nil) == (r.PayloadRef == "") {
		return fmt.Errorf("exactly one of payload or payload_ref required")
	}
	if r.Prev == "GENESIS" {
		return fmt.Errorf("literal GENESIS not admitted; use 64 zero hex digits")
	}
	if !is64Hex(r.Prev) {
		return fmt.Errorf("prev must be 64 lowercase hex digits")
	}
	if r.Hash != "" && !is64Hex(r.Hash) {
		return fmt.Errorf("hash must be 64 lowercase hex digits")
	}
	if r.PayloadRef != "" && !(strings.HasPrefix(r.PayloadRef, "sha-256:") && is64Hex(r.PayloadRef[8:])) {
		return fmt.Errorf("payload_ref must be sha-256:<64-lowercase-hex>")
	}
	return nil
}

// ComputeHash hashes the record with hash removed, canon kept.
func (r *Record) ComputeHash() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	var v interface{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return "", err
	}
	delete(v.(map[string]interface{}), "hash")
	jcs, err := EmitJCS(v, 0)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(Prefix)
	h.Write(jcs)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (r *Record) Seal() error {
	h, err := r.ComputeHash()
	if err != nil {
		return err
	}
	r.Hash = h
	return nil
}

// EmitJCS is the strict emitter: NFC, 0x21-0x7E field names,
// integers within +/-(2^53-1), exact RFC 8785 escaping, depth cap.
func EmitJCS(v interface{}, depth int) ([]byte, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("nesting depth exceeds %d", MaxDepth)
	}
	switch t := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			for i := 0; i < len(k); i++ {
				if k[i] < 0x21 || k[i] > 0x7E {
					return nil, fmt.Errorf("field name not 0x21-0x7E: %s", k)
				}
			}
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := utf16.Encode([]rune(keys[i])), utf16.Encode([]rune(keys[j]))
			for x := 0; x < len(a) && x < len(b); x++ {
				if a[x] != b[x] {
					return a[x] < b[x]
				}
			}
			return len(a) < len(b)
		})
		var buf bytes.Buffer
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(escapeString(k))
			buf.WriteByte(':')
			b, err := EmitJCS(t[k], depth+1)
			if err != nil {
				return nil, err
			}
			buf.Write(b)
		}
		buf.WriteByte('}')
		return buf.Bytes(), nil
	case []interface{}:
		var buf bytes.Buffer
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			b, err := EmitJCS(e, depth+1)
			if err != nil {
				return nil, err
			}
			buf.Write(b)
		}
		buf.WriteByte(']')
		return buf.Bytes(), nil
	case string:
		if !norm.NFC.IsNormalString(t) {
			return nil, fmt.Errorf("string not NFC")
		}
		return []byte(escapeString(t)), nil
	case json.Number:
		s := t.String()
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != s {
			return nil, fmt.Errorf("floating-point or non-integer number forbidden: %s", s)
		}
		if n < -maxInt || n > maxInt {
			return nil, fmt.Errorf("integer outside +/-(2^53-1); carry as string")
		}
		return []byte(s), nil
	case bool:
		if t {
			return []byte("true"), nil
		}
		return []byte("false"), nil
	case nil:
		return []byte("null"), nil
	default:
		return nil, fmt.Errorf("unsupported type %T", v)
	}
}

func escapeString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range s {
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, c)
			} else {
				b.WriteRune(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// RejectForbiddenTokens scans raw JSON: duplicate keys, non-plain-integer
// number tokens, -0, leading zeros, out-of-range, depth, trailing data,
// lone surrogates. Runs before any value is built.
func RejectForbiddenTokens(raw []byte) error {
	s := &scanner{b: raw}
	s.ws()
	if err := s.value(0); err != nil {
		return err
	}
	s.ws()
	if s.i != len(s.b) {
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}

type scanner struct {
	b []byte
	i int
}

func (s *scanner) ws() {
	for s.i < len(s.b) && (s.b[s.i] == ' ' || s.b[s.i] == '\t' || s.b[s.i] == '\n' || s.b[s.i] == '\r') {
		s.i++
	}
}

func (s *scanner) value(depth int) error {
	if depth > MaxDepth {
		return fmt.Errorf("nesting depth exceeds %d", MaxDepth)
	}
	s.ws()
	if s.i >= len(s.b) {
		return fmt.Errorf("unexpected end")
	}
	switch c := s.b[s.i]; {
	case c == '{':
		return s.object(depth)
	case c == '[':
		return s.array(depth)
	case c == '"':
		_, err := s.str()
		return err
	case c == 't' || c == 'f' || c == 'n':
		return s.literal()
	case c == '-' || c >= '0' && c <= '9':
		return s.number()
	default:
		return fmt.Errorf("unexpected byte at %d", s.i)
	}
}

func (s *scanner) object(depth int) error {
	s.i++
	s.ws()
	seen := map[string]bool{}
	if s.i < len(s.b) && s.b[s.i] == '}' {
		s.i++
		return nil
	}
	for {
		s.ws()
		if s.i >= len(s.b) || s.b[s.i] != '"' {
			return fmt.Errorf("object key must be string")
		}
		k, err := s.str()
		if err != nil {
			return err
		}
		if seen[k] {
			return fmt.Errorf("duplicate object key: %s", k)
		}
		seen[k] = true
		s.ws()
		if s.i >= len(s.b) || s.b[s.i] != ':' {
			return fmt.Errorf("expected ':' after key")
		}
		s.i++
		if err := s.value(depth + 1); err != nil {
			return err
		}
		s.ws()
		if s.i >= len(s.b) {
			return fmt.Errorf("unterminated object")
		}
		if s.b[s.i] == '}' {
			s.i++
			return nil
		}
		if s.b[s.i] != ',' {
			return fmt.Errorf("expected ',' or '}'")
		}
		s.i++
	}
}

func (s *scanner) array(depth int) error {
	s.i++
	s.ws()
	if s.i < len(s.b) && s.b[s.i] == ']' {
		s.i++
		return nil
	}
	for {
		if err := s.value(depth + 1); err != nil {
			return err
		}
		s.ws()
		if s.i >= len(s.b) {
			return fmt.Errorf("unterminated array")
		}
		if s.b[s.i] == ']' {
			s.i++
			return nil
		}
		if s.b[s.i] != ',' {
			return fmt.Errorf("expected ',' or ']'")
		}
		s.i++
	}
}

func (s *scanner) str() (string, error) {
	s.i++ // opening quote
	var b strings.Builder
	for s.i < len(s.b) {
		c := s.b[s.i]
		switch {
		case c == '"':
			s.i++
			return b.String(), nil
		case c == '\\':
			s.i++
			if s.i >= len(s.b) {
				return "", fmt.Errorf("unterminated escape")
			}
			switch e := s.b[s.i]; e {
			case '"', '\\', '/':
				b.WriteByte(e)
				s.i++
			case 'b':
				b.WriteByte('\b')
				s.i++
			case 'f':
				b.WriteByte('\f')
				s.i++
			case 'n':
				b.WriteByte('\n')
				s.i++
			case 'r':
				b.WriteByte('\r')
				s.i++
			case 't':
				b.WriteByte('\t')
				s.i++
			case 'u':
				r, err := s.unicodeEscape()
				if err != nil {
					return "", err
				}
				b.WriteRune(r)
			default:
				return "", fmt.Errorf("bad escape")
			}
		case c < 0x20:
			return "", fmt.Errorf("unescaped control in string")
		default:
			r, size := utf8.DecodeRune(s.b[s.i:])
			if r == utf8.RuneError && size == 1 {
				return "", fmt.Errorf("invalid UTF-8 in string")
			}
			b.WriteRune(r)
			s.i += size
		}
	}
	return "", fmt.Errorf("unterminated string")
}

func (s *scanner) hex4() (int, error) {
	if s.i+4 >= len(s.b) {
		return 0, fmt.Errorf("bad unicode escape")
	}
	n, err := strconv.ParseInt(string(s.b[s.i+1:s.i+5]), 16, 32)
	if err != nil {
		return 0, fmt.Errorf("bad unicode escape")
	}
	s.i += 5
	return int(n), nil
}

func (s *scanner) unicodeEscape() (rune, error) {
	cp, err := s.hex4()
	if err != nil {
		return 0, err
	}
	if cp >= 0xD800 && cp <= 0xDBFF {
		if s.i+1 < len(s.b) && s.b[s.i] == '\\' && s.b[s.i+1] == 'u' {
			s.i++
			lo, err := s.hex4()
			if err != nil {
				return 0, err
			}
			if lo >= 0xDC00 && lo <= 0xDFFF {
				return rune(0x10000 + (cp-0xD800)*0x400 + (lo - 0xDC00)), nil
			}
			return 0, fmt.Errorf("lone high surrogate")
		}
		return 0, fmt.Errorf("lone high surrogate")
	}
	if cp >= 0xDC00 && cp <= 0xDFFF {
		return 0, fmt.Errorf("lone low surrogate")
	}
	return rune(cp), nil
}

func (s *scanner) number() error {
	start := s.i
	if s.b[s.i] == '-' {
		s.i++
	}
	if s.i >= len(s.b) || s.b[s.i] < '0' || s.b[s.i] > '9' {
		return fmt.Errorf("invalid number")
	}
	if s.b[s.i] == '0' {
		s.i++
		if s.i < len(s.b) && s.b[s.i] >= '0' && s.b[s.i] <= '9' {
			return fmt.Errorf("leading zero in number")
		}
	} else {
		for s.i < len(s.b) && s.b[s.i] >= '0' && s.b[s.i] <= '9' {
			s.i++
		}
	}
	if s.i < len(s.b) && (s.b[s.i] == '.' || s.b[s.i] == 'e' || s.b[s.i] == 'E') {
		return fmt.Errorf("floating-point or exponent form forbidden")
	}
	tok := string(s.b[start:s.i])
	if tok == "-0" {
		return fmt.Errorf("-0 forbidden")
	}
	n, err := strconv.ParseInt(tok, 10, 64)
	if err != nil || n < -maxInt || n > maxInt {
		return fmt.Errorf("integer outside +/-(2^53-1); carry as string")
	}
	return nil
}

func (s *scanner) literal() error {
	rest := string(s.b[s.i:])
	for _, lit := range []string{"true", "false", "null"} {
		if strings.HasPrefix(rest, lit) {
			s.i += len(lit)
			return nil
		}
	}
	return fmt.Errorf("invalid literal")
}
