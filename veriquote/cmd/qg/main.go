package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	vq "veriquote"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: qg keygen|seal|verify")
		os.Exit(3)
	}
	switch os.Args[1] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ExitOnError)
		out := fs.String("out", filepath.Join(os.Getenv("HOME"), ".veriquote"), "identity dir")
		fs.Parse(os.Args[2:])
		pub, err := vq.Keygen(*out)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("identity created in %s\npublic_key %s\nBack up identity.key. There is no vendor reset.\n", *out, pub)
	case "seal":
		fs := flag.NewFlagSet("seal", flag.ExitOnError)
		key := fs.String("key", filepath.Join(os.Getenv("HOME"), ".veriquote"), "identity dir")
		quote := fs.String("quote", "", "quote.json")
		photos := fs.String("photos", "", "photos dir")
		out := fs.String("out", "bundle.vq", "output bundle")
		fs.Parse(os.Args[2:])
		bundle, manifest, err := vq.Seal(*key, *quote, *photos)
		if err != nil {
			fatal(err)
		}
		data, _ := json.MarshalIndent(bundle, "", "  ")
		if err := os.WriteFile(*out, data, 0o644); err != nil {
			fatal(err)
		}
		html := *out + ".html"
		os.WriteFile(html, []byte(vq.HTMLPack(manifest, bundle)), 0o644)
		fmt.Printf("sealed %s (total %.2f %s, %d media) + %s\n", *out, manifest.QuoteTotal, manifest.Currency, len(manifest.Media), html)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		photos := fs.String("photos", "", "photos dir to check digests")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: qg verify [--photos dir] bundle.vq")
			os.Exit(3)
		}
		data, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			fatal(err)
		}
		verdict, code, m := vq.Verify(data, *photos)
		fmt.Printf("VERIFICATION: %s (%s)\n", verdict, code)
		if m != nil {
			fmt.Printf("Quote total: %.2f %s\nMedia in manifest: %d\n", m.QuoteTotal, m.Currency, len(m.Media))
		}
		switch verdict {
		case "PASS":
			os.Exit(0)
		case "FAIL":
			os.Exit(1)
		default:
			os.Exit(3)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: qg keygen|seal|verify")
		os.Exit(3)
	}
}
func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
