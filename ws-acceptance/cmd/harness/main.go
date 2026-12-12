package main

import (
	"fmt"
	"os"

	ws "wsacceptance"
)

func main() {
	addr := "127.0.0.1:8080"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	if err := ws.RunAcceptance(addr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("ACCEPTANCE PASS")
}
