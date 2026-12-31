//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintf(os.Stderr, "telesense-setup v%s adalah installer GUI native khusus Windows.\n", appVersion)
	os.Exit(1)
}
