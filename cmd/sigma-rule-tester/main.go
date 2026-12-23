package main

import (
	"os"

	"github.com/r00tc0d3r/sigma-rule-tester/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
