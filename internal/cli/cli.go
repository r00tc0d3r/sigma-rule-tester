// Package cli implements the sigma-rule-tester command-line interface.
package cli

import "io"

const usage = "usage: sigma-rule-tester --rules <dir>\n"

// Run executes the CLI with the given arguments (excluding the program name)
// and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	hasRules := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--help":
			io.WriteString(stdout, usage)
			return 0
		case "--rules":
			if i+1 >= len(args) {
				io.WriteString(stderr, usage)
				return 2
			}
			hasRules = true
			i++
		}
	}

	if !hasRules {
		io.WriteString(stderr, usage)
		return 2
	}

	// Temporary stub: rules loading is implemented in T4.
	io.WriteString(stderr, "not implemented yet\n")
	return 2
}
