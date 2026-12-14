package cmd

import "github.com/nostrface/nf-go/internal/cli"

// register adds a not-implemented stub hook for commands whose Go
// implementation is not wired yet. Commands implemented in this package
// (publish, search, info, verify, pull, download, run) register their own
// real hooks in their own files.
func register(name string) {
	cli.Hooks[name] = func(a *cli.ParsedArgs) (int, error) {
		return 0, cli.ErrNotImplemented
	}
}
