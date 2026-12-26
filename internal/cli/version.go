package cli

// Version is the semantic version of this nf binary (overridden via -ldflags on tagged releases).
var Version = "0.7.1"

// Flavor identifies the CLI implementation ("go").
const Flavor = "go"

// UserAgent returns the HTTP User-Agent identifying the Go CLI and its version.
func UserAgent() string {
	return "nf-go/" + Version
}
