// Command nostrface is the Go replica of the nostrface CLI.
//
// Every command prints exactly one pretty-printed JSON document on stdout;
// progress/warnings go to stderr. On error, {"ok":false,"error":"..."} is
// printed on stdout and the message on stderr, exiting 1. EPIPE on stdout
// exits 0.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/update"

	// internal/cmd registers the subcommand hooks; internal/netutil wires ALL_PROXY (socks5h).
	_ "github.com/nostrface/nf-go/internal/cmd"
	_ "github.com/nostrface/nf-go/internal/netutil"
)

type errOut struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func hasProxyArg(args []string) bool {
	for _, a := range args {
		if a == "--nostr-proxy" || (len(a) > 14 && a[:14] == "--nostr-proxy=") {
			return true
		}
	}
	return false
}

func main() {
	if !cli.IsHelpInvocation(os.Args[1:]) && !hasProxyArg(os.Args[1:]) && len(os.Args) > 1 {
		switch os.Args[1] {
		case "upgrade", "update", "version", "--version", "-V":
		default:
			update.CheckPassive(cli.Version, cli.Flavor, os.Stderr)
		}
	}
	code, err := cli.Main(os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		if writeErr := writeJSON(os.Stdout, errOut{OK: false, Error: err.Error()}); writeErr != nil {
			if isEPIPE(writeErr) {
				os.Exit(0)
			}
		}
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	os.Exit(code)
}

// writeJSON prints one pretty-printed JSON object plus a newline.
func writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", string(b))
	return err
}

func isEPIPE(err error) bool {
	return isEPIPEForOS(err, runtime.GOOS)
}

func isEPIPEForOS(err error, goos string) bool {
	if errors.Is(err, syscall.EPIPE) {
		return true
	}
	if goos == "windows" {
		var errno syscall.Errno
		if errors.As(err, &errno) && (errno == 109 || errno == 232) {
			return true
		}
	}
	return false
}
