package cli

import (
	"io"
	"os"
	"strings"
)

// lookupEnv distinguishes "set to empty string" from "unset", mirroring
// TypeScript's `??` (which falls through only on undefined, not on "").
var lookupEnv = os.LookupEnv

// DefaultCLIRelays mirrors cli.ts DEFAULT_CLI_RELAYS.
var DefaultCLIRelays = []string{
	"wss://relay.nostrface.co",
	"wss://relay2.nostrface.co",
	"wss://relay3.nostrface.co",
}

// envNsec returns NF_NSEC ?? OW_NSEC (cli.ts envNsec).
func envNsec() string {
	return envWithFallback("NF_NSEC", "OW_NSEC")
}

func noSavedKeyEnv() bool {
	v, ok := lookupEnv("NF_NO_SAVED_KEY")
	if !ok {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(v))
	return s == "1" || s == "true" || s == "yes"
}

// hasSigningKey reports whether a signing key is available via --nsec,
// --nsec-file, NF_NSEC/OW_NSEC, or whether saved keys / automatic key setup
// in internal/cmd are allowed (disabled when NF_NO_SAVED_KEY=1).
func hasSigningKey(args *ParsedArgs, _ io.Writer) bool {
	if strings.TrimSpace(Flag(args, "nsec")) != "" {
		return true
	}
	if strings.TrimSpace(Flag(args, "nsec-file")) != "" {
		return true
	}
	if strings.TrimSpace(envNsec()) != "" {
		return true
	}
	return !noSavedKeyEnv()
}

// envRelays returns NF_RELAYS ?? OW_RELAYS parsed as a comma-separated list,
// or the default relay list when neither is set (cli.ts envRelays).
func envRelays() []string {
	raw, ok := envWithFallbackOK("NF_RELAYS", "OW_RELAYS")
	if !ok {
		return append([]string{}, DefaultCLIRelays...)
	}
	out := []string{}
	for _, s := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// trustedAuthors mirrors cli.ts trustedAuthors: --author values plus
// NF_TRUSTED_AUTHORS ?? OW_TRUSTED_AUTHORS split on commas.
func trustedAuthors(args *ParsedArgs) []string {
	out := append([]string{}, FlagAll(args, "author")...)
	raw, _ := envWithFallbackOK("NF_TRUSTED_AUTHORS", "OW_TRUSTED_AUTHORS")
	for _, x := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(x)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// envWithFallback returns the value of the first set env var, or "".
func envWithFallback(names ...string) string {
	v, _ := envWithFallbackOK(names...)
	return v
}

// envWithFallbackOK returns the value of the first *set* env var (set to an
// empty string counts as set, like TS `process.env.X ?? ...`), or "", false.
func envWithFallbackOK(names ...string) (string, bool) {
	for _, name := range names {
		if v, ok := lookupEnv(name); ok {
			return v, true
		}
	}
	return "", false
}
