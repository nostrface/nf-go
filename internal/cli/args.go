package cli

import "strings"

// ParsedArgs is the result of parsing a command's argv.
type ParsedArgs struct {
	// Positional holds non-flag arguments.
	Positional []string
	// Flags maps flag name (without leading dashes) to collected values.
	Flags map[string][]string
	// Extra holds raw arguments after "--" (forwarded to child runtimes).
	Extra []string
}

// defaultBooleanFlags is the set of flags that need no value (args.ts).
var defaultBooleanFlags = map[string]bool{
	"json":                true,
	"force":               true,
	"check":               true,
	"private":             true,
	"resume":              true,
	"dataset":             true,
	"no-default-trackers": true,
	"no-hf-webseed":       true,
	"no-p2p":              true,
	"no-dht":              true,
	"no-upstream":         true,
	"seed":                true,
	"all":                 true,
	"publish":             true,
	"dry-run":             true,
	"with-health":         true,
	"scrape":              true,
	"auto":                true,
	"daemon":              true,
	"chat":                true,
	"yes":                 true,
	"reconfigure":         true,
	"startup":             true,
	"no-startup":          true,
	"no-cross-seed":       true,
	"uninstall":           true,
	"ui":                  true,
	"no-open":             true,
	"hf":                  true,
	"zlib":                true,
	"show":                true,
	"reveal":              true,
	"help":                true,
}

// ParseArgs mirrors apps/cli/src/args.ts parseArgs: supports `--flag value`,
// `--flag=value`, boolean flags and repeatable flags; everything after `--`
// goes into Extra.
func ParseArgs(argv []string) *ParsedArgs {
	return parseArgsWith(argv, defaultBooleanFlags)
}

func parseArgsWith(argv []string, booleanFlags map[string]bool) *ParsedArgs {
	out := &ParsedArgs{Flags: map[string][]string{}}
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if tok == "--" {
			out.Extra = append(out.Extra, argv[i+1:]...)
			break
		}
		if strings.HasPrefix(tok, "--") {
			if eq := strings.Index(tok, "="); eq >= 0 {
				name := tok[2:eq]
				val := tok[eq+1:]
				push(out.Flags, name, val)
				continue
			}
			name := tok[2:]
			if booleanFlags[name] {
				push(out.Flags, name, "true")
				continue
			}
			var val string
			hasVal := false
			if i+1 < len(argv) {
				val = argv[i+1]
				hasVal = true
			}
			if !hasVal || strings.HasPrefix(val, "--") {
				push(out.Flags, name, "true")
				continue
			}
			push(out.Flags, name, val)
			i++
			continue
		}
		out.Positional = append(out.Positional, tok)
	}
	return out
}

func push(flags map[string][]string, name, value string) {
	flags[name] = append(flags[name], value)
}

// Flag returns the first value for a flag, or "".
func Flag(args *ParsedArgs, name string) string {
	v := args.Flags[name]
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// FlagAll returns all values for a repeatable flag.
func FlagAll(args *ParsedArgs, name string) []string {
	return args.Flags[name]
}

// HasFlag reports whether a flag is present and its last value is not "false"
// (args.ts hasFlag: --name=false is treated as false).
func HasFlag(args *ParsedArgs, name string) bool {
	v := args.Flags[name]
	if v == nil {
		return false
	}
	return v[len(v)-1] != "false"
}

// RelayList merges --relay and --relays, splitting on commas and trimming
// whitespace (args.ts relayList).
func RelayList(args *ParsedArgs) []string {
	out := []string{}
	for _, name := range []string{"relay", "relays"} {
		for _, v := range args.Flags[name] {
			for _, part := range strings.Split(v, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
	}
	return out
}
