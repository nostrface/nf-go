package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// withEnv swaps the env lookup for the duration of a test.
func withEnv(t *testing.T, env map[string]string) {
	t.Helper()
	old := lookupEnv
	lookupEnv = func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
	t.Cleanup(func() { lookupEnv = old })
}

func runMain(t *testing.T, argv ...string) (int, error, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code, err := Main(argv, &out, &errb)
	return code, err, out.String(), errb.String()
}

func TestMainNoArgsPrintsUsageExitZero(t *testing.T) {
	code, err, out, stderr := runMain(t)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if !strings.Contains(stderr, "NostrFace CLI (nf) — https://nostrface.co") {
		t.Fatalf("stderr does not contain USAGE header: %q", stderr)
	}
	if out != "" {
		t.Fatalf("stdout should be empty, got %q", out)
	}
	for _, line := range strings.Split(USAGE, "\n") {
		if len([]rune(line)) > 80 {
			t.Fatalf("USAGE line exceeds 80 columns (%d): %q", len([]rune(line)), line)
		}
	}
}

func TestMainUnknownCommandExitOne(t *testing.T) {
	code, err, _, stderr := runMain(t, "bogus", "--x")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "NostrFace CLI (nf)") {
		t.Fatalf("USAGE not printed to stderr: %q", stderr)
	}
}

func TestMainHelpAndPerCommandHelp(t *testing.T) {
	for _, argv := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		code, err, out, _ := runMain(t, argv...)
		if err != nil || code != 0 {
			t.Fatalf("%v: code=%d err=%v", argv, code, err)
		}
		if !strings.Contains(out, "Download & Run:") || !strings.Contains(out, "Seed & Rescue:") {
			t.Fatalf("%v: expected grouped USAGE, got %q", argv, out)
		}
	}
	for _, argv := range [][]string{{"pledge", "--help"}, {"pledge", "-h"}, {"help", "pledge"}} {
		code, err, out, _ := runMain(t, argv...)
		if err != nil || code != 0 {
			t.Fatalf("%v: code=%d err=%v", argv, code, err)
		}
		if !strings.Contains(out, "nf pledge —") || !strings.Contains(out, "--disk <size>") {
			t.Fatalf("%v: expected pledge help, got %q", argv, out)
		}
	}
	for _, argv := range [][]string{{"profile", "--help"}, {"profile", "-h"}, {"help", "profile"}} {
		code, err, out, _ := runMain(t, argv...)
		if err != nil || code != 0 {
			t.Fatalf("%v: code=%d err=%v", argv, code, err)
		}
		if !strings.Contains(out, "nf profile —") || !strings.Contains(out, "--lud16") || !strings.Contains(out, "--xmr") {
			t.Fatalf("%v: expected profile help, got %q", argv, out)
		}
	}
	for _, tc := range []struct {
		argv []string
		want []string
	}{
		{[]string{"pull", "--help"}, []string{"nf pull —", "Usage:", "--dir <path>"}},
		{[]string{"pull", "-h"}, []string{"nf pull —", "Usage:", "--no-p2p"}},
		{[]string{"search", "--help"}, []string{"nf search —", "Usage:", "--limit <n>"}},
		{[]string{"help", "seed"}, []string{"nf seed —", "Usage:", "--id <org/model>"}},
		{[]string{"login", "--help"}, []string{"nf login —", "Usage:", "--origin <url>", "--no-open"}},
		{[]string{"key", "--help"}, []string{"nf key —", "Usage:", "--reveal", "--force", "--nsec-file <path>"}},
		{[]string{"help", "login"}, []string{"nf login —", "Usage:", "--no-open"}},
		{[]string{"help", "key"}, []string{"nf key —", "Usage:", "nf key clear"}},
	} {
		code, err, out, stderr := runMain(t, tc.argv...)
		if err != nil || code != 0 {
			t.Fatalf("%v: code=%d err=%v", tc.argv, code, err)
		}
		if stderr != "" {
			t.Fatalf("%v: expected empty stderr, got %q", tc.argv, stderr)
		}
		if strings.HasPrefix(strings.TrimSpace(out), "{") {
			t.Fatalf("%v: help must be plain text, not JSON: %q", tc.argv, out)
		}
		for _, sub := range tc.want {
			if !strings.Contains(out, sub) {
				t.Fatalf("%v: expected %q in help output, got %q", tc.argv, sub, out)
			}
		}
	}

	// `--` passthrough stops help flag scanning so `nf run model -- --help`
	// dispatches to `run` rather than printing `nf run` help.
	if IsHelpInvocation([]string{"run", "org/model", "--", "--help"}) {
		t.Fatal("IsHelpInvocation must ignore --help after -- passthrough separator")
	}

	// `nf --version` dispatches to the version hook cleanly.
	oldHook := Hooks["version"]
	var calledVersion bool
	Hooks["version"] = func(_ *ParsedArgs) (int, error) {
		calledVersion = true
		return 0, nil
	}
	t.Cleanup(func() {
		if oldHook == nil {
			delete(Hooks, "version")
		} else {
			Hooks["version"] = oldHook
		}
	})
	code, err, _, _ := runMain(t, "--version")
	if err != nil || code != 0 || !calledVersion {
		t.Fatalf("--version: code=%d err=%v called=%v", code, err, calledVersion)
	}
}

func TestMainValidationErrors(t *testing.T) {
	isolated := t.TempDir()
	t.Setenv("HOME", isolated)
	t.Setenv("XDG_CONFIG_HOME", isolated)
	t.Setenv("NF_CONFIG_DIR", isolated)

	cases := []struct {
		name string
		argv []string
		want string
	}{
		{"publish no dir no from-hf", []string{"publish"}, USAGE},
		{"publish missing nsec", []string{"publish", "dir"}, "publish: --nsec nsec1..., --nsec-file <path>, or NF_NSEC env is required (or run `nf login` / `nf key generate`)"},
		{"publish bad type", []string{"publish", "dir", "--nsec", "nsec1x", "--type", "blob"}, "publish: --type must be model or dataset"},
		{"publish bad piece length", []string{"publish", "dir", "--nsec", "nsec1x", "--piece-length", "20000"}, "publish: --piece-length must be a power of two >= 16384 (BEP-52)"},
		{"publish piece length too small", []string{"publish", "dir", "--nsec", "nsec1x", "--piece-length", "8192"}, "publish: --piece-length must be a power of two >= 16384 (BEP-52)"},
		{"publish bad seeders", []string{"publish", "dir", "--nsec", "nsec1x", "--seeders", "-3"}, "publish: --seeders must be a non-negative integer"},
		{"search missing query", []string{"search"}, USAGE},
		{"info missing id", []string{"info"}, USAGE},
		{"verify missing event file", []string{"verify"}, "verify: --event-file ev.json is required"},
		{"download missing id", []string{"download"}, USAGE},
		{"run missing target", []string{"run"}, "run: usage: nf run <org/name|infohash> [--runtime auto|llama-server|llama-cli|mlx-lm|vllm|ollama] [--file quant.gguf] [--port 8080] [--chat] [--dry-run]"},
		{"run bad runtime", []string{"run", "org/name", "--runtime", "cuda"}, `run: invalid --runtime "cuda" (expected auto|llama-server|llama-cli|mlx-lm|vllm|ollama)`},
		{"run bad port", []string{"run", "org/name", "--port", "70000"}, "run: --port must be an integer between 1 and 65535"},
		{"seed missing id", []string{"seed", "dir"}, "seed: usage: ow seed <dir> --id <org/name>"},
		{"seed bad piece length", []string{"seed", "dir", "--id", "org/name", "--piece-length", "1000"}, "seed: --piece-length must be a power of two >= 16384"},
		{"seed-hf-cache bad type", []string{"seed-hf-cache", "--type", "blob"}, "seed-hf-cache: --type must be model or dataset"},
		{"seed-hf-cache bad limit", []string{"seed-hf-cache", "--limit", "0"}, "seed-hf-cache: --limit must be a positive integer"},
		{"cross-seed bad limit", []string{"cross-seed", "--limit", "-1"}, "cross-seed: --limit must be a positive integer"},
		{"scrape missing target", []string{"scrape"}, "scrape: usage: ow scrape <org/name> | --all"},
		{"scrape publish missing nsec", []string{"scrape", "--all", "--publish"}, "scrape: --publish requires --nsec nsec1..., --nsec-file <path>, or NF_NSEC env (or run `nf login` / `nf key generate`)"},
		{"import bad source", []string{"import", "other"}, "import: usage: nf import <openface|pirateface|6529> [org/name ...] [--limit N] [--type model|dataset] [--min-seeders N] [--with-health] [--scrape] [--dry-run] [--relays ws://...] [--nsec ...]"},
		{"import bad limit", []string{"import", "openface", "--limit", "abc"}, "import: --limit must be a positive integer"},
		{"import bad min-seeders", []string{"import", "openface", "--min-seeders", "x"}, "import: --min-seeders must be a non-negative integer"},
		{"hf-import missing id", []string{"hf-import"}, USAGE},
		{"comment missing id", []string{"comment"}, USAGE},
		{"comment missing nsec", []string{"comment", "org/name"}, "comment: --nsec nsec1..., --nsec-file <path>, or NF_NSEC env is required (or run `nf login` / `nf key generate`)"},
		{"comment empty content", []string{"comment", "org/name", "--nsec", "nsec1x", "--content", "  "}, "comment: --content is required"},
		{"seed-status missing nsec", []string{"seed-status", "org/name"}, "seed-status: --nsec nsec1..., --nsec-file <path>, or NF_NSEC env is required (or run `nf login` / `nf key generate`)"},
		{"report missing nsec", []string{"report", "org/name"}, "report: --nsec nsec1..., --nsec-file <path>, or NF_NSEC env is required (or run `nf login` / `nf key generate`)"},
		{"report bad type", []string{"report", "org/name", "--nsec", "nsec1x", "--type", "spam!"}, `report: --type must be one of spam|scam|mislabeled|malware|other (got "spam!")`},
		{"torznab bad port", []string{"torznab", "--relay", "ws://a", "--port", "0"}, "torznab: --port must be an integer 1-65535"},
		{"serve bad port", []string{"serve", "--relay", "ws://a", "--port", "-1"}, "serve: --port must be an integer 0-65535"},
		{"serve port too high", []string{"hf-proxy", "--relay", "ws://a", "--port", "70000"}, "serve: --port must be an integer 0-65535"},
		{"patch missing sub", []string{"patch"}, "patch: usage: nf patch <inspect|list|publish|export|apply> ..."},
		{"patch unknown sub", []string{"patch", "bogus"}, "patch: usage: nf patch <inspect|list|publish|export|apply> ..."},
		{"patch inspect missing target", []string{"patch", "inspect"}, "patch inspect: usage: nf patch inspect <file.safetensors|file.zlib|event-id>"},
		{"patch list bad limit", []string{"patch", "list", "--limit", "0"}, "patch list: --limit must be a positive integer"},
		{"patch publish missing file", []string{"patch", "publish"}, "patch publish: usage: nf patch publish <file.safetensors|file.gguf|file.zlib> [--base <org/model>] [--title T] [--summary S] [--relays ...] [--nsec ...]"},
		{"patch export missing out", []string{"patch", "export", "abcd"}, "patch export: usage: nf patch export <event-id> --out <patch.safetensors> [--zlib]"},
		{"patch apply missing model", []string{"patch", "apply", "p.safetensors"}, "patch apply: usage: nf patch apply <file|event-id> --model <model.safetensors|dir> [--out patched.safetensors] [--dry-run]"},
		{"key unknown sub", []string{"key", "bogus"}, "key: usage: nf key <show|login|generate|import|clear> [options]"},
	}
	withEnv(t, map[string]string{"NF_NO_SAVED_KEY": "1"})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err, _, _ := runMain(t, c.argv...)
			if err == nil {
				t.Fatalf("argv %v: expected error %q", c.argv, c.want)
			}
			if err.Error() != c.want {
				t.Fatalf("argv %v: error = %q, want %q", c.argv, err.Error(), c.want)
			}
		})
	}
}

func TestMainNsecFromEnvSatisfiesRequirement(t *testing.T) {
	withEnv(t, map[string]string{"NF_NSEC": "nsec1env", "NF_NO_SAVED_KEY": "1"})
	_, err, _, _ := runMain(t, "publish", "dir")
	if err != nil && !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("err = %v, want ErrNotImplemented", err)
	}
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("err = %v, want ErrNotImplemented (validation passed)", err)
	}
	// OW_ fallback when NF_ is unset
	withEnv(t, map[string]string{"OW_NSEC": "nsec1ow", "NF_NO_SAVED_KEY": "1"})
	_, err, _, _ = runMain(t, "comment", "org/name", "--content", "hi")
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("OW_NSEC fallback: err = %v, want ErrNotImplemented", err)
	}
	// Saved-key / auto-setup allowed when NF_NO_SAVED_KEY is unset
	withEnv(t, map[string]string{})
	_, err, _, _ = runMain(t, "publish", "dir")
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("saved-key allowed: err = %v, want ErrNotImplemented", err)
	}
}

func TestMainStubNotImplemented(t *testing.T) {
	withEnv(t, map[string]string{})
	for _, argv := range [][]string{
		{"search", "llama"},
		{"info", "org/name"},
		{"verify", "--event-file", "ev.json"},
		{"pull", "org/name"},
		{"download", "org/name"},
		{"run", "org/name"},
		{"seed", "dir", "--id", "org/name"},
		{"seed-hf-cache"},
		{"cross-seed"},
		{"scrape", "--all"},
		{"import", "openface"},
		{"import", "6529"},
		{"hf-import", "org/name"},
		{"comment", "org/name", "--nsec", "nsec1x", "--content", "hi"},
		{"seed-status", "org/name", "--nsec", "nsec1x"},
		{"report", "org/name", "--nsec", "nsec1x", "--type", "spam"},
		{"torznab", "--relay", "ws://a"},
		{"serve", "--relay", "ws://a"},
		{"hf-proxy", "--relay", "ws://a", "--port", "0"},
		{"publish", "dir", "--nsec", "nsec1x"},
		{"patch", "inspect", "p.safetensors"},
		{"patch", "list"},
		{"patch", "publish", "p.safetensors", "--base", "org/model"},
		{"patch", "publish", "p.gguf"},
		{"patch", "export", "abcd", "--out", "p.safetensors", "--zlib"},
		{"patch", "apply", "p.safetensors", "--model", "model.safetensors"},
		{"profile"},
		{"profile", "--show"},
		{"login"},
		{"login", "--no-open"},
		{"key"},
		{"key", "show"},
		{"key", "generate"},
		{"key", "import"},
		{"key", "clear"},
		{"key", "login"},
		{"publish", "dir", "--nsec-file", "/tmp/some.key"},
	} {
		_, err, _, _ := runMain(t, argv...)
		if !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("argv %v: err = %v, want ErrNotImplemented", argv, err)
		}
		if err.Error() != "not implemented" {
			t.Fatalf("argv %v: error text = %q", argv, err.Error())
		}
	}
}

func TestEnvRelayPrecedence(t *testing.T) {
	withEnv(t, map[string]string{"NF_RELAYS": " ws://a ,ws://b ", "OW_RELAYS": "ws://ow"})
	got := envRelays()
	if len(got) != 2 || got[0] != "ws://a" || got[1] != "ws://b" {
		t.Fatalf("NF_RELAYS should win: %v", got)
	}
	withEnv(t, map[string]string{"OW_RELAYS": "ws://ow"})
	if got := envRelays(); len(got) != 1 || got[0] != "ws://ow" {
		t.Fatalf("OW_RELAYS fallback: %v", got)
	}
	withEnv(t, map[string]string{})
	got = envRelays()
	if len(got) != 3 || got[0] != "wss://relay.nostrface.co" || got[1] != "wss://relay2.nostrface.co" || got[2] != "wss://relay3.nostrface.co" {
		t.Fatalf("defaults: %v", got)
	}
}

// TestEnvEmptyStringIsSetLikeTS pins TS `??` semantics: a var set to the
// empty string is not undefined, so it must not fall through to OW_*/defaults.
func TestEnvEmptyStringIsSetLikeTS(t *testing.T) {
	withEnv(t, map[string]string{"NF_RELAYS": "", "OW_RELAYS": "ws://ow"})
	if got := envRelays(); len(got) != 0 {
		t.Fatalf("envRelays() = %v, want [] (NF_RELAYS=\"\" is set, no fallback to OW_RELAYS/defaults)", got)
	}
	withEnv(t, map[string]string{"NF_NSEC": "", "OW_NSEC": "nsec1ow"})
	if got := envNsec(); got != "" {
		t.Fatalf("envNsec() = %q, want \"\" (NF_NSEC=\"\" is set, no fallback to OW_NSEC)", got)
	}
}

// TestNumericFlagsAcceptTSNumberForms checks dispatch validation parity with
// TS Number(): "16384.0", "0x1F90", "5.0" pass validation (the hook is
// unregistered, so ErrNotImplemented is the success signal), while invalid
// values are still rejected.
func TestNumericFlagsAcceptTSNumberForms(t *testing.T) {
	withEnv(t, map[string]string{})
	for _, argv := range [][]string{
		{"seed", "dir", "--id", "org/name", "--piece-length", "16384.0"},
		{"run", "org/name", "--port", "0x1F90"},
		{"torznab", "--port", "8080.0", "--relay", "ws://a"},
		{"import", "openface", "--limit", "5.0", "--min-seeders", "0x2"},
	} {
		_, err, _, _ := runMain(t, argv...)
		if err == nil {
			t.Fatalf("argv %v: expected ErrNotImplemented after validation", argv)
		}
		if err.Error() != "not implemented" {
			t.Fatalf("argv %v: validation rejected a TS Number() form: %v", argv, err)
		}
	}
	for _, argv := range [][]string{
		{"seed", "dir", "--id", "org/name", "--piece-length", "16384.5"},
		{"run", "org/name", "--port", "70000"},
		{"run", "org/name", "--port", "abc"},
		{"run", "org/name", "--port", "0"},
		{"import", "openface", "--min-seeders", "-1"},
	} {
		_, err, _, _ := runMain(t, argv...)
		if err == nil || err.Error() == "not implemented" {
			t.Fatalf("argv %v: invalid numeric flag was accepted", argv)
		}
	}
}

func TestTrustedAuthors(t *testing.T) {
	withEnv(t, map[string]string{"NF_TRUSTED_AUTHORS": "npubA,npubB", "OW_TRUSTED_AUTHORS": "ignored"})
	a := ParseArgs([]string{"--author", "npubFlag"})
	got := trustedAuthors(a)
	want := []string{"npubFlag", "npubA", "npubB"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
