package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// USAGE is the verbatim usage text from apps/cli/src/cli.ts.
var USAGE = strings.Join([]string{
	"usage (NostrFace CLI — https://nostrface.co):",
	"  nf pull|download <org/name> [--dir ./org/name] [--dataset] [--slice s00] [--rev|--revision sha] [--publish [--nsec nsec1...]] [--no-upstream] [--hf-mirrors url1,url2] [--nostr-proxy socks5h://...] [--author npub]... [--relay ws://a | --relays a,b]",
	"       [--no-p2p] [--no-dht] [--tracker url]... [--peer-timeout 15s] [--upload-limit 10M] [--download-limit 50M] [--bt-port 51413] [--max-conns 55] [--seed [--seed-ratio N] [--seed-time 1h]]",
	"  nf run <org/name|infohash> [--dir ./models] [--runtime auto|llama-server|llama-cli|mlx-lm|vllm|ollama] [--file quant.gguf] [--port 8080] [--chat] [--publish] [--no-upstream] [--dry-run] [-- <runtime args>]",
	"  nf seed <dir> --id <org/name> [--publish [--nsec nsec1...]] [--torrent f.torrent] [--name N] [--piece-length N] [--upload-limit 10M] [--bt-port 51413] [--max-conns 55] [--seed-ratio N] [--seed-time 1h]",
	"  nf seed-hf-cache [cacheDir] [--publish --nsec nsec1...] [--dry-run] [--filter substr] [--type model|dataset] [--limit N] [--upload-limit 10M] [--bt-port 51413] [--seed-ratio N] [--seed-time 1h]",
	"  nf pledge [--disk 50G] [--upload-limit 5M] [--dir <path>] [--bt-port 51413] [--max-conns 40] [--yes] [--dry-run] [--reconfigure] [--startup | --no-startup] [--no-cross-seed] [--uninstall]",
	"  nf cross-seed [--auto] [--dir <path>]... [--staging-dir <path>] [--dry-run] [--watch 30m | --daemon] [--filter substr] [--type model|dataset] [--limit N] [--upload-limit 10M] [--bt-port 51413] [--max-conns 55] [--seed-ratio N] [--seed-time 1h]",
	"  nf publish <dir> --id org/name [--type model|dataset] [meta flags] [--ipfs <cid>]... [--tracker url]... [--no-default-trackers] [--relays ws://...] [--nsec nsec1...]",
	"  nf search <query> [--hf] [--dataset] [--limit N] [--no-upstream] [--relay ws://a | --relays a,b]",
	"  nf info <org/model> [--dataset] [--revision sha] [--no-upstream] [--relay ws://a | --relays a,b]",
	"  nf revisions <org/model> [--dataset] [--no-upstream] [--author npub]... [--relay ws://a | --relays a,b]",
	"  nf doctor [--bt-port 51413] [--tracker url]... [--relay ws://a | --relays a,b]",
	"  nf verify --event-file ev.json --dir ./downloads",
	"  nf scrape <org/name> | --all [--tracker url]... [--no-default-trackers] [--timeout 8s] [--publish --nsec nsec1...]",
	"  nf hf-import <org/name> [--dataset] [--revision rev] [--out dir]",
	"  nf import <openface|pirateface|6529> [org/name ...] [--limit N] [--type model|dataset] [--min-seeders N] [--with-health] [--scrape] [--dry-run] [--relays ws://...] [--nsec nsec1...]",
	"  nf patch <inspect|list|publish|export|apply> [file|eventId] [--base org/model] [--title T] [--model path] [--out path] [--zlib] [--dry-run] [--relays ws://...] [--nsec nsec1...]",
	"  nf claim <org> [--space <org/space>] [--key-file <path>] [--verify]   (create/load local Publisher Key & HF README snippet)",
	"  nf publish <dir> --from-hf <org/name> [--dataset] [meta flags]   (HF prefill + revision pin + flat webseed)",
	"  nf comment <modelId> --content ... [--relay ws://a | --relays a,b]",
	"  nf seed-status <modelId> [--slice s00]... [--seeding | --no-seeding] [--relay ws://a | --relays a,b]",
	"  nf report <modelId> --type spam|mislabeled|malware|scam|other [--relay ws://a | --relays a,b]",
	"  nf torznab --port 9117 --relay ws://a [--json]   (Torznab indexer at /api)",
	"  nf ui [--port 8765] [--no-open] [--cache-dir <path>] [--relay ws://...]   (local web UI + HF_ENDPOINT mirror)",
	"  nf serve|hf-proxy [--ui] [--port 8765] [--cache-dir <path>] [--no-p2p] [--no-upstream] [--relay ws://...]   (local HF_ENDPOINT proxy)",
	"  nf upgrade [--check] [--force] [--version vX.Y.Z]   (verify SHA-256 & self-update)",
	"  nf version | --version",
}, "\n")

// Hook runs the deeper logic of one subcommand after dispatch validation.
// internal/cmd registers the pending stub implementations.
type Hook func(a *ParsedArgs) (int, error)

// Hooks maps subcommand names to implementations registered by internal/cmd.
// A command without a hook yields ErrNotImplemented.
var Hooks = map[string]Hook{}

// ErrNotImplemented is returned by commands whose deeper logic is pending.
var ErrNotImplemented = errors.New("not implemented")

// Main mirrors apps/cli/src/cli.ts main(argv): parse the subcommand, validate
// its flags, dispatch to the registered hook, print USAGE for unknown or no
// commands. Errors are returned for the caller to render as
// {"ok":false,"error":"..."} and exit 1.
func Main(argv []string, stdout, stderr io.Writer) (int, error) {
	if len(argv) == 0 {
		fmt.Fprint(stderr, USAGE+"\n")
		return 0, nil
	}
	cmd, rest := argv[0], argv[1:]
	args := parseArgsWith(rest, defaultBooleanFlags)
	if np := Flag(args, "nostr-proxy"); np != "" {
		_ = os.Setenv("NF_NOSTR_PROXY", np)
	}
	code, err := dispatch(cmd, args, stdout, stderr)
	if err != nil {
		return 0, err
	}
	return code, nil
}

func dispatch(cmd string, args *ParsedArgs, stdout, stderr io.Writer) (int, error) {
	if cmd == "auto-seed" {
		cmd = "pledge"
	}
	if cmd == "--version" || cmd == "-V" {
		cmd = "version"
	}
	switch cmd {
	case "version", "upgrade", "update", "doctor":
		// no required positional arguments
	case "claim":
		if len(args.Positional) == 0 {
			return 0, errors.New("claim: usage: nf claim <org> [--space <org/space>] [--key-file <path>] [--verify]")
		}
	case "publish":
		if err := validatePublish(args); err != nil {
			return 0, err
		}
	case "search":
		if len(args.Positional) == 0 {
			return 0, errors.New(USAGE)
		}
		if _, err := validLimit(Flag(args, "limit")); err != nil {
			return 0, errors.New("search: --limit must be a positive integer")
		}
	case "info", "revisions":
		if len(args.Positional) == 0 {
			return 0, errors.New(USAGE)
		}
	case "verify":
		if Flag(args, "event-file") == "" {
			return 0, errors.New("verify: --event-file ev.json is required")
		}
	case "pull", "download":
		if len(args.Positional) == 0 {
			return 0, errors.New(USAGE)
		}
		if _, err := durationFlag(args, "peer-timeout"); err != nil {
			return 0, err
		}
		if _, err := durationFlag(args, "stall-timeout"); err != nil {
			return 0, err
		}
		if _, err := validRatio(Flag(args, "seed-ratio")); err != nil {
			return 0, err
		}
		if _, err := durationFlag(args, "seed-time"); err != nil {
			return 0, err
		}
	case "run":
		if len(args.Positional) == 0 {
			return 0, errors.New("run: usage: nf run <org/name|infohash> [--runtime auto|llama-server|llama-cli|mlx-lm|vllm|ollama] [--file quant.gguf] [--port 8080] [--chat] [--dry-run]")
		}
		rt := Flag(args, "runtime")
		if rt == "" {
			rt = "auto"
		}
		switch rt {
		case "auto", "llama-server", "llama-cli", "mlx-lm", "vllm", "ollama":
		default:
			return 0, fmt.Errorf("run: invalid --runtime %q (expected auto|llama-server|llama-cli|mlx-lm|vllm|ollama)", rt)
		}
		if _, err := validPort(Flag(args, "port")); err != nil {
			return 0, errors.New("run: --port must be an integer between 1 and 65535")
		}
		if _, err := durationFlag(args, "peer-timeout"); err != nil {
			return 0, err
		}
		if _, err := durationFlag(args, "stall-timeout"); err != nil {
			return 0, err
		}
	case "seed":
		if len(args.Positional) == 0 || Flag(args, "id") == "" {
			return 0, errors.New("seed: usage: ow seed <dir> --id <org/name>")
		}
		if _, err := validPieceLength(Flag(args, "piece-length")); err != nil {
			return 0, errors.New("seed: --piece-length must be a power of two >= 16384")
		}
		if _, err := validRatio(Flag(args, "seed-ratio")); err != nil {
			return 0, err
		}
		if _, err := durationFlag(args, "seed-time"); err != nil {
			return 0, err
		}
	case "seed-hf-cache":
		if err := checkModelType(modelTypeFlag(args)); err != nil {
			return 0, fmt.Errorf("seed-hf-cache: --type %s", err.Error())
		}
		if _, err := validLimit(Flag(args, "limit")); err != nil {
			return 0, errors.New("seed-hf-cache: --limit must be a positive integer")
		}
		if _, err := validRatio(Flag(args, "seed-ratio")); err != nil {
			return 0, err
		}
		if _, err := durationFlag(args, "seed-time"); err != nil {
			return 0, err
		}
	case "cross-seed":
		if err := checkModelType(modelTypeFlag(args)); err != nil {
			return 0, fmt.Errorf("cross-seed: --type %s", err.Error())
		}
		if _, err := validLimit(Flag(args, "limit")); err != nil {
			return 0, errors.New("cross-seed: --limit must be a positive integer")
		}
		if _, err := durationFlag(args, "watch"); err != nil {
			return 0, err
		}
		if err := validateEngineOptions(args); err != nil {
			return 0, err
		}
		if _, err := validRatio(Flag(args, "seed-ratio")); err != nil {
			return 0, err
		}
		if _, err := durationFlag(args, "seed-time"); err != nil {
			return 0, err
		}
	case "scrape":
		all := HasFlag(args, "all")
		if !all && len(args.Positional) == 0 {
			return 0, errors.New("scrape: usage: ow scrape <org/name> | --all")
		}
		if HasFlag(args, "publish") {
			nsec := Flag(args, "nsec")
			if nsec == "" {
				nsec = envNsec()
			}
			if nsec == "" {
				return 0, errors.New("scrape: --publish requires --nsec nsec1... or NF_NSEC env")
			}
		}
		if _, err := durationFlag(args, "timeout"); err != nil {
			return 0, err
		}
	case "import":
		source := ""
		if len(args.Positional) > 0 {
			source = args.Positional[0]
		}
		if source != "openface" && source != "pirateface" && source != "6529" {
			return 0, errors.New("import: usage: nf import <openface|pirateface|6529> [org/name ...] [--limit N] [--type model|dataset] [--min-seeders N] [--with-health] [--scrape] [--dry-run] [--relays ws://...] [--nsec ...]")
		}
		if err := checkModelType(modelTypeFlag(args)); err != nil {
			return 0, fmt.Errorf("import: --type %s", err.Error())
		}
		limitFlag := Flag(args, "limit")
		if limitFlag == "" {
			limitFlag = Flag(args, "top")
		}
		if _, err := validLimit(limitFlag); err != nil {
			return 0, errors.New("import: --limit must be a positive integer")
		}
		if _, err := validMinSeeders(Flag(args, "min-seeders")); err != nil {
			return 0, errors.New("import: --min-seeders must be a non-negative integer")
		}
		if _, err := durationFlag(args, "timeout"); err != nil {
			return 0, err
		}
	case "hf-import":
		if len(args.Positional) == 0 {
			return 0, errors.New(USAGE)
		}
	case "comment":
		if len(args.Positional) == 0 {
			return 0, errors.New(USAGE)
		}
		nsec := Flag(args, "nsec")
		if nsec == "" {
			nsec = envNsec()
		}
		if nsec == "" {
			return 0, errors.New("comment: --nsec nsec1... or NF_NSEC env is required")
		}
		if strings.TrimSpace(Flag(args, "content")) == "" {
			return 0, errors.New("comment: --content is required")
		}
	case "seed-status":
		if len(args.Positional) == 0 {
			return 0, errors.New(USAGE)
		}
		nsec := Flag(args, "nsec")
		if nsec == "" {
			nsec = envNsec()
		}
		if nsec == "" {
			return 0, errors.New("seed-status: --nsec nsec1... or NF_NSEC env is required")
		}
	case "report":
		if len(args.Positional) == 0 {
			return 0, errors.New(USAGE)
		}
		nsec := Flag(args, "nsec")
		if nsec == "" {
			nsec = envNsec()
		}
		if nsec == "" {
			return 0, errors.New("report: --nsec nsec1... or NF_NSEC env is required")
		}
		rt := strings.ToLower(Flag(args, "type"))
		switch rt {
		case "spam", "scam", "mislabeled", "malware", "other":
		default:
			return 0, fmt.Errorf("report: --type must be one of spam|scam|mislabeled|malware|other (got %q)", Flag(args, "type"))
		}
	case "torznab":
		port := Flag(args, "port")
		if port == "" {
			port = "9117"
		}
		if _, err := validPort(port); err != nil {
			return 0, errors.New("torznab: --port must be an integer 1-65535")
		}
		relays := RelayList(args)
		if len(relays) == 0 {
			relays = envRelays()
		}
		if len(relays) == 0 {
			return 0, errors.New("torznab: --relay ws://a or --relays a,b is required")
		}
	case "ui":
		port := Flag(args, "port")
		if port != "" {
			n, ok := tsInt(port)
			if !ok || n < 0 || n > 65535 {
				return 0, errors.New("ui: --port must be an integer 0-65535")
			}
		}
		if _, err := durationFlag(args, "peer-timeout"); err != nil {
			return 0, err
		}
		if _, err := durationFlag(args, "stall-timeout"); err != nil {
			return 0, err
		}
		if err := validateEngineOptions(args); err != nil {
			return 0, err
		}
	case "serve", "hf-proxy":
		port := Flag(args, "port")
		if port != "" {
			n, ok := tsInt(port)
			if !ok || n < 0 || n > 65535 {
				return 0, errors.New("serve: --port must be an integer 0-65535")
			}
		}
		if !HasFlag(args, "ui") {
			relays := RelayList(args)
			if len(relays) == 0 {
				relays = envRelays()
			}
			if len(relays) == 0 {
				return 0, errors.New("serve: --relay ws://a or --relays a,b is required")
			}
		}
		if _, err := durationFlag(args, "peer-timeout"); err != nil {
			return 0, err
		}
		if _, err := durationFlag(args, "stall-timeout"); err != nil {
			return 0, err
		}
		if err := validateEngineOptions(args); err != nil {
			return 0, err
		}
	case "pledge":
		if d := Flag(args, "disk"); d != "" {
			if _, err := ParseDiskSize(d); err != nil {
				return 0, err
			}
		}
		if err := validateEngineOptions(args); err != nil {
			return 0, err
		}
	case "patch":
		if err := validatePatch(args); err != nil {
			return 0, err
		}
	default:
		fmt.Fprint(stderr, USAGE+"\n")
		return 1, nil
	}
	hook := Hooks[cmd]
	if hook == nil {
		return 0, ErrNotImplemented
	}
	return hook(args)
}

// validateEngineOptions mirrors engineOptions() in apps/cli/src/cli.ts:139 —
// validates --upload-limit/--download-limit/--bt-port/--max-conns with the
// TS reference's exact error messages.
func validateEngineOptions(args *ParsedArgs) error {
	if up := Flag(args, "upload-limit"); up != "" {
		if strings.TrimSpace(up) == "true" {
			return errors.New("--upload-limit needs a value (e.g. 5M, 10MB, 500K)")
		}
		if _, err := ParseByteRate(up, "upload-limit"); err != nil {
			return err
		}
	}
	if down := Flag(args, "download-limit"); down != "" {
		if strings.TrimSpace(down) == "true" {
			return errors.New("--download-limit needs a value (e.g. 20M, 50MB)")
		}
		if _, err := ParseByteRate(down, "download-limit"); err != nil {
			return err
		}
	}
	if btPort := Flag(args, "bt-port"); btPort != "" {
		if _, err := validPort(btPort); err != nil {
			return errors.New("--bt-port must be an integer between 1 and 65535")
		}
	}
	if maxConns := Flag(args, "max-conns"); maxConns != "" {
		n, err := validLimit(maxConns)
		if err != nil || n < 1 || n > 500 {
			return errors.New("--max-conns must be an integer between 1 and 500")
		}
	}
	return nil
}

func validatePublish(args *ParsedArgs) error {
	fromHf := Flag(args, "from-hf")
	dir := ""
	if len(args.Positional) > 0 {
		dir = args.Positional[0]
	}
	if dir == "" && fromHf == "" {
		return errors.New(USAGE)
	}
	nsec := Flag(args, "nsec")
	if nsec == "" {
		nsec = envNsec()
	}
	if dir != "" && nsec == "" {
		return errors.New("publish: --nsec nsec1... or NF_NSEC env is required")
	}
	if err := checkModelType(modelTypeFlag(args)); err != nil {
		return fmt.Errorf("publish: --type %s", err.Error())
	}
	if _, err := validPieceLength(Flag(args, "piece-length")); err != nil {
		return errors.New("publish: --piece-length must be a power of two >= 16384 (BEP-52)")
	}
	if _, err := validSeeders(Flag(args, "seeders")); err != nil {
		return errors.New("publish: --seeders must be a non-negative integer")
	}
	if _, err := validSeeders(Flag(args, "leechers")); err != nil {
		return errors.New("publish: --leechers must be a non-negative integer")
	}
	return nil
}

func validatePatch(args *ParsedArgs) error {
	sub := ""
	if len(args.Positional) > 0 {
		sub = args.Positional[0]
	}
	switch sub {
	case "inspect":
		if len(args.Positional) < 2 || strings.TrimSpace(args.Positional[1]) == "" {
			return errors.New("patch inspect: usage: nf patch inspect <file.safetensors|file.zlib|event-id>")
		}
	case "list":
		if _, err := validLimit(Flag(args, "limit")); err != nil {
			return errors.New("patch list: --limit must be a positive integer")
		}
	case "publish":
		file := ""
		if len(args.Positional) > 1 {
			file = args.Positional[1]
		}
		base := Flag(args, "base")
		if base == "" {
			base = Flag(args, "id")
		}
		if file == "" || base == "" {
			return errors.New("patch publish: usage: nf patch publish <file.safetensors|file.zlib> --base <org/model> [--title T] [--summary S] [--relays ...] [--nsec ...]")
		}
	case "export":
		eventID := ""
		if len(args.Positional) > 1 {
			eventID = args.Positional[1]
		}
		outPath := Flag(args, "out")
		if outPath == "" {
			outPath = Flag(args, "o")
		}
		if eventID == "" || outPath == "" {
			return errors.New("patch export: usage: nf patch export <event-id> --out <patch.safetensors> [--zlib]")
		}
	case "apply":
		target := ""
		if len(args.Positional) > 1 {
			target = args.Positional[1]
		}
		modelPath := Flag(args, "model")
		if modelPath == "" {
			modelPath = Flag(args, "dir")
		}
		if target == "" || modelPath == "" {
			return errors.New("patch apply: usage: nf patch apply <file|event-id> --model <model.safetensors|dir> [--out patched.safetensors] [--dry-run]")
		}
	default:
		return errors.New("patch: usage: nf patch <inspect|list|publish|export|apply> ...")
	}
	return nil
}
