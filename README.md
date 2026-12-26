# nf-go — Go CLI for NostrFace

Single-binary Go implementation of the [NostrFace](https://nostrface.co) CLI (`nf`) — uncensorable open-weight AI model & dataset discovery, native BitTorrent P2P seeding/fetching, SHA-256 verification, BEP-47/52 hybrid torrent packing & slice seeding, embedded local web UI (`nf ui` / `nf serve --ui`), local `HF_ENDPOINT` proxy (`nf serve`), IPFS fallback & 6529 pin enrichment, Torznab indexing, and Nostr `kind:2003` / `kind:2005` relay tooling.

## Build & Test

```bash
# Linux / macOS
CGO_ENABLED=0 go build -o nf ./cmd/nf
go vet ./...
go test -race ./...
```

```powershell
# Windows (PowerShell)
$env:CGO_ENABLED="0"; go build -o nf.exe .\cmd\nf
go vet ./...
$env:CGO_ENABLED="0"; go test ./...
```

## Features

- **Native BitTorrent P2P Engine (`internal/bt/engine.go`):** Powered by `github.com/anacrolix/torrent` (TCP, uTP, DHT, trackers, upload/download rate caps) with a virtual BEP-47 `.pad/*` chunk store (zero `.pad/` files written to disk) and automatic ephemeral port fallback when port `6881` is already bound.
- **Universal Hugging Face Upstream Fallback (`nf` as a Drop-In `hf` Replacement):**
  - `nf pull`, `nf run`, `nf info`, `nf search` (`--hf`), `nf revisions`, `nf seed --publish`, `nf serve`, and `nf ui` query NostrFace `kind:2003` relays first and seamlessly fall back to Hugging Face Hub when a model or dataset isn't archived yet (`--no-upstream` / `NF_NO_UPSTREAM=1` to force relay-only mode).
  - Cryptographically verifies LFS weights via streamed SHA-256 and non-LFS Git files (`config.json`, `tokenizer.json`, `README.md`) via exact byte size + Git blob SHA-1 (`blob <size>\0`) before atomic rename.
  - One-step auto-archive: `nf pull <org/name> --publish [--seed]` pulls from Hugging Face, packs a deterministic BEP-47/52 hybrid `.torrent`, signs & publishes a `kind:2003` event pinned to the commit revision, and seeds immediately.
- **Embedded Zero-CDN Local Web UI (`nf ui` / `nf serve --ui`):**
  - Single-file Stitch dark/light dashboard embedded via `//go:embed`, served alongside the local `HF_ENDPOINT` proxy and guarded by loopback `Host`/`Origin`/`Sec-Fetch-Site` checks plus per-session constant-time `X-NF-Token` verification.
  - Manage local Nostr signing keys (`~/.config/nostrface/nkey`, `0600`), multi-relay lists (`seeder.json`), unarchived Hugging Face discovery (`Pull & Archive`), 8 GiB slice pulls, GGUF local runner (`nf run`), zero-copy local cache cross-seeding, and one-click Ollama GGUF BEP-47/52 publishing & seeding with automatic state resume (`ui_state.json`) and ETag-revalidated local `stats.json` caching.
- **Local `HF_ENDPOINT` Proxy (`nf serve` / `nf hf-proxy`):**
  - Drop-in local Hugging Face Hub mirror (`export HF_ENDPOINT=http://127.0.0.1:8765`) for `transformers`, `huggingface_hub`, `vllm`, and `diffusers`.
  - Serves `/health`, `/api/{models|datasets}/{org}/{repo}`, `/api/{models|datasets}/{org}/{repo}/tree/{rev}`, and `HEAD`/`GET` resolve endpoints with `206 Range` support.
  - Fetches missing files via P2P, WebSeeds, or IPFS gateways, verifies SHA-256 against signed Nostr `kind:2003` events (returns `502` on mismatch and never caches corrupt bytes), rejects path traversal, and optionally proxies unindexed repos upstream (`--no-upstream` to disable).
- **BEP-47/52 Piece-Aligned Slice Seeding (`--slice`):**
  - Deterministically partitions large models into ~8 GiB piece-aligned slices (`s00`, `s01`, …) so small-disk nodes can pull and seed partial models cleanly.
  - `nf pull <org>/<repo> --slice s00 --seed` downloads, verifies, and seeds only the files in slice `s00`.
  - `nf seed-status <org>/<repo> --slice s00` publishes signed Nostr `kind:2005` `["slice", "s00"]` coverage announcements.
- **IPFS Fallback & `6529` Pin Enrichment:**
  - `nf publish <dir> --id <org>/<repo> --ipfs <cid>` attaches repeatable `["ipfs", "<cid>"]` tags to signed `kind:2003` events (surfaced as `ipfsCids` in `search` and `info`).
  - `nf pull` and `nf serve` automatically fall back to SHA-256-verified public IPFS gateways after WebSeeds when `ipfs` tags are present.
  - `nf import 6529` scans the `6529-Collections/6529-ai` pin registry and strictly enriches matching `kind:2003` events via exact `(repo + revision)` or full weight-shard SHA-256 coverage (never false-matching on shared `tokenizer.json` or partial shards).
- **Audited Constant-Time Crypto (`internal/nostr/schnorr.go`):** BIP-340 Schnorr signing and verification via `github.com/btcsuite/btcd/btcec/v2/schnorr`.
- **Full Packing & Cross-Seeding Parity (`internal/bt`, `internal/cmd`):**
  - BEP-52 hybrid v1+v2 torrents, PirateFace `PACKING_SPEC.md` v1 indexed `.pad/<n>-<len>`, OpenFace & PirateFace piece-length ladders, and single-file multi-file fallback.
  - Zero-duplication `nf cross-seed` across Hugging Face, Ollama, LM Studio, ModelScope, and OpenAgents (`~/.openagents/models`), with persistent `(dev:ino:size:mtime)` hash caching, failed-swarm memoization, and `.nostrface.torrent` caching.
  - `nf pledge` autopilot community seeder with disk/bandwidth caps and systemd/launchd autostart.
- **Torznab & Relay Tooling (`internal/torznab`, `internal/scrape`, `internal/hf`, `internal/catalog`):** Drop-in Prowlarr/Jackett Torznab feed, UDP/HTTP tracker scraping, HF repo importing, and NIP-01 relay queries.

## Quick Examples

```bash
# Start local HF_ENDPOINT proxy (127.0.0.1:8765)
nf serve --port 8765

# Launch the embedded local web UI + HF_ENDPOINT proxy
nf ui --port 8765

# Pull any Hugging Face model (even if unarchived) and auto-archive + seed on NostrFace
nf pull Qwen/Qwen3-8B-GGUF --publish --seed

# Pull & seed a single 8 GiB piece-aligned slice
nf pull deepseek-ai/DeepSeek-R1 --slice s00 --seed

# Announce slice seeding status on Nostr (kind:2005)
nf seed-status deepseek-ai/DeepSeek-R1 --slice s00 --nsec nsec1...

# Publish a model with an IPFS root directory CID fallback
nf publish ./my-model --id org/my-model --ipfs bafybeig... --nsec nsec1...

# Dry-run 6529 IPFS pin enrichment against configured relays
nf import 6529 --dry-run
```

## License

MIT — see [LICENSE](LICENSE).
