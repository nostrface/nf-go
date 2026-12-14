# nf-go — Go CLI for NostrFace

Single-binary Go implementation of the [NostrFace](https://nostrface.co) CLI (`nf`) — uncensorable open-weight AI model & dataset discovery, native BitTorrent P2P seeding/fetching, SHA-256 verification, BEP-47/52 hybrid torrent packing (libtorrent, OpenFace, and PirateFace `PACKING_SPEC.md` v1), Torznab indexing, and Nostr `kind:2003` / `kind:2005` relay tooling.

## Build & Test

```bash
go build -o nf ./cmd/nf
go test ./...
```

## Features

- **Native BitTorrent P2P Engine (`internal/bt/engine.go`):** Powered by `github.com/anacrolix/torrent` (TCP, uTP, DHT, trackers, upload/download rate caps) with a virtual BEP-47 `.pad/*` chunk store (zero `.pad/` files written to disk).
- **Audited Constant-Time Crypto (`internal/nostr/schnorr.go`):** BIP-340 Schnorr signing and verification via `github.com/btcsuite/btcd/btcec/v2/schnorr`.
- **Full Packing & Cross-Seeding Parity (`internal/bt`, `internal/cmd`):**
  - BEP-52 hybrid v1+v2 torrents, PirateFace `PACKING_SPEC.md` v1 indexed `.pad/<n>-<len>`, OpenFace & PirateFace piece-length ladders, and single-file multi-file fallback.
  - Zero-duplication `nf cross-seed` across Hugging Face, Ollama, LM Studio, ModelScope, and OpenAgents (`~/.openagents/models`), with persistent `(dev:ino:size:mtime)` hash caching, failed-swarm memoization, and `.nostrface.torrent` caching.
  - `nf pledge` autopilot community seeder with disk/bandwidth caps and systemd/launchd autostart.
  - `nf pull <org>/<repo> --seed` (defaults to `./<org>/<repo>`) with P2P-first fetch and automatic SHA-256-verified HTTPS WebSeed fallback.
- **Torznab & Relay Tooling (`internal/torznab`, `internal/scrape`, `internal/hf`, `internal/catalog`):** Drop-in Prowlarr/Jackett Torznab feed, UDP/HTTP tracker scraping, HF repo importing, and NIP-01 relay queries.

## License

MIT — see [LICENSE](LICENSE).
