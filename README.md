# nf-go — Go CLI for NostrFace

Single-binary Go implementation of the [NostrFace](https://nostrface.co) CLI (`nf`) — uncensorable open-weight AI model & dataset discovery, SHA-256 verification, BEP-47/52 hybrid torrent packing (libtorrent, OpenFace, and PirateFace `PACKING_SPEC.md` v1), Torznab indexing, and Nostr `kind:2003` / `kind:2005` relay tooling.

## Build & Test

```bash
go build -o nf ./cmd/nf
go test ./...
```

## Current Status

- **Implemented & passing (11/11 packages):**
  - `internal/bt`: Canonical bencode, BEP-52 Merkle trees, hybrid v1+v2 torrents, PirateFace `PACKING_SPEC.md` v1 (indexed `.pad/<n>-<len>`, 256 KiB–256 MiB ladder, 1-file multi-file), magnets.
  - `internal/nostr`: NIP-01 relay pool, NIP-35 `kind:2003`, `kind:2004`, `kind:2005`, NIP-56 `kind:1984`, `nsec`/`npub` Bech32.
  - `internal/download`: Pinned HTTPS WebSeed fetching with resume + streaming SHA-256 verification.
  - `internal/hf`, `internal/catalog`, `internal/scrape`, `internal/torznab`, `internal/runrt`, `internal/cmd`, `test/e2e`.
- **Next milestones before public release:**
  1. Wire `github.com/anacrolix/torrent` (real TCP/uTP/DHT/tracker P2P engine with virtual BEP-47 `.pad/*` chunk store) so `nf pull`, `nf seed`, `nf cross-seed`, and `nf pledge` seed natively in Go.
  2. Replace custom `math/big` Schnorr in `internal/nostr/schnorr.go` with constant-time `github.com/btcsuite/btcd/btcec/v2/schnorr`.
  3. Port latest TS CLI features (`./<org>/<repo>` default pull dir, `--slice` BEP-47/52 partial slicing, `fileHashCache` watch-rescan dedup, immediate pledge seeding).

## License

MIT — see [LICENSE](LICENSE).
