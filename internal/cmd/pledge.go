package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
)

// pledge mirrors apps/cli/src/pledge.ts (added to origin/main in 0d97eeb,
// "feat(cli): add nf pledge autopilot seeder with wizard, disk/speed caps,
// and boot autostart"):
//
//	nf pledge [--disk 50G] [--upload-limit 5M] [--dir <path>] [--bt-port 51413]
//	          [--max-conns 40] [--yes] [--dry-run] [--reconfigure]
//	          [--startup | --no-startup] [--no-cross-seed] [--uninstall]
//
// Autopilot community seeder: persists ~/.config/nostrface/seeder.json, picks
// the highest-impact endangered / high-leecher SHA-256 verified archives that
// fit the disk budget, pulls them via pinned WebSeeds, then hands the
// pledged dir into a rate-limited `cross-seed --daemon` engine.
//
// Go-replica decision: the Go BitTorrent engine does not exist, so the final
// cross-seed handoff yields the engine-unavailable error shape (exit 1)
// exactly like the seed/cross-seed hooks; the dry-run path exits 0 before
// the handoff. The interactive first-run wizard only runs on a TTY, matching
// the TS shouldPrompt gate.
//
// Env vars per cli.ts:453-456: NF_DISK_BUDGET (--disk), NF_UPLOAD_LIMIT
// (--upload-limit), NF_DOWNLOAD_LIMIT (--download-limit).

func init() { cli.Hooks["pledge"] = runPledge }

const (
	pledgeDefaultStatsURL        = "https://nostrface.co/api/stats.json"
	pledgeDefaultCatalogIndexURL = "https://nostrface.co/api/catalog-index.json"
	pledgeDefaultDiskBytes       = int64(50) * 1024 * 1024 * 1024 // 50 GiB
	pledgeDefaultUploadBytes   = int64(5) * 1024 * 1024         // 5 MiB/s
	pledgeDefaultBtPort        = 51413
	pledgeDefaultMaxConns      = 40
	pledgeMinStubSizeBytes     = int64(50) * 1024 * 1024 // skip tiny stubs (<50 MiB)
)

type pledgeConfig struct {
	DiskBudgetBytes     int64    `json:"diskBudgetBytes"`
	UploadLimitBytes    int64    `json:"uploadLimitBytes"`
	DownloadLimitBytes  *int64   `json:"downloadLimitBytes,omitempty"`
	Dir                 string   `json:"dir"`
	BtPort              int      `json:"btPort"`
	MaxConns            int      `json:"maxConns"`
	IncludeCrossSeed    bool     `json:"includeCrossSeed"`
	AutoStart           bool     `json:"autoStart"`
	Relays              []string `json:"relays"`
}

type statsArchiveEntry struct {
	ModelID         string  `json:"modelId"`
	Title           string  `json:"title,omitempty"`
	Type           string  `json:"type,omitempty"`
	InfoHashHex     string  `json:"infoHashHex"`
	TotalSize       int64   `json:"totalSize"`
	Seeders         int     `json:"seeders"`
	Leechers        int     `json:"leechers"`
	HashesPublished *bool   `json:"hashesPublished,omitempty"`
	Revision        *string `json:"revision,omitempty"`
}

// fmtSize mirrors fmtSize in pledge.ts:110.
func fmtSize(bytes int64) string {
	if bytes < 1024 {
		return fmt.Sprintf("%d B", bytes)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	v := float64(bytes)
	i := -1
	for {
		v /= 1024
		i++
		if !(v >= 1024 && i < len(units)-1) {
			break
		}
	}
	if v >= 100 {
		return fmt.Sprintf("%.0f %s", v, units[i])
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

func pledgeConfigPath() string {
	return filepath.Join(nostrfaceConfigDir(), "seeder.json")
}

func pledgeDefaultDir() string {
	// Inside the official Docker image, /data is the mounted volume
	if runtime.GOOS != "windows" {
		if _, err := os.Stat("/data"); err == nil && userHomeDir() == "/home/node" {
			return "/data/models"
		}
	}
	return filepath.Join(defaultDataDir(), "nostrface", "seeded")
}

// pledgeDirUsageBytes mirrors dirUsageBytes (pledge.ts:137): recursive sum of
// real file bytes, ignoring symlinks and incomplete download artifacts (.part,
// .incomplete, .tmp, .downloading).
func pledgeDirUsageBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		for _, suf := range crossSeedSkipSuffixes {
			if strings.HasSuffix(name, suf) {
				return nil
			}
		}
		if fi, err := d.Info(); err == nil {
			total += fi.Size()
		}
		return nil
	})
	return total
}

func pledgeFreeDiskBytes(dir string) int64 {
	probe, err := filepath.Abs(dir)
	if err != nil {
		return 0
	}
	for {
		if _, err := os.Stat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return 0
		}
		probe = parent
	}
	return statfsFreeBytes(probe)
}

// safeModelFolder mirrors safeModelFolder (pledge.ts:180).
var unsafeFolderRunes = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func safeModelFolder(modelID string) string {
	s := unsafeFolderRunes.ReplaceAllString(modelID, "__")
	s = strings.Trim(s, "_")
	if s == "" {
		return "model"
	}
	return s
}

func pledgeTierOf(a statsArchiveEntry) int {
	switch {
	case a.Seeders >= 1 && a.Seeders <= 2:
		return 0 // Active endangered swarm (highest rescue priority)
	case a.Seeders == 0 && a.Leechers >= 2:
		return 1 // Dead swarm with active waiting leechers
	case a.Seeders == 0:
		return 2 // WebSeed-only archive awaiting first P2P seeder
	case a.Seeders <= 5:
		return 3 // Vulnerable swarm
	default:
		return 4
	}
}

// pickPledgeModels mirrors pickPledgeModels (pledge.ts:188): greedily select
// the highest-impact endangered / high-leecher SHA-256 verified archives that
// fit inside budgetBytes, skipping already-seeded models.
func pickPledgeModels(archives []statsArchiveEntry, budgetBytes int64, alreadySeeded map[string]bool) ([]statsArchiveEntry, int64) {
	type pickedOut struct {
		picked    []statsArchiveEntry
		usedBytes int64
	}
	out := pickedOut{}
	if budgetBytes <= 0 {
		return out.picked, out.usedBytes
	}
	seen := map[string]bool{}
	eligible := []statsArchiveEntry{}
	for _, a := range archives {
		if a.ModelID == "" || a.InfoHashHex == "" {
			continue
		}
		if a.HashesPublished != nil && !*a.HashesPublished {
			continue
		}
		if a.TotalSize < pledgeMinStubSizeBytes || a.TotalSize > budgetBytes {
			continue
		}
		key := strings.ToLower(a.InfoHashHex)
		if seen[key] {
			continue
		}
		seen[key] = true
		if alreadySeeded[strings.ToLower(a.ModelID)] || alreadySeeded[key] {
			continue
		}
		eligible = append(eligible, a)
	}
	sortEntries(eligible)
	for _, a := range eligible {
		if out.usedBytes+a.TotalSize <= budgetBytes {
			out.picked = append(out.picked, a)
			out.usedBytes += a.TotalSize
		}
	}
	return out.picked, out.usedBytes
}

func sortEntries(entries []statsArchiveEntry) {
	// Insertion sort keeps stdlib-only and the comparator stable enough for
	// the tier/leechers/seeders/size ordering of pledge.ts:216.
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && lessArchive(entries[j], entries[j-1]); j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
}

func lessArchive(a, b statsArchiveEntry) bool {
	ta, tb := pledgeTierOf(a), pledgeTierOf(b)
	if ta != tb {
		return ta < tb
	}
	if a.Leechers != b.Leechers {
		return a.Leechers > b.Leechers
	}
	if a.Seeders != b.Seeders {
		return a.Seeders < b.Seeders
	}
	return a.TotalSize < b.TotalSize
}

// parseCatalogPayloadToArchiveMaps decodes either compact v2 (/catalog-index.json)
// or legacy v1 (/stats.json) catalog JSON into canonical archive maps.
func parseCatalogPayloadToArchiveMaps(raw []byte) ([]map[string]any, error) {
	var env struct {
		V           int              `json:"v"`
		Pubkeys     []string         `json:"pubkeys"`
		Rows        [][]any          `json:"rows"`
		Archives    []map[string]any `json:"archives"`
		TopArchives []map[string]any `json:"topArchives"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.V == 2 && env.Rows != nil {
		out := make([]map[string]any, 0, len(env.Rows))
		for _, r := range env.Rows {
			if len(r) < 25 {
				continue
			}
			modelID, _ := r[0].(string)
			infoHashHex, _ := r[3].(string)
			if modelID == "" || infoHashHex == "" {
				continue
			}
			title, _ := r[1].(string)
			if title == "" {
				title = modelID
			}
			typ := "model"
			if asJSONInt64(r[2]) == 1 {
				typ = "dataset"
			}
			var upstream any
			switch u := r[14].(type) {
			case float64:
				if int(u) == 0 {
					if typ == "dataset" {
						upstream = "https://huggingface.co/datasets/" + modelID
					} else {
						upstream = "https://huggingface.co/" + modelID
					}
				}
			case string:
				upstream = u
			}
			pkIdx := int(asJSONInt64(r[15]))
			var pubkey any
			if pkIdx >= 0 && pkIdx < len(env.Pubkeys) {
				pubkey = env.Pubkeys[pkIdx]
			}
			hpkIdx := int(asJSONInt64(r[23]))
			var healthPubkey any
			if hpkIdx >= 0 && hpkIdx < len(env.Pubkeys) {
				healthPubkey = env.Pubkeys[hpkIdx]
			}
			formats := r[7]
			if formats == nil {
				formats = []any{}
			}
			m := map[string]any{
				"modelId":         modelID,
				"title":           title,
				"type":            typ,
				"infoHashHex":     infoHashHex,
				"infoHashV2":      r[4],
				"oapContentId":    r[5],
				"totalSize":       asJSONInt64(r[6]),
				"formats":         formats,
				"license":         r[8],
				"architecture":    r[9],
				"quantization":    r[10],
				"params":          r[11],
				"baseModel":       r[12],
				"revision":        r[13],
				"upstream":        upstream,
				"hashesPublished": asJSONInt64(r[16]) == 1,
				"filesCount":      asJSONInt64(r[17]),
				"seeders":         asJSONInt64(r[19]),
				"leechers":        asJSONInt64(r[20]),
				"completed":       r[21],
				"scrapedAt":       r[22],
				"healthPubkey":    healthPubkey,
				"createdAt":       asJSONInt64(r[24]),
			}
			if pubkey != nil {
				m["pubkey"] = pubkey
			}
			if cids, ok := r[18].([]any); ok && len(cids) > 0 {
				m["ipfsCids"] = cids
			}
			out = append(out, m)
		}
		return out, nil
	}
	if len(env.Archives) > 0 {
		return env.Archives, nil
	}
	return env.TopArchives, nil
}

func asJSONInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	default:
		return 0
	}
}

func parseStatsArchivesBytes(raw []byte) ([]statsArchiveEntry, error) {
	var env struct {
		V           int                 `json:"v"`
		Rows        [][]any             `json:"rows"`
		Archives    []statsArchiveEntry `json:"archives"`
		TopArchives []statsArchiveEntry `json:"topArchives"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.V == 2 && env.Rows != nil {
		out := make([]statsArchiveEntry, 0, len(env.Rows))
		for _, r := range env.Rows {
			if len(r) < 21 {
				continue
			}
			modelID, _ := r[0].(string)
			infoHashHex, _ := r[3].(string)
			if modelID == "" || infoHashHex == "" {
				continue
			}
			title, _ := r[1].(string)
			if title == "" {
				title = modelID
			}
			typ := "model"
			if asJSONInt64(r[2]) == 1 {
				typ = "dataset"
			}
			hp := asJSONInt64(r[16]) == 1
			var rev *string
			if s, ok := r[13].(string); ok && s != "" {
				sCopy := s
				rev = &sCopy
			}
			out = append(out, statsArchiveEntry{
				ModelID:         modelID,
				Title:           title,
				Type:            typ,
				InfoHashHex:     infoHashHex,
				TotalSize:       asJSONInt64(r[6]),
				Seeders:         int(asJSONInt64(r[19])),
				Leechers:        int(asJSONInt64(r[20])),
				HashesPublished: &hp,
				Revision:        rev,
			})
		}
		return out, nil
	}
	if len(env.Archives) > 0 {
		return env.Archives, nil
	}
	return env.TopArchives, nil
}

func fetchStatsArchives(statsURL string) ([]statsArchiveEntry, error) {
	candidates := []string{statsURL}
	if statsURL == pledgeDefaultStatsURL {
		candidates = []string{pledgeDefaultCatalogIndexURL, pledgeDefaultStatsURL}
	}
	client := &http.Client{Timeout: 15 * time.Second}
	var lastErr error
	for i, u := range candidates {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("accept", "application/json")
		req.Header.Set("user-agent", cli.UserAgent())
		res, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, readErr := io.ReadAll(res.Body)
		res.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			lastErr = fmt.Errorf("HTTP %d fetching %s", res.StatusCode, u)
			continue
		}
		entries, parseErr := parseStatsArchivesBytes(raw)
		if parseErr != nil {
			lastErr = parseErr
			continue
		}
		if len(entries) > 0 || i == len(candidates)-1 {
			return entries, nil
		}
	}
	return nil, lastErr
}

func resolveNfBinary() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil && resolved != "" {
			exe = resolved
		}
		lower := strings.ToLower(exe)
		if !strings.HasSuffix(lower, ".test") && !strings.HasSuffix(lower, ".test.exe") {
			return exe
		}
	}
	binName := "nf"
	if runtime.GOOS == "windows" {
		binName = "nf.exe"
	}
	if home := userHomeDir(); home != "" {
		localBin := filepath.Join(home, ".local", "bin", binName)
		if _, err := os.Stat(localBin); err == nil {
			return localBin
		}
	}
	if runtime.GOOS != "windows" {
		if _, err := os.Stat("/usr/local/bin/nf"); err == nil {
			return "/usr/local/bin/nf"
		}
	}
	if p, err := exec.LookPath(binName); err == nil && p != "" {
		return p
	}
	if len(os.Args) > 0 && os.Args[0] != "" {
		return os.Args[0]
	}
	return binName
}

// installAutostart mirrors installAutostart (pledge.ts:268): generate and
// install a low-priority boot autostart service (macOS LaunchAgent or Linux
// systemd user unit).
func installAutostart(cfg pledgeConfig, log func(string)) (map[string]any, error) {
	platform := runtime.GOOS
	nfBin := resolveNfBinary()
	args := []string{
		nfBin,
		"pledge", "--yes", "--no-startup",
		"--dir", cfg.Dir,
		"--disk", strconv.FormatInt(cfg.DiskBudgetBytes, 10) + "B",
		"--upload-limit", strconv.FormatInt(cfg.UploadLimitBytes, 10) + "B",
		"--bt-port", strconv.Itoa(cfg.BtPort),
		"--max-conns", strconv.Itoa(cfg.MaxConns),
	}
	if !cfg.IncludeCrossSeed {
		args = append(args, "--no-cross-seed")
	}

	if platform == "darwin" {
		home := userHomeDir()
		plistDir := filepath.Join(home, "Library", "LaunchAgents")
		logDir := filepath.Join(home, "Library", "Logs")
		if err := os.MkdirAll(plistDir, 0o755); err != nil {
			return nil, err
		}
		_ = os.MkdirAll(logDir, 0o755)
		plistPath := filepath.Join(plistDir, "co.nostrface.seeder.plist")
		logPath := filepath.Join(logDir, "nostrface-seeder.log")
		var argLines []string
		for _, a := range args {
			argLines = append(argLines, fmt.Sprintf("    <string>%s</string>", xmlEscape(a)))
		}
		plist := strings.Join([]string{
			`<?xml version="1.0" encoding="UTF-8"?>`,
			`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
			`<plist version="1.0">`,
			`<dict>`,
			`  <key>Label</key><string>co.nostrface.seeder</string>`,
			`  <key>ProgramArguments</key>`,
			`  <array>`,
			strings.Join(argLines, "\n"),
			`  </array>`,
			`  <key>EnvironmentVariables</key>`,
			`  <dict>`,
			fmt.Sprintf(`    <key>PATH</key><string>%s</string>`, xmlEscape(orDefault(os.Getenv("PATH"), "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"))),
			`  </dict>`,
			`  <key>RunAtLoad</key><true/>`,
			`  <key>KeepAlive</key><true/>`,
			`  <key>LowPriorityIO</key><true/>`,
			`  <key>Nice</key><integer>15</integer>`,
			fmt.Sprintf(`  <key>StandardOutPath</key><string>%s</string>`, xmlEscape(logPath)),
			fmt.Sprintf(`  <key>StandardErrorPath</key><string>%s</string>`, xmlEscape(logPath)),
			`</dict>`,
			`</plist>`,
			"",
		}, "\n")
		if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
			return nil, err
		}
		uid := os.Getuid()
		_ = exec.Command("launchctl", "bootout", fmt.Sprintf("gui/%d/co.nostrface.seeder", uid)).Run()
		if err := exec.Command("launchctl", "bootstrap", fmt.Sprintf("gui/%d", uid), plistPath).Run(); err != nil {
			if log != nil {
				log(fmt.Sprintf("pledge: wrote LaunchAgent (%s); load with: launchctl load -w \"%s\"\n", plistPath, plistPath))
			}
			return map[string]any{"installed": true, "platform": platform, "path": plistPath, "note": fmt.Sprintf("Run: launchctl load -w \"%s\"", plistPath)}, nil
		}
		if log != nil {
			log(fmt.Sprintf("pledge: installed macOS LaunchAgent (%s) — logs at %s\n", plistPath, logPath))
		}
		return map[string]any{"installed": true, "platform": platform, "path": plistPath}, nil
	}

	if platform == "linux" {
		unitDir := filepath.Join(nostrfaceConfigDir(), "..", "systemd", "user")
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			unitDir = filepath.Join(xdg, "systemd", "user")
		} else if home := userHomeDir(); home != "" {
			unitDir = filepath.Join(home, ".config", "systemd", "user")
		}
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			return nil, err
		}
		unitPath := filepath.Join(unitDir, "nostrface-seeder.service")
		quoted := make([]string, len(args))
		for i, a := range args {
			if strings.ContainsAny(a, " \t\"'\\") {
				b, _ := json.Marshal(a)
				quoted[i] = string(b)
			} else {
				quoted[i] = a
			}
		}
		unit := strings.Join([]string{
			"[Unit]",
			"Description=NostrFace Autopilot Open-Weight Seeder (nf pledge)",
			"After=network-online.target",
			"Wants=network-online.target",
			"",
			"[Service]",
			"Type=simple",
			"ExecStart=" + strings.Join(quoted, " "),
			"Restart=always",
			"RestartSec=20",
			"Nice=15",
			"IOSchedulingClass=idle",
			"",
			"[Install]",
			"WantedBy=default.target",
			"",
		}, "\n")
		if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
			return nil, err
		}
		note := "For headless servers, run `loginctl enable-linger $USER` so it starts on boot without login."
		if log != nil {
			log(fmt.Sprintf("pledge: enabled systemd user unit (%s)\n", unitPath))
		}
		return map[string]any{"installed": true, "platform": platform, "path": unitPath, "note": note}, nil
	}

	return map[string]any{
		"installed": false,
		"platform":  platform,
		"note":      fmt.Sprintf("Automatic boot setup not supported on %s; run `nf pledge --yes` from your task scheduler.", platform),
	}, nil
}

func xmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// uninstallAutostart mirrors uninstallAutostart (pledge.ts:394).
func uninstallAutostart(configPath string) []string {
	removed := []string{}
	platform := runtime.GOOS
	if platform == "darwin" {
		plistPath := filepath.Join(userHomeDir(), "Library", "LaunchAgents", "co.nostrface.seeder.plist")
		if _, err := os.Stat(plistPath); err == nil {
			uid := os.Getuid()
			_ = exec.Command("launchctl", "bootout", fmt.Sprintf("gui/%d/co.nostrface.seeder", uid)).Run()
			_ = os.Remove(plistPath)
			removed = append(removed, plistPath)
		}
	} else if platform == "linux" {
		unitBase := filepath.Join(userHomeDir(), ".config")
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			unitBase = xdg
		}
		unitPath := filepath.Join(unitBase, "systemd", "user", "nostrface-seeder.service")
		if _, err := os.Stat(unitPath); err == nil {
			_ = exec.Command("systemctl", "--user", "disable", "--now", "nostrface-seeder.service").Run()
			_ = os.Remove(unitPath)
			_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
			removed = append(removed, unitPath)
		}
	}
	if _, err := os.Stat(configPath); err == nil {
		_ = os.Remove(configPath)
		removed = append(removed, configPath)
	}
	return removed
}

func loadPledgeConfig(configPath string) *pledgeConfig {
	b, err := os.ReadFile(configPath)
	if err != nil {
		return nil
	}
	var cfg pledgeConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil
	}
	return &cfg
}

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// pledgeWizard mirrors runFirstRunWizard (pledge.ts:429): interactive
// first-run setup over stdin/stderr (only reached on a TTY without --yes).
func pledgeWizard(defaults pledgeConfig, freeBytes int64, haveFree bool, localStoresCount int) pledgeConfig {
	w := func(s string) { fmt.Fprint(os.Stderr, s) }
	r := bufio.NewReader(os.Stdin)
	ask := func(prompt string) string {
		fmt.Fprint(os.Stderr, prompt)
		line, _ := r.ReadString('\n')
		return strings.TrimSpace(line)
	}
	w("\n")
	w("┌─────────────────────────────────────────────────────────────┐\n")
	w("│  NostrFace Autopilot Seeder — First-Run Setup (nf pledge)   │\n")
	w("│  Zero accounts · Zero telemetry · SHA-256 verified weights  │\n")
	w("└─────────────────────────────────────────────────────────────┘\n")
	if haveFree {
		w(fmt.Sprintf("  Available disk space: %s\n", fmtSize(freeBytes)))
	}
	if localStoresCount > 0 {
		w(fmt.Sprintf("  Detected %d existing local model store(s) (HF / Ollama / LM Studio) for 0-disk cross-seeding.\n", localStoresCount))
	} else {
		w("  No local HF / Ollama / LM Studio caches found — nf will automatically rescue endangered swarms up to your disk cap.\n")
	}
	w("  Press Enter to accept any default in [brackets].\n\n")

	defaultDiskLabel := fmt.Sprintf("%dG", maxInt64(5, pledgeDefaultDiskBytes/(1024*1024*1024)))
	diskAns := ask(fmt.Sprintf("  1. Max disk space to pledge [%s]: ", defaultDiskLabel))
	diskBudget := defaults.DiskBudgetBytes
	if diskAns != "" {
		if n, err := cli.ParseDiskSize(diskAns); err == nil {
			diskBudget = n
		}
	}

	defaultUpLabel := fmt.Sprintf("%dM", maxInt64(1, pledgeDefaultUploadBytes/(1024*1024)))
	upAns := ask(fmt.Sprintf("  2. Max upload speed cap so your internet stays fast [%s]: ", defaultUpLabel))
	uploadLimit := defaults.UploadLimitBytes
	if upAns != "" {
		if n, err := cli.ParseByteRate(upAns, "upload-limit"); err == nil {
			if n < 64*1024 {
				n = 64 * 1024
			}
			uploadLimit = n
		}
	}

	dirAns := ask(fmt.Sprintf("  3. Directory to store seeded models [%s]: ", defaults.Dir))
	dir := defaults.Dir
	if dirAns != "" {
		dirAns = expandTilde(dirAns)
		if abs, err := filepath.Abs(dirAns); err == nil {
			dir = abs
		}
	}

	autoStart := false
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		platformLabel := "systemd user service"
		if runtime.GOOS == "darwin" {
			platformLabel = "macOS LaunchAgent"
		}
		bootAns := ask(fmt.Sprintf("  4. Auto-start silently in background on boot (%s)? [Y/n]: ", platformLabel))
		autoStart = bootAns == "" || strings.HasPrefix(strings.ToLower(bootAns), "y")
	}

	w("\n")
	return pledgeConfig{
		DiskBudgetBytes:  diskBudget,
		UploadLimitBytes: uploadLimit,
		Dir:              dir,
		BtPort:           defaults.BtPort,
		MaxConns:         defaults.MaxConns,
		IncludeCrossSeed: defaults.IncludeCrossSeed,
		AutoStart:        autoStart,
		Relays:           defaults.Relays,
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func runPledge(a *cli.ParsedArgs) (int, error) {
	configPath := pledgeConfigPath()
	stderr := os.Stderr

	if cli.HasFlag(a, "uninstall") {
		removed := uninstallAutostart(configPath)
		return emitJSON(map[string]any{"ok": true, "uninstalled": true, "removed": removed}), nil
	}

	saved := loadPledgeConfig(configPath)
	dirFlag := cli.Flag(a, "dir")
	baseDir := pledgeDefaultDir()
	if dirFlag != "" {
		if abs, err := filepath.Abs(dirFlag); err == nil {
			baseDir = abs
		} else {
			baseDir = dirFlag
		}
	} else if saved != nil && saved.Dir != "" {
		baseDir = saved.Dir
	}
	freeBytes := pledgeFreeDiskBytes(baseDir)

	// Suggest 50 GiB by default, or cap safely to ~40% of free space on smaller disks
	suggestedDisk := pledgeDefaultDiskBytes
	if freeBytes < 120*1024*1024*1024 {
		floor := int64(5) * 1024 * 1024 * 1024
		capped := int64(math.Floor(float64(freeBytes)*0.4/(1024*1024*1024))) * 1024 * 1024 * 1024
		suggestedDisk = maxInt64(floor, capped)
	}

	diskBudget := int64(0)
	hasDisk := false
	if d := cli.Flag(a, "disk"); d != "" {
		if n, err := cli.ParseDiskSize(d); err == nil {
			diskBudget, hasDisk = n, true
		}
	} else if v := os.Getenv("NF_DISK_BUDGET"); v != "" {
		if n, err := cli.ParseDiskSize(v); err == nil {
			diskBudget, hasDisk = n, true
		}
	}

	uploadLimit := int64(0)
	hasUpload := false
	if u := cli.Flag(a, "upload-limit"); u != "" {
		if n, err := cli.ParseByteRate(u, "upload-limit"); err == nil {
			uploadLimit, hasUpload = n, true
		}
	} else if v := os.Getenv("NF_UPLOAD_LIMIT"); v != "" {
		if n, err := cli.ParseByteRate(v, "upload-limit"); err == nil {
			uploadLimit, hasUpload = n, true
		}
	}

	downloadLimit := int64(0)
	hasDownload := false
	if d := cli.Flag(a, "download-limit"); d != "" {
		if n, err := cli.ParseByteRate(d, "download-limit"); err == nil {
			downloadLimit, hasDownload = n, true
		}
	} else if v := os.Getenv("NF_DOWNLOAD_LIMIT"); v != "" {
		if n, err := cli.ParseByteRate(v, "download-limit"); err == nil {
			downloadLimit, hasDownload = n, true
		}
	}

	cfg := pledgeConfig{
		Dir:              baseDir,
		BtPort:           pledgeDefaultBtPort,
		MaxConns:         pledgeDefaultMaxConns,
		IncludeCrossSeed: true,
		Relays:           []string{},
	}
	cfg.DiskBudgetBytes = suggestedDisk
	cfg.UploadLimitBytes = pledgeDefaultUploadBytes
	if saved != nil {
		if saved.DiskBudgetBytes > 0 {
			cfg.DiskBudgetBytes = saved.DiskBudgetBytes
		}
		if saved.UploadLimitBytes > 0 {
			cfg.UploadLimitBytes = saved.UploadLimitBytes
		}
		cfg.DownloadLimitBytes = saved.DownloadLimitBytes
		if saved.BtPort > 0 {
			cfg.BtPort = saved.BtPort
		}
		if saved.MaxConns > 0 {
			cfg.MaxConns = saved.MaxConns
		}
		cfg.IncludeCrossSeed = saved.IncludeCrossSeed
		cfg.AutoStart = saved.AutoStart
		cfg.Relays = saved.Relays
	}
	if hasDisk {
		cfg.DiskBudgetBytes = diskBudget
	}
	if hasUpload {
		cfg.UploadLimitBytes = uploadLimit
	}
	if hasDownload {
		dl := downloadLimit
		cfg.DownloadLimitBytes = &dl
	}
	if bp := cli.Flag(a, "bt-port"); bp != "" {
		if n, err := strconv.Atoi(bp); err == nil {
			cfg.BtPort = n
		}
	}
	if mc := cli.Flag(a, "max-conns"); mc != "" {
		if n, err := strconv.Atoi(mc); err == nil {
			cfg.MaxConns = n
		}
	}
	if cli.HasFlag(a, "no-cross-seed") {
		cfg.IncludeCrossSeed = false
	}
	startup := -1 // -1 = unset, 0 = --no-startup, 1 = --startup
	if cli.HasFlag(a, "no-startup") {
		startup = 0
	} else if cli.HasFlag(a, "startup") {
		startup = 1
	}
	if startup >= 0 {
		cfg.AutoStart = startup == 1
	}

	relays := resolveRelays(a)
	if len(relays) > 0 {
		cfg.Relays = relays
	} else if env := envRelays(); len(env) > 0 {
		cfg.Relays = env
	}

	dryRun := cli.HasFlag(a, "dry-run")
	yes := cli.HasFlag(a, "yes")
	reconfigure := cli.HasFlag(a, "reconfigure")

	localStores := []scanRoot{}
	if cfg.IncludeCrossSeed {
		localStores = discoverCrossSeedRoots(true, nil)
	}

	shouldPrompt := isTTY(os.Stdin) && isTTY(os.Stderr) && !yes && !dryRun &&
		(reconfigure || (saved == nil && !hasDisk))
	if shouldPrompt {
		cfg = pledgeWizard(cfg, freeBytes, true, len(localStores))
	}

	// Persist config unless dry-run
	if !dryRun {
		_ = os.MkdirAll(filepath.Dir(configPath), 0o755)
		b, _ := json.MarshalIndent(cfg, "", "  ")
		_ = os.WriteFile(configPath, append(b, '\n'), 0o644)
		_ = os.MkdirAll(cfg.Dir, 0o755)
	}

	var startupResult map[string]any
	if cfg.AutoStart && !dryRun && startup != 0 {
		logFn := func(s string) { fmt.Fprint(stderr, s) }
		if res, err := installAutostart(cfg, logFn); err == nil {
			startupResult = res
		}
	}

	usedBytes := pledgeDirUsageBytes(cfg.Dir)
	remainingBudget := cfg.DiskBudgetBytes - usedBytes
	if remainingBudget < 0 {
		remainingBudget = 0
	}

	alreadyFolders := map[string]bool{}
	if ents, err := os.ReadDir(cfg.Dir); err == nil {
		for _, ent := range ents {
			if ent.IsDir() {
				alreadyFolders[strings.ToLower(ent.Name())] = true
			}
		}
	}

	statsURL := pledgeDefaultStatsURL
	if u := cli.Flag(a, "stats-url"); u != "" {
		statsURL = u
	}
	fmt.Fprintf(stderr, "pledge: budget=%s (used=%s, remaining=%s) · upload-cap=%s/s · dir=%s\n",
		fmtSize(cfg.DiskBudgetBytes), fmtSize(usedBytes), fmtSize(remainingBudget),
		fmtSize(cfg.UploadLimitBytes), cfg.Dir)

	archives, err := fetchStatsArchives(statsURL)
	if err != nil {
		fmt.Fprintf(stderr, "pledge: warn: could not fetch %s (%v); will still cross-seed local files\n", statsURL, err)
		archives = nil
	}

	alreadyIds := map[string]bool{}
	for _, ar := range archives {
		if alreadyFolders[strings.ToLower(safeModelFolder(ar.ModelID))] {
			alreadyIds[strings.ToLower(ar.ModelID)] = true
		}
	}

	picked, plannedBytes := pickPledgeModels(archives, remainingBudget, alreadyIds)

	if dryRun {
		cfgOut, _ := json.Marshal(cfg)
		var cfgMap map[string]any
		_ = json.Unmarshal(cfgOut, &cfgMap)
		cfgMap["diskBudgetHuman"] = fmtSize(cfg.DiskBudgetBytes)
		cfgMap["uploadLimitHuman"] = fmtSize(cfg.UploadLimitBytes) + "/s"
		planned := []map[string]any{}
		for _, ar := range picked {
			planned = append(planned, map[string]any{
				"modelId":   ar.ModelID,
				"size":      ar.TotalSize,
				"sizeHuman": fmtSize(ar.TotalSize),
				"seeders":   ar.Seeders,
				"leechers":  ar.Leechers,
				"infoHash":  ar.InfoHashHex,
			})
		}
		return emitJSON(map[string]any{
			"ok":                  true,
			"dryRun":              true,
			"configPath":          configPath,
			"config":              cfgMap,
			"localStoresDetected": len(localStores),
			"usedBytes":           usedBytes,
			"remainingBudget":    remainingBudget,
			"plannedDownloads":   planned,
			"plannedBytes":       plannedBytes,
		}), nil
	}

	// Pull selected endangered models sequentially via pinned HTTPS WebSeeds
	// (SHA-256 verified) — never draining the 1-2 seeders we're rescuing.
	type pulledEntry struct {
		ModelID string `json:"modelId"`
		Ok      bool   `json:"ok"`
		Bytes   int64  `json:"bytes"`
	}
	pulled := []pulledEntry{}
	for _, item := range picked {
		dest := filepath.Join(cfg.Dir, safeModelFolder(item.ModelID))
		fmt.Fprintf(stderr, "pledge: rescuing %s (%s, S:%d L:%d) → %s\n", item.ModelID, fmtSize(item.TotalSize), item.Seeders, item.Leechers, dest)
		rev := ""
		if item.Revision != nil {
			rev = *item.Revision
		}
		code, derr := runDownloadCore(item.ModelID, dest, cfg.Relays, rev, nil, false, nil, false, io.Discard)
		if derr != nil || code != 0 {
			pulled = append(pulled, pulledEntry{ModelID: item.ModelID, Ok: false, Bytes: 0})
			fmt.Fprintf(stderr, "pledge: warn: failed pulling %s (%v); continuing\n", item.ModelID, derr)
			continue
		}
		pulled = append(pulled, pulledEntry{ModelID: item.ModelID, Ok: true, Bytes: item.TotalSize})
	}

	out := map[string]any{
		"ok":          true,
		"mode":        "pledge",
		"configPath":  configPath,
		"dir":         cfg.Dir,
		"diskBudget":  fmtSize(cfg.DiskBudgetBytes),
		"uploadLimit": fmtSize(cfg.UploadLimitBytes) + "/s",
		"btPort":      cfg.BtPort,
		"pulled":      pulled,
	}
	if startupResult != nil {
		out["startup"] = startupResult
	}
	if err := writeJSON(os.Stdout, out); err != nil {
		return 0, err
	}

	// Hand off cfg.dir + any local stores into the unified rate-limited
	// BitTorrent seeder daemon (cross-seed --daemon with 30m watch).
	csFlags := map[string][]string{
		"daemon":       {"true"},
		"watch":        {"30m"},
		"upload-limit": {strconv.FormatInt(cfg.UploadLimitBytes, 10) + "B"},
		"bt-port":      {strconv.Itoa(cfg.BtPort)},
		"max-conns":    {strconv.Itoa(cfg.MaxConns)},
	}
	if len(cfg.Relays) > 0 {
		csFlags["relay"] = append([]string(nil), cfg.Relays...)
	}
	if cfg.DownloadLimitBytes != nil {
		csFlags["download-limit"] = []string{strconv.FormatInt(*cfg.DownloadLimitBytes, 10) + "B"}
	}
	if cfg.IncludeCrossSeed {
		csFlags["auto"] = []string{"true"}
	}
	csArgs := &cli.ParsedArgs{Flags: csFlags}
	csArgs.Flags["dir"] = []string{cfg.Dir}
	return runCrossSeed(csArgs)
}