package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/download"
	"github.com/nostrface/nf-go/internal/nostr"
	"github.com/nostrface/nf-go/internal/runrt"
)

func init() { cli.Hooks["run"] = runRun }

var infoHashRe = regexp.MustCompile(`^[0-9a-fA-F]{40,64}$`)

// runRun implements run.ts runRun: resolve the model event, verify the
// cache dir, plan the runtime, and either dry-run or launch it.
func runRun(a *cli.ParsedArgs) (int, error) {
	target := a.Positional[0]
	relays := resolveRelays(a)
	revision := cli.Flag(a, "revision")
	authors := trustedAuthors(a)
	dir := cli.Flag(a, "dir")
	file := cli.Flag(a, "file")
	host := cli.Flag(a, "host")
	chat := cli.HasFlag(a, "chat")
	dryRun := cli.HasFlag(a, "dry-run")
	noP2p := cli.HasFlag(a, "no-p2p")
	trackers := cli.FlagAll(a, "tracker")
	rt := cli.Flag(a, "runtime")
	if rt == "" {
		rt = "auto"
	}
	port := 8080
	if p := cli.Flag(a, "port"); p != "" {
		v, err := strconv.Atoi(p)
		if err != nil {
			return 0, fmt.Errorf("run: --port must be an integer between 1 and 65535")
		}
		port = v
	}

	ev, err := resolveRunTarget(target, relays, revision, authors)
	if err != nil {
		return 0, err
	}
	if ev == nil {
		writeJSON(os.Stdout, struct {
			OK     bool     `json:"ok"`
			Error  string   `json:"error"`
			Relays []string `json:"relays"`
		}{false, "model not found on configured relays: " + target, relays})
		return 1, nil
	}
	if ev.Type == nostr.ModelTypeDataset {
		writeJSON(os.Stdout, struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}{false, ev.ModelID + " is a dataset, not a runnable model — use `nf pull " + ev.ModelID + "`"})
		return 1, nil
	}

	modelDir := ""
	if dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return 0, err
		}
		modelDir = abs
	} else {
		modelDir = runrt.ResolveModelCacheDir(ev.InfoHashHex)
	}

	evm := runrt.ModelEvent{
		ModelID:     ev.ModelID,
		Title:       ev.Title,
		InfoHashHex: ev.InfoHashHex,
		InfoHashV2:  ev.InfoHashV2,
		Type:        string(ev.Type),
		Formats:     ev.Formats,
		Files:       runrtFileEntries(ev.Files),
	}
	planOpts := runrt.PlanOptions{
		Runtime:   rt,
		File:      file,
		Host:      host,
		Port:      port,
		Chat:      chat,
		ExtraArgs: a.Extra,
	}
	plan, err := runrt.PlanRuntime(evm, modelDir, planOpts)
	if err != nil {
		return 0, err
	}

	checks := download.VerifyAgainstEvent(toDownloadFiles(ev.Files), modelDir)
	cached := len(checks) > 0 && download.AllVerified(checks)
	var tampered []download.Result
	for _, c := range checks {
		if c.Status == download.StatusTampered {
			tampered = append(tampered, c)
		}
	}
	if len(tampered) > 0 {
		writeJSON(os.Stdout, struct {
			OK       bool              `json:"ok"`
			Verified bool              `json:"verified"`
			Error    string            `json:"error"`
			ModelID  string            `json:"modelId"`
			InfoHash string            `json:"infoHash"`
			ModelDir string            `json:"modelDir"`
			Tampered []download.Result `json:"tampered"`
		}{false, false, "SHA-256 verification failed on cached weights before load — refusing to execute tampered files", ev.ModelID, ev.InfoHashHex, modelDir, tampered})
		return 1, nil
	}

	if dryRun {
		out := runrt.NewDryRunOutput(evm, modelDir, plan, cached)
		b, err := runrt.DryRunJSON(out)
		if err != nil {
			return 0, err
		}
		os.Stdout.Write(b)
		return 0, nil
	}

	if !cached {
		// Pull verified weights via the shared download path (web seeds;
		// no BitTorrent engine). Revision falls back to --revision like TS.
		pullRevision := revision
		if ev.Revision != "" {
			pullRevision = ev.Revision
		}
		var buf strings.Builder
		pullTarget := ev.ModelID
		if id := strings.ToLower(strings.TrimSpace(target)); nostr.IsValidOAPContentID(id) {
			pullTarget = id
		}
		rc, derr := runDownloadCore(pullTarget, modelDir, relays, pullRevision, authors, !noP2p, trackers, false, &buf)
		if derr != nil {
			return 0, derr
		}
		if rc != 0 {
			writeJSON(os.Stdout, struct {
				OK             bool   `json:"ok"`
				Error          string `json:"error"`
				ModelID        string `json:"modelId"`
				ModelDir       string `json:"modelDir"`
				DownloadOutput string `json:"downloadOutput,omitempty"`
			}{false, "failed to pull verified weights before load", ev.ModelID, modelDir, strings.TrimSpace(buf.String())})
			return rc, nil
		}
		checks = download.VerifyAgainstEvent(toDownloadFiles(ev.Files), modelDir)
		if !(len(checks) > 0 && download.AllVerified(checks)) {
			writeJSON(os.Stdout, struct {
				OK       bool              `json:"ok"`
				Verified bool              `json:"verified"`
				Error    string            `json:"error"`
				ModelID  string            `json:"modelId"`
				ModelDir string            `json:"modelDir"`
				Files    []download.Result `json:"files"`
			}{false, false, "SHA-256 verification failed after pull — refusing to load unverified weights", ev.ModelID, modelDir, checks})
			return 1, nil
		}
		cached = true
	}

	if plan.Plan == nil {
		writeJSON(os.Stdout, struct {
			OK           bool             `json:"ok"`
			Verified     bool             `json:"verified"`
			Cached       bool             `json:"cached"`
			ModelID      string           `json:"modelId"`
			InfoHash     string           `json:"infoHash"`
			ModelDir     string           `json:"modelDir"`
			FormatKind   runrt.FormatKind `json:"formatKind"`
			Error        string           `json:"error"`
			InstallHints []string         `json:"installHints"`
		}{false, true, cached, ev.ModelID, ev.InfoHashHex, modelDir, plan.Kind,
			fmt.Sprintf("weights are SHA-256 verified on disk, but no local %s runtime was found in PATH", plan.Kind),
			plan.InstallHints})
		return 1, nil
	}

	p := plan.Plan
	if p.Runtime == runrt.RuntimeOllama && p.OllamaModelfilePath != "" && p.OllamaModelName != "" {
		if err := os.WriteFile(p.OllamaModelfilePath, []byte("FROM "+p.Entrypoint+"\n"), 0o644); err != nil {
			return 0, err
		}
		cmd := exec.Command("ollama", "create", p.OllamaModelName, "-f", p.OllamaModelfilePath)
		cmd.Dir = modelDir
		if err := cmd.Run(); err != nil {
			rc := exitCode(err)
			writeJSON(os.Stdout, struct {
				OK       bool   `json:"ok"`
				Verified bool   `json:"verified"`
				Error    string `json:"error"`
				ModelID  string `json:"modelId"`
				ModelDir string `json:"modelDir"`
			}{false, true, fmt.Sprintf("ollama create exited with code %d", rc), ev.ModelID, modelDir})
			return rc, nil
		}
	}

	var endpoint *string
	if p.Endpoint != "" {
		e := p.Endpoint
		endpoint = &e
	}
	command := append([]string{p.Bin}, p.Args...)
	writeJSON(os.Stdout, struct {
		OK         bool              `json:"ok"`
		Verified   bool              `json:"verified"`
		Cached     bool              `json:"cached"`
		ModelID    string            `json:"modelId"`
		InfoHash   string            `json:"infoHash"`
		ModelDir   string            `json:"modelDir"`
		Runtime    runrt.RuntimeName `json:"runtime"`
		Entrypoint string            `json:"entrypoint"`
		Endpoint   *string           `json:"endpoint"`
		Command    []string          `json:"command"`
	}{true, true, cached, ev.ModelID, ev.InfoHashHex, modelDir, p.Runtime, p.Entrypoint, endpoint, command})

	// Launch the runtime with stdio inherited.
	cmd := exec.Command(p.Bin, p.Args...)
	cmd.Dir = modelDir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return exitCode(err), nil
	}
	return 0, nil
}

// resolveRunTarget resolves a run target: an infohash (40-64 hex) or a
// model id (run.ts resolveRunTarget).
func resolveRunTarget(target string, relays []string, revision string, authors []string) (*nostr.ParsedModelEvent, error) {
	clean := strings.TrimSpace(target)
	if infoHashRe.MatchString(clean) {
		want := strings.ToLower(clean)
		events, err := queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"#x":    []string{want},
		})
		if err != nil {
			return nil, err
		}
		if len(events) > 0 {
			sortParsedByCreatedDesc(events)
			return events[0], nil
		}
		// Fallback: v2-only events don't match the "#x" tag filter.
		fallback, err := queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"limit": 1000,
		})
		if err != nil {
			return nil, err
		}
		for _, p := range fallback {
			if strings.EqualFold(p.InfoHashHex, want) || strings.EqualFold(p.InfoHashV2, want) {
				return p, nil
			}
		}
		return nil, nil
	}
	selected, _, err := resolveModelEvent(relays, clean, revision, authors)
	return selected, err
}

func sortParsedByCreatedDesc(events []*nostr.ParsedModelEvent) {
	for i := 1; i < len(events); i++ {
		for j := i; j > 0 && events[j-1].Event.CreatedAt < events[j].Event.CreatedAt; j-- {
			events[j-1], events[j] = events[j], events[j-1]
		}
	}
}

func runrtFileEntries(files []nostr.ParsedModelFile) []runrt.FileEntry {
	out := make([]runrt.FileEntry, 0, len(files))
	for _, f := range files {
		out = append(out, runrt.FileEntry{Name: f.Name, Size: f.Size})
	}
	return out
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}
