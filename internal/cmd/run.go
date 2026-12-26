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
	hfgo "github.com/nostrface/nf-go/internal/hf"
	"github.com/nostrface/nf-go/internal/nostr"
	"github.com/nostrface/nf-go/internal/runrt"
)

func init() { cli.Hooks["run"] = runRun }

var infoHashRe = regexp.MustCompile(`^[0-9a-fA-F]{40,64}$`)

// runRun implements run.ts runRun: resolve the model event (falling back to
// Hugging Face Hub when unarchived unless --no-upstream), verify the cache
// dir, plan the runtime, and either dry-run or launch it.
func runRun(a *cli.ParsedArgs) (int, error) {
	target := a.Positional[0]
	relays := resolveRelays(a)
	revision := cli.Flag(a, "revision")
	if revision == "" {
		revision = cli.Flag(a, "rev")
	}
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

	ev, hfImp, hfGitOids, err := resolveRunTargetWithHF(target, relays, revision, authors, a)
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
	} else if hfImp != nil && ev.InfoHashHex == "" {
		modelDir = runrt.ResolveModelCacheDir(hfSyntheticCacheKey(hfImp))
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

	checks := verifyRunFiles(ev.Files, hfGitOids, modelDir)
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
		pullRevision := revision
		if ev.Revision != "" {
			pullRevision = ev.Revision
		}
		var buf strings.Builder
		pullTarget := ev.ModelID
		if id := strings.ToLower(strings.TrimSpace(target)); nostr.IsValidOAPContentID(id) {
			pullTarget = id
		}
		rc, derr := runDownloadCoreWithOpts(pullTarget, modelDir, relays, pullRevision, authors, !noP2p, trackers, false, downloadRunOpts{
			Args:              a,
			NoUpstream:        isUpstreamDisabled(a),
			Publish:           cli.HasFlag(a, "publish"),
			Nsec:              cli.Flag(a, "nsec"),
			NoDefaultTrackers: cli.HasFlag(a, "no-default-trackers"),
			HFMirrors:         resolveHFMirrors(a),
		}, &buf)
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
		checks = verifyRunFiles(ev.Files, hfGitOids, modelDir)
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
	execBin := resolveExecBin(p.Bin)
	if p.Runtime == runrt.RuntimeOllama && p.OllamaModelfilePath != "" && p.OllamaModelName != "" {
		if strings.ContainsAny(p.Entrypoint, "\r\n\x00") {
			return 0, fmt.Errorf("run: refusing unsafe entrypoint containing control characters for Ollama Modelfile")
		}
		escapedEntrypoint := `"` + strings.ReplaceAll(strings.ReplaceAll(p.Entrypoint, `\`, `\\`), `"`, `\"`) + `"`
		if err := os.WriteFile(p.OllamaModelfilePath, []byte("FROM "+escapedEntrypoint+"\n"), 0o644); err != nil {
			return 0, err
		}
		cmd := exec.Command(execBin, "create", p.OllamaModelName, "-f", p.OllamaModelfilePath)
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
	cmd := exec.Command(execBin, p.Args...)
	cmd.Dir = modelDir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return exitCode(err), nil
	}
	return 0, nil
}

func verifyRunFiles(files []nostr.ParsedModelFile, hfGitOids map[string]string, modelDir string) []download.Result {
	checks := download.VerifyAgainstEvent(toDownloadFiles(files), modelDir)
	if len(hfGitOids) == 0 {
		return checks
	}
	for i, c := range checks {
		if c.Status != download.StatusNoHashPublished {
			continue
		}
		f := files[i]
		dest, ok := download.SafeJoin(modelDir, f.Name)
		if !ok {
			checks[i] = download.Result{Name: f.Name, Status: download.StatusMissing, Error: "unsafe path"}
			continue
		}
		st, err := os.Stat(dest)
		if err != nil || !st.Mode().IsRegular() {
			checks[i] = download.Result{Name: f.Name, Status: download.StatusMissing, Expected: hfGitOids[f.Name]}
			continue
		}
		if shaHex, ok := verifyLocalNonLFSFile(dest, f.Size, hfGitOids[f.Name]); ok {
			checks[i] = download.Result{
				Name:     f.Name,
				Status:   download.StatusVerified,
				Size:     st.Size(),
				Expected: hfGitOids[f.Name],
				Actual:   shaHex,
			}
		} else {
			checks[i] = download.Result{
				Name:     f.Name,
				Status:   download.StatusTampered,
				Size:     st.Size(),
				Expected: hfGitOids[f.Name],
			}
		}
	}
	return checks
}

func resolveRunTargetWithHF(target string, relays []string, revision string, authors []string, a *cli.ParsedArgs) (*nostr.ParsedModelEvent, *hfgo.Import, map[string]string, error) {
	clean := strings.TrimSpace(target)
	if infoHashRe.MatchString(clean) {
		ev, err := resolveRunTarget(clean, relays, revision, authors)
		return ev, nil, nil, err
	}
	byOAP := nostr.IsValidOAPContentID(strings.ToLower(clean))
	lookupID := clean
	if !byOAP {
		if normID, _, _ := normalizeHFTarget(clean, a); normID != "" {
			lookupID = normID
		}
	}
	ev, relayErr := resolveRunTarget(lookupID, relays, revision, authors)
	if ev != nil {
		return ev, nil, nil, nil
	}
	if !byOAP && !isUpstreamDisabled(a) && len(authors) == 0 {
		if imp, hfErr := fetchHFUpstreamRepo(clean, revision, false, a); hfErr == nil && imp != nil {
			synth, gitOids := hfImportToSyntheticEvent(imp)
			return synth, imp, gitOids, nil
		}
	}
	if relayErr != nil {
		return nil, nil, nil, relayErr
	}
	return nil, nil, nil, nil
}

// resolveRunTarget resolves a run target: an infohash (40-64 hex) or a
// model id (run.ts resolveRunTarget), enforcing --author allowlists and
// OfficialNostrFacePubkey precedence on infohash targets too.
func resolveRunTarget(target string, relays []string, revision string, authors []string) (*nostr.ParsedModelEvent, error) {
	clean := strings.TrimSpace(target)
	if infoHashRe.MatchString(clean) {
		var authorSet map[string]bool
		if len(authors) > 0 {
			authorSet = map[string]bool{}
			for _, a := range authors {
				h, err := normalizePubkey(a)
				if err != nil {
					return nil, err
				}
				authorSet[h] = true
			}
		}
		pickBest := func(list []*nostr.ParsedModelEvent) *nostr.ParsedModelEvent {
			var best *nostr.ParsedModelEvent
			for _, p := range list {
				if authorSet != nil && !authorSet[strings.ToLower(p.Event.Pubkey)] {
					continue
				}
				if revision != "" && !revisionMatches(p.Revision, revision) {
					continue
				}
				if best == nil {
					best = p
					continue
				}
				if authorSet == nil {
					pOff := strings.EqualFold(p.Event.Pubkey, OfficialNostrFacePubkey)
					bOff := strings.EqualFold(best.Event.Pubkey, OfficialNostrFacePubkey)
					if pOff != bOff {
						if pOff {
							best = p
						}
						continue
					}
				}
				if p.Event.CreatedAt > best.Event.CreatedAt {
					best = p
				}
			}
			return best
		}

		want := strings.ToLower(clean)
		events, err := queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"#x":    []string{want},
		})
		if err != nil {
			return nil, err
		}
		if best := pickBest(events); best != nil {
			return best, nil
		}
		// Fallback: v2-only events don't match the "#x" tag filter.
		fallback, err := queryModelEvents(relays, map[string]any{
			"kinds": []int{nostr.ModelEventKind},
			"limit": 1000,
		})
		if err != nil {
			return nil, err
		}
		var matches []*nostr.ParsedModelEvent
		for _, p := range fallback {
			if strings.EqualFold(p.InfoHashHex, want) || strings.EqualFold(p.InfoHashV2, want) {
				matches = append(matches, p)
			}
		}
		return pickBest(matches), nil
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

func resolveExecBin(bin string) string {
	if p, err := exec.LookPath(bin); errors.Is(err, exec.ErrDot) && p != "" {
		if abs, aerr := filepath.Abs(p); aerr == nil {
			return abs
		}
	}
	return bin
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}
