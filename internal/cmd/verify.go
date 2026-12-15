package cmd

import (
	"encoding/json"
	"os"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/download"
	"github.com/nostrface/nf-go/internal/nostr"
)

func init() { cli.Hooks["verify"] = runVerify }

type verifyOutput struct {
	OK       bool                   `json:"ok"`
	ModelID  string                 `json:"modelId"`
	InfoHash string                 `json:"infoHash"`
	Summary  download.VerifySummary `json:"summary"`
	Results  []download.Result      `json:"results"`
}

// runVerify re-hashes every event file under --dir against the published
// kind-2003 hashes (verify.ts). Exit codes: 0 = all verified,
// 1 = tampered/missing, 2 = invalid/unsigned event.
func runVerify(a *cli.ParsedArgs) (int, error) {
	eventFile := cli.Flag(a, "event-file")
	dir := cli.Flag(a, "dir")
	if dir == "" {
		dir = "."
	}
	raw, err := os.ReadFile(eventFile)
	if err != nil {
		return 0, err
	}
	var ev nostr.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		return 0, err
	}
	parsed, perr := nostr.ParseModelEvent(&ev)
	if perr != nil {
		writeJSONCompact(os.Stdout, jsonError{
			OK:    false,
			Error: "invalid or unsigned kind-2003 event: " + eventFile,
		})
		return 2, nil
	}
	for _, f := range parsed.Files {
		if _, ok := download.SafeJoin(dir, f.Name); !ok {
			writeJSONCompact(os.Stdout, jsonError{
				OK:    false,
				Error: "unsafe file path in event: " + f.Name,
			})
			return 2, nil
		}
	}
	results := download.VerifyAgainstEvent(toDownloadFiles(parsed.Files), dir)
	summary := download.Summarize(results)
	ok := download.AllVerified(results)
	code := 0
	if !ok {
		code = 1
	}
	out := verifyOutput{
		OK:       ok,
		ModelID:  parsed.ModelID,
		InfoHash: parsed.InfoHashHex,
		Summary:  summary,
		Results:  results,
	}
	return code, writeJSON(os.Stdout, out)
}

// toDownloadFiles converts parsed event files to download.File entries.
func toDownloadFiles(files []nostr.ParsedModelFile) []download.File {
	out := make([]download.File, 0, len(files))
	for _, f := range files {
		out = append(out, download.File{Name: f.Name, Size: f.Size, Sha256: f.SHA256})
	}
	return out
}
