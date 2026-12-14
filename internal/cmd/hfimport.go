package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nostrface/nf-go/internal/cli"
	hfgo "github.com/nostrface/nf-go/internal/hf"
)

func init() { cli.Hooks["hf-import"] = runHfImport }

// hfImportFile mirrors the TS HfFile interface (hf.ts:24-31).
type hfImportFile struct {
	Name   string `json:"name"`
	Size   *int64 `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
	GitOid string `json:"gitOid,omitempty"`
}

// hfImportOutput is the flat {ok:true, ...meta} document of cli.ts hf-import.
type hfImportOutput struct {
	OK           bool           `json:"ok"`
	ModelID      string         `json:"modelId"`
	Title        string         `json:"title"`
	Type         hfgo.RepoType  `json:"type"`
	Revision     string         `json:"revision,omitempty"`
	Upstream     string         `json:"upstream"`
	WebSeed      string         `json:"webSeed,omitempty"`
	License      string         `json:"license,omitempty"`
	Architecture string         `json:"architecture,omitempty"`
	Params       string         `json:"params,omitempty"`
	Files        []hfImportFile `json:"files"`
	Formats      []string       `json:"formats"`
	TotalSize    int64          `json:"totalSize"`
	Tags         []string       `json:"tags"`
	Gated        *bool          `json:"gated,omitempty"`
	Source       string         `json:"source"`
}

// runHfImport implements `ow hf-import <org/name>` (cli.ts hf-import case):
// fetch repo metadata via internal/hf and print {ok:true,...meta}.
func runHfImport(a *cli.ParsedArgs) (int, error) {
	if len(a.Positional) == 0 {
		return 0, fmt.Errorf("hf-import: usage: ow hf-import <org/name> [--dataset] [--revision rev] [--out dir]")
	}
	modelID := a.Positional[0]
	repoType := hfgo.ModelRepo
	if cli.HasFlag(a, "dataset") {
		repoType = hfgo.DatasetRepo
	}
	imp, err := hfgo.FetchHfRepo(modelID, hfgo.FetchOptions{
		Type:     repoType,
		Revision: cli.Flag(a, "revision"),
	})
	if err != nil {
		return 0, err
	}

	out := hfImportOutput{
		OK:           true,
		ModelID:      imp.ModelID,
		Title:        imp.Title,
		Type:         imp.Type,
		Revision:     imp.Revision,
		Upstream:     imp.Upstream,
		WebSeed:      imp.WebSeed,
		License:      imp.License,
		Architecture: imp.Architecture,
		Params:       imp.Params,
		Files:        make([]hfImportFile, 0, len(imp.Files)),
		Formats:      imp.Formats,
		TotalSize:    imp.TotalSize,
		Tags:         imp.Tags,
		Source:       "huggingface.co",
	}
	if out.Formats == nil {
		out.Formats = []string{}
	}
	if out.Tags == nil {
		out.Tags = []string{}
	}
	for _, f := range imp.Files {
		out.Files = append(out.Files, hfImportFile{
			Name:   f.Name,
			Size:   f.Size,
			SHA256: f.SHA256,
			GitOid: f.GitOid,
		})
	}
	if imp.Gated {
		g := true
		out.Gated = &g
	}

	if od := cli.Flag(a, "out"); od != "" {
		abs, err := filepath.Abs(od)
		if err != nil {
			return 0, err
		}
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(filepath.Join(abs, "hf-import.json"), b, 0o644); err != nil {
			return 0, err
		}
	}
	return 0, writeJSON(os.Stdout, out)
}
