package hf

import (
	"path"
	"sort"
	"strings"
)

// formatByExt maps file extensions to format tags (packages/core/src/nip35.ts
// FORMAT_BY_EXT).
var formatByExt = map[string]string{
	"gguf":        "gguf",
	"ggml":        "ggml",
	"safetensors": "safetensors",
	"bin":         "bin",
	"pt":          "pytorch",
	"pth":         "pytorch",
	"ckpt":        "ckpt",
	"onnx":        "onnx",
	"h5":          "h5",
	"keras":       "keras",
	"tflite":      "tflite",
	"msgpack":     "msgpack",
	"mlmodel":     "coreml",
	"npz":         "numpy",
	"npy":         "numpy",
	"parquet":     "parquet",
	"arrow":       "arrow",
	"jsonl":       "jsonl",
	"ndjson":      "jsonl",
	"csv":         "csv",
	"tsv":         "tsv",
	"tar":         "tar",
	"zip":         "zip",
	"zst":         "zstd",
	"txt":         "text",
	"json":        "json",
}

// datasetOnly are formats that only count as payload in datasets (configs/docs
// in models).
var datasetOnly = map[string]bool{
	"json": true, "text": true, "tar": true, "zip": true,
	"zstd": true, "csv": true, "tsv": true, "jsonl": true,
}

var compression = map[string]bool{
	"gz": true, "bz2": true, "xz": true, "zst": true, "lz4": true,
}

// DetectFormats derives format tags from file names (lowercase,
// de-duplicated, sorted). For models, metadata-ish formats (json/txt/archives/
// tables) are ignored so a config.json doesn't make a GGUF repo look like a
// JSON dataset.
func DetectFormats(fileNames []string, t RepoType) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, full := range fileNames {
		base := strings.ToLower(path.Base(full))
		if strings.HasPrefix(base, ".") || base == "readme.md" {
			continue
		}
		parts := strings.Split(base, ".")
		if len(parts) < 2 {
			continue
		}
		ext := parts[len(parts)-1]
		if compression[ext] && len(parts) >= 3 {
			if fmt := formatByExt[parts[len(parts)-2]]; fmt != "" {
				ext = parts[len(parts)-2]
			}
		}
		f, ok := formatByExt[ext]
		if !ok {
			continue
		}
		if t == ModelRepo && datasetOnly[f] {
			continue
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

func fileNames(files []File) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.Name)
	}
	return out
}

func sortFiles(files []File) {
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
}
