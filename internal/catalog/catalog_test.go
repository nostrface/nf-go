package catalog

import "testing"

func ptrInt(n int) *int { return &n }

func TestSelectFiltersAndSorts(t *testing.T) {
	cands := []ImportCandidate{
		{ModelID: "a/one", Type: TypeModel, UpstreamSeeders: ptrInt(5)},
		{ModelID: "b/two", Type: TypeDataset, UpstreamSeeders: ptrInt(1)},
		{ModelID: "a/one", Type: TypeModel}, // no seeders reported
		{ModelID: "c/three", Type: TypeModel, UpstreamSeeders: ptrInt(9)},
	}

	// type filter
	got := Select(cands, FilterOptions{Type: TypeDataset}, 0)
	if len(got) != 1 || got[0].ModelID != "b/two" {
		t.Fatalf("type filter: %+v", got)
	}

	// min-seeders filter
	got = Select(cands, FilterOptions{MinSeeders: ptrInt(5)}, 0)
	if len(got) != 2 {
		t.Fatalf("min-seeders filter: %+v", got)
	}
	// sorted by seeders desc
	if got[0].ModelID != "c/three" || got[1].ModelID != "a/one" {
		t.Errorf("expected seeders-desc sort, got %s then %s", got[0].ModelID, got[1].ModelID)
	}

	// limit slices after sort (healthiest first)
	got = Select(cands, FilterOptions{}, 2)
	if len(got) != 2 || got[0].ModelID != "c/three" || got[1].ModelID != "a/one" {
		t.Fatalf("limit selection: %+v", got)
	}

	// repos filter (case-insensitive)
	got = Select(cands, FilterOptions{Repos: []string{"B/TWO"}}, 0)
	if len(got) != 1 || got[0].ModelID != "b/two" {
		t.Fatalf("repos filter: %+v", got)
	}

	// combined: repos + type
	got = Select(cands, FilterOptions{Repos: []string{"a/one"}, Type: TypeDataset}, 0)
	if len(got) != 0 {
		t.Fatalf("combined filter should be empty, got %+v", got)
	}

	// min-seeders=0 is a no-op (import.ts: minSeeders > 0 only)
	got = Select(cands, FilterOptions{MinSeeders: ptrInt(0)}, 0)
	if len(got) != 4 {
		t.Fatalf("min-seeders=0 should not filter, got %d", len(got))
	}
}

func TestNormalizeType(t *testing.T) {
	if got := NormalizeType("", true); got != TypeDataset {
		t.Errorf("--dataset shorthand: %q", got)
	}
	if got := NormalizeType(TypeModel, true); got != TypeModel {
		t.Errorf("--type should win over --dataset: %q", got)
	}
	if got := NormalizeType("", false); got != "" {
		t.Errorf("unset: %q", got)
	}
}

func TestValidateImportFlags(t *testing.T) {
	if _, err := ValidateImportFlags("weird", false, 0); err != ErrBadType {
		t.Errorf("bad type: %v", err)
	}
	if _, err := ValidateImportFlags("", false, -1); err != ErrBadLimit {
		t.Errorf("bad limit: %v", err)
	}
	if _, err := ValidateImportFlags(TypeDataset, true, 10); err != nil {
		t.Errorf("valid flags: %v", err)
	}
}

func TestInferHelpers(t *testing.T) {
	if got := titleFromRepoID("org/models/llama-7b"); got != "models/llama-7b" {
		t.Errorf("title: %q", got)
	}
	if got := orgFromRepoID("org/name"); got != "org" {
		t.Errorf("org: %q", got)
	}
	if got := inferArch("acme/Qwen-7B", nil); got != "qwen" {
		t.Errorf("arch qwen: %q", got)
	}
	if got := inferQuant("x/y", []string{"model-Q4_K_M.gguf"}, nil); got != "Q4_K_M" {
		t.Errorf("quant: %q", got)
	}
	if got := inferQuant("x/y", nil, []string{"bf16"}); got != "BF16" {
		t.Errorf("quant bf16: %q", got)
	}
	if got := inferParams("acme/llama-7B-instruct", 0, ""); got != "7B" {
		t.Errorf("params from repo id: %q", got)
	}
	if got := inferParams("x/y", 0, "7 b"); got != "7 B" {
		t.Errorf("params label passthrough: %q", got)
	}
}
