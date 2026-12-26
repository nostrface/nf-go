package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nostrface/nf-go/internal/cli"
)

func TestClaimCreatesAndReusesPublisherKey(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "publisher.key")

	var out1, err1 bytes.Buffer
	args1 := &cli.ParsedArgs{
		Positional: []string{"OpenEvals"},
		Flags: map[string][]string{
			"space":    {"OpenEvals/local-llm-leaderboard"},
			"key-file": {keyPath},
		},
	}
	code, err := runClaimWithIO(args1, &out1, &err1, nil)
	if err != nil || code != 0 {
		t.Fatalf("first claim failed: code=%d err=%v", code, err)
	}
	var res1 claimOutput
	if err := json.Unmarshal(out1.Bytes(), &res1); err != nil {
		t.Fatalf("unmarshal claim output: %v", err)
	}
	if !res1.OK || !res1.Created {
		t.Fatalf("expected ok=true created=true, got %+v", res1)
	}
	if res1.Org != "OpenEvals" || res1.Space != "OpenEvals/local-llm-leaderboard" {
		t.Fatalf("unexpected org/space: %+v", res1)
	}
	if !strings.HasPrefix(res1.LabID, "npub1") {
		t.Fatalf("expected npub1 LabID, got %q", res1.LabID)
	}
	if !strings.Contains(res1.ReadmeBadge, "?npub="+res1.LabID) {
		t.Fatalf("readmeBadge missing ?npub=LabID: %q", res1.ReadmeBadge)
	}
	if !strings.Contains(res1.ReadmeComment, "<!-- nostrface: "+res1.LabID+" -->") {
		t.Fatalf("readmeComment mismatch: %q", res1.ReadmeComment)
	}
	// Verify file permissions are 0600
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat keyPath: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}
	// User-facing stderr must not expose nsec jargon
	if strings.Contains(strings.ToLower(err1.String()), "nsec") {
		t.Fatalf("stderr leaked nsec jargon: %s", err1.String())
	}

	// Second call reuses the exact same Publisher Key and Lab ID
	var out2, err2 bytes.Buffer
	code, err = runClaimWithIO(args1, &out2, &err2, nil)
	if err != nil || code != 0 {
		t.Fatalf("second claim failed: code=%d err=%v", code, err)
	}
	var res2 claimOutput
	if err := json.Unmarshal(out2.Bytes(), &res2); err != nil {
		t.Fatalf("unmarshal second claim output: %v", err)
	}
	if res2.Created {
		t.Fatalf("expected created=false on second run")
	}
	if res2.LabID != res1.LabID || res2.PubkeyHex != res1.PubkeyHex {
		t.Fatalf("LabID changed across runs: %q vs %q", res1.LabID, res2.LabID)
	}
}
