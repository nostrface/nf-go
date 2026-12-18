package download

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
)

// VerifyAgainstEvent re-hashes every event file under dir against its
// sha256 tag (the `ow verify` trust boundary).
func VerifyAgainstEvent(files []File, dir string) []Result {
	out := make([]Result, 0, len(files))
	for _, f := range files {
		if f.Sha256 == "" {
			out = append(out, Result{Name: f.Name, Status: StatusNoHashPublished})
			continue
		}
		dest, ok := SafeJoin(dir, f.Name)
		if !ok {
			out = append(out, Result{
				Name: f.Name, Status: StatusMissing, Expected: f.Sha256, Error: "unsafe path in event",
			})
			continue
		}
		st, err := os.Stat(dest)
		if err != nil || !st.Mode().IsRegular() {
			out = append(out, Result{Name: f.Name, Status: StatusMissing, Expected: f.Sha256})
			continue
		}
		actual, err := sha256File(dest)
		if err != nil {
			out = append(out, Result{
				Name: f.Name, Status: StatusMissing, Expected: f.Sha256, Error: err.Error(),
			})
			continue
		}
		status := StatusTampered
		if st.Size() == f.Size && strings.EqualFold(actual, f.Sha256) {
			status = StatusVerified
		}
		out = append(out, Result{
			Name: f.Name, Status: status, Expected: f.Sha256, Actual: actual, Size: st.Size(),
		})
	}
	return out
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifySummary counts per-status results, matching apps/cli/src/verify.ts.
type VerifySummary struct {
	Verified         int `json:"verified"`
	Tampered        int `json:"tampered"`
	Missing        int `json:"missing"`
	NoHashPublished int `json:"noHashPublished"`
}

// Summarize aggregates per-file results into the directory-verify counts.
func Summarize(results []Result) VerifySummary {
	var s VerifySummary
	for _, r := range results {
		switch r.Status {
		case StatusVerified:
			s.Verified++
		case StatusTampered:
			s.Tampered++
		case StatusMissing:
			s.Missing++
		case StatusNoHashPublished:
			s.NoHashPublished++
		default:
			fmt.Fprintf(os.Stderr, "download: unknown status %q\n", r.Status)
		}
	}
	return s
}

// AllVerified reports whether every result is verified.
func AllVerified(results []Result) bool {
	for _, r := range results {
		if r.Status != StatusVerified {
			return false
		}
	}
	return true
}